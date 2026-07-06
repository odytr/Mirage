import csv
import io
import ipaddress
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..auth import CurrentEditor
from .. import es_client
from ..routers.analysis import PaginatedResponse, _paginate

router = APIRouter(prefix="/api/threats", tags=["threats"])


class ThreatSummary(BaseModel):
    ip:           str
    threat_score: int
    threat_tags:  list[str]
    country:      str | None = None
    org:          str | None = None
    last_seen:    str | None = None
    gn_classification: str | None = None
    abuse_score:  int | None = None
    vt_malicious: int | None = None
    ssh_clients:  list[str] | None = None


@router.get("/top", response_model=list[ThreatSummary])
def top_threats(
    _user: CurrentEditor,
    limit: int = Query(default=20, ge=1, le=100),
    hours: int | None = Query(default=None, ge=1, le=43200, description="Only IPs enriched within the last N hours"),
):
    """Top enriched IPs sorted by threat score descending."""
    docs = es_client.get_top_threats(limit, hours=hours)
    return [
        ThreatSummary(
            ip=d.get("ip", ""),
            threat_score=d.get("threat_score", 0),
            threat_tags=d.get("threat_tags") or [],
            country=d.get("country"),
            org=d.get("org"),
            last_seen=d.get("last_seen"),
            gn_classification=d.get("gn_classification"),
            abuse_score=d.get("abuse_score"),
            vt_malicious=d.get("vt_malicious"),
            ssh_clients=d.get("ssh_clients"),
        )
        for d in docs
    ]


@router.get("/search", response_model=PaginatedResponse)
def search_threats(
    _user: CurrentEditor,
    q:          str | None = Query(default=None, description="Substring match on org / hostname"),
    country:    str | None = Query(default=None, description="Exact country code, e.g. CN"),
    tag:        str | None = Query(default=None, description="Exact threat tag, e.g. vt:malicious"),
    min_score:  int | None = Query(default=None, ge=0, le=100),
    max_score:  int | None = Query(default=None, ge=0, le=100),
    hours:      int | None = Query(default=None, ge=1, le=43200, description="Only IPs enriched within the last N hours"),
    page:       int = Query(default=1, ge=1),
    page_size:  int = Query(default=20, ge=1, le=100),
):
    """Search enriched IPs by free text, country, threat tag, score range, or time window."""
    docs, total = es_client.search_threats(
        q=q, country=country, tag=tag,
        min_score=min_score, max_score=max_score,
        hours=hours, page=page, page_size=page_size,
    )
    return _paginate(docs, total, page, page_size)


_CSV_FIELDS = [
    "ip", "threat_score", "country", "org", "hostname",
    "threat_tags", "gn_classification", "abuse_score",
    "vt_malicious", "vt_total", "otx_pulse_count",
    "shodan_ports", "shodan_vulns", "mb_malware_families",
    "ipinfo_city", "ipinfo_is_vpn", "enriched_at",
]

_CSV_MAX_ROWS = 5_000


@router.get("/raw-ips")
def raw_attacker_ips(
    _user: CurrentEditor,
    q:         str | None = Query(default=None),
    page_size: int        = Query(default=50, ge=1, le=200),
    after:     str | None = Query(default=None),
):
    """Cursor-paginated list of every unique attacker IP across all honeypot indices."""
    items, next_after, total = es_client.get_all_attacker_ips(q=q, page_size=page_size, after=after)
    return {"ips": items, "next_after": next_after, "total": total}


@router.get("/raw-ips/export")
def export_raw_ips(_user: CurrentEditor):
    """Download all unique attacker IPs as a CSV file (ip, hits)."""
    rows = es_client.export_all_attacker_ips()

    def _stream():
        yield "ip,hits\n"
        for r in rows:
            yield f"{r['ip']},{r['hits']}\n"

    return StreamingResponse(
        _stream(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=attacker-ips.csv"},
    )


@router.get("/export")
def export_threats_csv(
    _user: CurrentEditor,
    q:         str | None = Query(default=None),
    country:   str | None = Query(default=None),
    tag:       str | None = Query(default=None),
    min_score: int | None = Query(default=None, ge=0, le=100),
    max_score: int | None = Query(default=None, ge=0, le=100),
):
    """
    Download the current threat search results as a CSV file.
    Applies the same filters as /threats/search.
    Capped at 5 000 rows to keep response size reasonable.
    """
    docs, _ = es_client.search_threats(
        q=q, country=country, tag=tag,
        min_score=min_score, max_score=max_score,
        page=1, page_size=_CSV_MAX_ROWS,
    )

    def _safe(value: object) -> str:
        """Neutralise CSV injection: prefix formula-starting chars with a single quote."""
        s = str(value) if value is not None else ""
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            s = "'" + s
        return s

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for doc in docs:
        row = {f: doc.get(f, "") for f in _CSV_FIELDS}
        # Lists → semicolon-joined strings so they fit in a single cell
        for key in ("threat_tags", "shodan_ports", "shodan_vulns", "mb_malware_families"):
            val = row[key]
            if isinstance(val, list):
                row[key] = ";".join(str(v) for v in val)
        writer.writerow({k: _safe(v) for k, v in row.items()})

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    filename = f"mirage-threats-{date_str}.csv"

    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/queue")
def get_queue(_user: CurrentEditor):
    """Pending and total enriched IP counts."""
    return es_client.get_queue_stats()


@router.get("/{ip}/stats")
def ip_stats(_user: CurrentEditor, ip: str):
    """First/last seen timestamps, total event count, and honeypot sources for one IP."""
    return es_client.get_ip_event_stats(ip)


@router.get("/{ip}/narrative")
def ip_narrative(_user: CurrentEditor, ip: str):
    """Most recent AI narrative for a specific IP, or 404 if not yet analyzed."""
    doc = es_client.get_ip_narrative(ip)
    if doc is None:
        raise HTTPException(status_code=404, detail=f"No AI narrative for {ip}")
    return doc


@router.post("/{ip}/narrative/generate", status_code=202)
def request_ip_narrative(_user: CurrentEditor, ip: str):
    """Queue an on-demand AI narrative for this IP.

    Flags the IP's enrichment record; the AI engine polls for requests every
    few seconds and writes the narrative. The client then re-fetches GET
    /{ip}/narrative until it appears. Returns 409 if the IP has no enrichment
    record yet (it must be enriched before it can be analyzed).
    """
    if not es_client.request_ip_narrative(ip):
        raise HTTPException(
            status_code=409,
            detail=f"{ip} has no enrichment record yet - cannot generate a narrative",
        )
    return {"status": "queued", "ip": ip}


@router.get("/{ip}/timeline")
def ip_timeline(
    _user: CurrentEditor,
    ip: str,
    limit: int = Query(default=200, ge=1, le=500),
):
    """Chronological list of all honeypot events for a single IP across all sources."""
    events = es_client.get_ip_timeline(ip, limit)
    return {"ip": ip, "count": len(events), "events": events}


@router.post("/{ip}/rescan", status_code=202)
def rescan_ip(_user: CurrentEditor, ip: str):
    """Queue an IP for enrichment. Works for both existing IPs (re-scan) and new ones."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: {ip}")
    es_client.mark_enrichment_stale(ip)
    return {"status": "queued", "ip": ip}


@router.get("/{ip}")
def threat_detail(_user: CurrentEditor, ip: str):
    """Full enrichment document for a single IP."""
    doc = es_client.get_threat_detail(ip)
    if doc is None:
        raise HTTPException(status_code=404, detail=f"No enrichment data for {ip}")
    return doc
