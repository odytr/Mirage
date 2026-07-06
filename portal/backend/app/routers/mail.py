"""
Email honeypot (spamtrap) endpoints - phishing & spam captured by the accept-only
SMTP sink, stored in the `mirage-mail-*` index.

Parity with the other honeypot views: summary stats, a filterable message log
enriched with sender-IP country/threat score, and a CSV export of the current
filter. Phishing/spam content is operator data, so every endpoint requires an
editor account (analyst/admin) - visitor accounts are forbidden.
"""

import csv
import io
import os
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse

from ..auth import CurrentEditor
from ..es_client import get_client
from .. import config, geoip

router = APIRouter(prefix="/api/mail", tags=["mail"])

INDEX = config.MAIL_INDEX

# Largest CSV export in one request (ES default max_result_window).
EXPORT_MAX = 10000

# Raw .eml store: the smtp-sink writes to its DATA_DIR=/data, exposed to this
# container via the same mail-logs volume mounted at MAIL_VOLUME. Stored eml_path
# values look like "/data/eml/<day>/<file>"; we re-root them under MAIL_VOLUME.
MAIL_VOLUME = os.environ.get("MAIL_VOLUME", "/maildata")
EML_ROOT = os.path.join(MAIL_VOLUME, "eml")

# Fields pulled from _source for list + export. Order here drives CSV columns.
_SOURCE_FIELDS = [
    "@timestamp", "src_ip", "helo", "mail_from", "from", "reply_to",
    "rcpt_to", "subject", "message_id", "date_header",
    "sender_domains", "url_domains", "urls_defanged",
    "attachment_sha256", "size_bytes", "eml_path",
]


def _since(hours: int) -> dict:
    return {"range": {"@timestamp": {"gte": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()}}}


def _build_filters(hours: int, q: str | None, has_attachment: bool, src_ip: str | None) -> list[dict]:
    """Shared bool/filter list for list + export so both honour the same query."""
    filters: list[dict] = [_since(hours)]
    if has_attachment:
        filters.append({"exists": {"field": "attachment_sha256"}})
    if src_ip:
        filters.append({"term": {"src_ip": src_ip}})
    must: list[dict] = []
    if q:
        must.append({
            "simple_query_string": {
                "query": q,
                "fields": ["subject", "body_text", "from", "mail_from",
                           "sender_domains", "url_domains", "reply_to"],
                "default_operator": "and",
            }
        })
    return [{"bool": {"filter": filters, "must": must}}]


def _intel(es, ips: list[str]) -> dict:
    """Best-effort country + threat score for a set of source IPs."""
    ips = [ip for ip in dict.fromkeys(ips) if ip]
    if not ips:
        return {}
    try:
        resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": ips},
                       _source=["country", "threat_score"])
        return {d["_id"]: d["_source"] for d in resp["docs"] if d.get("found")}
    except Exception:
        return {}


@router.get("/stats")
def mail_stats(_user: CurrentEditor, hours: int = Query(default=720, ge=1, le=8760)):
    """Headline counters + top senders/subjects/domains + a daily timeline."""
    es = get_client()
    query = {"bool": {"filter": [_since(hours)]}}
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": query,
        "aggs": {
            "unique_senders":  {"cardinality": {"field": "src_ip"}},
            "unique_from":     {"cardinality": {"field": "mail_from"}},
            "with_attachment": {"filter": {"exists": {"field": "attachment_sha256"}}},
            "top_src_ips":     {"terms": {"field": "src_ip", "size": 10}},
            "top_sender_domains": {"terms": {"field": "sender_domains", "size": 10}},
            "top_url_domains":    {"terms": {"field": "url_domains", "size": 10}},
            "top_subjects":    {"terms": {"field": "subject.keyword", "size": 10}},
            "top_recipients":  {"terms": {"field": "rcpt_to", "size": 10}},
            "timeline":        {"date_histogram": {"field": "@timestamp",
                                                   "calendar_interval": "day",
                                                   "min_doc_count": 0}},
        },
    }
    resp = es.search(index=INDEX, body=body)
    a = resp["aggregations"]
    total = resp["hits"]["total"]["value"]

    top_ips = [{"key": b["key"], "count": b["doc_count"]} for b in a["top_src_ips"]["buckets"]]
    intel = _intel(es, [b["key"] for b in top_ips])
    for row in top_ips:
        meta = intel.get(row["key"], {})
        # Country from the offline GeoLite2 db (instant, every IP); fall back to
        # the enrichment country if geoip can't resolve it.
        row["country"] = geoip.lookup_country(row["key"]) or meta.get("country")
        row["threat_score"] = meta.get("threat_score")

    def _buckets(name):
        return [{"key": b["key"], "count": b["doc_count"]} for b in a[name]["buckets"]]

    return {
        "total": total,
        "unique_senders": a["unique_senders"]["value"],
        "unique_from": a["unique_from"]["value"],
        "with_attachment": a["with_attachment"]["doc_count"],
        "top_src_ips": top_ips,
        "top_sender_domains": _buckets("top_sender_domains"),
        "top_url_domains": _buckets("top_url_domains"),
        "top_subjects": _buckets("top_subjects"),
        "top_recipients": _buckets("top_recipients"),
        "timeline": [{"date": b["key_as_string"], "count": b["doc_count"]}
                     for b in a["timeline"]["buckets"]],
    }


@router.get("/list")
def mail_list(
    _user: CurrentEditor,
    hours: int = Query(default=720, ge=1, le=8760),
    q: str | None = Query(default=None),
    has_attachment: bool = Query(default=False),
    src_ip: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
):
    """Paginated message log for the current filter, with sender-IP intel."""
    es = get_client()
    body = {
        "size": size,
        "from": (page - 1) * size,
        "track_total_hits": True,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": _SOURCE_FIELDS + ["attachments", "body_text"],
        "query": {"bool": {"filter": _build_filters(hours, q, has_attachment, src_ip)}},
    }
    resp = es.search(index=INDEX, body=body)
    hits = resp["hits"]["hits"]
    intel = _intel(es, [h["_source"].get("src_ip") for h in hits])

    rows = []
    for h in hits:
        s = h["_source"]
        ip = s.get("src_ip")
        meta = intel.get(ip, {})
        atts = s.get("attachments") or []
        rows.append({
            "id": h["_id"],
            "timestamp": s.get("@timestamp"),
            "src_ip": ip,
            "country": geoip.lookup_country(ip) or meta.get("country"),
            "threat_score": meta.get("threat_score"),
            "helo": s.get("helo"),
            "mail_from": s.get("mail_from"),
            "from": s.get("from") or [],
            "reply_to": s.get("reply_to") or [],
            "rcpt_to": s.get("rcpt_to") or [],
            "subject": s.get("subject"),
            "sender_domains": s.get("sender_domains") or [],
            "url_domains": s.get("url_domains") or [],
            "urls_defanged": s.get("urls_defanged") or [],
            "attachments": [{"filename": a.get("filename"), "sha256": a.get("sha256"),
                             "content_type": a.get("content_type"), "size": a.get("size")}
                            for a in atts],
            "attachment_count": len(s.get("attachment_sha256") or []),
            "size_bytes": s.get("size_bytes"),
            "body_preview": (s.get("body_text") or "")[:500],
            "has_eml": bool(s.get("eml_path")),
        })

    return {"total": resp["hits"]["total"]["value"], "page": page, "size": size, "rows": rows}


@router.get("/export.csv")
def mail_export_csv(
    _user: CurrentEditor,
    hours: int = Query(default=720, ge=1, le=8760),
    q: str | None = Query(default=None),
    has_attachment: bool = Query(default=False),
    src_ip: str | None = Query(default=None),
):
    """Stream the current filter as CSV (one row per captured message)."""
    es = get_client()
    body = {
        "size": EXPORT_MAX,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": _SOURCE_FIELDS,
        "query": {"bool": {"filter": _build_filters(hours, q, has_attachment, src_ip)}},
    }
    resp = es.search(index=INDEX, body=body)
    hits = resp["hits"]["hits"]

    columns = [
        "timestamp", "src_ip", "country", "helo", "mail_from", "from", "reply_to",
        "rcpt_to", "subject", "message_id", "date_header",
        "sender_domains", "url_domains", "urls_defanged",
        "attachment_count", "attachment_sha256", "size_bytes",
    ]

    def _join(v):
        return "; ".join(str(x) for x in v) if isinstance(v, list) else ("" if v is None else str(v))

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for h in hits:
        s = h["_source"]
        shas = s.get("attachment_sha256") or []
        writer.writerow([
            s.get("@timestamp", ""),
            s.get("src_ip", ""),
            geoip.lookup_country(s.get("src_ip")) or "",
            _join(s.get("helo")),
            _join(s.get("mail_from")),
            _join(s.get("from")),
            _join(s.get("reply_to")),
            _join(s.get("rcpt_to")),
            _join(s.get("subject")),
            _join(s.get("message_id")),
            _join(s.get("date_header")),
            _join(s.get("sender_domains")),
            _join(s.get("url_domains")),
            _join(s.get("urls_defanged")),
            len(shas),
            _join(shas),
            _join(s.get("size_bytes")),
        ])
    buf.seek(0)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"mirage-spamtrap-{stamp}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{doc_id}/eml")
def mail_eml(doc_id: str, _user: CurrentEditor):
    """Download the raw .eml for a single captured message."""
    es = get_client()
    resp = es.search(index=INDEX, body={
        "size": 1,
        "query": {"ids": {"values": [doc_id]}},
        "_source": ["eml_path", "src_ip", "@timestamp"],
    })
    hits = resp["hits"]["hits"]
    if not hits:
        raise HTTPException(status_code=404, detail="Message not found")
    s = hits[0]["_source"]
    eml_path = s.get("eml_path") or ""
    if "/eml/" not in eml_path:
        raise HTTPException(status_code=404, detail="No raw message stored for this record")

    # Re-root the sink's path (/data/eml/...) under our mount and guard against
    # path traversal - only files inside EML_ROOT may be served.
    rel = eml_path.split("/eml/", 1)[1]
    full = os.path.realpath(os.path.join(EML_ROOT, rel))
    if not full.startswith(os.path.realpath(EML_ROOT) + os.sep):
        raise HTTPException(status_code=400, detail="Invalid path")
    if not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="Raw message file missing on disk")

    ip = (s.get("src_ip") or "unknown").replace(":", "_")
    fname = f"mirage-spamtrap-{ip}-{doc_id[:8]}.eml"
    return FileResponse(full, media_type="message/rfc822", filename=fname)
