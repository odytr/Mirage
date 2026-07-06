"""
Honeyd virtual-host endpoints - probe activity against the five decoy machines
on the 172.20.0.50-54 segment. Backed by the `mirage-honeyd-*` index.

Gives Honeyd the same portal parity as Cowrie (Session Replay) and Dionaea
(Captured Malware): which fake OS each attacker hit, probe volume per virtual
machine, top source IPs, and a filterable raw-probe log.
"""

from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Query

from ..auth import CurrentEditor
from ..es_client import get_client

router = APIRouter(prefix="/api/honeyd", tags=["honeyd"])

INDEX = "mirage-honeyd-*"

# Virtual hosts exactly as configured in honeyd/config/honeyd.conf. Only the
# ports that expose.sh DNATs from the public interface actually receive traffic.
HOSTS: dict[str, dict] = {
    "172.20.0.50": {"name": "windows-xp",      "os": "Windows XP SP3",           "role": "Workstation",       "ports": "135 · 139 · 445 · 3389"},
    "172.20.0.51": {"name": "linux-ubuntu",    "os": "Ubuntu 20.04 (Linux 2.6)", "role": "Web / mail server", "ports": "22 · 25 · 80 · 8080"},
    "172.20.0.52": {"name": "cisco-router",    "os": "Cisco IOS 12.2",           "role": "Router",            "ports": "23 · 80 · 161"},
    "172.20.0.53": {"name": "win-server-2003", "os": "Windows Server 2003 R2",   "role": "App / DB server",   "ports": "25 · 135 · 445 · 1433 · 3389"},
}


def _since(hours: int) -> dict:
    return {"range": {"@timestamp": {"gte": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()}}}


def _intel(es, ips: list[str]) -> dict:
    """Best-effort country + threat score for a small set of source IPs."""
    if not ips:
        return {}
    try:
        resp = es.mget(index="mirage-enrichment", body={"ids": ips},
                       _source=["country", "threat_score"])
        return {d["_id"]: d["_source"] for d in resp["docs"] if d.get("found")}
    except Exception:
        return {}


@router.get("/stats")
def honeyd_stats(_user: CurrentEditor, hours: int = Query(default=720, ge=1, le=8760)):
    """Per-virtual-host activity, top source IPs, top ports, and protocol mix."""
    es = get_client()
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [_since(hours)]}},
        "aggs": {
            "uips":         {"cardinality": {"field": "src_ip"}},
            "hosts":        {"terms": {"field": "dst_ip", "size": 10},
                             "aggs": {"uips":  {"cardinality": {"field": "src_ip"}},
                                      "ports": {"terms": {"field": "dst_port", "size": 6}}}},
            "top_sources":  {"terms": {"field": "src_ip", "size": 10}},
            "top_ports":    {"terms": {"field": "dst_port", "size": 12}},
            "protocols":    {"terms": {"field": "protocol", "size": 6}},
        },
    }
    resp = es.search(index=INDEX, body=body, ignore_unavailable=True)
    aggs = resp.get("aggregations", {})
    total = resp["hits"]["total"]["value"]

    host_counts = {b["key"]: b for b in aggs.get("hosts", {}).get("buckets", [])}
    hosts = []
    for ip, meta in HOSTS.items():
        b = host_counts.get(ip)
        hosts.append({
            "ip": ip, **meta,
            "events":     b["doc_count"] if b else 0,
            "unique_ips": b["uips"]["value"] if b else 0,
            "top_ports":  [{"port": p["key"], "count": p["doc_count"]}
                           for p in (b["ports"]["buckets"] if b else [])],
        })
    hosts.sort(key=lambda h: h["events"], reverse=True)

    src_ips = [b["key"] for b in aggs.get("top_sources", {}).get("buckets", [])]
    intel = _intel(es, src_ips)
    top_sources = [{
        "ip": b["key"], "count": b["doc_count"],
        "country":      intel.get(b["key"], {}).get("country"),
        "threat_score": intel.get(b["key"], {}).get("threat_score"),
    } for b in aggs.get("top_sources", {}).get("buckets", [])]

    return {
        "hours":         hours,
        "total_events":  total,
        "unique_ips":    aggs.get("uips", {}).get("value", 0),
        "hosts":         hosts,
        "top_sources":   top_sources,
        "top_ports":     [{"port": b["key"], "count": b["doc_count"]}
                          for b in aggs.get("top_ports", {}).get("buckets", [])],
        "protocols":     [{"protocol": b["key"], "count": b["doc_count"]}
                          for b in aggs.get("protocols", {}).get("buckets", [])],
    }


@router.get("/events")
def honeyd_events(
    _user: CurrentEditor,
    host:      str | None = Query(default=None, description="Filter by virtual-host IP (172.20.0.5x)"),
    port:      int | None = Query(default=None, description="Filter by destination port"),
    src_ip:    str | None = Query(default=None, description="Filter by attacker source IP"),
    hours:     int = Query(default=720, ge=1, le=8760),
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
):
    """Paginated raw probe log, newest first, with optional filters."""
    es = get_client()
    filt: list[dict] = [_since(hours)]
    if host:
        filt.append({"term": {"dst_ip": host}})
    if port is not None:
        filt.append({"term": {"dst_port": port}})
    if src_ip:
        filt.append({"term": {"src_ip": src_ip}})

    body = {
        "from": (page - 1) * page_size,
        "size": page_size,
        "track_total_hits": True,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "src_ip", "src_port", "dst_ip", "dst_port",
                    "protocol", "direction", "bytes_sent", "bytes_rcvd"],
        "query": {"bool": {"filter": filt}},
    }
    resp = es.search(index=INDEX, body=body, ignore_unavailable=True)
    total = resp["hits"]["total"]["value"]
    items = []
    for h in resp["hits"]["hits"]:
        s = h["_source"]
        meta = HOSTS.get(s.get("dst_ip"), {})
        s["host_name"] = meta.get("name")
        s["host_os"]   = meta.get("os")
        items.append(s)
    pages = (total + page_size - 1) // page_size if page_size else 1
    return {"total": total, "page": page, "pages": pages, "items": items}
