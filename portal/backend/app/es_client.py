"""
Elasticsearch client for the portal backend.

All queries use the msearch or single-search API. Each function returns
plain Python dicts/lists - no Elasticsearch model objects leak out of this module.
"""

import logging
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from typing import Literal

from elasticsearch import Elasticsearch, NotFoundError
from . import config

# Comma-joined index pattern used in msearch headers and single-index searches.
_HONEYPOT_INDICES = ",".join(config.HONEYPOT_INDICES)

log = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def get_client() -> Elasticsearch:
    """Return a cached ES client. LRU cache means one connection pool for the process."""
    return Elasticsearch(
        f"http://{config.ES_HOST}:{config.ES_PORT}",
        basic_auth=(config.ES_USER, config.ES_PASSWORD),
        request_timeout=30,
    )


# Stats

def get_overview_stats() -> dict:
    """
    Return summary counts for the portal home page in a single msearch round-trip.

    Queries (in order):
      0  total events across all honeypot indices
      1  unique attacker IPs (terms agg, size=0)
      2  cowrie event count
      3  zeek event count
      4  dionaea event count
      5  honeyd event count
      6  total enriched IPs
      7  high-threat IPs (threat_score >= 60)
      8  earliest event timestamp
    """
    es = get_client()

    # msearch body: alternating header + query lines
    body = []

    # 0 - total honeypot events
    body += [{"index": _HONEYPOT_INDICES},
             {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}]

    # 1 - unique attacker IPs (cardinality agg)
    body += [{"index": _HONEYPOT_INDICES},
             {"size": 0, "aggs": {"unique_ips": {"cardinality": {"field": "src_ip"}}}}]

    # 2-5 - per-source counts
    for idx in config.HONEYPOT_INDICES:
        body += [{"index": idx}, {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}]

    # 6 - total enriched IPs
    body += [{"index": config.ENRICHMENT_INDEX},
             {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}]

    # 7 - high-threat IPs (score >= 60)
    body += [{"index": config.ENRICHMENT_INDEX},
             {"size": 0, "track_total_hits": True, "query": {"range": {"threat_score": {"gte": 60}}}}]

    # 8 - earliest event (min @timestamp)
    body += [{"index": _HONEYPOT_INDICES},
             {"size": 0, "aggs": {"earliest": {"min": {"field": "@timestamp"}}}}]

    # 9 - total captured malware files
    body += [{"index": config.MALWARE_INDEX},
             {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}]

    # 10 - critical-threat IPs (score >= 80)
    body += [{"index": config.ENRICHMENT_INDEX},
             {"size": 0, "track_total_hits": True, "query": {"range": {"threat_score": {"gte": 80}}}}]

    # 11 - medium-threat IPs (score >= 30 and < 60)
    body += [{"index": config.ENRICHMENT_INDEX},
             {"size": 0, "track_total_hits": True, "query": {"range": {"threat_score": {"gte": 30, "lt": 60}}}}]

    resp = es.msearch(body=body, ignore_unavailable=True)
    r = resp["responses"]

    def _count(res):
        return res.get("hits", {}).get("total", {}).get("value", 0)

    def _agg(res, name, key="value"):
        return res.get("aggregations", {}).get(name, {}).get(key, 0)

    return {
        "total_events": _count(r[0]),
        "unique_attacker_ips": _agg(r[1], "unique_ips"),
        "events_by_source": {
            "cowrie":  _count(r[2]),
            "zeek":    _count(r[3]),
            "dionaea": _count(r[4]),
            "honeyd":  _count(r[5]),
        },
        "enriched_ips":        _count(r[6]),
        "high_threat_ips":     _count(r[7]),
        "active_since":        _agg(r[8], "earliest", "value_as_string") or None,
        "captured_malware":    _count(r[9]),
        "critical_threat_ips": _count(r[10]),
        "medium_threat_ips":   _count(r[11]),
    }


# Threats



_THREAT_SOURCE_FIELDS = [
    "ip", "threat_score", "threat_tags", "country", "org", "hostname",
    "enriched_at", "first_seen", "last_seen", "event_count",
    "gn_classification", "gn_name", "abuse_score",
    "vt_malicious", "vt_total", "otx_pulse_count", "shodan_ports",
    "shodan_vulns", "mb_malware_families", "ipinfo_city", "ipinfo_is_vpn",
    "md_detected_by", "md_verdict", "md_sources",
    "score_breakdown",
]


def _join_ssh_clients(docs: list[dict]) -> list[dict]:
    """
    Attach distinct SSH client banners observed per IP to each threat doc.

    Sources are merged from both:
      - Cowrie  - `cowrie.client.version` events carry the banner in `version`
      - Zeek    - ssh.log entries carry the banner in `client`

    Empty results are tolerated silently - an IP that only attacked non-SSH
    services simply gets no `ssh_clients` field. Cowrie banners are listed
    first (we trust them more) then any extra Zeek banners are appended.
    """
    es = get_client()
    ips = [d["ip"] for d in docs if d.get("ip")]
    if not ips:
        return docs

    banners_by_ip: dict[str, list[str]] = {}

    # 1) Cowrie - protocol-handshake events
    try:
        resp = es.search(
            index="mirage-cowrie-*",
            body={
                "size": 0,
                "query": {
                    "bool": {
                        "filter": [
                            {"term":  {"eventid": "cowrie.client.version"}},
                            {"terms": {"src_ip": ips}},
                        ]
                    }
                },
                "aggs": {
                    "by_ip": {
                        "terms": {"field": "src_ip", "size": len(ips)},
                        "aggs": {
                            "banners": {"terms": {"field": "version.keyword", "size": 5}}
                        },
                    }
                },
            },
            ignore_unavailable=True,
        )
        for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
            ip = b["key"]
            banners = [
                v["key"] for v in b.get("banners", {}).get("buckets", [])
                if v.get("key")
            ]
            if banners:
                banners_by_ip[ip] = banners
    except Exception:
        # Field may not be keyword-mapped on a fresh cluster - leave Cowrie empty
        # and let Zeek fill in.
        pass

    # 2) Zeek ssh.log - aggregates anything Zeek saw on the wire
    try:
        resp = es.search(
            index="mirage-zeek-*",
            body={
                "size": 0,
                "query": {
                    "bool": {
                        "filter": [
                            {"term":  {"zeek_log_type": "ssh"}},
                            {"terms": {"src_ip": ips}},
                        ]
                    }
                },
                "aggs": {
                    "by_ip": {
                        "terms": {"field": "src_ip", "size": len(ips)},
                        "aggs": {
                            "clients": {"terms": {"field": "client.keyword", "size": 5}}
                        },
                    }
                },
            },
            ignore_unavailable=True,
        )
        for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
            ip = b["key"]
            zeek_banners = [
                v["key"] for v in b.get("clients", {}).get("buckets", [])
                # "-" is Zeek's unset marker; skip it
                if v.get("key") and v["key"] != "-"
            ]
            if not zeek_banners:
                continue
            existing = banners_by_ip.get(ip, [])
            seen = set(existing)
            for banner in zeek_banners:
                if banner not in seen:
                    existing.append(banner)
                    seen.add(banner)
            banners_by_ip[ip] = existing
    except Exception:
        pass

    for doc in docs:
        clients = banners_by_ip.get(doc.get("ip", ""))
        if clients:
            doc["ssh_clients"] = clients[:5]

    return docs


def get_top_threats(limit: int = 20, hours: int | None = None) -> list[dict]:
    """Return the top `limit` enriched IPs sorted by threat_score descending.
    If hours is set, only IPs last seen attacking within that window are returned."""
    es = get_client()
    query: dict = {"match_all": {}}
    if hours is not None:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        query = {"range": {"last_seen": {"gte": since}}}
    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": limit,
            "sort": [{"threat_score": {"order": "desc"}}],
            "_source": _THREAT_SOURCE_FIELDS,
            "query": query,
        },
        ignore_unavailable=True,
    )
    docs = [hit["_source"] for hit in resp["hits"]["hits"]]
    _join_ssh_clients(docs)
    return docs


def get_all_attacker_ips(
    q: str | None = None,
    page_size: int = 50,
    after: str | None = None,
) -> tuple[list[dict], str | None, int | None]:
    """
    Cursor-paginated list of every unique src_ip across all honeypot indices.
    Each item: {ip, hits}. Returns (items, next_after, total).
    total is only populated on the first page (after=None) or for search results.
    """
    import re as _re
    es = get_client()

    if q:
        escaped = _re.escape(q.strip())
        resp = es.search(
            index=_HONEYPOT_INDICES,
            body={
                "size": 0,
                "runtime_mappings": {
                    "src_ip_str": {
                        "type":   "keyword",
                        "script": "emit(doc['src_ip'].value.toString())",
                    }
                },
                "aggs": {"ips": {"terms": {
                    "field":   "src_ip_str",
                    "size":    500,
                    "include": f".*{escaped}.*",
                    "order":   {"_key": "asc"},
                }}},
            },
            ignore_unavailable=True,
        )
        buckets = resp.get("aggregations", {}).get("ips", {}).get("buckets", [])
        items = [{"ip": b["key"], "hits": b["doc_count"]} for b in buckets]
        return items, None, len(items)

    # No search - composite agg for cursor pagination + cardinality for total on first page
    composite: dict = {
        "size": page_size,
        "sources": [{"ip": {"terms": {"field": "src_ip"}}}],
    }
    if after:
        composite["after"] = {"ip": after}

    body: dict = {"size": 0, "aggs": {"ips": {"composite": composite}}}
    if not after:
        body["aggs"]["total"] = {"cardinality": {"field": "src_ip"}}

    resp = es.search(index=_HONEYPOT_INDICES, body=body, ignore_unavailable=True)
    aggs      = resp.get("aggregations", {})
    agg       = aggs.get("ips", {})
    buckets   = agg.get("buckets", [])
    after_key = (agg.get("after_key") or {}).get("ip") if len(buckets) == page_size else None
    total     = aggs.get("total", {}).get("value") if not after else None
    return [{"ip": b["key"]["ip"], "hits": b["doc_count"]} for b in buckets], after_key, total


def export_all_attacker_ips() -> list[dict]:
    """Fetch every unique attacker IP across all honeypot indices for export.
    Pages through composite agg until exhausted. Returns [{ip, hits}, ...]."""
    es = get_client()
    results = []
    after_key = None
    while True:
        composite: dict = {
            "size": 1000,
            "sources": [{"ip": {"terms": {"field": "src_ip"}}}],
        }
        if after_key:
            composite["after"] = {"ip": after_key}
        resp = es.search(
            index=_HONEYPOT_INDICES,
            body={"size": 0, "aggs": {"ips": {"composite": composite}}},
            ignore_unavailable=True,
        )
        agg     = resp.get("aggregations", {}).get("ips", {})
        buckets = agg.get("buckets", [])
        results.extend({"ip": b["key"]["ip"], "hits": b["doc_count"]} for b in buckets)
        after_key = (agg.get("after_key") or {}).get("ip") if len(buckets) == 1000 else None
        if not after_key:
            break
    return results


def _get_ips_seen_since(since: str) -> dict[str, str]:
    """Return {ip: last_seen_ts} for IPs seen across honeypot indices since `since`.

    last_seen_ts is the max @timestamp for that IP within the window - used to
    override the stale last_seen stored in the enrichment document.
    """
    es = get_client()
    resp = es.search(
        index=_HONEYPOT_INDICES,
        body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": since}}},
            "aggs": {"unique_ips": {
                "terms": {"field": "src_ip", "size": 10000},
                "aggs": {"last_seen": {"max": {"field": "@timestamp"}}},
            }},
        },
        ignore_unavailable=True,
    )
    return {
        b["key"]: b.get("last_seen", {}).get("value_as_string")
        for b in resp.get("aggregations", {}).get("unique_ips", {}).get("buckets", [])
    }


def search_threats(
    q: str | None = None,
    country: str | None = None,
    tag: str | None = None,
    min_score: int | None = None,
    max_score: int | None = None,
    hours: int | None = None,
    page: int = 1,
    page_size: int = 20,
) -> tuple[list[dict], int]:
    """
    Search enriched IPs with optional filters.

    q         - substring match against org and hostname (case-insensitive wildcard)
    country   - exact country code (e.g. "CN", "RU")
    tag       - exact threat tag value (e.g. "vt:malicious", "greynoise:malicious")
    min_score - threat_score >= N
    max_score - threat_score <= N
    hours     - only IPs seen attacking in honeypot events within the last N hours
    """
    es = get_client()
    must: list[dict] = []
    filter_: list[dict] = []
    fresh_last_seen: dict[str, str] = {}

    if hours is not None:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        fresh_last_seen = _get_ips_seen_since(since)
        if not fresh_last_seen:
            return [], 0
        filter_.append({"terms": {"ip": list(fresh_last_seen.keys())}})

    if q:
        should_clauses: list[dict] = [
            {"wildcard": {"org":      {"value": f"*{q}*", "case_insensitive": True}}},
            {"wildcard": {"hostname": {"value": f"*{q}*", "case_insensitive": True}}},
            {"term":     {"ip": q}},
        ]
        must.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

    if country:
        filter_.append({"term": {"country": country.upper()}})

    if tag:
        filter_.append({"term": {"threat_tags": tag}})

    score_range: dict = {}
    if min_score is not None:
        score_range["gte"] = min_score
    if max_score is not None:
        score_range["lte"] = max_score
    if score_range:
        filter_.append({"range": {"threat_score": score_range}})

    query: dict = {"match_all": {}}
    if must or filter_:
        query = {"bool": {}}
        if must:
            query["bool"]["must"] = must
        if filter_:
            query["bool"]["filter"] = filter_

    from_idx = (page - 1) * page_size
    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "from": from_idx,
            "size": page_size,
            "sort": [{"threat_score": {"order": "desc"}}],
            "_source": _THREAT_SOURCE_FIELDS,
            "query": query,
            "track_total_hits": True,
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
    if fresh_last_seen:
        for doc in docs:
            ts = fresh_last_seen.get(doc.get("ip"))
            if ts:
                doc["last_seen"] = ts
    _join_ssh_clients(docs)
    return docs, total


def search_campaigns(
    basis:     str | None = None,
    q:         str | None = None,
    page:      int = 1,
    page_size: int = 20,
) -> tuple[list[dict], int]:
    """Paginated list of campaign clusters, sorted by member_count descending."""
    es = get_client()
    filter_: list[dict] = []
    if basis:
        filter_.append({"term": {"cluster_basis": basis}})
    if q:
        filter_.append({"bool": {
            "should": [
                {"wildcard": {"name":       {"value": f"*{q}*", "case_insensitive": True}}},
                {"wildcard": {"signal_key": {"value": f"*{q}*", "case_insensitive": True}}},
            ],
            "minimum_should_match": 1,
        }})

    query    = {"match_all": {}} if not filter_ else {"bool": {"filter": filter_}}
    from_idx = (page - 1) * page_size
    try:
        resp = es.search(
            index=config.CAMPAIGNS_INDEX,
            body={
                "from": from_idx,
                "size": page_size,
                "sort": [{"member_count": {"order": "desc"}}],
                "query": query,
                "track_total_hits": True,
                "_source": {"excludes": ["member_ips"]},
            },
            ignore_unavailable=True,
        )
    except Exception:
        return [], 0
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
    return docs, total


def get_campaign_detail(campaign_id: str) -> dict | None:
    """Fetch full campaign doc (including member_ips) by campaign_id."""
    es = get_client()
    try:
        resp = es.search(
            index=config.CAMPAIGNS_INDEX,
            body={"size": 1, "query": {"term": {"campaign_id": campaign_id}}},
            ignore_unavailable=True,
        )
        hits = resp["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def get_campaign_ips(
    campaign_id: str,
    page:      int = 1,
    page_size: int = 50,
) -> tuple[list[dict], int]:
    """Paginated member IPs for a campaign, joined with their enrichment data."""
    doc = get_campaign_detail(campaign_id)
    if not doc:
        return [], 0

    member_ips: list[str] = doc.get("member_ips") or []
    total = doc.get("member_count", len(member_ips))

    start    = (page - 1) * page_size
    page_ips = member_ips[start : start + page_size]
    if not page_ips:
        return [], total

    es = get_client()
    try:
        resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": page_ips})
    except Exception:
        return [{"ip": ip} for ip in page_ips], total

    enriched: dict[str, dict] = {}
    for d in resp.get("docs", []):
        if d.get("found"):
            src = d.get("_source") or {}
            ip  = src.get("ip") or d.get("_id", "")
            if ip:
                enriched[ip] = src

    result = [enriched[ip] if ip in enriched else {"ip": ip} for ip in page_ips]
    return result, total


def get_threat_detail(ip: str) -> dict | None:
    """Return the full enrichment doc for a single IP, or None if not found."""
    es = get_client()
    try:
        doc = es.get(index=config.ENRICHMENT_INDEX, id=ip)
        src = doc["_source"]
        # Attach SSH client banners observed for this IP (if any).
        _join_ssh_clients([src])
        return src
    except NotFoundError:
        return None


def request_ip_narrative(ip: str) -> bool:
    """Flag an IP for on-demand AI narrative generation.

    The AI engine polls for narrative_requested=true and writes the narrative.
    Returns False if the IP has no enrichment record (it can't be analyzed until
    enriched), True once the request flag is set.
    """
    from datetime import datetime, timezone
    es = get_client()
    try:
        es.update(
            index=config.ENRICHMENT_INDEX,
            id=ip,
            body={"doc": {
                "narrative_requested":    True,
                "narrative_requested_at": datetime.now(timezone.utc).isoformat(),
            }},
        )
        return True
    except NotFoundError:
        return False


def mark_enrichment_stale(ip: str) -> None:
    """Mark an enrichment record for immediate re-enrichment without removing it from the UI.

    Nulls the key API fields so the worker classifies it as partial_scan (high priority),
    and resets enriched_at to epoch so it is never treated as fresh.
    """
    from datetime import datetime, timezone
    es = get_client()
    es.update(
        index=config.ENRICHMENT_INDEX,
        id=ip,
        body={
            "doc": {
                "ip":           ip,
                "enriched_at":  "1970-01-01T00:00:00+00:00",
                "queued_at":    datetime.now(timezone.utc).isoformat(),
                "abuse_score":  None,
                "vt_malicious": None,
                "gn_classification": None,
            },
            "doc_as_upsert": True,
        },
    )


def get_queue_stats() -> dict:
    """Return enrichment and AI narrative queue depths.

    total              = all unique src_ip values seen across honeypot indices
    enriched           = IPs with a valid enrichment record (enriched_at != epoch)
    enrichment_failed  = IPs genuinely dead-lettered (≥5 consecutive failures)
    enrichment_pending = IPs awaiting (re-)enrichment - never scanned plus those
                         re-queued via the epoch sentinel (e.g. malware droppers)
    narrative_pending  = successfully enriched IPs with no ip_narrative doc yet

    Note: the epoch sentinel (enriched_at == 1970) is overloaded - it marks both
    genuine dead-letters AND IPs deliberately re-queued for a re-scan (which keep
    their last score). Only the former are "failed"; the rest are pending.
    """
    es = get_client()
    try:
        resp = es.msearch(body=[
            # 1) total unique IPs across honeypots
            {"index": _HONEYPOT_INDICES},
            {"size": 0, "aggs": {"unique_ips": {"cardinality": {"field": "src_ip"}}}},
            # 2) successfully enriched (enriched_at is not the epoch sentinel)
            {"index": config.ENRICHMENT_INDEX},
            {"size": 0, "track_total_hits": True, "query": {"bool": {"must_not": [
                {"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}}
            ]}}},
            # 3) genuinely dead-lettered - epoch sentinel AND hit the failure
            # threshold. Epoch-marked IPs that merely await a re-scan (and still
            # carry a real score) are NOT failures; they count as pending.
            {"index": config.ENRICHMENT_INDEX},
            {"size": 0, "track_total_hits": True, "query": {"bool": {"must": [
                {"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}},
                {"range": {"enrich_fail_count": {"gte": 5}}},
            ]}}},
            # 4) unique IPs that already have an AI narrative
            {"index": config.ANALYSIS_INDEX},
            {"size": 0, "query": {"term": {"type": "ip_narrative"}},
             "aggs": {"unique_ips": {"cardinality": {"field": "ip"}}}},
        ], ignore_unavailable=True)
        total          = resp["responses"][0].get("aggregations", {}).get("unique_ips", {}).get("value", 0)
        enriched       = resp["responses"][1]["hits"]["total"]["value"]
        failed         = resp["responses"][2]["hits"]["total"]["value"]
        with_narrative = resp["responses"][3].get("aggregations", {}).get("unique_ips", {}).get("value", 0)
        return {
            "total":               total,
            "enriched":            enriched,
            "enrichment_failed":   failed,
            "enrichment_pending":  max(0, total - enriched - failed),
            "narrative_pending":   max(0, enriched - with_narrative),
        }
    except Exception:
        return {"total": 0, "enriched": 0, "enrichment_failed": 0,
                "enrichment_pending": 0, "narrative_pending": 0}


def get_honeypot_breakdown() -> dict:
    """
    Per-honeypot activity breakdown for the dashboard.
    Single msearch: Cowrie eventid agg, Dionaea protocol agg,
    Honeyd dst_port agg, Zeek log-type agg.
    """
    es = get_client()
    body = []

    # 0 - Cowrie: top eventids
    body += [
        {"index": "mirage-cowrie-*"},
        {"size": 0, "aggs": {"by_eventid": {"terms": {"field": "eventid", "size": 15}}}},
    ]
    # 1 - Dionaea: top protocols
    body += [
        {"index": "mirage-dionaea-*"},
        {"size": 0, "aggs": {"by_protocol": {"terms": {"field": "protocol", "size": 8}}}},
    ]
    # 2 - Honeyd: top dst_ports + top dst_ips (virtual hosts)
    body += [
        {"index": "mirage-honeyd-*"},
        {"size": 0, "aggs": {
            "by_port": {"terms": {"field": "dst_port", "size": 8}},
            "by_host": {"terms": {"field": "dst_ip",   "size": 8}},
        }},
    ]
    # 3 - Zeek: top log types
    body += [
        {"index": "mirage-zeek-*"},
        {"size": 0, "aggs": {"by_logtype": {"terms": {"field": "zeek_log_type", "size": 6}}}},
    ]

    resp = es.msearch(body=body, ignore_unavailable=True)
    r = resp["responses"]

    def _buckets(res, agg_name):
        raw = res.get("aggregations", {}).get(agg_name, {}).get("buckets", [])
        if not raw:
            return []
        top = raw[0]["doc_count"]
        return [
            {"label": str(b["key"]), "count": b["doc_count"],
             "pct": round(b["doc_count"] / top * 100)}
            for b in raw
        ]

    _HONEYD_HOST_NAMES = {
        "172.20.0.50": "WinXP",
        "172.20.0.51": "Ubuntu",
        "172.20.0.52": "Cisco",
        "172.20.0.53": "WinSrv",
        "172.20.0.54": "FreeBSD",
    }

    raw_hosts = r[2].get("aggregations", {}).get("by_host", {}).get("buckets", [])
    top_count = raw_hosts[0]["doc_count"] if raw_hosts else 1
    top_hosts = [
        {
            "ip":    b["key"],
            "label": _HONEYD_HOST_NAMES.get(b["key"], b["key"]),
            "count": b["doc_count"],
            "pct":   round(b["doc_count"] / top_count * 100),
        }
        for b in raw_hosts
    ]

    cowrie_events = _buckets(r[0], "by_eventid")

    def _cowrie_sum(prefix):
        return sum(b["count"] for b in cowrie_events if prefix in b["label"])

    return {
        "cowrie": {
            "login_failed":  _cowrie_sum("login.failed"),
            "login_success": _cowrie_sum("login.success"),
            "commands":      _cowrie_sum("command.input"),
            "sessions":      _cowrie_sum("session.connect"),
        },
        "dionaea": {
            "top_protocols": _buckets(r[1], "by_protocol"),
        },
        "honeyd": {
            "top_ports": _buckets(r[2], "by_port"),
            "top_hosts": top_hosts,
        },
        "zeek": {
            "top_log_types": _buckets(r[3], "by_logtype"),
        },
    }


def get_credential_stats(limit: int = 15) -> dict:
    """
    Top attempted usernames and passwords from Cowrie login events.
    Returns {usernames: [{value, count, pct}], passwords: [...]}
    pct is relative to the most-frequent entry (always 100 for rank 1).
    """
    es = get_client()
    resp = es.search(
        index="mirage-cowrie-*",
        body={
            "size": 0,
            "query": {"terms": {"eventid": ["cowrie.login.success", "cowrie.login.failed"]}},
            "aggs": {
                "usernames": {"terms": {"field": "username", "size": limit}},
                "passwords": {"terms": {"field": "password", "size": limit}},
            },
        },
        ignore_unavailable=True,
    )
    aggs = resp.get("aggregations", {})

    def _to_list(key):
        buckets = aggs.get(key, {}).get("buckets", [])
        if not buckets:
            return []
        top = buckets[0]["doc_count"]
        return [
            {"value": b["key"], "count": b["doc_count"], "pct": round(b["doc_count"] / top * 100)}
            for b in buckets
        ]

    return {"usernames": _to_list("usernames"), "passwords": _to_list("passwords")}


def get_ip_event_stats(ip: str) -> dict:
    """First/last seen timestamps, total event count, and honeypot sources for one IP."""
    es = get_client()
    resp = es.search(
        index=_HONEYPOT_INDICES,
        body={
            "size": 0,
            "query": {"term": {"src_ip": ip}},
            "aggs": {
                "first_seen": {"min": {"field": "@timestamp"}},
                "last_seen":  {"max": {"field": "@timestamp"}},
                "sources":    {"terms": {"field": "source_type", "size": 10}},
            },
        },
        ignore_unavailable=True,
    )
    aggs = resp.get("aggregations", {})
    return {
        "total_events": resp["hits"]["total"]["value"],
        "first_seen":   aggs.get("first_seen", {}).get("value_as_string"),
        "last_seen":    aggs.get("last_seen", {}).get("value_as_string"),
        "sources":      [b["key"] for b in aggs.get("sources", {}).get("buckets", [])],
    }


def get_ip_narrative(ip: str) -> dict | None:
    """Return the most recent ip_narrative for a specific IP, or None."""
    es = get_client()
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 1,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"type": "ip_narrative"}},
                        {"term": {"ip": ip}},
                    ]
                }
            },
            "_source": True,
        },
        ignore_unavailable=True,
    )
    hits = resp["hits"]["hits"]
    return hits[0]["_source"] if hits else None


def get_ip_timeline(ip: str, limit: int = 200) -> list[dict]:
    """
    Return all honeypot events for a single IP sorted chronologically.
    Queries all honeypot indices plus Suricata IDS alerts.
    """
    es = get_client()
    indices = _HONEYPOT_INDICES + "," + config.SURICATA_INDEX
    resp = es.search(
        index=indices,
        body={
            "size": limit,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"term": {"src_ip": ip}},
            "_source": [
                "@timestamp", "source_type", "dst_port",
                "eventid", "username", "password", "message",
                "protocol", "zeek_log_type", "conn_state",
                "url", "shasum",
                "alert.signature", "alert.category", "alert.severity",
            ],
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


def get_recent_events_since(since, limit: int = 25) -> list[dict]:
    """Return a fair per-source-type sample of events newer than the cursor.

    Queries cowrie, dionaea, and honeyd separately (up to limit//3 each) so a
    cowrie storm (hundreds of events/second) cannot starve dionaea/honeyd from
    the live attack-map feed.  Zeek is excluded - it logs every connection and
    would otherwise flood the map with passive traffic.  Events are merged and
    returned newest-first.

    `since` is a PER-SOURCE cursor: a dict mapping source_type -> last-seen
    @timestamp. A single global cursor would skip lagging sources - honeyd and
    dionaea reach ES a few seconds behind cowrie (text-log grok vs native JSON),
    so a global cursor advanced by cowrie's bleeding edge filters their
    slightly-older events out forever. A plain string is still accepted (it is
    applied to every source) for backward compatibility.
    """
    es = get_client()
    map_indices = ",".join(
        [i for i in config.HONEYPOT_INDICES if "zeek" not in i] + ["mirage-decoy-*"]
    )
    source_types = ["cowrie", "dionaea", "honeyd", "decoy"]
    if isinstance(since, str):
        since = {st: since for st in source_types}
    per_source = max(limit // len(source_types), 5)
    _source_fields = [
        "@timestamp", "source_type", "src_ip", "dst_ip", "dst_port",
        "eventid", "username", "password", "protocol",
        "zeek_log_type", "conn_state",
    ]

    all_events: list[dict] = []
    for st in source_types:
        since_ts = since.get(st)
        if not since_ts:
            continue
        try:
            resp = es.search(
                index=map_indices,
                body={
                    "size": per_source,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                    "_source": _source_fields,
                    "query": {
                        "bool": {
                            "must": [
                                # lte now: ignore future-dated events (clock skew)
                                # so a mis-stamped source can't dominate the feed.
                                {"range": {"@timestamp": {"gt": since_ts, "lte": "now"}}},
                                {"term": {"source_type": st}},
                            ]
                        }
                    },
                },
                ignore_unavailable=True,
            )
            all_events.extend(hit["_source"] for hit in resp["hits"]["hits"])
        except Exception:
            pass

    # Sort merged list newest-first so events[0] is the global cursor to advance
    all_events.sort(key=lambda e: e.get("@timestamp", ""), reverse=True)
    events = all_events[:limit]
    _annotate_country(es, events)
    return events


def _annotate_country(es, events: list[dict]) -> None:
    """Set event['country'] in-place for every event with an src_ip.

    Lookup order per IP:
      1. mirage-enrichment.country (already computed by the enrichment cycle)
      2. offline GeoLite2-City.mmdb (instant fallback for brand-new IPs)
    Unique IPs are looked up once per call, not once per event.
    """
    ips = list({e["src_ip"] for e in events if e.get("src_ip")})
    if not ips:
        return

    try:
        resp = es.mget(
            index=config.ENRICHMENT_INDEX,
            body={"ids": ips},
            _source=["country"],
        )
        enriched_country = {
            doc["_id"]: doc["_source"].get("country")
            for doc in resp["docs"]
            if doc.get("found")
        }
    except Exception:
        enriched_country = {}

    from . import geoip
    for ip in ips:
        if not enriched_country.get(ip):
            enriched_country[ip] = geoip.lookup_country(ip)

    for ev in events:
        ip = ev.get("src_ip")
        if ip and enriched_country.get(ip):
            ev["country"] = enriched_country[ip]


# Recent attacker events

def get_recent_events(source: str | None = None, limit: int = 50) -> list[dict]:
    """
    Return the most recent honeypot events across all sources (or one source).
    Used by the portal's live-feed panel.
    """
    es = get_client()
    query: dict = {"match_all": {}}
    if source:
        query = {"term": {"source_type": source}}

    resp = es.search(
        index=_HONEYPOT_INDICES,
        body={
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["@timestamp", "source_type", "src_ip", "dst_port",
                        "eventid", "username", "password", "protocol",
                        "zeek_log_type", "conn_state"],
            "query": query,
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


# Reports (daily AI digests)

def get_latest_report() -> dict | None:
    """Return the most recent daily_report doc, or None if none exist."""
    es = get_client()
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 1,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {"term": {"type": "daily_report"}},
            "_source": True,
        },
        ignore_unavailable=True,
    )
    hits = resp["hits"]["hits"]
    return hits[0]["_source"] if hits else None


def get_reports(
    limit: int = 30,
    from_date: str | None = None,
    to_date: str | None = None,
) -> list[dict]:
    """Return daily_report docs newest first, optionally filtered by date range (YYYY-MM-DD)."""
    es = get_client()
    filters: list[dict] = [{"term": {"type": "daily_report"}}]
    date_range: dict = {}
    if from_date:
        date_range["gte"] = from_date
    if to_date:
        date_range["lte"] = to_date
    if date_range:
        filters.append({"range": {"report_date": date_range}})
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": limit,
            "sort": [{"report_date": {"order": "desc"}}],
            "query": {"bool": {"filter": filters}},
            "_source": True,
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


def refresh_report(date_str: str) -> dict:
    """Re-compute top_countries, input_narratives, input_campaigns, and top_ip_count
    for an existing daily report using current enrichment and analysis data.
    Returns the updated fields dict, raises KeyError if report not found."""
    es = get_client()

    # 1. Fetch the stored report to get its analyzed_at timestamp
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={"size": 1, "query": {"bool": {"must": [
            {"term": {"type": "daily_report"}},
            {"term": {"report_date": date_str}},
        ]}}},
        ignore_unavailable=True,
    )
    if not resp["hits"]["hits"]:
        raise KeyError(f"No report found for {date_str}")
    doc    = resp["hits"]["hits"][0]
    doc_id = doc["_id"]
    analyzed_at_str = doc["_source"].get("analyzed_at", "")

    # 2. Reconstruct the 24h event window from analyzed_at
    try:
        until = datetime.fromisoformat(analyzed_at_str.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        until = datetime.now(timezone.utc)
    since = until - timedelta(hours=24)

    # 3. Top 20 source IPs in that event window
    agg = es.search(
        index=_HONEYPOT_INDICES,
        body={
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": since.isoformat(), "lte": until.isoformat()}}},
            "aggs": {"top_ips": {"terms": {"field": "src_ip", "size": 20}}},
        },
        ignore_unavailable=True,
    )
    top_ips = [b["key"] for b in agg.get("aggregations", {}).get("top_ips", {}).get("buckets", [])]
    if not top_ips:
        raise ValueError("No honeypot events found in the report window - cannot refresh")

    # 4. Enrichment for those IPs
    enr_resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": 20,
            "query": {"terms": {"ip": top_ips}},
            "_source": ["ip", "country", "country_name", "threat_score"],
        },
        ignore_unavailable=True,
    )
    enrichment = {h["_source"]["ip"]: h["_source"] for h in enr_resp["hits"]["hits"]}

    # 5. Existing ip_narrative docs for those IPs
    nar_resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 20,
            "query": {"bool": {"must": [
                {"term":  {"type": "ip_narrative"}},
                {"terms": {"ip": top_ips}},
            ]}},
            "_source": ["ip", "risk_level"],
        },
        ignore_unavailable=True,
    )
    narratives  = {h["_source"]["ip"]: h["_source"] for h in nar_resp["hits"]["hits"]}
    narrative_count = len(narratives)

    # 6. Campaign docs covering any of those IPs
    camp_count = es.count(
        index=config.ANALYSIS_INDEX,
        body={"query": {"bool": {"must": [
            {"term":  {"type": "campaign_summary"}},
            {"terms": {"ips": top_ips}},
        ]}}},
        ignore_unavailable=True,
    ).get("count", 0)

    # 7. Recompute derived fields
    HIGH_THRESHOLD = 60
    country_tally: dict[str, int] = {}
    high_threat_count = 0
    for ip in top_ips:
        enr = enrichment.get(ip, {})
        nar = narratives.get(ip)
        country = enr.get("country_name") or enr.get("country") or "Unknown"
        country_tally[country] = country_tally.get(country, 0) + 1
        if (enr.get("threat_score") or 0) >= HIGH_THRESHOLD or \
           (nar and nar.get("risk_level") in ("high", "critical")):
            high_threat_count += 1

    top_countries = [
        {"country": c, "ip_count": n}
        for c, n in sorted(country_tally.items(), key=lambda x: (x[0] == "Unknown", -x[1]))[:5]
    ]

    updates = {
        "top_ip_count":     high_threat_count,
        "input_narratives": narrative_count,
        "input_campaigns":  camp_count,
        "top_countries":    top_countries,
    }

    # 8. Patch the document
    es.update(index=config.ANALYSIS_INDEX, id=doc_id, body={"doc": updates})
    return updates


def get_report_by_date(date_str: str) -> dict | None:
    """Return the daily_report doc for a specific date, enriched with that day's IP narratives."""
    es = get_client()
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 1,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"type": "daily_report"}},
                        {"term": {"report_date": date_str}},
                    ]
                }
            },
            "_source": True,
        },
        ignore_unavailable=True,
    )
    hits = resp["hits"]["hits"]
    if not hits:
        return None
    doc = dict(hits[0]["_source"])

    # Find the ip_narrative docs that fed into this report.
    # The report's analyzed_at is the upper bound; look back 36h to cover reports
    # generated just after midnight and backfilled reports referencing prior-day narratives.
    report_ts = doc.get("analyzed_at") or f"{date_str}T23:59:59Z"
    try:
        upper_dt = datetime.fromisoformat(report_ts.replace("Z", "+00:00"))
    except ValueError:
        upper_dt = datetime.now(timezone.utc)
    lower_dt = upper_dt - timedelta(hours=36)

    narr_resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 10000,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"type": "ip_narrative"}},
                        {"range": {"analyzed_at": {
                            "gte": lower_dt.isoformat(),
                            "lte": upper_dt.isoformat(),
                        }}},
                    ]
                }
            },
            "_source": ["ip", "risk_level", "analysis", "ttps", "analyzed_at", "model"],
        },
        ignore_unavailable=True,
    )
    narratives = [h["_source"] for h in narr_resp["hits"]["hits"]]

    # Join enrichment data: country + malware families
    ips = [n["ip"] for n in narratives if n.get("ip")]
    if ips:
        enr = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": ips}, ignore=404)
        enr_by_ip: dict[str, dict] = {}
        for hit in enr.get("docs", []):
            if hit.get("found"):
                enr_by_ip[hit["_id"]] = hit["_source"]
        for n in narratives:
            src = enr_by_ip.get(n.get("ip", ""), {})
            if src.get("mb_malware_families"):
                n["malware_families"] = src["mb_malware_families"]
            if src.get("country"):
                n["country"] = src["country"]
            if src.get("country_name"):
                n["country_name"] = src["country_name"]

    doc["narratives"] = narratives
    return doc


# Session replay (Cowrie)

_SESSION_LIST_WINDOW_DAYS = 7
_SESSION_LIST_MAX_BUCKETS = 5000  # safety cap on composite pagination


def get_sessions(
    page: int = 1,
    page_size: int = 20,
    src_ip: str | None = None,
    src_ips: list[str] | None = None,
    breach_only: bool | None = None,
) -> tuple[list[dict], int]:
    """
    Return a paginated list of Cowrie SSH sessions, newest first.

    Uses a composite aggregation on the `session` keyword field for stable,
    deterministic pagination across shards (a plain `terms` aggregation ordered
    by a sub-aggregation produces approximate results that flicker between
    queries - sessions can appear and disappear). Listing is restricted to the
    last _SESSION_LIST_WINDOW_DAYS so the bucket set stays bounded.
    """
    es = get_client()

    since = (datetime.now(timezone.utc) - timedelta(days=_SESSION_LIST_WINDOW_DAYS)).isoformat()

    filters: list[dict] = [
        {"exists": {"field": "session"}},
        {"range": {"@timestamp": {"gte": since}}},
    ]
    if src_ips:
        filters.append({"terms": {"src_ip": src_ips}})
    elif src_ip:
        filters.append({"term": {"src_ip": src_ip}})
    if breach_only is True:
        filters.append({"term": {"eventid": "cowrie.login.success"}})

    # Exclude internal health-check probes (Cowrie /healthz hits itself on 127.0.0.1)
    must_not = [{"term": {"src_ip": "127.0.0.1"}}]

    query = {"bool": {"filter": filters, "must_not": must_not}}
    composite_sources = [{"sid": {"terms": {"field": "session"}}}]

    all_buckets: list[dict] = []
    after_key: dict | None = None
    while len(all_buckets) < _SESSION_LIST_MAX_BUCKETS:
        composite: dict = {"size": 1000, "sources": composite_sources}
        if after_key is not None:
            composite["after"] = after_key
        resp = es.search(
            index="mirage-cowrie-*",
            body={
                "size": 0,
                "query": query,
                "aggs": {
                    "sessions": {
                        "composite": composite,
                        "aggs": {
                            "min_ts":        {"min":    {"field": "@timestamp"}},
                            "max_ts":        {"max":    {"field": "@timestamp"}},
                            "src_ip":        {"terms":  {"field": "src_ip", "size": 1}},
                            "commands":      {"filter": {"term": {"eventid": "cowrie.command.input"}}},
                            "login_success": {"filter": {"term": {"eventid": "cowrie.login.success"}}},
                        },
                    }
                },
            },
            ignore_unavailable=True,
        )
        agg = resp.get("aggregations", {}).get("sessions", {})
        page_buckets = agg.get("buckets", [])
        if not page_buckets:
            break
        all_buckets.extend(page_buckets)
        after_key = agg.get("after_key")
        if after_key is None:
            break

    # For probe-only filter, drop sessions that had a successful login
    if breach_only is False:
        all_buckets = [b for b in all_buckets if b.get("login_success", {}).get("doc_count", 0) == 0]

    # Sort newest-first by min_ts (composite returns sorted by session id)
    all_buckets.sort(key=lambda b: b["min_ts"].get("value", 0) or 0, reverse=True)

    total        = len(all_buckets)
    start        = (page - 1) * page_size
    page_buckets = all_buckets[start: start + page_size]

    sessions = []
    for b in page_buckets:
        ip_buckets = b.get("src_ip", {}).get("buckets", [])
        src_ip_val = ip_buckets[0]["key"] if ip_buckets else ""
        sessions.append({
            "session_id":    b["key"]["sid"],
            "src_ip":        src_ip_val,
            "started_at":    b["min_ts"].get("value_as_string", ""),
            "ended_at":      b["max_ts"].get("value_as_string", ""),
            "event_count":   b["doc_count"],
            "command_count": b["commands"]["doc_count"],
            "login_success": b["login_success"]["doc_count"] > 0,
        })

    return sessions, total


def get_session_events(
    session_id: str,
    offset: int = 0,
    limit: int = 200,
) -> tuple[list[dict], int]:
    """
    Return a page of events for a single Cowrie session sorted by timestamp ascending.
    Returns (events, total_count).
    """
    es = get_client()
    resp = es.search(
        index="mirage-cowrie-*",
        body={
            "from": offset,
            "size": limit,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"term": {"session": session_id}},
            "track_total_hits": True,
            "_source": [
                "@timestamp", "eventid", "src_ip", "src_port", "dst_port",
                "username", "password", "message", "duration",
                "url", "outfile", "shasum",
            ],
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    return [hit["_source"] for hit in resp["hits"]["hits"]], total


# Analysis (AI narratives + campaign summaries)

AnalysisType = Literal["ip_narrative", "campaign_summary", "sigma_rule"]


# Captured malware (Dionaea binaries)

_MALWARE_SOURCE_FIELDS = [
    "sha256", "filename", "size_bytes", "captured_at", "analyzed_at",
    "src_ip", "url", "mb_known", "mb_malware_family", "mb_tags", "mb_file_type",
    "vt_detection_count", "vt_total_engines", "vt_malware_family", "vt_submitted",
    "yara_matches", "yara_family", "malware_family", "known_malware",
]


def _annotate_dropper_intel(es, docs: list[dict]) -> None:
    """Join each malware doc's src_ip to its enrichment profile, in-place.

    Adds dropper_country, dropper_threat_score and dropper_org so the malware
    page can show *who* delivered each sample without a second round-trip.
    Unique IPs are looked up once per call via mget, not once per doc.
    """
    ips = list({d["src_ip"] for d in docs if d.get("src_ip")})
    if not ips:
        return
    try:
        resp = es.mget(
            index=config.ENRICHMENT_INDEX,
            body={"ids": ips},
            _source=["country", "threat_score", "org"],
        )
        intel = {
            doc["_id"]: doc["_source"]
            for doc in resp["docs"]
            if doc.get("found")
        }
    except Exception:
        return
    for d in docs:
        prof = intel.get(d.get("src_ip"))
        if prof:
            d["dropper_country"]      = prof.get("country")
            d["dropper_threat_score"] = prof.get("threat_score")
            d["dropper_org"]          = prof.get("org")


def get_malware_files(
    page: int = 1,
    page_size: int = 20,
    known_only: bool = False,
    family: str | None = None,
    file_type: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> tuple[list[dict], int]:
    """Return a paginated list of captured malware files, newest first."""
    es = get_client()
    filters: list[dict] = []
    if known_only:
        filters.append({"term": {"known_malware": True}})
    if family:
        filters.append({"term": {"malware_family": family}})
    if file_type:
        filters.append({"term": {"mb_file_type": file_type}})
    if date_from or date_to:
        rng: dict = {}
        if date_from: rng["gte"] = date_from
        if date_to:   rng["lte"] = date_to
        filters.append({"range": {"captured_at": rng}})

    query: dict = {"bool": {"filter": filters}} if filters else {"match_all": {}}

    from_idx = (page - 1) * page_size
    resp = es.search(
        index=config.MALWARE_INDEX,
        body={
            "from": from_idx,
            "size": page_size,
            "sort": [{"captured_at": {"order": "desc"}}],
            "_source": _MALWARE_SOURCE_FIELDS,
            "query": query,
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
    _annotate_dropper_intel(es, docs)
    return docs, total


def get_malware_hashes(
    known_only: bool = False,
    family: str | None = None,
    file_type: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> list[str]:
    """Return all SHA-256 hashes matching the given filters, newest first."""
    es = get_client()
    filters: list[dict] = []
    if known_only:
        filters.append({"term": {"known_malware": True}})
    if family:
        filters.append({"term": {"malware_family": family}})
    if file_type:
        filters.append({"term": {"mb_file_type": file_type}})
    if date_from or date_to:
        rng: dict = {}
        if date_from: rng["gte"] = date_from
        if date_to:   rng["lte"] = date_to
        filters.append({"range": {"captured_at": rng}})

    query: dict = {"bool": {"filter": filters}} if filters else {"match_all": {}}

    resp = es.search(
        index=config.MALWARE_INDEX,
        body={
            "size": 10000,
            "sort": [{"captured_at": {"order": "desc"}}],
            "_source": ["sha256"],
            "query": query,
        },
        ignore_unavailable=True,
    )
    return [h["_source"]["sha256"] for h in resp["hits"]["hits"] if h["_source"].get("sha256")]


def get_malware_file(sha256: str) -> dict | None:
    """Return the full malware doc for a single hash, or None if not found."""
    es = get_client()
    try:
        doc = es.get(index=config.MALWARE_INDEX, id=sha256)
        src = doc["_source"]
        _annotate_dropper_intel(es, [src])
        return src
    except NotFoundError:
        return None


def get_malware_stats() -> dict:
    """Summary counts + top families and file types for the malware index."""
    es = get_client()
    try:
        resp = es.search(
            index=config.MALWARE_INDEX,
            body={
                "size": 0,
                "query": {"match_all": {}},
                "aggs": {
                    "known_malware": {"filter": {"term": {"known_malware": True}}},
                    "by_family":     {"terms": {"field": "malware_family", "size": 20}},
                    "by_file_type":  {"terms": {"field": "mb_file_type",      "size": 10}},
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {"total_files": 0, "known_malware": 0, "by_family": [], "by_file_type": []}

    aggs = resp.get("aggregations", {})
    return {
        "total_files":   resp["hits"]["total"]["value"],
        "known_malware": aggs.get("known_malware", {}).get("doc_count", 0),
        "by_family": [
            {"family": b["key"], "count": b["doc_count"]}
            for b in aggs.get("by_family", {}).get("buckets", [])
            if b["key"]
        ],
        "by_file_type": [
            {"file_type": b["key"], "count": b["doc_count"]}
            for b in aggs.get("by_file_type", {}).get("buckets", [])
            if b["key"]
        ],
    }


def get_geo_stats(limit: int = 15) -> list[dict]:
    """Top attacker countries from the enrichment index, ordered by count."""
    es = get_client()
    try:
        resp = es.search(
            index=config.ENRICHMENT_INDEX,
            body={
                "size": 0,
                "aggs": {
                    "by_country": {
                        "terms": {"field": "country", "size": limit, "min_doc_count": 1}
                    }
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return []

    buckets = resp.get("aggregations", {}).get("by_country", {}).get("buckets", [])
    return [{"country": b["key"], "count": b["doc_count"]} for b in buckets if b["key"]]


def _join_malware(docs: list[dict]) -> list[dict]:
    """Attach captured malware files to each narrative doc, keyed by src_ip == ip."""
    es = get_client()
    ips = [d["ip"] for d in docs if d.get("ip")]
    if not ips:
        return docs

    try:
        resp = es.search(
            index=config.MALWARE_INDEX,
            body={
                "size": 200,
                "query": {"terms": {"src_ip": ips}},
                "_source": [
                    "src_ip", "sha256", "mb_malware_family", "mb_file_type",
                    "mb_known", "vt_detection_count", "vt_total_engines",
                    "known_malware", "captured_at", "size_bytes",
                ],
                "sort": [{"captured_at": {"order": "desc"}}],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return docs

    malware_by_ip: dict[str, list[dict]] = {}
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        ip = src.get("src_ip")
        if ip:
            malware_by_ip.setdefault(ip, []).append(src)

    for doc in docs:
        captures = malware_by_ip.get(doc.get("ip", ""))
        if captures:
            doc["captured_malware"] = captures

    return docs


def _join_enrichment(docs: list[dict]) -> list[dict]:
    """
    Attach a compact enrichment snapshot to each narrative doc that has an `ip` field.
    Uses mget so the round-trip is a single request regardless of page size.
    """
    es = get_client()
    ips = [d["ip"] for d in docs if d.get("ip")]
    if not ips:
        return docs

    resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": ips}, ignore=404)
    enrichment_by_ip: dict[str, dict] = {}
    for hit in resp.get("docs", []):
        if hit.get("found"):
            src = hit["_source"]
            enrichment_by_ip[hit["_id"]] = {
                "country":           src.get("country"),
                "org":               src.get("org"),
                "threat_score":      src.get("threat_score"),
                "vt_malicious":      src.get("vt_malicious"),
                "vt_total":          src.get("vt_total"),
                "abuse_score":       src.get("abuse_score"),
                "gn_classification": src.get("gn_classification"),
                "gn_name":           src.get("gn_name"),
                "otx_pulse_count":   src.get("otx_pulse_count"),
                "mb_malware_families": src.get("mb_malware_families"),
                "shodan_ports":      src.get("shodan_ports"),
                "shodan_vulns":      src.get("shodan_vulns"),
                "ipinfo_is_vpn":     src.get("ipinfo_is_vpn"),
                "ipinfo_city":       src.get("ipinfo_city"),
                "threat_tags":       src.get("threat_tags"),
            }

    for doc in docs:
        if doc.get("ip"):
            doc["enrichment"] = enrichment_by_ip.get(doc["ip"])

    return docs


def _join_sigma(docs: list[dict]) -> list[dict]:
    """
    Attach the most recent Sigma rule (if any) to each narrative doc that has an `ip` field.

    Uses a single search aggregating by IP so the cost is one ES round-trip
    regardless of page size. Each narrative gets at most one rule (the latest one).
    """
    es = get_client()
    ips = [d["ip"] for d in docs if d.get("ip")]
    if not ips:
        return docs

    try:
        resp = es.search(
            index=config.ANALYSIS_INDEX,
            body={
                "size": 0,
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"type": "sigma_rule"}},
                            {"terms": {"ip": ips}},
                        ]
                    }
                },
                "aggs": {
                    "by_ip": {
                        "terms": {"field": "ip", "size": len(ips)},
                        "aggs": {
                            "latest": {
                                "top_hits": {
                                    "size": 1,
                                    "sort": [{"analyzed_at": {"order": "desc"}}],
                                    "_source": ["ip", "rule_yaml", "rule_title", "analyzed_at"],
                                }
                            }
                        },
                    }
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return docs

    sigma_by_ip: dict[str, dict] = {}
    for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
        hits = b.get("latest", {}).get("hits", {}).get("hits", [])
        if hits:
            sigma_by_ip[b["key"]] = hits[0]["_source"]

    for doc in docs:
        rule = sigma_by_ip.get(doc.get("ip", ""))
        if rule:
            doc["sigma_rule"] = rule

    return docs


def get_analysis_docs(
    doc_type: AnalysisType,
    page: int = 1,
    page_size: int = 20,
    risk_level: str | None = None,
    ip: str | None = None,
) -> tuple[list[dict], int]:
    """
    Return a paginated list of analysis docs of `doc_type`.
    Narrative docs (ip_narrative) have enrichment context joined in.
    Returns (docs, total_count).
    """
    es = get_client()

    must: list[dict] = [{"term": {"type": doc_type}}]
    if risk_level:
        must.append({"term": {"risk_level": risk_level}})
    if ip:
        must.append({"term": {"ip": ip.strip()}})

    from_idx = (page - 1) * page_size
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "from": from_idx,
            "size": page_size,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {"bool": {"must": must}},
            "_source": True,
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]

    if doc_type == "ip_narrative":
        docs = _join_enrichment(docs)
        docs = _join_malware(docs)
        docs = _join_sigma(docs)

    return docs, total


def get_all_sigma_rules(risk_level: str | None = None, limit: int = 2000) -> list[dict]:
    """
    Fetch every Sigma rule across all pages, optionally filtered by risk level.
    Used by the bulk export endpoint. Hard-capped at `limit` to keep responses bounded.
    """
    es = get_client()

    must: list[dict] = [{"term": {"type": "sigma_rule"}}]
    if risk_level:
        must.append({"term": {"risk_level": risk_level}})

    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": limit,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {"bool": {"must": must}},
            "_source": ["ip", "rule_yaml", "rule_title", "analyzed_at", "risk_level"],
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


# Alert suppression

def suppress_ip(ip: str, hours: int, reason: str) -> dict:
    """Add or update an alert suppression for an IP. hours=0 means permanent."""
    es = get_client()
    now = datetime.now(timezone.utc)
    doc = {
        "ip":             ip,
        "suppressed_at":  now.isoformat(),
        "suppressed_until": None if hours == 0 else (now + timedelta(hours=hours)).isoformat(),
        "reason":         reason or "",
    }
    es.index(index=config.SUPPRESSION_INDEX, id=ip, document=doc)
    return doc


def unsuppress_ip(ip: str) -> bool:
    """Remove suppression for an IP. Returns True if it existed."""
    es = get_client()
    try:
        es.delete(index=config.SUPPRESSION_INDEX, id=ip)
        return True
    except NotFoundError:
        return False


def list_suppressions() -> list[dict]:
    """Return all active suppressions (expired ones included - UI can filter)."""
    es = get_client()
    try:
        resp = es.search(
            index=config.SUPPRESSION_INDEX,
            body={"size": 500, "sort": [{"suppressed_at": {"order": "desc"}}]},
            ignore_unavailable=True,
        )
        return [hit["_source"] for hit in resp["hits"]["hits"]]
    except Exception:
        return []


def is_suppressed(ip: str) -> bool:
    es = get_client()
    try:
        doc = es.get(index=config.SUPPRESSION_INDEX, id=ip, ignore=404)
        if not doc.get("found"):
            return False
        until = doc["_source"].get("suppressed_until")
        if until is None:
            return True
        return datetime.fromisoformat(until) > datetime.now(timezone.utc)
    except Exception:
        return False


# Alert channel toggles

_ALERT_TOGGLE_DEFAULTS = {"discord_enabled": True, "email_enabled": True}
_ALERT_TOGGLE_ID = "alert_channels"


def get_alert_toggles() -> dict:
    """Return the admin on/off toggles for alert channels.

    Defaults to both enabled when no doc exists or ES is unreachable, so that
    alerting behaviour is unchanged until an admin explicitly flips a switch.
    """
    es = get_client()
    try:
        doc = es.get(index=config.SETTINGS_INDEX, id=_ALERT_TOGGLE_ID)
        src = doc["_source"]
        return {
            "discord_enabled": bool(src.get("discord_enabled", True)),
            "email_enabled":   bool(src.get("email_enabled", True)),
        }
    except NotFoundError:
        return dict(_ALERT_TOGGLE_DEFAULTS)
    except Exception:
        return dict(_ALERT_TOGGLE_DEFAULTS)


def set_alert_toggles(discord_enabled: bool, email_enabled: bool) -> dict:
    """Persist the admin on/off toggles for alert channels."""
    es = get_client()
    doc = {
        "discord_enabled": bool(discord_enabled),
        "email_enabled":   bool(email_enabled),
        "updated_at":      datetime.now(timezone.utc).isoformat(),
    }
    es.index(index=config.SETTINGS_INDEX, id=_ALERT_TOGGLE_ID, document=doc)
    return {"discord_enabled": doc["discord_enabled"], "email_enabled": doc["email_enabled"]}


# Blocklist

def add_to_blocklist(ip: str, reason: str) -> dict:
    es = get_client()
    doc = {
        "ip":         ip,
        "blocked_at": datetime.now(timezone.utc).isoformat(),
        "reason":     reason or "",
        "active":     True,
    }
    es.index(index=config.BLOCKLIST_INDEX, id=ip, document=doc)
    return doc


def remove_from_blocklist(ip: str) -> bool:
    es = get_client()
    try:
        es.delete(index=config.BLOCKLIST_INDEX, id=ip)
        return True
    except NotFoundError:
        return False


def list_blocklist() -> list[dict]:
    es = get_client()
    try:
        resp = es.search(
            index=config.BLOCKLIST_INDEX,
            body={
                "size": 1000,
                "query": {"term": {"active": True}},
                "sort": [{"blocked_at": {"order": "desc"}}],
            },
            ignore_unavailable=True,
        )
        return [hit["_source"] for hit in resp["hits"]["hits"]]
    except Exception:
        return []


def is_blocked(ip: str) -> bool:
    es = get_client()
    try:
        doc = es.get(index=config.BLOCKLIST_INDEX, id=ip, ignore=404)
        return doc.get("found", False) and doc["_source"].get("active", False)
    except Exception:
        return False


# Dead-letter queue (enrichment failures)

def get_deadletter(page: int = 1, page_size: int = 50) -> tuple[list[dict], int]:
    """Return paginated dead-letter entries, most recently quarantined first."""
    es = get_client()
    from_idx = (page - 1) * page_size
    try:
        resp = es.search(
            index=config.DEADLETTER_INDEX,
            body={
                "from":  from_idx,
                "size":  page_size,
                "sort":  [{"quarantined_at": {"order": "desc"}}],
                "query": {"match_all": {}},
            },
            ignore_unavailable=True,
        )
        total = resp["hits"]["total"]["value"]
        docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
        return docs, total
    except Exception:
        return [], 0


# IOC feed

def get_ioc_feed(min_score: int = 70, limit: int = 1000) -> list[dict]:
    """Return high-threat IPs for the machine-readable IOC feed."""
    es = get_client()
    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": limit,
            "sort": [{"threat_score": {"order": "desc"}}],
            "_source": ["ip", "threat_score", "country", "enriched_at", "threat_tags"],
            "query": {"range": {"threat_score": {"gte": min_score}}},
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


# Audit log

def write_audit_event(
    action: str,
    resource: str,
    user: str,
    client_ip: str,
    result: str = "ok",
) -> None:
    """Write one audit event to a date-partitioned mirage-audit-YYYY.MM.DD index. Never raises."""
    es = get_client()
    date_suffix = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    es.index(
        index=f"{config.AUDIT_WRITE_INDEX}-{date_suffix}",
        document={
            "timestamp":  datetime.now(timezone.utc).isoformat(),
            "action":     action,
            "resource":   resource,
            "user":       user,
            "client_ip":  client_ip,
            "result":     result,
        },
    )


def get_map_events(limit: int = 200) -> list[dict]:
    """Return recent attack events enriched with country code for the live attack map.

    Samples up to limit//3 events per source type (cowrie, dionaea, honeyd) so
    that a single high-volume honeypot cannot flood the full result set and hide
    other honeypots on the map.  Events are merged and re-sorted newest-first.
    """
    es = get_client()

    # Zeek logs every connection (including benign scans / passive traffic),
    # which drowns out actual attacker interactions on the map. Exclude it
    # here without affecting stats / search / session endpoints that still
    # want zeek in scope.
    map_indices = ",".join(
        [i for i in config.HONEYPOT_INDICES if "zeek" not in i] + ["mirage-decoy-*"]
    )

    source_types = ["cowrie", "dionaea", "honeyd", "decoy"]
    per_source = max(limit // len(source_types), 50)
    raw_events: list[dict] = []

    for st in source_types:
        try:
            resp = es.search(
                index=map_indices,
                body={
                    "size": per_source,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                    "_source": ["@timestamp", "source_type", "src_ip", "dst_port"],
                    # lte now: skip future-dated events (clock skew) so a
                    # mis-stamped source can't crowd the others off the map.
                    "query": {"bool": {"filter": [
                        {"term": {"source_type": st}},
                        {"range": {"@timestamp": {"lte": "now"}}},
                    ]}},
                },
                ignore_unavailable=True,
            )
            raw_events.extend(hit["_source"] for hit in resp["hits"]["hits"])
        except Exception:
            pass

    # Sort merged list newest-first and cap at the requested limit
    raw_events.sort(key=lambda e: e.get("@timestamp", ""), reverse=True)
    events = raw_events[:limit]

    ips = list({e["src_ip"] for e in events if e.get("src_ip")})
    if not ips:
        return []

    try:
        mget_resp = es.mget(
            index=config.ENRICHMENT_INDEX,
            body={"ids": ips},
            _source=["country", "org", "threat_score"],
        )
        ip_meta = {
            doc["_id"]: doc["_source"]
            for doc in mget_resp["docs"]
            if doc.get("found")
        }
    except Exception:
        ip_meta = {}

    # Offline-MaxMind fallback so a brand-new attacker IP (not yet visited
    # by the 5-min enrichment cycle) still gets a country flag on the map.
    # Computed once per unique missing IP, then reused for every event.
    from . import geoip
    geo_fallback: dict[str, str | None] = {}
    for ip in ips:
        if not ip_meta.get(ip, {}).get("country"):
            geo_fallback[ip] = geoip.lookup_country(ip)

    def _country_for(ip: str | None) -> str | None:
        if not ip:
            return None
        return ip_meta.get(ip, {}).get("country") or geo_fallback.get(ip)

    return [
        {
            "timestamp":    event.get("@timestamp"),
            "source_type":  event.get("source_type", "unknown"),
            "src_ip":       event.get("src_ip"),
            "dst_port":     event.get("dst_port"),
            "country":      _country_for(event.get("src_ip")),
            "org":          ip_meta.get(event.get("src_ip"), {}).get("org"),
            "threat_score": ip_meta.get(event.get("src_ip"), {}).get("threat_score"),
        }
        for event in events
    ]


_LOGIN_AUDIT_ACTIONS = [
    "login",
    "login_failed",
    "login_disabled_account",
    "login_ip_blocked",
    "admin_login_wrong_host",
]


def get_login_history(
    page: int = 1,
    page_size: int = 50,
    user: str | None = None,
) -> tuple[list[dict], int]:
    """Login-related audit events, newest first. Filtered to login actions only."""
    es = get_client()
    filters: list[dict] = [{"terms": {"action": _LOGIN_AUDIT_ACTIONS}}]
    if user:
        filters.append({"term": {"user": user}})
    query = {"bool": {"filter": filters}}
    from_idx = (page - 1) * page_size
    resp = es.search(
        index=config.AUDIT_INDEX,
        body={
            "from":  from_idx,
            "size":  page_size,
            "sort":  [{"timestamp": {"order": "desc"}}],
            "query": query,
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
    return docs, total


# Session tags (pin / favorite / analyze)

def get_session_tag(session_id: str) -> dict | None:
    """Return the tag doc for a session, or None."""
    es = get_client()
    try:
        doc = es.get(index=config.SESSION_TAGS_INDEX, id=session_id, ignore=404)
        return doc["_source"] if doc.get("found") else None
    except Exception:
        return None


def upsert_session_tag(
    session_id: str,
    src_ip: str,
    tags: list[str],
    analysis: str | None = None,
    started_at: str | None = None,
    login_success: bool | None = None,
    command_count: int | None = None,
    event_count: int | None = None,
) -> dict:
    """Create or update the tag doc for a session."""
    es = get_client()
    now = datetime.now(timezone.utc).isoformat()
    existing = get_session_tag(session_id) or {}
    doc: dict = {
        "session_id":    session_id,
        "src_ip":        src_ip or existing.get("src_ip", ""),
        "tags":          tags,
        "tagged_at":     now,
        "started_at":    started_at    or existing.get("started_at"),
        "login_success": login_success if login_success is not None else existing.get("login_success"),
        "command_count": command_count if command_count is not None else existing.get("command_count"),
        "event_count":   event_count   if event_count   is not None else existing.get("event_count"),
    }
    if analysis is not None:
        doc["analysis"]    = analysis
        doc["analyzed_at"] = now
    elif existing.get("analysis"):
        doc["analysis"]    = existing["analysis"]
        doc["analyzed_at"] = existing.get("analyzed_at")
    es.index(index=config.SESSION_TAGS_INDEX, id=session_id, document=doc)
    return doc


def list_session_tags(tag: str | None = None) -> list[dict]:
    """Return all tagged sessions, optionally filtered by tag name."""
    es = get_client()
    try:
        query: dict = {"match_all": {}}
        if tag:
            query = {"term": {"tags": tag}}
        resp = es.search(
            index=config.SESSION_TAGS_INDEX,
            body={
                "size": 500,
                "sort": [{"tagged_at": {"order": "desc"}}],
                "query": query,
            },
            ignore_unavailable=True,
        )
        return [h["_source"] for h in resp["hits"]["hits"]]
    except Exception:
        return []


def delete_session_tag(session_id: str) -> None:
    """Remove the tag doc for a session entirely."""
    es = get_client()
    try:
        es.delete(index=config.SESSION_TAGS_INDEX, id=session_id, ignore=404)
    except Exception:
        pass


def get_audit_log(
    page: int = 1,
    page_size: int = 50,
    action: str | None = None,
    user: str | None = None,
) -> tuple[list[dict], int]:
    """Return a paginated audit log, newest first."""
    es = get_client()
    filters: list[dict] = []
    if action:
        filters.append({"term": {"action": action}})
    if user:
        filters.append({"term": {"user": user}})

    query: dict = {"bool": {"filter": filters}} if filters else {"match_all": {}}
    from_idx = (page - 1) * page_size
    resp = es.search(
        index=config.AUDIT_INDEX,
        body={
            "from":  from_idx,
            "size":  page_size,
            "sort":  [{"timestamp": {"order": "desc"}}],
            "query": query,
        },
        ignore_unavailable=True,
    )
    total = resp["hits"]["total"]["value"]
    docs  = [hit["_source"] for hit in resp["hits"]["hits"]]
    return docs, total


# Kill Chain Analysis

_KC_SOURCES: dict[str, dict] = {
    "honeyd": {
        "index":        "mirage-honeyd-*",
        "tactic":       "Reconnaissance",
        "tactic_id":    "TA0043",
        "technique":    "Active Scanning",
        "technique_id": "T1595",
        "color":        "indigo",
        "stage":        1,
        "description":  "Network probe / dark-space scan",
    },
    "cowrie": {
        "index":        "mirage-cowrie-*",
        "tactic":       "Credential Access",
        "tactic_id":    "TA0006",
        "technique":    "Brute Force",
        "technique_id": "T1110",
        "color":        "amber",
        "stage":        2,
        "description":  "SSH/Telnet credential brute-force",
    },
    "dionaea": {
        "index":        "mirage-dionaea-*",
        "tactic":       "Initial Access",
        "tactic_id":    "TA0001",
        "technique":    "Exploit Public-Facing App",
        "technique_id": "T1190",
        "color":        "red",
        "stage":        3,
        "description":  "SMB/SIP/MySQL service exploitation",
    },
}

# kill-chain order
_KC_ORDER = ("honeyd", "cowrie", "dionaea")


def get_kill_chain_ips(limit: int = 200) -> list[dict]:
    """
    Return IPs seen in ≥2 honeypot sources with per-source MITRE-mapped stage data.
    Sources checked in kill chain order: honeyd → cowrie → dionaea.
    """
    es = get_client()

    # Step 1: unique src_ips per source
    source_ip_sets: dict[str, set[str]] = {}
    for source_name, meta in _KC_SOURCES.items():
        try:
            resp = es.search(
                index=meta["index"],
                body={"size": 0, "aggs": {"ips": {"terms": {"field": "src_ip", "size": 10000}}}},
                ignore_unavailable=True,
            )
            source_ip_sets[source_name] = {
                b["key"]
                for b in resp.get("aggregations", {}).get("ips", {}).get("buckets", [])
            }
        except Exception as e:
            log.warning("Kill chain IP fetch failed for %s: %s", source_name, e)
            source_ip_sets[source_name] = set()

    # Step 2: IPs present in ≥2 sources
    all_ips = set().union(*source_ip_sets.values())
    multi: dict[str, list[str]] = {}
    for ip in all_ips:
        in_sources = [s for s in _KC_ORDER if ip in source_ip_sets.get(s, set())]
        if len(in_sources) >= 2:
            multi[ip] = in_sources

    if not multi:
        return []

    # Sort candidates by stage_count desc; limit for stats queries
    candidates = sorted(multi, key=lambda ip: -len(multi[ip]))[: limit * 2]

    # Step 3: per-source first/last timestamps + event counts
    source_stats: dict[str, dict[str, dict]] = {}
    for source_name, meta in _KC_SOURCES.items():
        relevant = [ip for ip in candidates if ip in source_ip_sets.get(source_name, set())]
        if not relevant:
            continue
        try:
            resp = es.search(
                index=meta["index"],
                body={
                    "size": 0,
                    "query": {"terms": {"src_ip": relevant}},
                    "aggs": {
                        "by_ip": {
                            "terms": {"field": "src_ip", "size": len(relevant) + 1},
                            "aggs": {
                                "first_seen": {"min": {"field": "@timestamp"}},
                                "last_seen":  {"max": {"field": "@timestamp"}},
                                "count":      {"value_count": {"field": "@timestamp"}},
                            },
                        }
                    },
                },
                ignore_unavailable=True,
            )
            source_stats[source_name] = {}
            for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
                source_stats[source_name][b["key"]] = {
                    "first_seen": b.get("first_seen", {}).get("value_as_string"),
                    "last_seen":  b.get("last_seen",  {}).get("value_as_string"),
                    "count":      int(b.get("count", {}).get("value", 0)),
                }
        except Exception as e:
            log.warning("Kill chain stats failed for %s: %s", source_name, e)

    # Step 4: enrichment data
    enrichment: dict[str, dict] = {}
    try:
        resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": candidates})
        for d in resp.get("docs", []):
            if d.get("found"):
                src = d.get("_source") or {}
                ip  = src.get("ip") or d.get("_id", "")
                if ip:
                    enrichment[ip] = src
    except Exception as e:
        log.warning("Kill chain enrichment mget failed: %s", e)

    # Step 5: assemble
    result: list[dict] = []
    for ip in candidates:
        stages: list[dict] = []
        ts_list: list[str] = []

        for source_name in _KC_ORDER:
            if source_name not in multi[ip]:
                continue
            stats  = source_stats.get(source_name, {}).get(ip, {})
            meta   = _KC_SOURCES[source_name]
            stage  = {k: v for k, v in meta.items() if k != "index"}
            stage["source"]     = source_name
            stage["first_seen"] = stats.get("first_seen")
            stage["last_seen"]  = stats.get("last_seen")
            stage["count"]      = stats.get("count", 0)
            stages.append(stage)
            if stats.get("first_seen"):
                ts_list.append(stats["first_seen"])

        if len(stages) < 2:
            continue

        duration_s: int | None = None
        if len(ts_list) >= 2:
            try:
                ts_sorted = sorted(ts_list)
                t0 = datetime.fromisoformat(ts_sorted[0].replace("Z", "+00:00"))
                t1 = datetime.fromisoformat(ts_sorted[-1].replace("Z", "+00:00"))
                duration_s = max(0, int((t1 - t0).total_seconds()))
            except Exception:
                pass

        enr = enrichment.get(ip, {})
        result.append({
            "ip":               ip,
            "stage_count":      len(stages),
            "stages":           stages,
            "threat_score":     enr.get("threat_score"),
            "country":          enr.get("country"),
            "country_name":     enr.get("country_name"),
            "org":              enr.get("org"),
            "first_seen":       min(ts_list) if ts_list else None,
            "duration_seconds": duration_s,
        })

        if len(result) >= limit:
            break

    result.sort(key=lambda x: (-x["stage_count"], -(x["threat_score"] or 0)))
    return result
