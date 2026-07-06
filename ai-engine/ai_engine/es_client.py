"""Elasticsearch helpers for the AI engine - reads enrichment docs, writes analysis docs."""

import logging
from datetime import datetime, timezone, timedelta

from elasticsearch import Elasticsearch
from . import config

log = logging.getLogger(__name__)


def get_client() -> Elasticsearch:
    return Elasticsearch(
        f"http://{config.ES_HOST}:{config.ES_PORT}",
        basic_auth=(config.ES_USER, config.ES_PASSWORD),
        request_timeout=60,
        max_retries=3,
        retry_on_timeout=True,
    )


def ensure_index(es: Elasticsearch) -> None:
    """Create mirage-ai-analysis with explicit mappings if it doesn't exist."""
    if es.indices.exists(index=config.ANALYSIS_INDEX):
        return

    es.indices.create(
        index=config.ANALYSIS_INDEX,
        body={
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
            "mappings": {
                "properties": {
                    # Common fields
                    "type":        {"type": "keyword"},  # ip_narrative | campaign_summary | daily_report
                    "ips":         {"type": "ip"},
                    "analysis":    {"type": "text"},     # narrative text - full-text searchable
                    "ttps": {
                        "type": "nested",
                        "properties": {
                            "id":     {"type": "keyword"},
                            "name":   {"type": "keyword"},
                            "tactic": {"type": "keyword"},
                        },
                    },
                    "risk_level":  {"type": "keyword"},
                    "model":       {"type": "keyword"},
                    "analyzed_at": {"type": "date"},
                    "input_count": {"type": "integer"},
                    # ip_narrative only
                    "ip":          {"type": "ip"},
                    # campaign_summary only
                    "group_key":   {"type": "keyword"},
                    # daily_report only
                    "report_date":       {"type": "keyword"},  # YYYY-MM-DD
                    "headline":          {"type": "text"},
                    "top_ip_count":      {"type": "integer"},
                    "input_narratives":  {"type": "integer"},
                    "input_campaigns":   {"type": "integer"},
                }
            },
        },
    )
    log.info("Created index %s", config.ANALYSIS_INDEX)


def get_alert_toggles() -> dict:
    """Read the admin on/off toggles for alert channels from mirage-settings.

    Defaults to both enabled when the doc is missing or ES is unreachable, so a
    transient ES blip never silently drops alerts.
    """
    try:
        es = get_client()
        doc = es.get(index=config.SETTINGS_INDEX, id="alert_channels")
        src = doc["_source"]
        return {
            "discord_enabled": bool(src.get("discord_enabled", True)),
            "email_enabled":   bool(src.get("email_enabled", True)),
        }
    except Exception:
        return {"discord_enabled": True, "email_enabled": True}


def get_enriched_since(es: Elasticsearch, since: datetime) -> list[dict]:
    """Fetch all enrichment docs with enriched_at >= since."""
    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": 500,
            "query": {
                "range": {"enriched_at": {"gte": since.isoformat()}}
            },
            "_source": True,
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


def get_analyzed_ips(es: Elasticsearch, since: datetime) -> set[str]:
    """
    Return the set of IPs that already have an ip_narrative doc written
    since `since`. Used to skip re-analysis within the same lookback window.
    """
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 500,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"type": "ip_narrative"}},
                        {"range": {"analyzed_at": {"gte": since.isoformat()}}},
                    ]
                }
            },
            "_source": ["ip"],
        },
        ignore_unavailable=True,
    )
    return {
        hit["_source"]["ip"]
        for hit in resp["hits"]["hits"]
        if hit.get("_source", {}).get("ip")
    }


def list_ip_narratives(es: Elasticsearch, limit: int = 200) -> list[dict]:
    """All ip_narrative docs, newest first. Used for Sigma backfill."""
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": limit,
            "sort": [{"analyzed_at": {"order": "desc"}}],
            "query": {"term": {"type": "ip_narrative"}},
            "_source": ["ip", "analysis", "ttps", "risk_level"],
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


def get_high_threat_ips_without_narrative(
    es: Elasticsearch, threshold: int, limit: int = 10
) -> list[dict]:
    nar_resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 5000,
            "query": {"term": {"type": "ip_narrative"}},
            "_source": ["ip"],
        },
        ignore_unavailable=True,
    )
    have_narrative: set[str] = {
        hit["_source"]["ip"]
        for hit in nar_resp["hits"]["hits"]
        if hit.get("_source", {}).get("ip")
    }

    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": 200,
            "query": {
                "bool": {
                    "should": [
                        {"range": {"threat_score": {"gte": threshold}}},
                        {"range": {"abuse_score":  {"gte": 90}}},
                        {"range": {"vt_malicious": {"gte": 5}}},
                    ],
                    "minimum_should_match": 1,
                    "must_not": [{"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}}],
                }
            },
            "sort": [{"threat_score": {"order": "desc"}}],
            "_source": True,
        },
        ignore_unavailable=True,
    )

    results = []
    for hit in resp["hits"]["hits"]:
        ip = hit["_source"].get("ip", "")
        if ip and ip not in have_narrative:
            results.append(hit["_source"])
            if len(results) >= limit:
                break
    return results


def get_medium_threat_ips_without_narrative(
    es: Elasticsearch, low_threshold: int, high_threshold: int, limit: int = 10
) -> list[dict]:
    """Enriched IPs in [low_threshold, high_threshold) with no ip_narrative yet."""
    nar_resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 5000,
            "query": {"term": {"type": "ip_narrative"}},
            "_source": ["ip"],
        },
        ignore_unavailable=True,
    )
    have_narrative: set[str] = {
        hit["_source"]["ip"]
        for hit in nar_resp["hits"]["hits"]
        if hit.get("_source", {}).get("ip")
    }

    resp = es.search(
        index=config.ENRICHMENT_INDEX,
        body={
            "size": 200,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"threat_score": {"gte": low_threshold, "lt": high_threshold}}},
                    ],
                    "must_not": [{"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}}],
                }
            },
            "sort": [{"threat_score": {"order": "desc"}}],
            "_source": True,
        },
        ignore_unavailable=True,
    )

    results = []
    for hit in resp["hits"]["hits"]:
        ip = hit["_source"].get("ip", "")
        if ip and ip not in have_narrative:
            results.append(hit["_source"])
            if len(results) >= limit:
                break
    return results


def get_requested_narrative_ips(es: Elasticsearch, limit: int = 10) -> list[dict]:
    """Enrichment docs explicitly flagged for on-demand narrative generation.

    An analyst clicking "Generate narrative" in the portal sets
    narrative_requested=true on the IP's enrichment doc. These jump the queue
    ahead of the proactive high/medium-threat backfills. Skips the epoch
    sentinel so a mid-re-enrichment IP isn't analyzed on stale data.
    """
    try:
        resp = es.search(
            index=config.ENRICHMENT_INDEX,
            body={
                "size": limit,
                "query": {"bool": {
                    "must":     [{"term": {"narrative_requested": True}}],
                    "must_not": [{"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}}],
                }},
                "sort": [{"narrative_requested_at": {"order": "asc", "missing": "_last"}}],
                "_source": True,
            },
            ignore_unavailable=True,
        )
    except Exception as e:
        log.warning("get_requested_narrative_ips failed: %s", e)
        return []
    return [hit["_source"] for hit in resp["hits"]["hits"] if hit["_source"].get("ip")]


def clear_narrative_request(es: Elasticsearch, ip: str) -> None:
    """Clear the on-demand request flag once a narrative has been written."""
    try:
        es.update(
            index=config.ENRICHMENT_INDEX,
            id=ip,
            body={"doc": {"narrative_requested": False}},
        )
    except Exception as e:
        log.warning("clear_narrative_request failed for %s: %s", ip, e)


def list_sigma_rule_ips(es: Elasticsearch, limit: int = 1000) -> set[str]:
    """IPs that already have a sigma_rule doc. Used for Sigma backfill dedupe."""
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": limit,
            "query": {"term": {"type": "sigma_rule"}},
            "_source": ["ip"],
        },
        ignore_unavailable=True,
    )
    return {
        hit["_source"]["ip"]
        for hit in resp["hits"]["hits"]
        if hit.get("_source", {}).get("ip")
    }


def count_analysis_in_window(es: Elasticsearch, since: datetime, until: datetime) -> dict[str, int]:
    """Count ip_narrative and campaign_summary docs written in [since, until)."""
    try:
        resp = es.search(
            index=config.ANALYSIS_INDEX,
            body={
                "size": 0,
                "query": {"bool": {"must": [
                    {"terms": {"type": ["ip_narrative", "campaign_summary"]}},
                    {"range": {"analyzed_at": {"gte": since.isoformat(), "lt": until.isoformat()}}},
                ]}},
                "aggs": {"by_type": {"terms": {"field": "type", "size": 5}}},
            },
            ignore_unavailable=True,
        )
        counts: dict[str, int] = {}
        for b in resp.get("aggregations", {}).get("by_type", {}).get("buckets", []):
            counts[b["key"]] = b["doc_count"]
        return counts
    except Exception as e:
        log.warning("count_analysis_in_window failed: %s", e)
        return {}


def count_high_threat_ips_in_window(es: Elasticsearch, since: datetime, until: datetime, threshold: int) -> int:
    """Count unique IPs with high/critical AI narrative risk level written in [since, until).

    Uses IP narrative risk_level as the source of truth - more reliable than
    enrichment threat_score which can be temporarily null during re-scoring.
    """
    try:
        resp = es.search(
            index=config.ANALYSIS_INDEX,
            body={
                "size": 0,
                "query": {"bool": {"must": [
                    {"term":  {"type": "ip_narrative"}},
                    {"terms": {"risk_level": ["high", "critical"]}},
                    {"range": {"analyzed_at": {"gte": since.isoformat(), "lt": until.isoformat()}}},
                ]}},
                "aggs": {"count": {"cardinality": {"field": "ip"}}},
            },
            ignore_unavailable=True,
        )
        return resp.get("aggregations", {}).get("count", {}).get("value", 0)
    except Exception as e:
        log.warning("count_high_threat_ips_in_window failed: %s", e)
        return 0


def count_campaigns_for_ips(es: Elasticsearch, ip_set: set[str]) -> int:
    """Count campaign_summary docs that contain at least one IP from ip_set."""
    if not ip_set:
        return 0
    try:
        resp = es.count(
            index=config.ANALYSIS_INDEX,
            body={"query": {"bool": {"must": [
                {"term":  {"type": "campaign_summary"}},
                {"terms": {"ips": list(ip_set)}},
            ]}}},
            ignore_unavailable=True,
        )
        return resp.get("count", 0)
    except Exception as e:
        log.warning("count_campaigns_for_ips failed: %s", e)
        return 0


def get_analysis_since(es: Elasticsearch, since: datetime) -> list[dict]:
    """Fetch ip_narrative and campaign_summary docs written since `since`."""
    resp = es.search(
        index=config.ANALYSIS_INDEX,
        body={
            "size": 500,
            "query": {
                "bool": {
                    "must": [
                        {"terms": {"type": ["ip_narrative", "campaign_summary"]}},
                        {"range": {"analyzed_at": {"gte": since.isoformat()}}},
                    ]
                }
            },
            "_source": True,
        },
        ignore_unavailable=True,
    )
    return [hit["_source"] for hit in resp["hits"]["hits"]]


def has_report_today(es: Elasticsearch, date_str: str) -> bool:
    """Return True if a daily_report already exists for date_str (YYYY-MM-DD)."""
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
            "_source": False,
        },
        ignore_unavailable=True,
    )
    return resp["hits"]["total"]["value"] > 0


def write_analysis(es: Elasticsearch, doc: dict) -> None:
    """Write one analysis document. No upsert - analyses accumulate over time."""
    es.index(
        index=config.ANALYSIS_INDEX,
        document=doc,
    )


def get_suricata_alerts_for_ips(es: Elasticsearch, ips: list[str], since: datetime) -> dict[str, list[str]]:
    """
    Return {ip: [signature, ...]} for any Suricata alerts fired against those IPs
    since `since`. Used to enrich the AI analysis prompt with IDS context.
    """
    if not ips:
        return {}
    try:
        resp = es.search(
            index=config.SURICATA_INDEX,
            body={
                "size": 500,
                "query": {
                    "bool": {
                        "must": [
                            {"terms": {"src_ip": ips}},
                            {"range": {"@timestamp": {"gte": since.isoformat()}}},
                        ]
                    }
                },
                "_source": ["src_ip", "alert.signature", "alert.severity"],
                "sort": [{"alert.severity": "asc"}],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {}

    result: dict[str, list[str]] = {}
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        ip  = src.get("src_ip", "")
        sig = (src.get("alert") or {}).get("signature", "")
        if ip and sig:
            sigs = result.setdefault(ip, [])
            if sig not in sigs:
                sigs.append(sig)
    return result


def get_malware_for_ips(es: Elasticsearch, ips: list[str], since: datetime) -> dict[str, list[dict]]:
    """
    Return {ip: [{family, file_type, vt_detections, vt_total, known_malware}, ...]}
    for malware files captured from those IPs since `since`.
    """
    if not ips:
        return {}
    try:
        resp = es.search(
            index=config.MALWARE_INDEX,
            body={
                "size": 200,
                "query": {
                    "bool": {
                        "must": [
                            {"terms": {"src_ip": ips}},
                            {"range": {"captured_at": {"gte": since.isoformat()}}},
                        ]
                    }
                },
                "_source": ["src_ip", "mb_malware_family", "mb_file_type",
                            "vt_detection_count", "vt_total_engines", "known_malware"],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {}

    result: dict[str, list[dict]] = {}
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        ip  = src.get("src_ip", "")
        if not ip:
            continue
        result.setdefault(ip, []).append({
            "family":       src.get("mb_malware_family"),
            "file_type":    src.get("mb_file_type"),
            "vt_detections": src.get("vt_detection_count"),
            "vt_total":     src.get("vt_total_engines"),
            "known_malware": src.get("known_malware"),
        })
    return result


def get_malware_summary_since(es: Elasticsearch, since: datetime, until: datetime | None = None) -> dict:
    """
    Return a summary of malware captured since `since` for use in daily report prompts.
    {total, known, top_families: [{family, count}]}
    """
    ts_range: dict = {"gte": since.isoformat()}
    if until is not None:
        ts_range["lt"] = until.isoformat()
    try:
        resp = es.search(
            index=config.MALWARE_INDEX,
            body={
                "size": 0,
                "query": {"range": {"captured_at": ts_range}},
                "aggs": {
                    "known":      {"filter": {"term": {"known_malware": True}}},
                    "by_family":  {"terms": {"field": "mb_malware_family", "size": 10}},
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {"total": 0, "known": 0, "top_families": []}

    aggs = resp.get("aggregations", {})
    return {
        "total":  resp["hits"]["total"]["value"],
        "known":  aggs.get("known", {}).get("doc_count", 0),
        "top_families": [
            {"family": b["key"], "count": b["doc_count"]}
            for b in aggs.get("by_family", {}).get("buckets", [])
            if b["key"]
        ],
    }


def get_event_summary_since(es: Elasticsearch, since: datetime, until: datetime | None = None) -> dict:
    """
    Lightweight raw-event aggregation across honeypot indices for heartbeat
    reports. Used when there are no AI narratives/campaigns to summarize, so
    the daily report still reflects what the honeypots actually saw.

    `until` is optional - backfill paths bound the window to the historical
    day's end; live runs leave it None to mean "up to now".
    """
    indices = ",".join([
        "mirage-cowrie-*",
        "mirage-dionaea-*",
        "mirage-honeyd-*",
        "mirage-suricata-*",
    ])
    ts_range: dict = {"gte": since.isoformat()}
    if until is not None:
        ts_range["lt"] = until.isoformat()
    try:
        resp = es.search(
            index=indices,
            body={
                "size": 0,
                "track_total_hits": True,
                "query": {"range": {"@timestamp": ts_range}},
                "aggs": {
                    "by_source":      {"terms": {"field": "_index", "size": 20}},
                    "unique_src_ips": {"cardinality": {"field": "src_ip"}},
                    "top_src_ips":    {"terms": {"field": "src_ip", "size": 5}},
                },
            },
            ignore_unavailable=True,
            allow_no_indices=True,
        )
    except Exception as e:
        log.warning("Event summary query failed: %s", e)
        return None

    aggs = resp.get("aggregations", {})
    by_honeypot: dict[str, int] = {}
    for b in aggs.get("by_source", {}).get("buckets", []):
        # mirage-cowrie-2026.05.18 → "cowrie"
        parts = b.get("key", "").split("-")
        if len(parts) >= 2:
            name = parts[1]
            by_honeypot[name] = by_honeypot.get(name, 0) + b.get("doc_count", 0)

    return {
        "total_events":   resp["hits"]["total"]["value"],
        "unique_src_ips": aggs.get("unique_src_ips", {}).get("value", 0),
        "by_honeypot": [
            {"name": k, "count": v}
            for k, v in sorted(by_honeypot.items(), key=lambda x: -x[1])
        ],
        "top_src_ips": [
            {"ip": b["key"], "count": b["doc_count"]}
            for b in aggs.get("top_src_ips", {}).get("buckets", [])
        ],
    }


def get_top_source_ips(es: Elasticsearch, since: datetime, until: datetime, top_n: int = 20) -> list[dict]:
    """
    Top source IPs by total event count across honeypots in [since, until).
    Each entry includes per-honeypot breakdown so the report can describe
    *what* each attacker was doing, not just that they were busy.
    """
    indices = ",".join([
        "mirage-cowrie-*", "mirage-dionaea-*", "mirage-honeyd-*",
        "mirage-suricata-*",
    ])
    try:
        resp = es.search(
            index=indices,
            body={
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": since.isoformat(), "lt": until.isoformat()}}},
                "aggs": {
                    "by_ip": {
                        "terms": {"field": "src_ip", "size": top_n},
                        "aggs": {"by_index": {"terms": {"field": "_index", "size": 10}}},
                    },
                },
            },
            ignore_unavailable=True, allow_no_indices=True,
        )
    except Exception as e:
        log.warning("Top IPs query failed: %s", e)
        return []

    out: list[dict] = []
    for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
        by_hp: dict[str, int] = {}
        for ib in b.get("by_index", {}).get("buckets", []):
            parts = ib.get("key", "").split("-")
            name = parts[1] if len(parts) >= 2 else ib.get("key", "")
            by_hp[name] = by_hp.get(name, 0) + ib.get("doc_count", 0)
        out.append({
            "ip":          b["key"],
            "event_count": b["doc_count"],
            "by_honeypot": [{"name": k, "count": v} for k, v in sorted(by_hp.items(), key=lambda x: -x[1])],
        })
    return out


def get_prior_seen_among(es: Elasticsearch, ips, since: datetime, until: datetime):
    """
    Of the given `ips`, return the subset that was ALSO seen in [since, until).

    Uses a `filters` aggregation (one filter per IP) rather than a `terms`
    aggregation on src_ip. The honeypot indices have mixed src_ip mappings
    (some `ip` type, some `keyword`); a terms agg on the mixed type produces
    binary bucket keys that ES then fails to JSON-serialize, breaking the
    response mid-stream. Per-IP filter buckets sidestep that entirely.

    Returns None on hard failure so the caller can distinguish "none seen
    before" from "lookup unavailable" and avoid misleading zeros.
    """
    ip_list = list(ips)
    if not ip_list:
        return set()
    indices = ",".join([
        "mirage-cowrie-*", "mirage-dionaea-*", "mirage-honeyd-*",
        "mirage-suricata-*",
    ])
    body = {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": since.isoformat(), "lt": until.isoformat()}}},
        "aggs": {
            "by_ip": {"filters": {
                "filters": {ip: {"term": {"src_ip": ip}} for ip in ip_list}
            }},
        },
    }
    try:
        resp = es.search(index=indices, body=body, ignore_unavailable=True, allow_no_indices=True)
        buckets = resp.get("aggregations", {}).get("by_ip", {}).get("buckets", {}) or {}
        return {ip for ip, b in buckets.items() if (b.get("doc_count") or 0) > 0}
    except Exception as e:
        log.warning("Prior-seen lookup failed: %s", e)
        return None


def get_enrichment_for_ips(es: Elasticsearch, ips) -> dict[str, dict]:
    """Bulk-fetch enrichment docs (IPs are doc IDs in mirage-enrichment)."""
    ids = list(ips)
    if not ids:
        return {}
    try:
        resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": ids})
    except Exception as e:
        log.warning("Enrichment mget failed: %s", e)
        return {}
    out: dict[str, dict] = {}
    for d in resp.get("docs", []):
        if d.get("found"):
            src = d.get("_source") or {}
            out[src.get("ip") or d.get("_id", "")] = src
    return out


def get_latest_narrative_per_ip(es: Elasticsearch, ips) -> dict[str, dict]:
    """Return {ip: latest_ip_narrative_doc} for the given IPs (any age)."""
    ip_list = list(ips)
    if not ip_list:
        return {}
    try:
        resp = es.search(
            index=config.ANALYSIS_INDEX,
            body={
                "size": 0,
                "query": {"bool": {"must": [
                    {"term":  {"type": "ip_narrative"}},
                    {"terms": {"ip":   ip_list}},
                ]}},
                "aggs": {"by_ip": {
                    "terms": {"field": "ip", "size": len(ip_list)},
                    "aggs":  {"latest": {"top_hits": {
                        "size":    1,
                        "sort":    [{"analyzed_at": {"order": "desc"}}],
                        "_source": ["ip", "analysis", "risk_level", "ttps", "analyzed_at"],
                    }}},
                }},
            },
            ignore_unavailable=True,
        )
    except Exception as e:
        log.warning("Narrative lookup failed: %s", e)
        return {}
    out: dict[str, dict] = {}
    for b in resp.get("aggregations", {}).get("by_ip", {}).get("buckets", []):
        hits = b.get("latest", {}).get("hits", {}).get("hits", [])
        if hits:
            out[b["key"]] = hits[0]["_source"]
    return out


def get_suricata_summary(es: Elasticsearch, since: datetime, until: datetime, top_n: int = 10) -> dict:
    """Top Suricata signatures and total alert count in [since, until)."""
    for field in ("alert.signature.keyword", "alert.signature"):
        try:
            resp = es.search(
                index=config.SURICATA_INDEX,
                body={
                    "size": 0,
                    "track_total_hits": True,
                    "query": {"range": {"@timestamp": {"gte": since.isoformat(), "lt": until.isoformat()}}},
                    "aggs": {"top_sigs": {"terms": {"field": field, "size": top_n}}},
                },
                ignore_unavailable=True, allow_no_indices=True,
            )
            sigs = [
                {"signature": b["key"], "count": b["doc_count"]}
                for b in resp.get("aggregations", {}).get("top_sigs", {}).get("buckets", [])
            ]
            return {"total": resp["hits"]["total"]["value"], "top_signatures": sigs}
        except Exception:
            continue
    return {"total": 0, "top_signatures": []}


def ensure_campaigns_index(es: Elasticsearch) -> None:
    """Create mirage-campaigns with explicit mappings if it doesn't exist."""
    if es.indices.exists(index=config.CAMPAIGNS_INDEX):
        return
    es.indices.create(
        index=config.CAMPAIGNS_INDEX,
        body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {
                "properties": {
                    "campaign_id":               {"type": "keyword"},
                    "name":                      {"type": "keyword"},
                    "cluster_basis":             {"type": "keyword"},
                    "signal_key":                {"type": "keyword"},
                    "member_count":              {"type": "integer"},
                    "member_ips":                {"type": "ip"},
                    "dominant_malware_families": {"type": "keyword"},
                    "dominant_ssh_banners":      {"type": "keyword"},
                    "dominant_credentials":      {"type": "object", "enabled": False},
                    "top_country":               {"type": "keyword"},
                    "country_breakdown":         {"type": "object", "enabled": False},
                    "threat_score_avg":          {"type": "integer"},
                    "threat_score_max":          {"type": "integer"},
                    "threat_score_min":          {"type": "integer"},
                    "first_seen":                {"type": "date"},
                    "last_seen":                 {"type": "date"},
                    "updated_at":                {"type": "date"},
                }
            },
        },
    )
    log.info("Created index %s", config.CAMPAIGNS_INDEX)


def upsert_campaigns(es: Elasticsearch, clusters: list[dict]) -> None:
    """Upsert campaign cluster docs using campaign_id as the document _id."""
    from elasticsearch.helpers import bulk

    def _actions():
        for c in clusters:
            yield {
                "_op_type": "index",
                "_index":   config.CAMPAIGNS_INDEX,
                "_id":      c["campaign_id"],
                "_source":  c,
            }

    success, failed = bulk(es, _actions(), raise_on_error=False)
    if failed:
        log.warning("upsert_campaigns: %d document(s) failed", len(failed))
    log.info("upsert_campaigns: %d upserted", success)


def is_suppressed(es: Elasticsearch, ip: str) -> bool:
    """Return True if alerts for this IP are currently suppressed."""
    from datetime import datetime, timezone
    try:
        doc = es.get(index=config.SUPPRESSION_INDEX, id=ip, ignore=404)
        if not doc.get("found"):
            return False
        src = doc["_source"]
        until = src.get("suppressed_until")
        if until is None:
            return True  # permanent suppression
        return datetime.fromisoformat(until) > datetime.now(timezone.utc)
    except Exception:
        return False
