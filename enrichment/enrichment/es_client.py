"""Elasticsearch helpers - query for unenriched IPs, upsert enrichment docs."""

import logging
import ipaddress
from datetime import datetime, timezone, timedelta
from elasticsearch import Elasticsearch, helpers
from . import config

log = logging.getLogger(__name__)


def get_client() -> Elasticsearch:
    return Elasticsearch(
        f"http://{config.ES_HOST}:{config.ES_PORT}",
        basic_auth=(config.ES_USER, config.ES_PASSWORD),
        request_timeout=30,
    )


def ensure_index(es: Elasticsearch) -> None:
    """Create the enrichment index with explicit mappings if it doesn't exist.
    Also adds any new fields to an existing index."""
    if es.indices.exists(index=config.ENRICHMENT_INDEX):
        # Add new fields to existing index without touching existing mappings
        try:
            es.indices.put_mapping(
                index=config.ENRICHMENT_INDEX,
                body={"properties": {
                    "first_seen":  {"type": "date"},
                    "last_seen":   {"type": "date"},
                    "event_count": {"type": "integer"},
                }},
            )
        except Exception:
            pass
        return

    es.indices.create(
        index=config.ENRICHMENT_INDEX,
        body={
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
            "mappings": {
                "properties": {
                    "ip":              {"type": "ip"},
                    "enriched_at":     {"type": "date"},
                    "threat_score":    {"type": "integer"},
                    "threat_tags":     {"type": "keyword"},
                    "country":         {"type": "keyword"},
                    "org":             {"type": "keyword"},
                    "hostname":        {"type": "keyword"},
                    # VirusTotal
                    "vt_malicious":    {"type": "integer"},
                    "vt_suspicious":   {"type": "integer"},
                    "vt_total":        {"type": "integer"},
                    # AbuseIPDB
                    "abuse_score":     {"type": "integer"},
                    "abuse_reports":   {"type": "integer"},
                    "abuse_is_tor":    {"type": "boolean"},
                    # Shodan
                    "shodan_ports":    {"type": "integer"},
                    "shodan_tags":     {"type": "keyword"},
                    "shodan_vulns":    {"type": "keyword"},
                    "shodan_os":       {"type": "keyword"},
                    # OTX
                    "otx_pulse_count": {"type": "integer"},
                    "otx_tags":        {"type": "keyword"},
                    # GreyNoise
                    "gn_classification": {"type": "keyword"},
                    "gn_name":           {"type": "keyword"},
                    "gn_is_bot":         {"type": "boolean"},
                    # IPInfo
                    "ipinfo_city":       {"type": "keyword"},
                    "ipinfo_region":     {"type": "keyword"},
                    "ipinfo_timezone":   {"type": "keyword"},
                    "ipinfo_is_vpn":     {"type": "boolean"},
                    "ipinfo_is_proxy":   {"type": "boolean"},
                    "location":          {"type": "geo_point"},
                    # MalwareBazaar
                    "mb_sample_count":   {"type": "integer"},
                    "mb_malware_families": {"type": "keyword"},
                    # MetaDefender
                    "md_detected_by":    {"type": "integer"},
                    "md_verdict":        {"type": "keyword"},
                    "md_sources":        {"type": "integer"},
                    # Attack timestamps from honeypot events
                    "first_seen":        {"type": "date"},
                    "last_seen":         {"type": "date"},
                    "event_count":       {"type": "integer"},
                    # Raw API responses stored for debugging / future use
                    "raw": {"type": "object", "enabled": False},
                }
            },
        },
    )
    log.info("Created index %s", config.ENRICHMENT_INDEX)


def get_unenriched_ips(es: Elasticsearch, size: int) -> list[str]:
    """
    Return IPs that need enrichment, in priority order:

      1. Never scanned - no enrichment doc at all (highest priority)
      2. Partially scanned - doc exists but key APIs returned no data,
         meaning the scan ran during a rate-limit burst and the stored
         score is unreliable. Retried regardless of age.
      3. Stale - fully scanned but enriched_at older than REENRICH_AFTER_HOURS.

    IPs that are fully scanned and fresh are skipped entirely.
    """
    def _valid_ip(s: str) -> bool:
        try:
            ipaddress.ip_address(s)
            return True
        except ValueError:
            return False

    # 1. Collect candidate IPs from honeypot events
    agg_resp = es.search(
        index=config.HONEYPOT_INDEX_PATTERN,
        body={
            "size": 0,
            "query": {
                "bool": {
                    "must": [{"exists": {"field": "src_ip"}}],
                    "must_not": [
                        {"term": {"src_ip": "127.0.0.1"}},
                        {"term": {"src_ip": "::1"}},
                    ],
                }
            },
            "aggs": {
                "unique_ips": {
                    "terms": {
                        "field": "src_ip",
                        "size": 20000,
                    }
                }
            },
        },
        ignore_unavailable=True,
    )

    candidate_ips: list[str] = [
        b["key"] for b in agg_resp["aggregations"]["unique_ips"]["buckets"]
        if _valid_ip(b["key"])
    ]

    # Manually-queued IPs (epoch sentinel) may not appear in honeypot indices yet.
    # Prepend them so they're processed before stale honeypot IPs.
    try:
        manual_resp = es.search(
            index=config.ENRICHMENT_INDEX,
            body={
                "size": size,
                "query": {"term": {"enriched_at": "1970-01-01T00:00:00+00:00"}},
                "_source": ["ip"],
            },
            ignore_unavailable=True,
        )
        candidate_set = set(candidate_ips)
        for hit in manual_resp["hits"]["hits"]:
            ip = hit["_source"].get("ip", "")
            if _valid_ip(ip) and ip not in candidate_set:
                candidate_ips.insert(0, ip)
                candidate_set.add(ip)
    except Exception:
        pass

    if not candidate_ips:
        return []

    # 2. Fetch ALL existing enrichment docs via scroll to avoid max_result_window limits.
    #    Using scan() means this works regardless of how large the enrichment index grows.
    existing_hits = helpers.scan(
        es,
        query={"query": {"match_all": {}}},
        index=config.ENRICHMENT_INDEX,
        _source=["ip", "enriched_at", "last_seen", "abuse_score", "vt_malicious", "gn_classification"],
        ignore_unavailable=True,
        size=1000,
    )

    cutoff = datetime.now(timezone.utc) - timedelta(hours=config.REENRICH_AFTER_HOURS)

    has_doc:       set[str] = set()
    fully_scanned: set[str] = set()
    partial_scan:  set[str] = set()

    for hit in existing_hits:
        src = hit["_source"]
        ip  = src.get("ip", "")
        if not ip:
            continue

        has_doc.add(ip)

        enriched_at = src.get("enriched_at")
        is_fresh = False
        if enriched_at:
            try:
                ts = datetime.fromisoformat(enriched_at.replace("Z", "+00:00"))
                is_fresh = ts > cutoff
            except ValueError:
                pass

        # Partial = key API fields absent OR enriched_at is the epoch sentinel (Re-scan was
        # clicked). ES ignores null updates on numeric fields so the key fields may still be
        # populated after mark_enrichment_stale; epoch timestamp is the reliable signal.
        _EPOCH = "1970-01-01T00:00:00+00:00"
        key_fields = [src.get("abuse_score"), src.get("vt_malicious"), src.get("gn_classification")]
        is_partial = (all(v is None for v in key_fields)
                      or src.get("last_seen") is None
                      or enriched_at == _EPOCH)

        if is_partial:
            partial_scan.add(ip)
        elif is_fresh:
            fully_scanned.add(ip)

    # Priority order: never scanned > partially scanned > stale full scans
    # Skip IPs that are fully scanned and still fresh
    never   = [ip for ip in candidate_ips if ip not in has_doc]
    partial = [ip for ip in candidate_ips if ip in partial_scan]
    stale   = [ip for ip in candidate_ips if ip in has_doc
                                          and ip not in fully_scanned
                                          and ip not in partial_scan]

    ordered = never + partial
    if len(ordered) < size:
        ordered += stale

    return ordered[:size]


def get_ip_timestamps(es: Elasticsearch, ip: str) -> dict:
    """Return first_seen, last_seen, and event_count for an IP from honeypot indices."""
    try:
        resp = es.search(
            index=config.HONEYPOT_INDEX_PATTERN,
            body={
                "size": 0,
                "query": {"term": {"src_ip": ip}},
                "aggs": {
                    "first_seen": {"min": {"field": "@timestamp"}},
                    "last_seen":  {"max": {"field": "@timestamp"}},
                },
                "track_total_hits": True,
            },
            ignore_unavailable=True,
        )
        aggs = resp.get("aggregations", {})
        return {
            "first_seen":  aggs.get("first_seen", {}).get("value_as_string"),
            "last_seen":   aggs.get("last_seen",  {}).get("value_as_string"),
            "event_count": resp["hits"]["total"]["value"],
        }
    except Exception:
        return {}


def upsert_enrichment(es: Elasticsearch, doc: dict) -> None:
    """Write / overwrite one enrichment document, keyed by IP."""
    ip = doc["ip"]

    # Carry forward existing score history and append current score before overwriting
    history: list[dict] = []
    try:
        existing = es.get(index=config.ENRICHMENT_INDEX, id=ip, ignore=404)
        if existing.get("found"):
            src = existing["_source"]
            history = src.get("score_history") or []
            prev_score = src.get("threat_score")
            prev_at    = src.get("enriched_at")
            if prev_score is not None and prev_at:
                history.append({"score": prev_score, "at": prev_at})
                history = history[-30:]   # keep last 30 snapshots
    except Exception:
        pass

    doc["score_history"] = history
    es.index(
        index=config.ENRICHMENT_INDEX,
        id=ip,
        document=doc,
    )


# Dead-letter queue

def get_quarantined_ips(es: Elasticsearch) -> set[str]:
    """Return the set of IPs currently in quarantine (retry_after in the future)."""
    try:
        resp = es.search(
            index=config.DEADLETTER_INDEX,
            body={
                "size": 5000,
                "_source": ["ip", "retry_after"],
                "query": {
                    "range": {
                        "retry_after": {"gt": datetime.now(timezone.utc).isoformat()}
                    }
                },
            },
            ignore_unavailable=True,
        )
        return {hit["_source"]["ip"] for hit in resp["hits"]["hits"]}
    except Exception:
        return set()


_EPOCH = "1970-01-01T00:00:00+00:00"


def requeue_for_enrichment(es: Elasticsearch, ip: str) -> None:
    """Mark an IP stale so the worker re-enriches it on its next cycle.

    Used when an IP delivers fresh malware: its existing score may predate the
    drop, so we reset enriched_at to the epoch sentinel that get_unenriched_ips
    treats as "needs (re-)scanning". Upserts a minimal doc if the IP has never
    been enriched, so brand-new droppers are queued too. The existing score and
    API fields are left intact for display until the re-scan overwrites them.
    """
    try:
        es.update(
            index=config.ENRICHMENT_INDEX,
            id=ip,
            body={
                "doc": {"ip": ip, "enriched_at": _EPOCH},
                "doc_as_upsert": True,
            },
        )
    except Exception as e:
        log.warning("Could not re-queue %s for enrichment: %s", ip, e)


def count_malware_uploads(es: Elasticsearch, ip: str) -> int:
    """Return the number of confirmed malware files uploaded from this IP."""
    try:
        resp = es.count(
            index="mirage-malware",
            body={"query": {"bool": {"must": [
                {"term": {"src_ip": ip}},
                {"term": {"known_malware": True}},
            ]}}},
            ignore_unavailable=True,
        )
        return resp.get("count", 0)
    except Exception:
        return 0


def record_failure(es: Elasticsearch, ip: str, error: str) -> None:
    """
    Increment the consecutive failure counter for an IP.
    Quarantines the IP in the dead-letter index once the threshold is reached.
    """
    now = datetime.now(timezone.utc)

    # Read current fail count from enrichment doc (may not exist yet)
    try:
        existing = es.get(index=config.ENRICHMENT_INDEX, id=ip, ignore=404)
        fail_count = (existing["_source"].get("enrich_fail_count", 0) + 1
                      if existing.get("found") else 1)
    except Exception:
        fail_count = 1

    # Persist failure metadata on the enrichment doc (creates minimal doc if absent)
    try:
        es.update(
            index=config.ENRICHMENT_INDEX,
            id=ip,
            body={
                "doc": {
                    "ip":                ip,
                    "enrich_fail_count": fail_count,
                    "enrich_last_error": str(error)[:500],
                    "enrich_failed_at":  now.isoformat(),
                },
                "doc_as_upsert": True,
            },
        )
    except Exception as e:
        log.warning("Could not update fail count for %s: %s", ip, e)

    if fail_count >= config.DEADLETTER_MAX_FAILURES:
        retry_after = (now + timedelta(hours=config.DEADLETTER_RETRY_HOURS)).isoformat()
        try:
            es.index(
                index=config.DEADLETTER_INDEX,
                id=ip,
                document={
                    "ip":             ip,
                    "quarantined_at": now.isoformat(),
                    "retry_after":    retry_after,
                    "fail_count":     fail_count,
                    "last_error":     str(error)[:500],
                },
            )
            log.warning(
                "IP %s quarantined after %d failures - retry after %s. Error: %s",
                ip, fail_count, retry_after, error,
            )
        except Exception as e:
            log.error("Could not write dead-letter entry for %s: %s", ip, e)
