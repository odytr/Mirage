"""
Enrichment worker - the main polling loop.

Every POLL_INTERVAL_SECONDS:
  1. Fetch up to BATCH_SIZE unenriched/stale IPs from honeypot indices
  2. For each IP, call all API clients in sequence (one offline + eight online)
  3. Merge results, compute threat score, write to mirage-enrichment index

MaxMind GeoLite2 runs FIRST as a baseline so its country/location values
are overwritten by any online provider that returns truthy data, and so
they remain as the fallback when every online provider fails to geolocate
the IP. Offline lookup is microseconds; no rate limit or API key needed.
"""

import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from elasticsearch import Elasticsearch

from . import config
from . import es_client
from . import feeds
from . import scorer
from .apis import (
    maxmind,
    virustotal,
    abuseipdb,
    shodan,
    internetdb,
    otx,
    greynoise,
    ipinfo,
    malwarebazaar,
    metadefender,
    rdap,
    pdns,
)

log = logging.getLogger(__name__)


API_CLIENTS = [
    ("maxmind",       maxmind.lookup),    # offline baseline - run first
    ("virustotal",    virustotal.lookup),
    ("abuseipdb",     abuseipdb.lookup),
    ("ipinfo",        ipinfo.lookup),
    ("otx",           otx.lookup),
    ("greynoise",     greynoise.lookup),
    ("shodan",        shodan.lookup),
    ("internetdb",    internetdb.lookup),  # free/creditless ports+CVEs (fallback for dead paid Shodan)
    ("malwarebazaar", malwarebazaar.lookup),
    ("metadefender",  metadefender.lookup),
    ("rdap",          rdap.lookup),        # free/keyless IP ownership + abuse contact (identity layer)
    ("pdns",          pdns.lookup),        # free passive DNS - related domains (identity layer)
]


def enrich_ip(ip: str, es: Elasticsearch | None = None) -> dict:
    """Call all APIs for one IP, merge results, compute score."""
    merged: dict = {}

    for name, fn in API_CLIENTS:
        try:
            result = fn(ip)
            if result:
                # Later keys win - this lets ipinfo fill country if VT didn't
                for k, v in result.items():
                    if k.startswith("raw_"):

                        merged.setdefault("raw", {})[k[4:]] = v
                    elif v or k not in merged:
                        merged[k] = v
        except Exception as e:
            log.error("Unexpected error from %s for %s: %s", name, ip, e)


    merged = {k: v for k, v in merged.items() if not k.startswith("raw_")}

    # Use Shodan's org only when no other provider supplied one
    if not merged.get("org") and merged.get("shodan_org"):
        merged["org"] = merged["shodan_org"]

    # Use MetaDefender's country only when no other provider supplied one
    if not merged.get("country") and merged.get("md_country"):
        merged["country"] = merged["md_country"]

    # Count confirmed malware files delivered from this IP
    if es is not None:
        merged["malware_upload_count"] = es_client.count_malware_uploads(es, ip)

    # Offline threat-intel feed matches (no API call, no credits)
    merged.update(feeds.lookup(ip))

    threat_score, threat_tags, score_breakdown = scorer.compute(merged)
    merged["ip"]              = ip
    merged["threat_score"]    = threat_score
    merged["threat_tags"]     = threat_tags
    merged["score_breakdown"] = score_breakdown
    merged["enriched_at"]     = datetime.now(timezone.utc).isoformat()

    return merged


def run_once(es: Elasticsearch) -> int:
    """Process one batch. Returns count of IPs enriched."""
    ips = es_client.get_unenriched_ips(es, config.BATCH_SIZE)

    if not ips:
        log.debug("No IPs to enrich this cycle.")
        return 0

    quarantined = es_client.get_quarantined_ips(es)
    ips = [ip for ip in ips if ip not in quarantined]
    if not ips:
        log.debug("All candidate IPs are quarantined - skipping cycle.")
        return 0

    log.info("Enriching %d IPs (%d quarantined, skipped)...", len(ips), len(quarantined))

    enriched = 0
    for ip in ips:
        try:
            doc = enrich_ip(ip, es=es)
            timestamps = es_client.get_ip_timestamps(es, ip)
            doc.update(timestamps)
            es_client.upsert_enrichment(es, doc)
            log.info(
                "  %s - score=%d tags=%s last_seen=%s",
                ip,
                doc["threat_score"],
                doc["threat_tags"],
                doc.get("last_seen", "?"),
            )
            enriched += 1
        except Exception as e:
            log.error("Failed to enrich %s: %s", ip, e)
            es_client.record_failure(es, ip, str(e))


    return enriched


# Touched every loop iteration; the container healthcheck marks the service
# unhealthy when this file goes stale (a hung API call otherwise shows "Up"
# forever while processing nothing).
HEARTBEAT_FILE = Path(os.environ.get("HEARTBEAT_FILE", "/tmp/worker.heartbeat"))


def _beat() -> None:
    try:
        HEARTBEAT_FILE.touch()
    except OSError:
        pass


def run_loop() -> None:
    """Start the worker loop. Blocks forever."""
    log.info(
        "Enrichment worker starting - poll every %ds, batch=%d",
        config.POLL_INTERVAL_SECONDS,
        config.BATCH_SIZE,
    )

    es = es_client.get_client()

    # Wait for ES before doing anything
    for attempt in range(1, 31):
        try:
            es.cluster.health(wait_for_status="yellow", timeout="5s")
            log.info("Elasticsearch is ready.")
            break
        except Exception:
            log.info("Waiting for Elasticsearch... (attempt %d/30)", attempt)
            time.sleep(10)
    else:
        log.error("Elasticsearch not reachable after 5 minutes. Exiting.")
        raise SystemExit(1)

    es_client.ensure_index(es)

    while True:
        _beat()
        try:
            count = run_once(es)
            if count:
                log.info("Batch complete - enriched %d IPs.", count)
        except Exception as e:
            log.error("Worker loop error: %s", e)

        log.debug("Sleeping %ds until next poll.", config.POLL_INTERVAL_SECONDS)
        time.sleep(config.POLL_INTERVAL_SECONDS)
