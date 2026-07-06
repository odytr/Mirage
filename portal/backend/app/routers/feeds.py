"""
IOC (Indicator of Compromise) feed - machine-readable output for firewalls and SIEMs.

Two formats, no authentication required (read-only, public-facing safe):
  GET /api/feeds/iocs.txt   - one IP per line (plain text, firewall-friendly)
  GET /api/feeds/iocs.json  - structured JSON array

Responses are cached in-process for 5 minutes to avoid hammering ES on
every firewall or cron pull.
"""

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Query
from fastapi.responses import PlainTextResponse, JSONResponse

from .. import es_client

router = APIRouter(prefix="/api/feeds", tags=["feeds"])

_IOC_MIN_SCORE_DEFAULT = 70
_CACHE_TTL = 300  # seconds

# (expires_at, docs)
_cache: tuple[float, list[dict]] = (0.0, [])


def _get_cached(min_score: int, limit: int) -> list[dict]:
    global _cache
    now = time.monotonic()
    if now < _cache[0]:
        return _cache[1]

    docs = es_client.get_ioc_feed(min_score=min_score, limit=limit)
    _cache = (now + _CACHE_TTL, docs)
    return docs


@router.get("/iocs.txt", response_class=PlainTextResponse)
def ioc_feed_txt(
    min_score: int = Query(default=_IOC_MIN_SCORE_DEFAULT, ge=0, le=100),
    limit: int = Query(default=1000, ge=1, le=5000),
):
    """
    Plain-text IP feed - one attacker IP per line, ordered by threat score.
    Compatible with iptables, pf, nftables, Nginx deny lists, and Cloudflare IP lists.
    Cached for 5 minutes.
    """
    docs = _get_cached(min_score, limit)
    lines = [d["ip"] for d in docs if d.get("ip")]
    header = (
        f"# Mirage Honeypot Intelligence - IOC Feed\n"
        f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"# Min threat score: {min_score} | Total IPs: {len(lines)}\n"
    )
    return PlainTextResponse(header + "\n".join(lines) + "\n")


@router.get("/iocs.json")
def ioc_feed_json(
    min_score: int = Query(default=_IOC_MIN_SCORE_DEFAULT, ge=0, le=100),
    limit: int = Query(default=1000, ge=1, le=5000),
):
    """
    Structured JSON IOC feed. Each entry includes ip, threat_score, country,
    threat_tags, and last_seen. Compatible with MISP, Splunk lookups, and
    custom SIEM integrations. Cached for 5 minutes.
    """
    docs = _get_cached(min_score, limit)
    return JSONResponse({
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "min_score":    min_score,
        "count":        len(docs),
        "indicators":   [
            {
                "ip":           d.get("ip"),
                "threat_score": d.get("threat_score"),
                "country":      d.get("country"),
                "threat_tags":  d.get("threat_tags") or [],
                "last_seen":    d.get("enriched_at"),
            }
            for d in docs if d.get("ip")
        ],
    })
