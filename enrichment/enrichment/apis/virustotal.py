"""VirusTotal IP lookup - v3 API, multi-key rotation."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://www.virustotal.com/api/v3"

# Module-level index so successive calls round-robin across keys
_key_index = 0


def lookup(ip: str) -> dict:
    global _key_index

    keys = config.VIRUSTOTAL_KEYS
    if not keys:
        return {}

    # Try each key once, rotating on 429
    for attempt in range(len(keys)):
        key = keys[_key_index % len(keys)]
        _key_index = (_key_index + 1) % len(keys)

        r = requests.get(
            f"{BASE}/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=API_TIMEOUT,
        )

        if r.status_code == 404:
            return {"vt_malicious": 0, "vt_suspicious": 0, "vt_total": 0}

        if r.status_code == 429:
            log.warning("VT key #%d rate-limited, trying next key (%d/%d)",
                        _key_index, attempt + 1, len(keys))
            continue

        raise_if_transient(r)
        r.raise_for_status()
        data  = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {
            "vt_malicious":  stats.get("malicious", 0),
            "vt_suspicious": stats.get("suspicious", 0),
            "vt_total":      sum(stats.values()),
            "country":       data.get("country", ""),
            "org":           data.get("as_owner", ""),
            "raw_vt":        data,
        }

    log.error("All %d VT keys are rate-limited for %s", len(keys), ip)
    return {}
