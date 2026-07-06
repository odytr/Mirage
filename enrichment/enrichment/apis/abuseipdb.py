"""AbuseIPDB IP lookup - multi-key rotation on 429."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://api.abuseipdb.com/api/v2"

_key_index = 0


def lookup(ip: str) -> dict:
    global _key_index
    keys = config.ABUSEIPDB_KEYS
    if not keys:
        return {}

    for attempt in range(len(keys)):
        key = keys[_key_index % len(keys)]
        _key_index = (_key_index + 1) % len(keys)

        r = requests.get(
            f"{BASE}/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
            timeout=API_TIMEOUT,
        )
        if r.status_code == 429:
            log.warning("AbuseIPDB key #%d rate-limited, trying next key (%d/%d)",
                        _key_index, attempt + 1, len(keys))
            continue
        raise_if_transient(r)
        r.raise_for_status()
        d = r.json().get("data", {})
        return {
            "abuse_score":   d.get("abuseConfidenceScore", 0),
            "abuse_reports": d.get("totalReports", 0),
            "abuse_is_tor":  d.get("isTor", False),
            "country":       d.get("countryCode", ""),
            "org":           d.get("isp", ""),
            "raw_abuse":     d,
        }

    log.error("All %d AbuseIPDB keys are rate-limited for %s", len(keys), ip)
    return {}
