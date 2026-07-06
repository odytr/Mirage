"""VirusTotal file hash lookup - v3 API, multi-key rotation."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://www.virustotal.com/api/v3"

_key_index = 0


def lookup(sha256: str) -> dict:
    global _key_index

    keys = config.VIRUSTOTAL_KEYS
    if not keys:
        return {"vt_detection_count": 0, "vt_total_engines": 0}

    for attempt in range(len(keys)):
        key = keys[_key_index % len(keys)]
        _key_index = (_key_index + 1) % len(keys)

        r = requests.get(
            f"{BASE}/files/{sha256}",
            headers={"x-apikey": key},
            timeout=API_TIMEOUT,
        )

        if r.status_code == 404:
            return {"vt_detection_count": 0, "vt_total_engines": 0}

        if r.status_code == 429:
            log.warning("VT key #%d rate-limited for hash lookup, trying next (%d/%d)",
                        _key_index, attempt + 1, len(keys))
            continue

        raise_if_transient(r)
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        # Extract family name from popular threat classification
        ptc    = attrs.get("popular_threat_classification", {})
        label  = ptc.get("suggested_threat_label", "")
        # Label is often "trojan.familyname/variant" - take the part after the dot
        family = None
        if label:
            parts = label.split(".")
            family = parts[-1].split("/")[0].capitalize() if len(parts) > 1 else label.split("/")[0].capitalize()
        # Fallback: top popular threat name
        if not family:
            names = ptc.get("popular_threat_name", [])
            if names:
                family = names[0].get("value", "").capitalize() or None

        # File type
        vt_file_type = (
            attrs.get("type_description")
            or attrs.get("type_tag")
            or (attrs.get("type_tags") or [None])[0]
            or ""
        )

        # Tags from popular threat categories
        categories = ptc.get("popular_threat_category", [])
        vt_tags = list({c.get("value") for c in categories if c.get("value")})

        return {
            "vt_detection_count": stats.get("malicious", 0),
            "vt_total_engines":   sum(stats.values()),
            "vt_malware_family":  family,
            "vt_file_type":       vt_file_type or None,
            "vt_tags":            vt_tags,
        }

    log.error("All %d VT keys are rate-limited for hash %s", len(keys), sha256)
    return {"vt_detection_count": 0, "vt_total_engines": 0}
