"""MetaDefender Cloud IP reputation lookup."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://api.metadefender.com/v4"


@transient_retry
def lookup(ip: str) -> dict:
    if not config.METADEFENDER_API_KEY:
        return {}

    r = requests.get(
        f"{BASE}/ip/{ip}",
        headers={"apikey": config.METADEFENDER_API_KEY},
        timeout=API_TIMEOUT,
    )
    if r.status_code == 404:
        return {"md_detected_by": 0, "md_verdict": "clean"}
    if r.status_code == 401:
        log.warning("MetaDefender: invalid API key")
        return {}
    raise_if_transient(r)
    r.raise_for_status()

    d = r.json()
    lookup_results = d.get("lookup_results", {})
    detected_by    = lookup_results.get("detected_by", 0)
    sources        = lookup_results.get("sources", [])

    # Derive a verdict from source assessments
    verdicts = [s.get("assessment", "").lower() for s in sources if s.get("assessment")]
    if "malicious" in verdicts:
        verdict = "malicious"
    elif "suspicious" in verdicts:
        verdict = "suspicious"
    elif verdicts:
        verdict = "clean"
    else:
        verdict = "unknown"

    geo     = d.get("geo_info", {})
    country = geo.get("country", {}).get("code", "") or geo.get("country_code", "")
    org     = d.get("as_info", {}).get("org", "")

    return {
        "md_detected_by": detected_by,
        "md_verdict":     verdict,
        "md_sources":     len(sources),
        "md_country":     country,
        "org":            org,
        "raw_metadefender": {
            "detected_by": detected_by,
            "verdict":     verdict,
            "sources":     sources[:5],
        },
    }
