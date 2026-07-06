"""Shodan host lookup."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://api.shodan.io"


@transient_retry
def lookup(ip: str) -> dict:
    if not config.SHODAN_API_KEY:
        return {}

    r = requests.get(
        f"{BASE}/shodan/host/{ip}",
        params={"key": config.SHODAN_API_KEY},
        timeout=API_TIMEOUT,
    )
    if r.status_code == 404:
        return {"shodan_ports": 0, "shodan_tags": [], "shodan_vulns": []}
    if r.status_code in (401, 403):
        # OSS/free plan has 0 query credits - skip silently
        return {}
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    if not isinstance(d, dict):
        return {}
    vulns_raw = d.get("vulns", {})
    vulns = list(vulns_raw.keys()) if isinstance(vulns_raw, dict) else []
    return {
        "shodan_ports": len(d.get("ports", [])),
        "shodan_tags":  d.get("tags", []),
        "shodan_vulns": vulns,
        "shodan_os":    d.get("os", ""),
        "shodan_org":   d.get("org", ""),
        "country":      d.get("country_code", ""),
        "hostname":     (d.get("hostnames") or [""])[0],
        "raw_shodan": {
            "ports": d.get("ports", []),
            "tags":  d.get("tags", []),
            "vulns": vulns,
            "os":    d.get("os"),
        },
    }
