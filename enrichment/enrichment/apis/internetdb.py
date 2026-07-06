"""Shodan InternetDB lookup - free, keyless, no query credits.

https://internetdb.shodan.io/{ip} returns the open ports, CPEs, known CVEs,
hostnames and tags Shodan last observed for an IP - the same passive-scan data
as the paid host lookup, but FREE and unmetered.

We use this because our Shodan plan has 0 query credits, so apis/shodan.py 401s
to an empty result. InternetDB fills the ports/CVE picture for every IP without
spending any of the 3 Shodan keys.

Fully passive: we query Shodan's database, never the attacker.
"""

import logging

import requests

from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://internetdb.shodan.io"


@transient_retry
def lookup(ip: str) -> dict:
    r = requests.get(f"{BASE}/{ip}", timeout=API_TIMEOUT)
    if r.status_code == 404:
        # No data on this IP - normal for residential/dynamic attacker IPs.
        return {
            "internetdb_ports": 0,
            "internetdb_open_ports": [],
            "internetdb_vulns": [],
            "internetdb_tags": [],
        }
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    if not isinstance(d, dict):
        return {}

    ports = d.get("ports") or []
    vulns = d.get("vulns") or []
    cpes = d.get("cpes") or []
    tags = d.get("tags") or []
    hostnames = d.get("hostnames") or []

    result = {
        "internetdb_ports":      len(ports),
        "internetdb_open_ports": ports[:50],
        "internetdb_vulns":      vulns[:50],
        "internetdb_cpes":       cpes[:50],
        "internetdb_tags":       tags,
        "internetdb_hostnames":  hostnames[:20],
        "raw_internetdb": {
            "ports": ports, "vulns": vulns, "cpes": cpes,
            "tags": tags, "hostnames": hostnames,
        },
    }
    # Fill the generic hostname only if a provider hasn't already set one.
    if hostnames:
        result["hostname"] = hostnames[0]
    return result
