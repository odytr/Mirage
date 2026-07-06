"""Passive DNS lookup - domains that historically resolved to an attacker IP.

Aggregates two free passive-DNS datasets:
  - AlienVault OTX  (uses our existing OTX_API_KEY)
  - Mnemonic        (api.mnemonic.no - keyless)

"Related domains" let us pivot from a single attacker IP to the broader
infrastructure (parked domains, C2 hostnames, shared-hosting neighbours).

Each source is queried independently and best-effort: a slow or failing source
never blocks the other, and an empty result is normal for fresh attacker IPs.

Fully passive: both are third-party historical-resolution databases - we never
issue a DNS query against, or otherwise touch, the attacker host.
"""

import logging

import requests

from .. import config
from .utils import raise_if_transient

log = logging.getLogger(__name__)

OTX_BASE = "https://otx.alienvault.com/api/v1"
MNEMONIC_BASE = "https://api.mnemonic.no/pdns/v3"

# pDNS can be huge for popular IPs - keep timeouts tight and cap stored domains.
PDNS_TIMEOUT = 12
MAX_DOMAINS = 25
_FORWARD_TYPES = {"a", "aaaa"}


def _from_otx(ip: str) -> list[str]:
    if not config.OTX_API_KEY:
        return []
    r = requests.get(
        f"{OTX_BASE}/indicators/IPv4/{ip}/passive_dns",
        headers={"X-OTX-API-KEY": config.OTX_API_KEY},
        timeout=PDNS_TIMEOUT,
    )
    raise_if_transient(r)
    r.raise_for_status()
    records = (r.json() or {}).get("passive_dns") or []
    domains = []
    for rec in records:
        rtype = (rec.get("record_type") or "").lower()
        if rtype and rtype not in _FORWARD_TYPES:
            continue
        host = rec.get("hostname")
        if host:
            domains.append(host)
    return domains


def _from_mnemonic(ip: str) -> list[str]:
    r = requests.get(
        f"{MNEMONIC_BASE}/{ip}",
        params={"limit": 100},
        timeout=PDNS_TIMEOUT,
    )
    raise_if_transient(r)
    r.raise_for_status()
    records = (r.json() or {}).get("data") or []
    domains = []
    for rec in records:
        rtype = (rec.get("rrtype") or "").lower()
        if rtype and rtype not in _FORWARD_TYPES:
            continue
        # query is the domain; answer is the IP it resolved to.
        if rec.get("answer") and rec.get("answer") != ip:
            continue
        host = rec.get("query")
        if host:
            domains.append(host)
    return domains


def lookup(ip: str) -> dict:
    domains: list[str] = []
    sources: list[str] = []

    for name, fn in (("otx", _from_otx), ("mnemonic", _from_mnemonic)):
        try:
            found = fn(ip)
            if found:
                domains.extend(found)
                sources.append(name)
        except Exception as e:
            log.warning("pDNS source %s failed for %s: %s", name, ip, e)

    if not domains:
        return {}

    # Dedupe (case-insensitive, preserve first-seen order) and cap.
    seen: set[str] = set()
    unique: list[str] = []
    for d in domains:
        key = d.lower().rstrip(".")
        if key and key not in seen:
            seen.add(key)
            unique.append(key)

    capped = unique[:MAX_DOMAINS]
    return {
        "pdns_domains":      capped,
        "pdns_domain_count": len(unique),
        "pdns_sources":      sources,
        "raw_pdns": {
            "domain_count": len(unique),
            "sources": sources,
            "domains": capped,
        },
    }
