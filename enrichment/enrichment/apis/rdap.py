"""RDAP IP ownership lookup - free, keyless, authoritative.

https://rdap.org/ip/{ip} redirects to the responsible RIR's RDAP server
(ARIN / RIPE / APNIC / LACNIC / AFRINIC) and returns the registration record
for the netblock that contains the IP: network name, CIDR, allocation country,
registrant org, abuse contact, and allocation/last-changed dates.

This is the cleanest answer to "who owns this IP" and gives us an abuse-report
address for every attacker - none of which costs an API credit.

Fully passive: RDAP queries the registry's database, never the attacker host.
"""

import logging

import requests

from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://rdap.org/ip"


def _vcard_field(vcard_array, field: str) -> str:
    """Pull a single field (fn, email, ...) out of a jCard / vcardArray."""
    if not vcard_array or len(vcard_array) < 2:
        return ""
    for item in vcard_array[1]:
        if item and item[0] == field and len(item) > 3:
            return item[3] if isinstance(item[3], str) else ""
    return ""


def _walk_entities(entities):
    """Yield every entity in the (possibly nested) entity tree."""
    for e in entities or []:
        yield e
        yield from _walk_entities(e.get("entities"))


@transient_retry
def lookup(ip: str) -> dict:
    r = requests.get(f"{BASE}/{ip}", timeout=API_TIMEOUT, allow_redirects=True)
    if r.status_code in (404, 400):
        # No registration record (bogon / unallocated) - normal, not an error.
        return {}
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    if not isinstance(d, dict):
        return {}

    # Netblock CIDR - prefer the structured cidr0 extension, fall back to range.
    cidr = ""
    cidrs = d.get("cidr0_cidrs") or []
    if cidrs:
        first = cidrs[0]
        prefix = first.get("v4prefix") or first.get("v6prefix")
        length = first.get("length")
        if prefix and length is not None:
            cidr = f"{prefix}/{length}"
    if not cidr and d.get("startAddress") and d.get("endAddress"):
        cidr = f"{d['startAddress']} - {d['endAddress']}"

    # Registrant org + abuse contact from the entity tree.
    registrant = ""
    abuse_name = ""
    abuse_email = ""
    for e in _walk_entities(d.get("entities")):
        roles = e.get("roles") or []
        vcard = e.get("vcardArray")
        fn = _vcard_field(vcard, "fn")
        email = _vcard_field(vcard, "email")
        if "registrant" in roles and not registrant:
            registrant = fn
        if "abuse" in roles:
            abuse_name = abuse_name or fn
            abuse_email = abuse_email or email

    # Registration / last-changed dates from the events array.
    reg_date = ""
    changed_date = ""
    for ev in d.get("events") or []:
        action = ev.get("eventAction")
        if action == "registration" and not reg_date:
            reg_date = ev.get("eventDate", "")
        elif action == "last changed" and not changed_date:
            changed_date = ev.get("eventDate", "")

    # ASN is only exposed by some RIRs (e.g. LACNIC's lacnic_originAutnum).
    asn = ""
    origin = d.get("lacnic_originAutnum")
    if origin:
        asn = str(origin)

    result = {
        "rdap_handle":            d.get("handle", ""),
        "rdap_net_name":          d.get("name", ""),
        "rdap_cidr":              cidr,
        "rdap_type":              d.get("type", ""),
        "rdap_country":           d.get("country", "") or "",
        "rdap_registrant":        registrant,
        "rdap_abuse_name":        abuse_name,
        "rdap_abuse_email":       abuse_email,
        "rdap_registration_date": reg_date,
        "rdap_last_changed":      changed_date,
        "rdap_asn":               asn,
        "raw_rdap": {
            "handle": d.get("handle"), "name": d.get("name"),
            "cidr": cidr, "country": d.get("country"),
            "registrant": registrant,
            "abuse_name": abuse_name, "abuse_email": abuse_email,
            "registration_date": reg_date, "last_changed": changed_date,
        },
    }
    return result
