"""IPInfo geolocation and privacy detection lookup."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://ipinfo.io"


@transient_retry
def lookup(ip: str) -> dict:
    params = {}
    if config.IPINFO_API_KEY:
        params["token"] = config.IPINFO_API_KEY

    r = requests.get(f"{BASE}/{ip}/json", params=params, timeout=API_TIMEOUT)
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()

    privacy = d.get("privacy", {})

    location = None
    loc_str = d.get("loc", "")
    if loc_str and "," in loc_str:
        try:
            lat, lon = loc_str.split(",", 1)
            location = {"lat": float(lat), "lon": float(lon)}
        except ValueError:
            pass

    result = {
        "country":          d.get("country", ""),
        "org":              d.get("org", ""),
        "hostname":         d.get("hostname", ""),
        "ipinfo_city":      d.get("city", ""),
        "ipinfo_region":    d.get("region", ""),
        "ipinfo_timezone":  d.get("timezone", ""),
        "ipinfo_is_vpn":    privacy.get("vpn", False),
        "ipinfo_is_proxy":  privacy.get("proxy", False),
        "raw_ipinfo": {
            "city": d.get("city"),
            "region": d.get("region"),
            "country": d.get("country"),
            "org": d.get("org"),
            "timezone": d.get("timezone"),
        },
    }
    if location:
        result["location"] = location
    return result
