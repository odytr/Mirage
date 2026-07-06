"""AlienVault OTX IP reputation lookup."""

import logging
import requests
from .. import config
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

BASE = "https://otx.alienvault.com/api/v1"


@transient_retry
def lookup(ip: str) -> dict:
    if not config.OTX_API_KEY:
        return {}

    r = requests.get(
        f"{BASE}/indicators/IPv4/{ip}/general",
        headers={"X-OTX-API-KEY": config.OTX_API_KEY},
        timeout=API_TIMEOUT,
    )
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    pulse_info = d.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    tags = list({tag for p in pulses for tag in p.get("tags", [])})[:20]
    return {
        "otx_pulse_count": pulse_info.get("count", 0),
        "otx_tags":        tags,
        "country":         d.get("country_code", ""),
        "raw_otx":         {"pulse_count": pulse_info.get("count", 0), "tags": tags},
    }
