"""GreyNoise IP context lookup - community or enterprise API."""

import logging
import requests
from .. import config
from .. import dataset_fallback
from .utils import API_TIMEOUT, transient_retry, raise_if_transient

log = logging.getLogger(__name__)

COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
CONTEXT_URL   = "https://api.greynoise.io/v2/noise/context/{ip}"


def lookup(ip: str) -> dict:
    if config.GREYNOISE_API_KEY:
        return _context(ip)
    return _community(ip)


@transient_retry
def _community(ip: str) -> dict:
    r = requests.get(COMMUNITY_URL.format(ip=ip), timeout=API_TIMEOUT)
    if r.status_code == 404:
        return {"gn_classification": "unknown", "gn_is_bot": False}
    if r.status_code == 429:
        log.warning("GreyNoise community rate limit hit; trying offline dataset for %s", ip)
        fallback = dataset_fallback.lookup(ip)
        if fallback:
            log.info("GreyNoise dataset fallback hit for %s: %s", ip, fallback["gn_classification"])
            return fallback
        return {"gn_classification": "unknown", "gn_is_bot": False}
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    return {
        "gn_classification": d.get("classification", "unknown"),
        "gn_name":           d.get("name", ""),
        "gn_is_bot":         d.get("riot", False),
        "raw_greynoise":     d,
    }


@transient_retry
def _context(ip: str) -> dict:
    r = requests.get(
        CONTEXT_URL.format(ip=ip),
        headers={"key": config.GREYNOISE_API_KEY},
        timeout=API_TIMEOUT,
    )
    if r.status_code == 404:
        return {"gn_classification": "unknown", "gn_is_bot": False}
    raise_if_transient(r)
    r.raise_for_status()
    d = r.json()
    return {
        "gn_classification": d.get("classification", "unknown"),
        "gn_name":           d.get("name", ""),
        "gn_is_bot":         d.get("bot", False),
        "raw_greynoise": {
            "classification": d.get("classification"),
            "name": d.get("name"),
            "tags": d.get("tags", []),
        },
    }
