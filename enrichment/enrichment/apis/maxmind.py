"""Offline GeoLite2-City lookup.

Final-fallback geolocation source. Reads a MaxMind .mmdb database from disk
so an IP that all online providers (VirusTotal, AbuseIPDB, IPInfo, Shodan)
failed to geolocate still ends up on the attack map.

The mmdb file ships with the enrichment image at
/app/geoip/GeoLite2-City.mmdb (copied in by the Dockerfile from the
repo's enrichment/geoip directory). The path can be overridden with the
GEOIP_MMDB_PATH env var, e.g. when bind-mounting a fresher copy from the
host.

No API key, no network call, no rate limit - microsecond lookups. Run
FIRST in the API chain so its country/location can be overwritten by any
online source that returns a value, and so it's used as the fallback when
the online sources all return empty.
"""

import logging
import os

log = logging.getLogger(__name__)

MMDB_PATH = os.environ.get("GEOIP_MMDB_PATH", "/app/geoip/GeoLite2-City.mmdb")

_reader = None
_load_attempted = False


def _get_reader():
    """Lazy-load the mmdb reader. Returns None if the file is missing/corrupt."""
    global _reader, _load_attempted
    if _load_attempted:
        return _reader
    _load_attempted = True
    try:
        import geoip2.database
        _reader = geoip2.database.Reader(MMDB_PATH)
        log.info("MaxMind GeoLite2 database loaded from %s", MMDB_PATH)
    except FileNotFoundError:
        log.warning(
            "GeoLite2 mmdb not found at %s - offline geo fallback disabled. "
            "Run scripts/fetch_geoip.sh to extract one from the logstash image.",
            MMDB_PATH,
        )
    except Exception as e:
        log.warning("Failed to open GeoLite2 mmdb at %s: %s", MMDB_PATH, e)
    return _reader


def lookup(ip: str) -> dict:
    """Return geolocation fields for ``ip`` from the offline mmdb.

    Returned keys are the SAME shape the online providers use so the
    merge step in worker.py treats them interchangeably:

        country, country_name, ipinfo_city, ipinfo_region, location, raw_maxmind

    Returns an empty dict when:
      - the mmdb is missing or failed to load
      - the IP is private / reserved (e.g. 10.0.0.0/8, 192.168.0.0/16)
      - the IP is not present in the database (rare for public IPv4)
    """
    reader = _get_reader()
    if reader is None:
        return {}

    try:
        r = reader.city(ip)
    except Exception as e:
        # AddressNotFoundError, ValueError (private/reserved IPs), etc.
        log.debug("maxmind miss for %s: %s", ip, e)
        return {}

    result: dict = {}

    country_iso = r.country.iso_code or ""
    if country_iso:
        result["country"] = country_iso
    if r.country.name:
        result["country_name"] = r.country.name
    if r.city.name:
        result["ipinfo_city"] = r.city.name
    if r.subdivisions and r.subdivisions.most_specific.name:
        result["ipinfo_region"] = r.subdivisions.most_specific.name

    lat, lon = r.location.latitude, r.location.longitude
    if lat is not None and lon is not None:
        result["location"] = {"lat": float(lat), "lon": float(lon)}

    result["raw_maxmind"] = {
        "country":  country_iso,
        "city":     r.city.name,
        "region":   r.subdivisions.most_specific.name if r.subdivisions else None,
        "lat":      lat,
        "lon":      lon,
        "accuracy_radius": r.location.accuracy_radius,
    }
    return result
