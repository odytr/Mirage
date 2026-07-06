"""Offline GeoLite2-City lookup for portal endpoints.

Used by the Attack Map endpoint to give every src_ip a country flag
immediately, without waiting for the 5-minute enrichment cycle to
add a country to the mirage-enrichment index.

The mmdb is bind-mounted read-only from enrichment/geoip/ so the
portal and the enrichment service share a single copy. If the file
is missing (older deployments, or the mount fails) lookup_country
returns None and the map falls back to "??" - no exception.
"""

import logging
import os

log = logging.getLogger(__name__)

MMDB_PATH = os.environ.get("GEOIP_MMDB_PATH", "/app/geoip/GeoLite2-City.mmdb")

_reader = None
_load_attempted = False


def _reader_or_none():
    global _reader, _load_attempted
    if _load_attempted:
        return _reader
    _load_attempted = True
    try:
        import geoip2.database
        _reader = geoip2.database.Reader(MMDB_PATH)
        log.info("GeoLite2 mmdb loaded for portal map lookups (%s)", MMDB_PATH)
    except FileNotFoundError:
        log.warning(
            "GeoLite2 mmdb not at %s - attack-map country fallback disabled. "
            "Run scripts/fetch_geoip.sh and rebuild.",
            MMDB_PATH,
        )
    except Exception as e:
        log.warning("Failed to open GeoLite2 mmdb (%s): %s", MMDB_PATH, e)
    return _reader


def lookup_country(ip: str) -> str | None:
    """Return the ISO-3166-1 alpha-2 country code for ``ip`` or None.

    None on:
      - mmdb missing
      - private / reserved IP (10.0.0.0/8, etc.)
      - IP not present in the database
      - malformed input
    """
    reader = _reader_or_none()
    if reader is None or not ip:
        return None
    try:
        r = reader.city(ip)
    except Exception:
        return None
    return r.country.iso_code or None
