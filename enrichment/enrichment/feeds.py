"""
Offline threat-intel feeds (Phase 1).

Downloads public, keyless IP blocklists on a schedule and matches attacker IPs
against them entirely OFFLINE - no per-IP API calls, no credits consumed. This
is the same idea as dataset_fallback.py (offline CSV) and maxmind (offline mmdb):
grab a public dataset once, look it up locally for every IP.

Why: our paid per-IP APIs (Shodan etc.) get rationed across ~14k attacker IPs and
run out of credits. These feeds cost nothing and cover every IP each cycle.

Each matched feed contributes a threat tag (and points, in scorer.py). All sources
are keyless and refresh frequently; a feed that fails to download keeps its last
good copy (persisted to FEEDS_CACHE_DIR) so a transient outage never blanks it.
"""

import ipaddress
import json
import logging
import os
import threading
import time

import requests

from . import config

log = logging.getLogger(__name__)

# Feed catalogue
# kind:
#   "plain"     - one IP per line (first whitespace token); '#'/';' comments
#   "cidr"      - one CIDR per line (first token); '#'/';' comments
#   "dataplane" - pipe-separated table, IP is the 3rd column
FEEDS = [
    {"name": "feodo",         "tag": "feodo-c2",      "kind": "plain",
     "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
    {"name": "blocklist_de",  "tag": "blocklist.de",  "kind": "plain",
     "url": "https://lists.blocklist.de/lists/all.txt"},
    {"name": "cins",          "tag": "cins-badguy",   "kind": "plain",
     "url": "https://cinsscore.com/list/ci-badguys.txt"},
    {"name": "dataplane_ssh", "tag": "ssh-bruteforce", "kind": "dataplane",
     "url": "https://dataplane.org/sshpwauth.txt"},
    {"name": "tor",           "tag": "tor-exit",      "kind": "plain",
     "url": "https://check.torproject.org/torbulkexitlist"},
    {"name": "spamhaus_drop", "tag": "spamhaus-drop", "kind": "cidr",
     "url": "https://www.spamhaus.org/drop/drop.txt"},
]

_DOWNLOAD_TIMEOUT = 30

# In-memory match structures, swapped atomically under _lock after a refresh.
_lock = threading.Lock()
_ip_index: dict[str, set[str]] = {}          # ip -> {tag, ...}  (plain/dataplane feeds)
_net_index: list[tuple] = []                 # [(ip_network, tag), ...]  (cidr feeds)
_loaded = False


# Parsing
def _parse(kind: str, text: str) -> list[str]:
    """Extract IPs (plain/dataplane) or CIDRs (cidr) from raw feed text."""
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if kind == "dataplane":
            parts = line.split("|")
            if len(parts) < 3:
                continue
            candidate = parts[2].strip()
        else:
            candidate = line.split()[0].strip().rstrip(",;")

        try:
            if kind == "cidr":
                ipaddress.ip_network(candidate, strict=False)
            else:
                ipaddress.ip_address(candidate)
        except ValueError:
            continue
        out.append(candidate)
    return out


# Persistence (best-effort; feeds still work in-memory if disk is unwritable)
def _cache_path(name: str) -> str:
    return os.path.join(config.FEEDS_CACHE_DIR, f"{name}.json")


def _save_cache(name: str, entries: list[str]) -> None:
    try:
        os.makedirs(config.FEEDS_CACHE_DIR, exist_ok=True)
        with open(_cache_path(name), "w") as f:
            json.dump(entries, f)
    except OSError as e:
        log.warning("Could not persist feed cache for %s: %s", name, e)


def _load_cache(name: str) -> list[str] | None:
    try:
        with open(_cache_path(name)) as f:
            data = json.load(f)
        return data if isinstance(data, list) else None
    except (OSError, ValueError):
        return None


# Index building
def _rebuild_index(parsed: dict[str, dict]) -> None:
    """Build fresh match structures from {name: {'tag','kind','entries'}} and swap in."""
    new_ip: dict[str, set[str]] = {}
    new_net: list[tuple] = []
    for spec in parsed.values():
        tag = spec["tag"]
        if spec["kind"] == "cidr":
            for cidr in spec["entries"]:
                try:
                    new_net.append((ipaddress.ip_network(cidr, strict=False), tag))
                except ValueError:
                    continue
        else:
            for ip in spec["entries"]:
                new_ip.setdefault(ip, set()).add(tag)

    with _lock:
        global _ip_index, _net_index, _loaded
        _ip_index = new_ip
        _net_index = new_net
        _loaded = True


def _gather(force_download: bool) -> dict[str, dict]:
    """Return {name: {'tag','kind','entries'}}, downloading or falling back to cache."""
    parsed: dict[str, dict] = {}
    for feed in FEEDS:
        name, tag, kind, url = feed["name"], feed["tag"], feed["kind"], feed["url"]
        entries: list[str] | None = None

        if force_download:
            try:
                r = requests.get(url, timeout=_DOWNLOAD_TIMEOUT,
                                 headers={"User-Agent": "mirage-enrichment/feeds"})
                r.raise_for_status()
                entries = _parse(kind, r.text)
                if entries:
                    _save_cache(name, entries)
                    log.info("Feed %-14s refreshed: %d entries", name, len(entries))
                else:
                    log.warning("Feed %s downloaded but parsed empty - keeping cache", name)
                    entries = None
            except Exception as e:
                log.warning("Feed %s download failed (%s) - keeping cache", name, e)

        if entries is None:
            entries = _load_cache(name)
            if entries:
                log.info("Feed %-14s loaded from cache: %d entries", name, len(entries))

        if entries:
            parsed[name] = {"tag": tag, "kind": kind, "entries": entries}

    return parsed


# Public API
def lookup(ip: str) -> dict:
    """
    Return feed-match fields for an IP, merged into the enrichment doc:
      feed_matches : sorted list of matched threat tags  (e.g. ['feodo-c2','tor-exit'])
      feed_count   : number of distinct feeds the IP appears on
    Empty dict if no match (so it never overwrites anything in worker merge).
    """
    if not _loaded:
        return {}
    with _lock:
        tags = set(_ip_index.get(ip, ()))
        nets = _net_index
    if nets:
        try:
            addr = ipaddress.ip_address(ip)
            for net, tag in nets:
                if addr in net:
                    tags.add(tag)
        except ValueError:
            pass
    if not tags:
        return {}
    return {"feed_matches": sorted(tags), "feed_count": len(tags)}


def refresh_once(force_download: bool = True) -> None:
    """One refresh pass: (re)download feeds, rebuild the in-memory index."""
    _rebuild_index(_gather(force_download))


def run_refresher() -> None:
    """Daemon loop: warm from cache immediately, then refresh every interval."""
    # First pass uses cache (fast startup), then a full download right away.
    refresh_once(force_download=False)
    while True:
        try:
            refresh_once(force_download=True)
        except Exception as e:
            log.error("Feed refresh cycle error: %s", e)
        time.sleep(config.FEEDS_REFRESH_SECONDS)
