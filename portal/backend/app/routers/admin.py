import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ..auth import CurrentAdmin
from .. import config, db, es_client, users as _users

_PROBE_TIMEOUT = 8  # seconds per API probe


def _probe(name: str, fn) -> dict:
    t0 = time.monotonic()
    try:
        status, message = fn()
        return {"name": name, "status": status, "message": message,
                "latency_ms": round((time.monotonic() - t0) * 1000)}
    except Exception as exc:
        return {"name": name, "status": "error", "message": str(exc)[:120],
                "latency_ms": round((time.monotonic() - t0) * 1000)}


def _check_virustotal() -> tuple[str, str]:
    keys = [k for k in [
        os.environ.get("VIRUSTOTAL_API_KEY", ""),
        os.environ.get("VIRUSTOTAL_API_KEY1", ""),
        os.environ.get("VIRUSTOTAL_API_KEY2", ""),
    ] if k]
    if not keys:
        return "unconfigured", "No API key set"
    r = requests.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                     headers={"x-apikey": keys[0]}, timeout=_PROBE_TIMEOUT)
    if r.status_code == 200:
        return "ok", f"{len(keys)} key(s) configured"
    if r.status_code == 401:
        return "error", "Invalid API key"
    if r.status_code == 429:
        return "ok", f"Rate limited ({len(keys)} key(s)) - key valid"
    return "error", f"HTTP {r.status_code}"


def _check_abuseipdb() -> tuple[str, str]:
    keys = [k for k in [
        os.environ.get("ABUSEIPDB_API_KEY", ""),
        os.environ.get("ABUSEIPDB_API_KEY1", ""),
        os.environ.get("ABUSEIPDB_API_KEY2", ""),
    ] if k]
    if not keys:
        return "unconfigured", "No API key set"
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     headers={"Key": keys[0], "Accept": "application/json"},
                     params={"ipAddress": "8.8.8.8", "maxAgeInDays": 1},
                     timeout=_PROBE_TIMEOUT)
    if r.status_code == 200:
        return "ok", f"{len(keys)} key(s) configured"
    if r.status_code in (401, 422):
        return "error", "Invalid API key"
    if r.status_code == 429:
        return "ok", f"Rate limited ({len(keys)} key(s)) - key valid"
    return "error", f"HTTP {r.status_code}"


def _check_shodan() -> tuple[str, str]:
    key = os.environ.get("SHODAN_API_KEY", "")
    if not key:
        return "unconfigured", "No API key set"
    r = requests.get("https://api.shodan.io/api-info",
                     params={"key": key}, timeout=_PROBE_TIMEOUT)
    if r.status_code == 200:
        d = r.json()
        plan = d.get("plan", "unknown")
        credits = d.get("query_credits", "?")
        return "ok", f"Plan: {plan} · {credits} query credits remaining"
    if r.status_code == 401:
        return "error", "Invalid API key"
    return "error", f"HTTP {r.status_code}"


def _check_otx() -> tuple[str, str]:
    key = os.environ.get("OTX_API_KEY", "")
    if not key:
        return "unconfigured", "No API key set"
    try:
        r = requests.get("https://otx.alienvault.com/api/v1/user/me",
                         headers={"X-OTX-API-KEY": key}, timeout=20)
    except requests.exceptions.Timeout:
        return "ok", "Key configured - OTX API slow to respond (timeout)"
    if r.status_code == 200:
        username = r.json().get("username", "")
        return "ok", f"Authenticated as {username}" if username else "Key valid"
    if r.status_code in (401, 403):
        return "error", "Invalid API key"
    return "error", f"HTTP {r.status_code}"


def _check_greynoise() -> tuple[str, str]:
    key = os.environ.get("GREYNOISE_API_KEY", "")
    if key:
        r = requests.get("https://api.greynoise.io/v2/noise/context/8.8.8.8",
                         headers={"key": key}, timeout=_PROBE_TIMEOUT)
        if r.status_code in (200, 404):
            return "ok", "Enterprise key valid"
        if r.status_code == 429:
            return "ok", "Enterprise key valid (rate limited)"
        if r.status_code in (401, 403):
            return "error", "Invalid API key"
        return "error", f"HTTP {r.status_code}"
    # No key - test community endpoint (no auth)
    r = requests.get("https://api.greynoise.io/v3/community/8.8.8.8",
                     timeout=_PROBE_TIMEOUT)
    if r.status_code in (200, 404):
        return "ok", "Community endpoint reachable (no key)"
    if r.status_code == 429:
        return "ok", "Community endpoint reachable - rate limited (no key)"
    return "error", f"HTTP {r.status_code}"


def _check_ipinfo() -> tuple[str, str]:
    key = os.environ.get("IPINFO_API_KEY", "")
    params = {"token": key} if key else {}
    r = requests.get("https://ipinfo.io/8.8.8.8/json",
                     params=params, timeout=_PROBE_TIMEOUT)
    if r.status_code == 200:
        return "ok", "Key valid" if key else "Reachable (no key - 50k req/month limit)"
    if r.status_code == 401:
        return "error", "Invalid API key"
    if r.status_code == 429:
        return "ok", "Rate limited - key valid"
    return "error", f"HTTP {r.status_code}"


def _check_malwarebazaar() -> tuple[str, str]:
    key = os.environ.get("MB_AUTH_KEY", "")
    headers = {"Auth-Key": key} if key else {}
    r = requests.post("https://mb-api.abuse.ch/api/v1/",
                      data={"query": "get_info", "hash": "abc"},
                      headers=headers, timeout=_PROBE_TIMEOUT)
    if r.status_code == 200:
        return "ok", "Key valid" if key else "Reachable (no key)"
    if r.status_code == 401:
        return "error", "Invalid Auth-Key"
    return "error", f"HTTP {r.status_code}"


def _check_metadefender() -> tuple[str, str]:
    key = os.environ.get("METADEFENDER", "")
    if not key:
        return "unconfigured", "No API key set"
    r = requests.get("https://api.metadefender.com/v4/ip/8.8.8.8",
                     headers={"apikey": key}, timeout=_PROBE_TIMEOUT)
    if r.status_code in (200, 404):
        return "ok", "Key valid"
    if r.status_code == 401:
        return "error", "Invalid API key"
    if r.status_code == 429:
        return "ok", "Rate limited - key valid"
    return "error", f"HTTP {r.status_code}"


_PROBES = [
    ("VirusTotal",    _check_virustotal),
    ("AbuseIPDB",     _check_abuseipdb),
    ("Shodan",        _check_shodan),
    ("OTX",           _check_otx),
    ("GreyNoise",     _check_greynoise),
    ("IPInfo",        _check_ipinfo),
    ("MalwareBazaar", _check_malwarebazaar),
    ("MetaDefender",  _check_metadefender),
]


def _verify_admin_password(username: str, password: str) -> None:
    """Re-verify the calling admin's password against the DB hash.

    Raises 403 on failure with a generic message - same wording for missing
    user / disabled / wrong password to avoid leaking which one applied.
    """
    if not isinstance(password, str) or not password:
        raise HTTPException(status_code=403, detail="Incorrect password")
    with db.session_scope() as s:
        user = _users.get_by_username(s, username)
        # Always run a hash compare to keep timing constant.
        if user is None:
            _users._verify_hash(password, _users._DUMMY_HASH)  # noqa: SLF001
            raise HTTPException(status_code=403, detail="Incorrect password")
        if user.disabled or user.role != "admin":
            _users._verify_hash(password, user.password_hash)  # noqa: SLF001
            raise HTTPException(status_code=403, detail="Incorrect password")
        if not _users._verify_hash(password, user.password_hash):  # noqa: SLF001
            raise HTTPException(status_code=403, detail="Incorrect password")

router = APIRouter(prefix="/api/admin", tags=["admin"])

RESET_INDICES = [
    "mirage-cowrie-*",
    "mirage-zeek-*",
    "mirage-dionaea-*",
    "mirage-honeyd-*",
    "mirage-enrichment",
    "mirage-ai-analysis",
    "mirage-malware",
]


class ResetRequest(BaseModel):
    password: str


@router.post("/reset")
def reset_data(_user: CurrentAdmin, body: ResetRequest):
    _verify_admin_password(_user, body.password)

    es = es_client.get_client()
    deleted = []
    errors  = []

    for pattern in RESET_INDICES:
        try:
            # ES8 blocks wildcard deletes, resolve to concrete names via cat.indices
            hits = es.cat.indices(
                index=pattern,
                format="json",
                h="index",
            )
            resolved = [row["index"] for row in hits]
            if not resolved:
                continue
            for idx in resolved:
                try:
                    es.indices.delete(index=idx, ignore_unavailable=True)
                    deleted.append(idx)
                except Exception as exc:
                    if "404" not in str(exc) and "index_not_found" not in str(exc):
                        errors.append({"index": idx, "error": str(exc)})
        except Exception as exc:
            if "404" not in str(exc) and "index_not_found" not in str(exc):
                errors.append({"index": pattern, "error": str(exc)})

    return {
        "status":  "ok" if not errors else "partial",
        "deleted": deleted,
        "errors":  errors,
    }


# Per-source reset map. Add a new entry to expose another single-source reset.
RESET_SOURCES = {
    "zeek":  "mirage-zeek-*",
    "decoy": "mirage-decoy-*",
}


@router.post("/reset/{source}")
def reset_source(source: str, _user: CurrentAdmin, body: ResetRequest):
    if source not in RESET_SOURCES:
        raise HTTPException(status_code=404, detail=f"Unknown reset source: {source}")

    _verify_admin_password(_user, body.password)

    es      = es_client.get_client()
    pattern = RESET_SOURCES[source]
    deleted = []
    errors  = []

    try:
        hits = es.cat.indices(index=pattern, format="json", h="index")
        for row in hits:
            idx = row["index"]
            try:
                es.indices.delete(index=idx, ignore_unavailable=True)
                deleted.append(idx)
            except Exception as exc:
                if "404" not in str(exc) and "index_not_found" not in str(exc):
                    errors.append({"index": idx, "error": str(exc)})
    except Exception as exc:
        if "404" not in str(exc) and "index_not_found" not in str(exc):
            errors.append({"index": pattern, "error": str(exc)})

    return {
        "status":  "ok" if not errors else "partial",
        "deleted": deleted,
        "errors":  errors,
    }


@router.get("/api-health")
def api_health(_user: CurrentAdmin):
    """Probe all enrichment APIs in parallel and return their health status."""
    results = [None] * len(_PROBES)
    with ThreadPoolExecutor(max_workers=len(_PROBES)) as pool:
        futures = {pool.submit(_probe, name, fn): i for i, (name, fn) in enumerate(_PROBES)}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    return {"apis": results}


def _agent_headers() -> dict:
    h = {}
    if config.FIREWALL_AGENT_TOKEN:
        h["X-Agent-Token"] = config.FIREWALL_AGENT_TOKEN
    return h


@router.get("/sysinfo")
def sysinfo(_user: CurrentAdmin):
    """Return host system resource metrics via the firewall-agent."""
    if not config.FIREWALL_AGENT_URL:
        raise HTTPException(status_code=503, detail="Firewall agent not configured")
    try:
        r = requests.get(
            f"{config.FIREWALL_AGENT_URL.rstrip('/')}/sysinfo",
            headers=_agent_headers(),
            timeout=5,
        )
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Agent unreachable: {e}")


@router.get("/services")
def list_services(_user: CurrentAdmin):
    """Return status of all restartable containers via the firewall-agent."""
    if not config.FIREWALL_AGENT_URL:
        raise HTTPException(status_code=503, detail="Firewall agent not configured")
    try:
        r = requests.get(
            f"{config.FIREWALL_AGENT_URL.rstrip('/')}/services",
            headers=_agent_headers(),
            timeout=5,
        )
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Agent unreachable: {e}")


@router.post("/restart/{service}", status_code=200)
def restart_service(service: str, _user: CurrentAdmin):
    """Restart a whitelisted container via the firewall-agent."""
    if not config.FIREWALL_AGENT_URL:
        raise HTTPException(status_code=503, detail="Firewall agent not configured")
    try:
        r = requests.post(
            f"{config.FIREWALL_AGENT_URL.rstrip('/')}/restart",
            headers=_agent_headers(),
            json={"service": service},
            timeout=15,
        )
        if r.status_code == 400:
            raise HTTPException(status_code=400, detail=r.json().get("error", "Bad request"))
        r.raise_for_status()
        return r.json()
    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Agent unreachable: {e}")


@router.get("/caddy-allowlist")
def get_caddy_allowlist(_user: CurrentAdmin):
    """Return the current Caddy admin IP allowlist."""
    if not config.FIREWALL_AGENT_URL:
        raise HTTPException(status_code=503, detail="Firewall agent not configured")
    try:
        r = requests.get(
            f"{config.FIREWALL_AGENT_URL.rstrip('/')}/admin-allowlist",
            headers=_agent_headers(),
            timeout=5,
        )
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Agent unreachable: {e}")


@router.put("/caddy-allowlist")
def set_caddy_allowlist(body: dict, _user: CurrentAdmin):
    """Rewrite the Caddy admin IP allowlist and trigger a caddy reload."""
    if not config.FIREWALL_AGENT_URL:
        raise HTTPException(status_code=503, detail="Firewall agent not configured")
    ips = body.get("ips", [])
    if not isinstance(ips, list) or not ips:
        raise HTTPException(status_code=400, detail="ips must be a non-empty list")
    try:
        r = requests.put(
            f"{config.FIREWALL_AGENT_URL.rstrip('/')}/admin-allowlist",
            headers=_agent_headers(),
            json={"ips": ips},
            timeout=15,
        )
        if r.status_code == 400:
            raise HTTPException(status_code=400, detail=r.json().get("error", "Bad request"))
        r.raise_for_status()
        return r.json()
    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Agent unreachable: {e}")


@router.get("/deadletter")
def list_deadletter(
    _user: CurrentAdmin,
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
):
    docs, total = es_client.get_deadletter(page, page_size)
    pages = max(1, (total + page_size - 1) // page_size)
    return {"total": total, "page": page, "page_size": page_size, "pages": pages, "items": docs}
