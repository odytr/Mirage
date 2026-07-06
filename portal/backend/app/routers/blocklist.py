import ipaddress
import json
import logging
import urllib.request
import urllib.error

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..auth import CurrentUser, CurrentAdmin
from .. import config, es_client, audit as _audit

router = APIRouter(prefix="/api/blocklist", tags=["blocklist"])
log = logging.getLogger(__name__)


def _firewall(action: str, ip: str) -> tuple[bool, str]:
    if not config.FIREWALL_AGENT_URL:
        return False, "FIREWALL_AGENT_URL not configured - rule stored in ES only"
    url = f"{config.FIREWALL_AGENT_URL.rstrip('/')}/{action}"
    payload = json.dumps({"ip": ip}).encode()
    try:
        headers = {"Content-Type": "application/json"}
        if config.FIREWALL_AGENT_TOKEN:
            headers["X-Agent-Token"] = config.FIREWALL_AGENT_TOKEN
        req = urllib.request.Request(
            url, data=payload,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status in (200, 204), "ok"
    except urllib.error.HTTPError as e:
        log.warning("Firewall agent %s %s: HTTP %d", action, ip, e.code)
        return False, f"Firewall agent returned HTTP {e.code}"
    except Exception as e:
        log.warning("Firewall agent %s %s: %s", action, ip, e)
        return False, str(e)


class BlockRequest(BaseModel):
    ip:     str
    reason: str = ""


@router.get("/")
def list_blocked(_user: CurrentUser):
    return es_client.list_blocklist()


@router.post("/")
def block_ip(body: BlockRequest, request: Request, _user: CurrentAdmin):
    try:
        ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    doc = es_client.add_to_blocklist(body.ip, body.reason)
    enforced, fw_msg = _firewall("block", body.ip)
    log.info("Blocked %s (enforced=%s): %s", body.ip, enforced, fw_msg)
    _audit.log_action("block_ip", body.ip, _user, request)
    return {**doc, "firewall_enforced": enforced, "firewall_msg": fw_msg}


@router.delete("/{ip}")
def unblock_ip(ip: str, request: Request, _user: CurrentAdmin):
    found = es_client.remove_from_blocklist(ip)
    if not found:
        raise HTTPException(status_code=404, detail=f"{ip} is not in the blocklist")
    enforced, fw_msg = _firewall("unblock", ip)
    log.info("Unblocked %s (enforced=%s): %s", ip, enforced, fw_msg)
    _audit.log_action("unblock_ip", ip, _user, request)
    return {"status": "removed", "ip": ip, "firewall_enforced": enforced, "firewall_msg": fw_msg}


@router.get("/{ip}/status")
def block_status(ip: str, _user: CurrentUser):
    return {"ip": ip, "blocked": es_client.is_blocked(ip)}
