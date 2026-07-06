import logging
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..auth import CurrentUser, CurrentAdmin
from .. import config, alerting, es_client, audit as _audit

router = APIRouter(prefix="/api/alerts", tags=["alerts"])
log = logging.getLogger(__name__)


class AlertConfig(BaseModel):
    # Whether the channel has the underlying env config (webhook / SMTP) present.
    discord_configured: bool
    email_configured:   bool
    # Admin on/off toggle. A channel only fires when configured AND enabled.
    discord_enabled:    bool
    email_enabled:      bool
    discord_url_set:    bool
    email_address:      str | None


class AlertToggleRequest(BaseModel):
    discord_enabled: bool
    email_enabled:   bool


class TestResult(BaseModel):
    channel: str
    success: bool
    detail:  str


def _build_alert_config() -> AlertConfig:
    toggles      = es_client.get_alert_toggles()
    discord_conf = bool(config.DISCORD_WEBHOOK_URL)
    email_conf   = bool(config.ALERT_EMAIL and config.SMTP_HOST)
    return AlertConfig(
        discord_configured=discord_conf,
        email_configured=email_conf,
        discord_enabled=toggles["discord_enabled"],
        email_enabled=toggles["email_enabled"],
        discord_url_set=discord_conf,
        email_address=config.ALERT_EMAIL or None,
    )


@router.get("/config", response_model=AlertConfig)
def alert_config(_user: CurrentUser):
    return _build_alert_config()


@router.put("/config", response_model=AlertConfig)
def update_alert_config(body: AlertToggleRequest, request: Request, _user: CurrentAdmin):
    es_client.set_alert_toggles(body.discord_enabled, body.email_enabled)
    _audit.log_action(
        "update_alert_channels",
        f"discord={body.discord_enabled} email={body.email_enabled}",
        _user, request,
    )
    return _build_alert_config()


@router.post("/test/discord", response_model=TestResult)
def test_discord(_user: CurrentAdmin):
    import urllib.request
    import urllib.error
    import json

    if not config.DISCORD_WEBHOOK_URL:
        raise HTTPException(
            status_code=400,
            detail="DISCORD_WEBHOOK_URL is not configured.",
        )

    payload = json.dumps({
        "content": "[Mirage] Test alert from the portal - Discord webhook is working."
    }).encode()

    try:
        req = urllib.request.Request(
            config.DISCORD_WEBHOOK_URL,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "DiscordBot (mirage-platform, 1.0)",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            # 204 = success for discord
            if resp.status in (200, 204):
                return TestResult(channel="discord", success=True,
                                  detail="Test message delivered.")
            return TestResult(channel="discord", success=False,
                              detail=f"Unexpected HTTP {resp.status}")
    except urllib.error.HTTPError as e:
        log.warning("Discord test failed: HTTP %d", e.code)
        return TestResult(channel="discord", success=False,
                          detail=f"HTTP {e.code}: {e.reason}")
    except Exception as e:
        log.error("Discord test error: %s", e)
        return TestResult(channel="discord", success=False, detail=str(e))


@router.post("/test/email", response_model=TestResult)
def test_email(_user: CurrentAdmin):
    if not (config.ALERT_EMAIL and config.SMTP_HOST and config.SMTP_USER):
        raise HTTPException(
            status_code=400,
            detail="Email alerting is not configured (ALERT_EMAIL / SMTP_HOST / SMTP_USER).",
        )

    success, detail = alerting.send_test_email()
    return TestResult(channel="email", success=success, detail=detail)


class SuppressRequest(BaseModel):
    ip:     str
    hours:  int = 24
    reason: str = ""


@router.get("/suppressed")
def list_suppressed(_user: CurrentUser):
    return es_client.list_suppressions()


@router.post("/suppress")
def suppress_ip(body: SuppressRequest, request: Request, _user: CurrentAdmin):
    import ipaddress
    try:
        ipaddress.ip_address(body.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    result = es_client.suppress_ip(body.ip, body.hours, body.reason)
    _audit.log_action("suppress_ip", body.ip, _user, request)
    return result


@router.delete("/suppress/{ip}")
def unsuppress_ip(ip: str, request: Request, _user: CurrentAdmin):
    found = es_client.unsuppress_ip(ip)
    if not found:
        raise HTTPException(status_code=404, detail=f"No suppression found for {ip}")
    _audit.log_action("unsuppress_ip", ip, _user, request)
    return {"status": "removed", "ip": ip}
