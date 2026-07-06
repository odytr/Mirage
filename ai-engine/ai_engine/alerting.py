"""
Alerting for the AI engine - Discord webhook, email (SMTP), and n8n automation.

Fires on high/critical IP narratives, campaign summaries, and daily reports.
All channels are optional: missing config silently skips that channel.
All functions are fire-and-forget - a failed delivery is logged as a warning
and never affects the analysis cycle.
"""

import json
import logging
import smtplib
import time
import urllib.request
import urllib.error
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from . import config, es_client

log = logging.getLogger(__name__)

# Admin-controlled channel toggles live in mirage-settings. Cache them briefly
# so a busy analysis cycle doesn't hit ES on every single alert dispatch.
_TOGGLE_TTL = 30  # seconds
_toggle_cache = {"ts": 0.0, "val": {"discord_enabled": True, "email_enabled": True}}


def _channel_enabled(channel: str) -> bool:
    now = time.time()
    if now - _toggle_cache["ts"] > _TOGGLE_TTL:
        _toggle_cache["val"] = es_client.get_alert_toggles()
        _toggle_cache["ts"]  = now
    return _toggle_cache["val"].get(f"{channel}_enabled", True)

_ALERT_LEVELS = {"critical", "high"}

_DISCORD_COLORS = {
    "critical":  0xef4444,
    "high":      0xf97316,
    "medium":    0xeab308,
    "low":       0x22c55e,
    "heartbeat": 0x6b7280,
}


def _webhook_post(url: str, body: bytes, user_agent: str, label: str) -> None:
    if not url:
        return
    try:
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": user_agent},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status not in (200, 204):
                log.warning("%s webhook returned HTTP %d", label, resp.status)
    except urllib.error.HTTPError as e:
        log.warning("%s webhook HTTP error: %d %s", label, e.code, e.reason)
    except Exception as e:
        log.warning("%s webhook failed: %s", label, e)


def _discord_post(message: str) -> None:
    if not _channel_enabled("discord"):
        return
    body = json.dumps({"content": message}).encode()
    _webhook_post(config.DISCORD_WEBHOOK_URL, body, "DiscordBot (mirage-platform, 1.0)", "Discord")


def _discord_embed_post(embed: dict, url: str = "") -> None:
    if not _channel_enabled("discord"):
        return
    body = json.dumps({"embeds": [embed]}).encode()
    _webhook_post(url or config.DISCORD_WEBHOOK_URL, body, "DiscordBot (mirage-platform, 1.0)", "Discord")


def _slack_post(message: str) -> None:
    body = json.dumps({"text": message}).encode()
    _webhook_post(config.SLACK_WEBHOOK_URL, body, "mirage-platform/1.0", "Slack")


def _n8n_post(event_type: str, payload: dict) -> None:
    body = json.dumps({"event": event_type, **payload}).encode()
    _webhook_post(config.N8N_WEBHOOK_URL, body, "mirage-platform/1.0", "n8n")


def _email_send(subject: str, body_text: str, body_html: str) -> None:
    if not _channel_enabled("email"):
        return
    if not (config.ALERT_EMAIL and config.SMTP_HOST and config.SMTP_USER and config.SMTP_PASSWORD):
        return
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"]    = f"Mirage Platform <{config.SMTP_USER}>"
        msg["To"]      = config.ALERT_EMAIL
        msg.attach(MIMEText(body_text, "plain"))
        msg.attach(MIMEText(body_html, "html"))

        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
            smtp.sendmail(config.SMTP_USER, config.ALERT_EMAIL, msg.as_string())

        log.info("Email alert sent to %s - %s", config.ALERT_EMAIL, subject)
    except Exception as e:
        log.warning("Email alert failed: %s", e)


def _html_wrap(title: str, risk_level: str, rows: list[tuple[str, str]]) -> str:
    risk_colors = {
        "critical": "#ef4444",
        "high":     "#f97316",
        "medium":   "#3b82f6",
        "low":      "#22c55e",
    }
    color = risk_colors.get(risk_level, "#6b7280")

    rows_html = "".join(
        f'<tr><td style="padding:4px 12px 4px 0;color:#9ca3af;font-size:12px;white-space:nowrap">{label}</td>'
        f'<td style="padding:4px 0;font-size:13px;color:#e2e8f0">{value}</td></tr>'
        for label, value in rows
    )
    return f"""
<div style="font-family:monospace;background:#0f172a;color:#e2e8f0;padding:24px;border-radius:8px;max-width:600px">
  <div style="margin-bottom:16px">
    <span style="background:{color}22;color:{color};border:1px solid {color}44;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:bold;text-transform:uppercase">{risk_level}</span>
  </div>
  <h2 style="margin:0 0 16px;font-size:16px;color:#f8fafc">{title}</h2>
  <table style="border-collapse:collapse;width:100%">{rows_html}</table>
  <p style="margin-top:20px;font-size:10px;color:#475569">Mirage Honeypot Intelligence Platform</p>
</div>
"""


def alert_ip(ip: str, risk_level: str, analysis: str) -> None:
    if risk_level not in _ALERT_LEVELS:
        return

    color   = _DISCORD_COLORS.get(risk_level, 0x6b7280)
    snippet = analysis[:400] + "..." if len(analysis) > 400 else analysis

    _discord_embed_post({
        "title":       f"Threat Alert - {ip}",
        "description": snippet,
        "color":       color,
        "fields":      [{"name": "Risk Level", "value": risk_level.upper(), "inline": True}],
        "footer":      {"text": "Mirage Honeypot Intelligence Platform"},
    })
    _slack_post(f"*Mirage - {risk_level.upper()} threat*\n*IP:* `{ip}`\n{snippet}")
    _n8n_post("ip_threat", {"ip": ip, "risk_level": risk_level, "analysis": analysis})
    log.info("Alert fired for %s (risk=%s) via Discord/Slack/n8n/email", ip, risk_level)

    subject = f"[Mirage] {risk_level.upper()} threat - {ip}"
    plain   = f"IP: {ip}\nRisk: {risk_level.upper()}\n\n{analysis}"
    html    = _html_wrap(
        f"Threat detected: {ip}",
        risk_level,
        [("IP", f"<code>{ip}</code>"), ("Analysis", snippet.replace("\n", "<br>"))],
    )
    _email_send(subject, plain, html)


def alert_campaign(group_key: str, risk_level: str, analysis: str,
                   ttps: list, ip_count: int) -> None:
    if risk_level not in _ALERT_LEVELS:
        return

    tag_str = ", ".join(f"{t['id']} · {t['name']}" for t in ttps) if ttps else "-"
    snippet = analysis[:250] + "..." if len(analysis) > 250 else analysis

    _discord_post(
        f"**Mirage - {risk_level.upper()} campaign**\n"
        f"**Group:** `{group_key}` ({ip_count} IPs)\n"
        f"**TTPs:** {tag_str}\n"
        f"{snippet}"
    )
    _slack_post(
        f"*Mirage - {risk_level.upper()} campaign*\n"
        f"*Group:* `{group_key}` ({ip_count} IPs)\n"
        f"*TTPs:* {tag_str}\n{snippet}"
    )
    _n8n_post("campaign_threat", {
        "group_key":  group_key,
        "risk_level": risk_level,
        "ip_count":   ip_count,
        "ttps":       [t["id"] for t in ttps] if ttps else [],
        "analysis":   analysis,
    })
    log.info("Discord campaign alert fired for %s (risk=%s)", group_key, risk_level)

    subject = f"[Mirage] {risk_level.upper()} campaign - {group_key} ({ip_count} IPs)"
    plain   = f"Group: {group_key}\nIPs: {ip_count}\nRisk: {risk_level.upper()}\nTTPs: {tag_str}\n\n{analysis}"
    html    = _html_wrap(
        f"Campaign detected: {group_key}",
        risk_level,
        [
            ("IPs",      str(ip_count)),
            ("TTPs",     tag_str),
            ("Analysis", snippet.replace("\n", "<br>")),
        ],
    )
    _email_send(subject, plain, html)


def alert_daily_report(
    report_date: str,
    risk_level: str,
    headline: str,
    analysis: str = "",
) -> None:
    color = _DISCORD_COLORS.get(risk_level, 0x6b7280)

    _MAX_DESC = 4000
    desc = f"**{headline}**\n\n{analysis}" if analysis else headline
    if len(desc) > _MAX_DESC:
        desc = desc[:_MAX_DESC] + "\n...*(truncated)*"

    _discord_embed_post({
        "title":       f"Mirage Daily Report - {report_date}",
        "description": desc,
        "color":       color,
        "fields":      [{"name": "Overall Risk", "value": risk_level.upper(), "inline": True}],
        "footer":      {"text": "Mirage Honeypot Intelligence Platform"},
    }, url=config.DISCORD_MIRAGE_DAILY)
    _slack_post(
        f"*Mirage Daily Report - {report_date}*\n"
        f"*Overall risk:* {risk_level.upper()}\n{headline}"
    )
    _n8n_post("daily_report", {
        "report_date": report_date,
        "risk_level":  risk_level,
        "headline":    headline,
    })
    log.info("Discord daily report embed fired (date=%s risk=%s)", report_date, risk_level)

    subject = f"[Mirage] Daily Report {report_date} - {risk_level.upper()}"
    plain   = f"Date: {report_date}\nOverall risk: {risk_level.upper()}\n\n{headline}"
    html    = _html_wrap(
        f"Daily Threat Report - {report_date}",
        risk_level,
        [("Overall risk", risk_level.upper()), ("Headline", headline)],
    )
    _email_send(subject, plain, html)
