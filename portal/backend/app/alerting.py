"""
Portal email alerting - stdlib smtplib, no extra dependencies.

Used by the alerts router for test messages and can be imported by future
scheduled alert hooks. All functions are silent-fail: a broken SMTP config
must never crash or block an API request.
"""

import logging
import smtplib
import ssl
from email.message import EmailMessage

from . import config

log = logging.getLogger(__name__)


def _is_configured() -> bool:
    return bool(config.ALERT_EMAIL and config.SMTP_HOST and config.SMTP_USER)


def send_email(subject: str, body: str) -> tuple[bool, str]:
    """
    Send a plain-text email to ALERT_EMAIL via SMTP_HOST.

    Returns (success, detail_message).
    Tries STARTTLS on SMTP_PORT (default 587); falls back to plain if TLS
    handshake fails (useful for local/relay-only SMTP servers).
    """
    if not _is_configured():
        return False, "Email alerting is not configured."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"]    = config.SMTP_USER
    msg["To"]      = config.ALERT_EMAIL
    msg.set_content(body)

    try:
        context = ssl.create_default_context()
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
            smtp.ehlo()
            if smtp.has_extn("STARTTLS"):
                smtp.starttls(context=context)
                smtp.ehlo()
            if config.SMTP_PASSWORD:
                smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
            smtp.send_message(msg)
        log.info("Alert email sent to %s: %s", config.ALERT_EMAIL, subject)
        return True, "Email delivered."
    except smtplib.SMTPAuthenticationError:
        log.warning("SMTP auth failed for user %s", config.SMTP_USER)
        return False, "SMTP authentication failed."
    except smtplib.SMTPException as e:
        log.warning("SMTP error: %s", e)
        return False, f"SMTP error: {e}"
    except OSError as e:
        log.warning("Cannot reach SMTP host %s:%d - %s", config.SMTP_HOST, config.SMTP_PORT, e)
        return False, f"Cannot reach SMTP host: {e}"


def send_test_email() -> tuple[bool, str]:
    """Send a canned test message to verify the SMTP configuration."""
    return send_email(
        subject="[Mirage] Test alert - email delivery confirmed",
        body=(
            "This is a test alert from the Mirage honeypot intelligence platform.\n\n"
            "If you received this message, email alerting is correctly configured.\n\n"
            f"SMTP host : {config.SMTP_HOST}:{config.SMTP_PORT}\n"
            f"From      : {config.SMTP_USER}\n"
            f"To        : {config.ALERT_EMAIL}\n"
        ),
    )
