"""Parse a raw RFC822 message into the flat record stored in ``mirage-mail-*``.

Pure functions only - no I/O, no network - so the parsing logic is unit-testable
without standing up an SMTP server.
"""
from __future__ import annotations

import email
import hashlib
import re
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any

# URL extraction. Deliberately greedy on scheme + host; we defang before storing
# so nothing in ES is a live clickable link.
_URL_RE = re.compile(r"https?://[^\s\"'<>()\]}]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"https?://([^/:\s\"'<>()\]}]+)", re.IGNORECASE)


def defang(url: str) -> str:
    """Neuter a URL so it can't be clicked from a UI or log viewer."""
    return url.replace("http", "hxxp").replace(".", "[.]")


def _addr_domain(addr: str) -> str | None:
    if "@" in addr:
        return addr.rsplit("@", 1)[1].strip().lower() or None
    return None


def _decoded_body_text(msg: Message) -> str:
    """Concatenate the text/plain and text/html parts as best-effort unicode."""
    chunks: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        if (part.get("Content-Disposition") or "").lower().startswith("attachment"):
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            chunks.append(payload.decode(charset, errors="replace"))
        except (LookupError, ValueError):
            chunks.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(chunks)


def extract_attachments(msg: Message) -> list[dict[str, Any]]:
    """Return attachment metadata + raw bytes. Bytes are stored, never executed."""
    out: list[dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()
        if not disp.startswith("attachment") and not filename:
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        out.append(
            {
                "filename": filename,
                "content_type": part.get_content_type(),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "_raw": payload,  # caller writes to disk, then drops this key
            }
        )
    return out


def parse_message(
    raw: bytes,
    *,
    peer_ip: str,
    helo: str | None,
    mail_from: str,
    rcpt_tos: list[str],
) -> dict[str, Any]:
    """Build the stored record from envelope facts + parsed message content."""
    msg = email.message_from_bytes(raw)

    body = _decoded_body_text(msg)
    urls = list(dict.fromkeys(_URL_RE.findall(body)))  # de-dupe, keep order
    url_domains = sorted({d.lower() for d in _DOMAIN_RE.findall(body)})

    from_addrs = [a for _, a in getaddresses(msg.get_all("From", []))]
    reply_to = [a for _, a in getaddresses(msg.get_all("Reply-To", []))]

    # Join keys for the enrichment pipeline: sender IP, link domains, file hashes,
    # and the domains of From/MAIL FROM. Same shape the other honeypots feed.
    sender_domains = sorted(
        {d for d in (_addr_domain(a) for a in from_addrs) if d}
        | ({_addr_domain(mail_from)} if _addr_domain(mail_from) else set())
    )

    attachments = extract_attachments(msg)

    date_hdr = msg.get("Date")
    try:
        msg_date = parsedate_to_datetime(date_hdr).isoformat() if date_hdr else None
    except (TypeError, ValueError):
        msg_date = None

    return {
        "honeypot": "spamtrap",
        "src_ip": peer_ip,
        "helo": helo,
        "mail_from": mail_from,
        "rcpt_to": rcpt_tos,
        "from": from_addrs,
        "reply_to": reply_to,
        "subject": msg.get("Subject"),
        "message_id": msg.get("Message-ID"),
        "date_header": msg_date,
        # As the receiving MTA we record the sender's own auth claims if present;
        # full SPF/DKIM/DMARC evaluation is a later enrichment step.
        "authentication_results": msg.get("Authentication-Results"),
        "received_spf": msg.get("Received-SPF"),
        "body_text": body[:50000],  # cap to keep ES docs sane
        "urls_defanged": [defang(u) for u in urls][:200],
        "url_domains": url_domains,
        "sender_domains": sender_domains,
        "attachments": [
            {k: v for k, v in a.items() if k != "_raw"} for a in attachments
        ],
        "attachment_sha256": [a["sha256"] for a in attachments],
        "size_bytes": len(raw),
    }, attachments
