"""Accept-only SMTP sink (spamtrap).

Receives unsolicited mail addressed to the trap domain(s), writes the raw .eml,
attachments, and a parsed NDJSON record for filebeat. It NEVER delivers, forwards,
or relays anything - the only outputs are files on disk.

Relay safety: handle_RCPT rejects any recipient whose domain is not in
TRAP_DOMAINS, and nothing in this process ever opens an outbound SMTP connection.
Together that makes the sink incapable of acting as an open relay.
"""
from __future__ import annotations

import asyncio
import json
import logging
import signal
from datetime import datetime, timezone
from pathlib import Path

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, Envelope, Session

# Controller.hostname is the *bind* address; the SMTP greeting hostname is a
# separate SMTP() arg with a colliding name, so we set it via a custom factory.
class _SinkController(Controller):
    def factory(self):
        return SMTP(
            self.handler,
            hostname=config.SMTP_HOSTNAME,   # name in the 220 greeting
            ident=config.SMTP_IDENT,         # software suffix
            data_size_limit=config.MAX_MESSAGE_SIZE,
            decode_data=False,               # accept-and-store only
        )

from . import config
from .parser import parse_message

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("smtp-sink")


def _rcpt_domain(address: str) -> str:
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


class SinkHandler:
    def __init__(self) -> None:
        self.data_dir = Path(config.DATA_DIR)
        for sub in ("eml", "json", "attachments"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)

    async def handle_RCPT(
        self,
        server: SMTP,
        session: Session,
        envelope: Envelope,
        address: str,
        rcpt_options: list[str],
    ) -> str:
        # The relay guard: only accept mail FOR a domain we trap. Refusing
        # everything else is what keeps us from being an open relay.
        domain = _rcpt_domain(address)
        if domain not in config.TRAP_DOMAINS:
            log.warning("rejected non-trap rcpt %s from %s", address, session.peer)
            return "550 relaying denied"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(
        self, server: SMTP, session: Session, envelope: Envelope
    ) -> str:
        peer_ip = session.peer[0] if session.peer else "unknown"
        raw: bytes = envelope.content or b""

        try:
            record, attachments = parse_message(
                raw,
                peer_ip=peer_ip,
                helo=session.host_name,
                mail_from=envelope.mail_from or "",
                rcpt_tos=list(envelope.rcpt_tos),
            )
        except Exception:  # never let a malformed message kill the session
            log.exception("parse failed from %s", peer_ip)
            return "250 OK"  # still accept - we want the raw bytes regardless

        now = datetime.now(timezone.utc)
        # Logstash maps this to @timestamp (mirrors cowrie/dionaea's "timestamp").
        # We avoid the literal "@timestamp" key so it can't collide with the one
        # Filebeat sets at read time.
        record["event_time"] = now.isoformat()
        stamp = now.strftime("%Y%m%dT%H%M%S%f")
        day = now.strftime("%Y.%m.%d")

        # Raw .eml - the source of truth, kept verbatim.
        eml_path = self.data_dir / "eml" / day
        eml_path.mkdir(parents=True, exist_ok=True)
        eml_file = eml_path / f"{stamp}_{peer_ip}.eml"
        eml_file.write_bytes(raw)
        record["eml_path"] = str(eml_file)

        # Attachments by content hash - stored, never executed.
        for att in attachments:
            if att.get("_raw") is None:
                continue
            dest = self.data_dir / "attachments" / att["sha256"]
            if not dest.exists():
                dest.write_bytes(att["_raw"])

        # NDJSON for filebeat: one JSON object per line, per day.
        json_file = self.data_dir / "json" / f"mail-{day}.json"
        with json_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        log.info(
            "stored mail from %s rcpt=%s subj=%r attachments=%d",
            peer_ip,
            envelope.rcpt_tos,
            record.get("subject"),
            len(attachments),
        )
        return "250 Message accepted"


async def amain() -> None:
    handler = SinkHandler()
    controller = _SinkController(
        handler,
        hostname=config.SMTP_HOST,   # bind address
        port=config.SMTP_PORT,
    )
    controller.start()
    log.info(
        "smtp-sink listening on %s:%d trap_domains=%s data_dir=%s",
        config.SMTP_HOST,
        config.SMTP_PORT,
        sorted(config.TRAP_DOMAINS),
        config.DATA_DIR,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    controller.stop()
    log.info("smtp-sink stopped")


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
