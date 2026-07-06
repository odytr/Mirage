# smtp-sink - Mirage spamtrap (accept-only email honeypot)

A passive, **receive-only** SMTP server. It accepts unsolicited mail addressed to
the trap domain(s), stores the raw `.eml` + attachments + a parsed NDJSON record,
and **never delivers, forwards, or relays anything**. New data class alongside the
SSH/malware/network honeypots; feeds the same enrichment + AI pipeline.

See `../spamtrap-plan.md` for the full design, AUP analysis, and rollout steps.

## Relay safety (the one rule that matters)

- `handle_RCPT` rejects (`550 relaying denied`) any recipient whose domain is not in
  `TRAP_DOMAINS`. We only ever accept mail *for* the trap domain.
- The process opens **no** outbound SMTP connection, ever. The only outputs are
  files on disk.
- Together: the sink cannot act as an open relay. Verify with the relay test below
  before exposing port 25 on prod.

## Outputs (under `DATA_DIR`, default `/data`)

| Path | Contents |
|---|---|
| `eml/<YYYY.MM.dd>/<ts>_<ip>.eml` | raw message, verbatim |
| `attachments/<sha256>` | attachment bytes, stored not executed |
| `json/mail-<YYYY.MM.dd>.json` | one parsed JSON record per line (filebeat input) |

## Config (env)

| Var | Default | Purpose |
|---|---|---|
| `SMTP_HOST` | `0.0.0.0` | bind address |
| `SMTP_PORT` | `25` | listen port |
| `SMTP_HOSTNAME` | `mail.bridgepoint.example` | banner (looks like a real MTA) |
| `TRAP_DOMAINS` | `bridgepoint.example` | comma-separated domains we accept mail for |
| `MAX_MESSAGE_SIZE` | `26214400` | max message bytes (25 MB) |
| `DATA_DIR` | `/data` | storage root |

## Local test (isolation - does NOT touch prod)

```bash
# unit tests
cd smtp-sink && pip install -r requirements.txt pytest && python -m pytest -q

# run on a high port and send a message + a relay attempt
DATA_DIR=/tmp/sink SMTP_PORT=2525 python -m smtp_sink.main &
python - <<'PY'
import smtplib
# accepted (trap domain)
s = smtplib.SMTP("localhost", 2525)
s.sendmail("attacker@evil.example", ["accounts@bridgepoint.example"],
           "Subject: hi\r\n\r\nhttp://bad.example/login")
s.quit()
# rejected (relay attempt to a foreign domain)
s = smtplib.SMTP("localhost", 2525)
try:
    s.sendmail("attacker@evil.example", ["victim@gmail.com"], "Subject: relay\r\n\r\nx")
    print("RELAY NOT BLOCKED - BUG")
except smtplib.SMTPRecipientsRefused:
    print("relay correctly refused")
s.quit()
PY
ls -R /tmp/sink
```
