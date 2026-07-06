import os

# Listener
SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", 25))

# Banner shown to clients. Looks like an ordinary MTA on purpose - a banner that
# screamed "honeypot" would scare off the smarter spam/phish operations we want.
# The greeting hostname comes from the container hostname (set in compose); the
# ident is the software suffix, so the 220 line reads like a stock Postfix box:
#   220 mail.bridgepoint.example ESMTP Postfix
SMTP_HOSTNAME = os.environ.get("SMTP_HOSTNAME", "mail.bridgepoint.example")
SMTP_IDENT = os.environ.get("SMTP_IDENT", "ESMTP Postfix")

# Domains we are the trap for. We accept mail addressed ONLY to these and reject
# everything else with 550. This is what makes the sink incapable of relaying:
# it never accepts mail bound for a domain it isn't responsible for, and it never
# forwards anything anywhere. Comma-separated.
TRAP_DOMAINS = {
    d.strip().lower()
    for d in os.environ.get("TRAP_DOMAINS", "bridgepoint.example").split(",")
    if d.strip()
}

# Hard cap on a single message (bytes). Oversized mail is refused, not stored.
MAX_MESSAGE_SIZE = int(os.environ.get("MAX_MESSAGE_SIZE", 25 * 1024 * 1024))  # 25 MB

# Storage. eml/ = raw .eml, json/ = NDJSON for filebeat, attachments/ = by sha256.
DATA_DIR = os.environ.get("DATA_DIR", "/data")
