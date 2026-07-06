import os

ES_HOST     = os.environ.get("ES_HOST", "elasticsearch")
ES_PORT     = int(os.environ.get("ES_PORT", 9200))
ES_USER     = os.environ.get("ES_USER", "elastic")
ES_PASSWORD = os.environ.get("ELASTIC_PASSWORD", "")

HONEYPOT_INDICES  = ["mirage-cowrie-*", "mirage-zeek-*", "mirage-dionaea-*", "mirage-honeyd-*"]
ENRICHMENT_INDEX  = "mirage-enrichment"
ANALYSIS_INDEX    = "mirage-ai-analysis"
MALWARE_INDEX     = "mirage-malware"
SUPPRESSION_INDEX = "mirage-alert-suppression"
SETTINGS_INDEX    = "mirage-settings"
BLOCKLIST_INDEX   = "mirage-blocklist"
SURICATA_INDEX    = "mirage-suricata-*"
MAIL_INDEX        = "mirage-mail-*"
AUDIT_INDEX       = "mirage-audit-*"   # wildcard for reads
AUDIT_WRITE_INDEX = "mirage-audit"     # date suffix appended at write time
DEADLETTER_INDEX      = "mirage-deadletter"
SESSION_TAGS_INDEX    = "mirage-session-tags"
CAMPAIGNS_INDEX       = "mirage-campaigns"

# empty = store in ES only, no iptables rule applied
FIREWALL_AGENT_URL   = os.environ.get("FIREWALL_AGENT_URL", "")
FIREWALL_AGENT_TOKEN = os.environ.get("FIREWALL_AGENT_TOKEN", "")

JWT_SECRET         = os.environ.get("JWT_SECRET", "change-me")
JWT_ALGORITHM      = os.environ.get("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.environ.get("JWT_EXPIRE_MINUTES", 480))

PORTAL_USERNAME   = os.environ.get("PORTAL_USERNAME", "admin")
PORTAL_PASSWORD   = os.environ.get("PORTAL_PASSWORD", "")

# SQLite path for the user/account store. Bind-mounted from the host so it
# survives container rebuilds. Inside the container we default to /data/users.db.
USERS_DB_PATH = os.environ.get("USERS_DB_PATH", "/data/users.db")

# Optional CIDR list (comma-separated) restricting where the bootstrap admin
# can log in from. Empty = no IP restriction on the bootstrap account.
# After bootstrap, IP restrictions are managed per-user in the DB.
BOOTSTRAP_ADMIN_IP_ALLOWLIST = os.environ.get("BOOTSTRAP_ADMIN_IP_ALLOWLIST", "")

# Public FQDN - also used to derive the admin-only host allowlist below.
DOMAIN = os.environ.get("DOMAIN", "localhost").strip().lower()

# Admin role is only honored on these hosts. analyst.{DOMAIN} is *not* on this
# list, so leaked admin creds submitted to the analyst portal cannot escalate.
# 127.0.0.1 / localhost are kept for the SSH-tunnel fallback documented in CLAUDE.md.
ADMIN_HOSTS = {
    f"admin.{DOMAIN}",
    "localhost",
    "127.0.0.1",
}
ANALYST_USERNAME  = os.environ.get("ANALYST_USERNAME", "")
ANALYST_PASSWORD  = os.environ.get("ANALYST_PASSWORD", "")

# Multi-analyst credentials. Set ANALYST_1_USERNAME / ANALYST_1_PASSWORD ... in
# .env. Empty entries are skipped so you can leave gaps.
ANALYSTS: list[tuple[str, str]] = []
for _i in range(1, 11):
    _u = os.environ.get(f"ANALYST_{_i}_USERNAME", "").strip()
    _p = os.environ.get(f"ANALYST_{_i}_PASSWORD", "")
    if _u and _p:
        ANALYSTS.append((_u, _p))

# must be reachable from the browser, not docker-internal
KIBANA_EXTERNAL_URL = os.environ.get("KIBANA_EXTERNAL_URL", "http://127.0.0.1:5601")

ENABLE_DOCS = os.environ.get("ENABLE_DOCS", "").lower() in ("1", "true", "yes")

GROQ_API_KEY  = os.environ.get("GROQ_API_KEY",  "")
GROQ_API_KEY1 = os.environ.get("GROQ_API_KEY1", "")
GROQ_API_KEY2 = os.environ.get("GROQ_API_KEY2", "")
GROQ_MODEL    = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")

GEMINI_API_KEY  = os.environ.get("GEMINI_API_KEY",  "")
GEMINI_API_KEY2 = os.environ.get("GEMINI_API_KEY2", "")
GEMINI_MODEL    = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")
GEMINI_KEYS: list[str] = [k for k in [GEMINI_API_KEY, GEMINI_API_KEY2] if k]

ABUSEIPDB_API_KEY    = os.environ.get("ABUSEIPDB_API_KEY", "")
MALWAREBAZAAR_API_KEY = os.environ.get("MB_AUTH_KEY", "")

DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
ALERT_EMAIL         = os.environ.get("ALERT_EMAIL", "")
SMTP_HOST           = os.environ.get("SMTP_HOST", "")
SMTP_PORT           = int(os.environ.get("SMTP_PORT", 587))
SMTP_USER           = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD       = os.environ.get("SMTP_PASSWORD", "")
