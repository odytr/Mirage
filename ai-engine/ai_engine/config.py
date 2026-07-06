import os

# Elasticsearch
ES_HOST     = os.environ.get("ES_HOST", "elasticsearch")
ES_PORT     = int(os.environ.get("ES_PORT", 9200))
ES_USER     = os.environ.get("ES_USER", "elastic")
ES_PASSWORD = os.environ.get("ELASTIC_PASSWORD", "")

# Indices
ENRICHMENT_INDEX   = "mirage-enrichment"
ANALYSIS_INDEX     = "mirage-ai-analysis"
SUPPRESSION_INDEX  = "mirage-alert-suppression"
SETTINGS_INDEX     = "mirage-settings"
SURICATA_INDEX     = "mirage-suricata-*"
MALWARE_INDEX      = "mirage-malware"

# LLM provider - "groq" (default) or "gemini"
LLM_PROVIDER = os.environ.get("LLM_PROVIDER", "groq")

# Groq - multiple keys rotate on 429
GROQ_API_KEY  = os.environ.get("GROQ_API_KEY",  "")
GROQ_API_KEY1 = os.environ.get("GROQ_API_KEY1", "")
GROQ_API_KEY2 = os.environ.get("GROQ_API_KEY2", "")
GROQ_KEYS: list[str] = [k for k in [GROQ_API_KEY, GROQ_API_KEY1, GROQ_API_KEY2] if k]
GROQ_MODEL   = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")

# Gemini (legacy - kept for fallback)
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL   = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")

# Worker knobs
# How often to run an analysis cycle (seconds). Default 1 hour.
ANALYSIS_INTERVAL_SECONDS = int(os.environ.get("ANALYSIS_INTERVAL_SECONDS", 3600))
# How often to poll for on-demand narrative requests between full cycles.
# Keeps "Generate narrative" responsive without waiting for the hourly cycle.
NARRATIVE_REQUEST_POLL_SECONDS = int(os.environ.get("NARRATIVE_REQUEST_POLL_SECONDS", 20))
# Look back this many hours for newly enriched IPs each cycle.
ANALYSIS_LOOKBACK_HOURS   = int(os.environ.get("ANALYSIS_LOOKBACK_HOURS", 6))
# IPs with threat_score >= this get individual per-IP narratives.
HIGH_THREAT_THRESHOLD     = int(os.environ.get("HIGH_THREAT_THRESHOLD", 60))
# Max IPs to send in a single LLM call for per-IP narrative batches.
IP_BATCH_SIZE             = int(os.environ.get("IP_BATCH_SIZE", 8))
# Minimum group size to trigger a campaign summary call.
MIN_GROUP_SIZE            = int(os.environ.get("MIN_GROUP_SIZE", 3))
# Conservative daily cap on LLM API calls.
DAILY_CALL_BUDGET         = int(os.environ.get("DAILY_CALL_BUDGET", 100))
# Calls reserved exclusively for the daily reporter. The worker stops early
# when calls_today() >= DAILY_CALL_BUDGET - REPORTER_RESERVE so the digest
# always has headroom even when the budget is otherwise exhausted.
REPORTER_RESERVE          = int(os.environ.get("REPORTER_RESERVE", 10))
# UTC hour at which the daily report is generated (0-23). Default 23:00.
REPORT_SCHEDULE_HOUR      = int(os.environ.get("REPORT_SCHEDULE_HOUR", 23))

# Alerting
DISCORD_WEBHOOK_URL   = os.environ.get("DISCORD_WEBHOOK_URL", "")
DISCORD_MIRAGE_DAILY  = os.environ.get("DISCORD_MIRAGE_DAILY", "")
ALERT_EMAIL         = os.environ.get("ALERT_EMAIL", "")
SMTP_HOST           = os.environ.get("SMTP_HOST", "")
SMTP_PORT           = int(os.environ.get("SMTP_PORT", 587))
SMTP_USER           = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD       = os.environ.get("SMTP_PASSWORD", "")
# n8n automation - POST threat events to this webhook URL alongside Discord/email
N8N_WEBHOOK_URL     = os.environ.get("N8N_WEBHOOK_URL", "")
# Slack incoming webhook - https://api.slack.com/messaging/webhooks
SLACK_WEBHOOK_URL   = os.environ.get("SLACK_WEBHOOK_URL", "")

# Sigma rule generation - one extra LLM call per high-threat IP.
# Off by default to preserve the daily call budget; set SIGMA_ENABLED=true to enable.
SIGMA_ENABLED = os.environ.get("SIGMA_ENABLED", "false").lower() == "true"

# Campaign clustering
CAMPAIGNS_INDEX              = "mirage-campaigns"
CLUSTERING_INTERVAL_SECONDS  = int(os.environ.get("CLUSTERING_INTERVAL_SECONDS", 21600))  # 6 hours
MIN_CLUSTER_SIZE             = int(os.environ.get("MIN_CLUSTER_SIZE", 2))
