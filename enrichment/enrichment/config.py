import os

# Elasticsearch
ES_HOST = os.environ.get("ES_HOST", "elasticsearch")
ES_PORT = int(os.environ.get("ES_PORT", 9200))
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASSWORD = os.environ.get("ELASTIC_PASSWORD", "")

# Indices
HONEYPOT_INDEX_PATTERN = "mirage-cowrie-*,mirage-zeek-*,mirage-dionaea-*,mirage-honeyd-*"
ENRICHMENT_INDEX  = "mirage-enrichment"
DEADLETTER_INDEX  = "mirage-deadletter"

# Quarantine an IP after this many consecutive enrichment failures
DEADLETTER_MAX_FAILURES  = int(os.environ.get("DEADLETTER_MAX_FAILURES", 5))
# How long to keep it quarantined before retrying (hours)
DEADLETTER_RETRY_HOURS   = int(os.environ.get("DEADLETTER_RETRY_HOURS", 24))

# Worker
POLL_INTERVAL_SECONDS = int(os.environ.get("POLL_INTERVAL_SECONDS", 300))  # 5 min
BATCH_SIZE = int(os.environ.get("BATCH_SIZE", 10))
# Re-enrich fully-scanned IPs older than this many hours (default 7 days)
REENRICH_AFTER_HOURS = int(os.environ.get("REENRICH_AFTER_HOURS", 168))

# API keys
VIRUSTOTAL_API_KEY   = os.environ.get("VIRUSTOTAL_API_KEY", "")
VIRUSTOTAL_API_KEY1  = os.environ.get("VIRUSTOTAL_API_KEY1", "")
VIRUSTOTAL_API_KEY2  = os.environ.get("VIRUSTOTAL_API_KEY2", "")
# All non-empty VT keys in rotation order
VIRUSTOTAL_KEYS: list[str] = [
    k for k in [VIRUSTOTAL_API_KEY, VIRUSTOTAL_API_KEY1, VIRUSTOTAL_API_KEY2] if k
]
ABUSEIPDB_API_KEY    = os.environ.get("ABUSEIPDB_API_KEY",  "")
ABUSEIPDB_API_KEY1   = os.environ.get("ABUSEIPDB_API_KEY1", "")
ABUSEIPDB_API_KEY2   = os.environ.get("ABUSEIPDB_API_KEY2", "")
ABUSEIPDB_KEYS: list[str] = [k for k in [ABUSEIPDB_API_KEY, ABUSEIPDB_API_KEY1, ABUSEIPDB_API_KEY2] if k]
SHODAN_API_KEY       = os.environ.get("SHODAN_API_KEY", "")
OTX_API_KEY          = os.environ.get("OTX_API_KEY", "")
GREYNOISE_API_KEY    = os.environ.get("GREYNOISE_API_KEY", "")
IPINFO_API_KEY       = os.environ.get("IPINFO_API_KEY", "")
MB_AUTH_KEY          = os.environ.get("MB_AUTH_KEY", "")
METADEFENDER_API_KEY = os.environ.get("METADEFENDER", "")

# Offline threat-intel feeds (Phase 1)
FEEDS_ENABLED         = os.environ.get("FEEDS_ENABLED", "true").lower() == "true"
FEEDS_REFRESH_SECONDS = int(os.environ.get("FEEDS_REFRESH_SECONDS", 21600))  # 6h
FEEDS_CACHE_DIR       = os.environ.get("FEEDS_CACHE_DIR", "/app/feeds-cache")

# Malware watcher
BINARIES_DIR         = os.environ.get("BINARIES_DIR", "/binaries")
MALWARE_POLL_INTERVAL = int(os.environ.get("MALWARE_POLL_INTERVAL", 60))

# Alerting
DISCORD_WEBHOOK_URL  = os.environ.get("DISCORD_WEBHOOK_URL", "")
