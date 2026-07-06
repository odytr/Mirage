from prometheus_client import Counter, Gauge

enrichment_queue_depth = Gauge(
    "mirage_enrichment_queue_depth",
    "Number of IPs pending enrichment in the ES index",
)
enrichment_errors_total = Counter(
    "mirage_enrichment_errors_total",
    "Total enrichment failures since last restart",
)
enrichment_deadletter_total = Gauge(
    "mirage_enrichment_deadletter_total",
    "Current number of IPs in the dead-letter queue",
)

ai_calls_today = Gauge(
    "mirage_ai_calls_today",
    "Number of AI API calls made today (resets at midnight)",
)
ai_errors_total = Counter(
    "mirage_ai_errors_total",
    "Total AI analysis errors since last restart",
)

active_threats = Gauge(
    "mirage_active_threats",
    "Total enriched attacker IPs in the index",
    ["risk_level"],
)
ioc_feed_size = Gauge(
    "mirage_ioc_feed_size",
    "Number of IPs currently in the IOC feed",
)

audit_actions_total = Counter(
    "mirage_audit_actions_total",
    "Total audited admin actions",
    ["action"],
)
