"""
AI engine worker - the main analysis loop.

Every ANALYSIS_INTERVAL_SECONDS:
  1. Fetch enriched IPs from the last ANALYSIS_LOOKBACK_HOURS window
  2. Skip IPs already analyzed in this window
  3. Send high-threat IPs (score >= HIGH_THREAT_THRESHOLD) to Gemini in
     IP_BATCH_SIZE batches → per-IP narrative per result
  4. Group remaining IPs by country + primary threat tag → campaign summary
     per group (only groups >= MIN_GROUP_SIZE get a call)

All Gemini calls go through gemini_client.generate(), which enforces the
daily call budget. DailyBudgetExceeded is propagated up to stop the current
cycle early rather than erroring the entire worker.
"""

import logging
import os
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

from . import config, es_client, analyzer, gemini_client, reporter, alerting, sigma, clustering

log = logging.getLogger(__name__)


def run_once(es) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=config.ANALYSIS_LOOKBACK_HOURS)
    stats = {"ip_batches": 0, "campaign_groups": 0, "errors": 0, "sigma_backfilled": 0}

    worker_limit = config.DAILY_CALL_BUDGET - config.REPORTER_RESERVE
    if gemini_client.calls_today() >= worker_limit:
        log.warning(
            "Daily call budget exhausted (%d/%d, %d reserved for reporter) - skipping analysis cycle.",
            gemini_client.calls_today(), config.DAILY_CALL_BUDGET, config.REPORTER_RESERVE,
        )
        return stats

    try:
        backfilled = _backfill_missing_narratives(es, max_per_cycle=40)
        if backfilled:
            log.info("Narrative backfill: %d IP(s) processed.", backfilled)
            stats["ip_batches"] += 1
    except gemini_client.DailyBudgetExceeded:
        log.warning("Daily budget reached during narrative backfill.")
        return stats
    except Exception as e:
        log.error("Narrative backfill error: %s", e)

    try:
        med_backfilled = _backfill_medium_threat_narratives(es, max_per_cycle=40)
        if med_backfilled:
            log.info("Medium-threat backfill: %d IP(s) processed.", med_backfilled)
            stats["ip_batches"] += 1
    except gemini_client.DailyBudgetExceeded:
        log.warning("Daily budget reached during medium-threat backfill.")
        return stats
    except Exception as e:
        log.error("Medium-threat backfill error: %s", e)

    if config.SIGMA_ENABLED:
        try:
            stats["sigma_backfilled"] = _backfill_missing_sigma(es, max_per_cycle=5)
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily budget reached during sigma backfill.")
            return stats
        except Exception as e:
            log.error("Sigma backfill error: %s", e)

    enriched_docs = es_client.get_enriched_since(es, since)
    if not enriched_docs:
        log.debug("No enriched IPs in the last %dh.", config.ANALYSIS_LOOKBACK_HOURS)
        return stats

    already_analyzed = es_client.get_analyzed_ips(es, since)
    fresh_docs = [d for d in enriched_docs if d.get("ip") not in already_analyzed]

    if not fresh_docs:
        log.debug("All %d enriched IPs already analyzed this window.", len(enriched_docs))
        return stats

    log.info(
        "Analysis cycle: %d enriched IPs total, %d fresh.",
        len(enriched_docs), len(fresh_docs),
    )

    all_ips = [d.get("ip") for d in fresh_docs if d.get("ip")]
    suricata_by_ip = es_client.get_suricata_alerts_for_ips(es, all_ips, since)
    malware_by_ip  = es_client.get_malware_for_ips(es, all_ips, since)
    for doc in fresh_docs:
        ip = doc.get("ip", "")
        sigs  = suricata_by_ip.get(ip)
        files = malware_by_ip.get(ip)
        if sigs:
            doc["suricata_signatures"] = sigs
        if files:
            doc["captured_files"] = files

    def _is_high_threat(d: dict) -> bool:
        if (d.get("threat_score") or 0) >= config.HIGH_THREAT_THRESHOLD:
            return True
        if (d.get("abuse_score") or 0) >= 90:   # AbuseIPDB near-max
            return True
        if (d.get("vt_malicious") or 0) >= 5:   # confirmed malicious by 5+ AV engines
            return True
        return False

    high_threat  = [d for d in fresh_docs if _is_high_threat(d)]
    lower_threat = [d for d in fresh_docs if not _is_high_threat(d)]

    # Per-IP narratives (high-threat, batched)
    for i in range(0, len(high_threat), config.IP_BATCH_SIZE):
        batch = high_threat[i : i + config.IP_BATCH_SIZE]
        try:
            results = analyzer.analyze_ip_batch(batch)
            now = datetime.now(timezone.utc).isoformat()
            for item in results:
                risk  = item.get("risk_level", "unknown")
                anlys = item.get("analysis", "")
                ip = item.get("ip", "")
                es_client.write_analysis(es, {
                    "type":                    "ip_narrative",
                    "ip":                      ip,
                    "ips":                     [ip],
                    "analysis":                anlys,
                    "ttps":                    item.get("ttps") or [],
                    "risk_level":              risk,
                    "confidence":              item.get("confidence"),
                    "false_positive_probability": item.get("false_positive_probability"),
                    "model":                   gemini_client.active_model(),
                    "analyzed_at":             now,
                    "input_count":             1,
                })
                if not es_client.is_suppressed(es, ip):
                    alerting.alert_ip(ip, risk, anlys)

                if config.SIGMA_ENABLED and ip:
                    try:
                        ttps = item.get("ttps") or []
                        rule_yaml = sigma.generate_sigma_rule(ip, anlys, ttps)
                        if rule_yaml:
                            es_client.write_analysis(es, {
                                "type":        "sigma_rule",
                                "ip":          ip,
                                "rule_yaml":   rule_yaml,
                                "risk_level":  risk,
                                "ttps":        ttps,
                                "analyzed_at": now,
                            })
                            log.info("Sigma rule stored for %s", ip)
                    except gemini_client.DailyBudgetExceeded:
                        log.warning("Daily budget reached during sigma generation.")
                        return stats
                    except Exception as e:
                        log.warning("Sigma generation error for %s: %s", ip, e)
            log.info(
                "IP batch %d-%d: %d narratives written (Gemini calls today: %d)",
                i + 1, i + len(batch), len(results), gemini_client.calls_today(),
            )
            stats["ip_batches"] += 1
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily Gemini budget reached - stopping cycle early.")
            return stats
        except Exception as e:
            log.error("IP batch analysis failed (batch %d): %s", i // config.IP_BATCH_SIZE + 1, e)
            stats["errors"] += 1

    # Campaign summaries (lower-threat, grouped)
    campaign_groups = analyzer.group_for_campaigns(lower_threat)

    for group_key, group_docs in campaign_groups:
        try:
            result = analyzer.analyze_campaign(group_key, group_docs)
            if result:
                now   = datetime.now(timezone.utc).isoformat()
                risk  = result.get("risk_level", "unknown")
                anlys = result.get("analysis", "")
                ttps  = result.get("ttps") or []
                es_client.write_analysis(es, {
                    "type":                    "campaign_summary",
                    "group_key":               group_key,
                    "ips":                     [d.get("ip") for d in group_docs if d.get("ip")],
                    "analysis":                anlys,
                    "ttps":                    ttps,
                    "risk_level":              risk,
                    "confidence":              result.get("confidence"),
                    "false_positive_probability": result.get("false_positive_probability"),
                    "model":                   gemini_client.active_model(),
                    "analyzed_at":             now,
                    "input_count":             len(group_docs),
                })
                alerting.alert_campaign(group_key, risk, anlys, ttps, len(group_docs))
                log.info(
                    "Campaign '%s': %d IPs → risk=%s (Gemini calls today: %d)",
                    group_key, len(group_docs),
                    result.get("risk_level"), gemini_client.calls_today(),
                )
                stats["campaign_groups"] += 1
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily Gemini budget reached - stopping campaign analysis.")
            return stats
        except Exception as e:
            log.error("Campaign analysis failed for '%s': %s", group_key, e)
            stats["errors"] += 1

    return stats


def _process_narrative_requests(es, max_per_batch: int = 10) -> int:
    """Generate narratives for IPs an analyst requested on-demand from the portal.

    These take priority over the proactive high/medium-threat backfills and are
    polled frequently (NARRATIVE_REQUEST_POLL_SECONDS) so the "Generate
    narrative" button feels responsive. Same enrichment-context assembly and
    write path as the backfills; clears the request flag once written.
    """
    docs = es_client.get_requested_narrative_ips(es, limit=max_per_batch)
    if not docs:
        return 0

    ips = [d.get("ip") for d in docs if d.get("ip")]
    since = datetime.now(timezone.utc) - timedelta(days=30)
    suricata_by_ip = es_client.get_suricata_alerts_for_ips(es, ips, since)
    malware_by_ip  = es_client.get_malware_for_ips(es, ips, since)
    for doc in docs:
        ip = doc.get("ip", "")
        if suricata_by_ip.get(ip):
            doc["suricata_signatures"] = suricata_by_ip[ip]
        if malware_by_ip.get(ip):
            doc["captured_files"] = malware_by_ip[ip]

    written = 0
    for i in range(0, len(docs), config.IP_BATCH_SIZE):
        batch = docs[i: i + config.IP_BATCH_SIZE]
        try:
            results = analyzer.analyze_ip_batch(batch)
            now = datetime.now(timezone.utc).isoformat()
            for item in results:
                ip   = item.get("ip", "")
                risk = item.get("risk_level", "unknown")
                es_client.write_analysis(es, {
                    "type":                       "ip_narrative",
                    "ip":                         ip,
                    "ips":                        [ip],
                    "analysis":                   item.get("analysis", ""),
                    "ttps":                       item.get("ttps") or [],
                    "risk_level":                 risk,
                    "confidence":                 item.get("confidence"),
                    "false_positive_probability": item.get("false_positive_probability"),
                    "model":                      gemini_client.active_model(),
                    "analyzed_at":                now,
                    "input_count":                1,
                })
                es_client.clear_narrative_request(es, ip)
                log.info("On-demand narrative generated for %s (risk=%s)", ip, risk)
                written += 1
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily budget reached during on-demand narrative request.")
            return written
        except Exception as e:
            log.error("On-demand narrative request batch failed: %s", e)
    return written


def _backfill_missing_narratives(es, max_per_cycle: int = 5) -> int:
    docs = es_client.get_high_threat_ips_without_narrative(
        es, config.HIGH_THREAT_THRESHOLD, limit=max_per_cycle
    )
    if not docs:
        return 0

    ips = [d.get("ip") for d in docs if d.get("ip")]
    since = datetime.now(timezone.utc) - timedelta(days=30)
    suricata_by_ip = es_client.get_suricata_alerts_for_ips(es, ips, since)
    malware_by_ip  = es_client.get_malware_for_ips(es, ips, since)
    for doc in docs:
        ip = doc.get("ip", "")
        if suricata_by_ip.get(ip):
            doc["suricata_signatures"] = suricata_by_ip[ip]
        if malware_by_ip.get(ip):
            doc["captured_files"] = malware_by_ip[ip]

    written = 0
    for i in range(0, len(docs), config.IP_BATCH_SIZE):
        batch = docs[i: i + config.IP_BATCH_SIZE]
        try:
            results = analyzer.analyze_ip_batch(batch)
            now = datetime.now(timezone.utc).isoformat()
            for item in results:
                ip   = item.get("ip", "")
                risk = item.get("risk_level", "unknown")
                anlys = item.get("analysis", "")
                es_client.write_analysis(es, {
                    "type":                       "ip_narrative",
                    "ip":                         ip,
                    "ips":                        [ip],
                    "analysis":                   anlys,
                    "ttps":                       item.get("ttps") or [],
                    "risk_level":                 risk,
                    "confidence":                 item.get("confidence"),
                    "false_positive_probability": item.get("false_positive_probability"),
                    "model":                      gemini_client.active_model(),
                    "analyzed_at":                now,
                    "input_count":                1,
                })
                log.info("Narrative backfilled for %s (risk=%s)", ip, risk)
                written += 1
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily budget reached during narrative backfill.")
            return written
        except Exception as e:
            log.error("Narrative backfill batch failed: %s", e)
    return written


_MEDIUM_THREAT_MIN = 25   # floor for medium-tier individual narrative backfill


def _backfill_medium_threat_narratives(es, max_per_cycle: int = 16) -> int:
    """Generate narratives for medium-threat IPs (40-HIGH_THRESHOLD) with no narrative yet."""
    docs = es_client.get_medium_threat_ips_without_narrative(
        es,
        low_threshold=_MEDIUM_THREAT_MIN,
        high_threshold=config.HIGH_THREAT_THRESHOLD,
        limit=max_per_cycle,
    )
    if not docs:
        return 0

    ips = [d.get("ip") for d in docs if d.get("ip")]
    since = datetime.now(timezone.utc) - timedelta(days=30)
    suricata_by_ip = es_client.get_suricata_alerts_for_ips(es, ips, since)
    malware_by_ip  = es_client.get_malware_for_ips(es, ips, since)
    for doc in docs:
        ip = doc.get("ip", "")
        if suricata_by_ip.get(ip):
            doc["suricata_signatures"] = suricata_by_ip[ip]
        if malware_by_ip.get(ip):
            doc["captured_files"] = malware_by_ip[ip]

    written = 0
    for i in range(0, len(docs), config.IP_BATCH_SIZE):
        batch = docs[i: i + config.IP_BATCH_SIZE]
        try:
            results = analyzer.analyze_ip_batch(batch)
            now = datetime.now(timezone.utc).isoformat()
            for item in results:
                ip    = item.get("ip", "")
                risk  = item.get("risk_level", "unknown")
                anlys = item.get("analysis", "")
                es_client.write_analysis(es, {
                    "type":                       "ip_narrative",
                    "ip":                         ip,
                    "ips":                        [ip],
                    "analysis":                   anlys,
                    "ttps":                       item.get("ttps") or [],
                    "risk_level":                 risk,
                    "confidence":                 item.get("confidence"),
                    "false_positive_probability": item.get("false_positive_probability"),
                    "model":                      gemini_client.active_model(),
                    "analyzed_at":                now,
                    "input_count":                1,
                })
                log.info("Medium-threat narrative backfilled for %s (risk=%s)", ip, risk)
                written += 1
        except gemini_client.DailyBudgetExceeded:
            log.warning("Daily budget reached during medium-threat narrative backfill.")
            return written
        except Exception as e:
            log.error("Medium-threat backfill batch failed: %s", e)
    return written


def _backfill_missing_sigma(es, max_per_cycle: int = 5) -> int:
    narratives = es_client.list_ip_narratives(es)
    have_sigma = es_client.list_sigma_rule_ips(es)

    written = 0
    for nar in narratives:
        if written >= max_per_cycle:
            break
        ip = nar.get("ip")
        if not ip or ip in have_sigma:
            continue
        anlys = nar.get("analysis") or ""
        ttps  = nar.get("ttps") or []
        risk  = nar.get("risk_level", "unknown")
        rule_yaml = sigma.generate_sigma_rule(ip, anlys, ttps)
        if rule_yaml:
            es_client.write_analysis(es, {
                "type":        "sigma_rule",
                "ip":          ip,
                "rule_yaml":   rule_yaml,
                "risk_level":  risk,
                "ttps":        ttps,
                "analyzed_at": datetime.now(timezone.utc).isoformat(),
            })
            log.info("Sigma rule backfilled for %s", ip)
            written += 1
    return written


# Touched every loop iteration and every narrative-poll tick; the container
# healthcheck marks the service unhealthy when this file goes stale (a hung
# LLM call otherwise shows "Up" forever while processing nothing).
HEARTBEAT_FILE = Path(os.environ.get("HEARTBEAT_FILE", "/tmp/worker.heartbeat"))


def _beat() -> None:
    try:
        HEARTBEAT_FILE.touch()
    except OSError:
        pass


def run_loop() -> None:
    """Start the analysis worker. Blocks forever."""
    log.info(
        "AI engine starting - interval=%ds, lookback=%dh, "
        "high_threat_threshold=%d, batch_size=%d, daily_budget=%d, report_hour=%02d:00 UTC",
        config.ANALYSIS_INTERVAL_SECONDS,
        config.ANALYSIS_LOOKBACK_HOURS,
        config.HIGH_THREAT_THRESHOLD,
        config.IP_BATCH_SIZE,
        config.DAILY_CALL_BUDGET,
        config.REPORT_SCHEDULE_HOUR,
    )

    es = es_client.get_client()

    for attempt in range(1, 31):
        try:
            es.cluster.health(wait_for_status="yellow", timeout="5s")
            log.info("Elasticsearch is ready.")
            break
        except Exception:
            log.info("Waiting for Elasticsearch... (attempt %d/30)", attempt)
            time.sleep(10)
    else:
        log.error("Elasticsearch not reachable after 5 minutes. Exiting.")
        raise SystemExit(1)

    es_client.ensure_index(es)
    _beat()

    # Catch up any missing daily reports from prior days (e.g. after a long
    # outage). Idempotent: skips dates that already have a report.
    try:
        reporter.backfill_missing_reports(es)
    except Exception as e:
        log.error("Startup backfill error: %s", e)

    last_cluster_ts = 0.0  # run on first cycle, then every CLUSTERING_INTERVAL_SECONDS

    while True:
        _beat()
        # Generate daily report FIRST so it gets the fresh token budget before
        # IP narrative analysis consumes the daily quota.
        if datetime.now(timezone.utc).hour >= config.REPORT_SCHEDULE_HOUR:
            try:
                reporter.generate_daily_report(es)
            except Exception as e:
                log.error("Daily report generation error: %s", e)

        try:
            stats = run_once(es)
            log.info(
                "Cycle complete - ip_batches=%d campaign_groups=%d errors=%d gemini_calls_today=%d",
                stats["ip_batches"], stats["campaign_groups"],
                stats["errors"], gemini_client.calls_today(),
            )
        except Exception as e:
            log.error("Unexpected worker error: %s", e)

        # Run campaign clustering on startup then every CLUSTERING_INTERVAL_SECONDS
        now_ts = time.time()
        if now_ts - last_cluster_ts >= config.CLUSTERING_INTERVAL_SECONDS:
            try:
                c_stats = clustering.run_clustering(es)
                log.info(
                    "Campaign clustering: clusters=%d ips_clustered=%d errors=%d",
                    c_stats["clusters"], c_stats["ips_clustered"], c_stats["errors"],
                )
            except Exception as e:
                log.error("Campaign clustering error: %s", e)
            last_cluster_ts = time.time()

        # Sleep until the next full cycle, but wake frequently to service
        # on-demand narrative requests so the portal's "Generate narrative"
        # button responds in seconds rather than waiting up to an hour.
        log.debug("Sleeping %ds until next cycle (polling requests every %ds).",
                  config.ANALYSIS_INTERVAL_SECONDS, config.NARRATIVE_REQUEST_POLL_SECONDS)
        slept = 0
        while slept < config.ANALYSIS_INTERVAL_SECONDS:
            _beat()
            time.sleep(config.NARRATIVE_REQUEST_POLL_SECONDS)
            slept += config.NARRATIVE_REQUEST_POLL_SECONDS
            try:
                _process_narrative_requests(es)
            except Exception as e:
                log.error("On-demand narrative poll error: %s", e)
