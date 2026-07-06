"""
Daily threat report generator.

Once per day (UTC), assembles a raw-event intelligence snapshot for the last
24 hours - top source IPs with their behaviour breakdown, existing enrichment
and prior AI narratives for those IPs, Suricata signatures, captured malware,
new-vs-returning IP classification - and asks the LLM (Groq / LLaMA-3.3-70B
by default, selected by LLM_PROVIDER) to produce a structured SOC-style daily
threat digest.

Stored as type=daily_report in mirage-ai-analysis. Served via the portal at
GET /api/reports/{date}.

Falls back to a no-LLM heartbeat doc only if the LLM call fails or the day
had zero honeypot events - so the daily timeline is never silently empty.
"""

import json
import logging
import re
from datetime import datetime, timezone, timedelta

from . import config, es_client, gemini_client, alerting, mitre

log = logging.getLogger(__name__)


# Day intelligence assembly

def _assemble_day_intelligence(es, date_str: str, since: datetime, until: datetime) -> dict:
    """
    Gather everything needed to write a real daily report for [since, until):
    top source IPs (with per-honeypot breakdown), enrichment + prior narratives
    for those IPs, Suricata signatures, captured malware, country tally,
    and new-vs-returning IP classification vs the prior 7 days.
    """
    events  = es_client.get_event_summary_since(es, since, until)
    if events is None:
        raise RuntimeError(f"ES event summary query failed for {date_str} - will retry next cycle")
    malware = es_client.get_malware_summary_since(es, since, until)
    surica  = es_client.get_suricata_summary(es, since, until)
    top_ips = es_client.get_top_source_ips(es, since, until, top_n=20)

    # Classify just the top IPs as new vs returning by checking which of THEM
    # were seen in the prior 7 days. This is much cheaper than enumerating
    # every IP across a 7-day window.
    top_ip_set = {t["ip"] for t in top_ips}
    prior_seen_top = es_client.get_prior_seen_among(es, top_ip_set, since - timedelta(days=7), since)
    composition_available = prior_seen_top is not None
    new_top       = (top_ip_set - prior_seen_top) if composition_available else set()
    returning_top = (top_ip_set & prior_seen_top) if composition_available else set()

    enrichment    = es_client.get_enrichment_for_ips(es, top_ip_set)
    narratives    = es_client.get_latest_narrative_per_ip(es, top_ip_set)
    suricata_sigs = es_client.get_suricata_alerts_for_ips(es, list(top_ip_set), since)
    malware_files = es_client.get_malware_for_ips(es, list(top_ip_set), since)

    for t in top_ips:
        enr = enrichment.get(t["ip"], {})
        nar = narratives.get(t["ip"])
        t["country"]      = enr.get("country_name") or enr.get("country") or "Unknown"
        t["asn"]          = enr.get("asn") or enr.get("asn_org") or enr.get("isp")
        t["threat_score"] = enr.get("threat_score")
        t["abuse_score"]  = enr.get("abuse_score")
        t["vt_malicious"] = enr.get("vt_malicious")
        t["threat_tags"]  = (enr.get("threat_tags") or [])[:8]
        t["is_new"]       = composition_available and (t["ip"] in new_top)
        if nar:
            t["prior_risk"]     = nar.get("risk_level")
            t["prior_analysis"] = (nar.get("analysis") or "")[:600]
            t["prior_ttps"]     = [x.get("id") for x in (nar.get("ttps") or []) if isinstance(x, dict)]
        t["today_suricata_sigs"] = (suricata_sigs.get(t["ip"]) or [])[:5]
        t["today_malware"] = [
            {"family": m.get("family"), "vt": f"{m.get('vt_detections','?')}/{m.get('vt_total','?')}"}
            for m in (malware_files.get(t["ip"]) or [])[:5]
        ]

    country_tally: dict[str, int] = {}
    for t in top_ips:
        country_tally[t["country"]] = country_tally.get(t["country"], 0) + 1
    # Sort known countries first, then Unknown - so the UI can display the best match
    top_countries = sorted(
        country_tally.items(),
        key=lambda x: (x[0] == "Unknown", -x[1]),
    )[:5]

    return {
        "date":                  date_str,
        "events":                events,
        "malware":               malware,
        "suricata":              surica,
        "top_ips":               top_ips,
        "total_unique_ips":      events.get("unique_src_ips", 0),
        "new_top_count":         len(new_top) if composition_available else None,
        "returning_top_count":   len(returning_top) if composition_available else None,
        "top_n_classified":      len(top_ips),
        "composition_available": composition_available,
        "top_countries":         top_countries,
    }


def _build_rich_prompt(intel: dict) -> str:
    """Format intel into a professional honeypot-analyst-style LLM prompt."""
    ev = intel["events"]
    mw = intel.get("malware") or {}
    sc = intel.get("suricata") or {}

    by_hp = ", ".join(f"{h['name']}={h['count']:,}" for h in ev.get("by_honeypot", [])) or "no events"

    lines: list[str] = [
        f"DATE (UTC): {intel['date']}",
        "",
        "=== TRAFFIC OVERVIEW ===",
        f"Total events: {ev.get('total_events', 0):,}",
        f"Unique source IPs: {intel.get('total_unique_ips', 0)}",
    ]
    if intel.get("composition_available"):
        lines += [
            f"  - of the top {intel.get('top_n_classified', 0)} actors: "
            f"{intel.get('new_top_count', 0)} new (not seen in prior 7d), "
            f"{intel.get('returning_top_count', 0)} returning (seen before).",
        ]
    else:
        lines.append("  - new vs returning breakdown: UNAVAILABLE (prior-window lookup failed)")
    lines.append(f"Events by honeypot: {by_hp}")

    if intel.get("top_countries"):
        lines.append("Top origin countries (among top IPs): "
                     + ", ".join(f"{c}({n})" for c, n in intel["top_countries"]))

    lines += ["", "=== TOP SOURCE IPS (by event count) ==="]
    for t in intel["top_ips"][:20]:
        marker = "[NEW]" if t.get("is_new") else "[REPEAT]"
        tags   = ", ".join(t.get("threat_tags") or []) or "none"
        hp_bd  = ", ".join(f"{h['name']}={h['count']}" for h in (t.get("by_honeypot") or [])[:4])
        loc    = t.get("country", "?")
        if t.get("asn"):
            loc += f" / {t['asn']}"
        lines.append(
            f"{marker} {t['ip']}  [{loc}]  events={t['event_count']:,} ({hp_bd})"
        )
        lines.append(
            f"   scores: threat={t.get('threat_score','?')}, "
            f"abuse={t.get('abuse_score','?')}, vt_malicious={t.get('vt_malicious','?')}; "
            f"tags=[{tags}]"
        )
        if t.get("prior_risk"):
            ttp_str = ",".join(t.get("prior_ttps") or []) or "none"
            lines.append(f"   prior_assessment: risk={t['prior_risk']}, ttps=[{ttp_str}]")
        if t.get("prior_analysis"):
            lines.append(f"   prior_analysis: {t['prior_analysis']}")
        if t.get("today_suricata_sigs"):
            lines.append("   today_suricata: " + " | ".join(t["today_suricata_sigs"]))
        if t.get("today_malware"):
            ip_mw = ", ".join(f"{m['family']}(vt {m['vt']})" for m in t["today_malware"] if m.get("family"))
            if ip_mw:
                lines.append(f"   today_malware: {ip_mw}")

    if mw.get("total", 0) > 0:
        fams = ", ".join(f"{f['family']}(x{f['count']})"
                         for f in (mw.get("top_families") or []) if f.get("family"))
        lines += [
            "",
            "=== CAPTURED MALWARE ===",
            f"Total files captured: {mw['total']}, confirmed malicious: {mw.get('known', 0)}",
            f"Top families: {fams or 'none classified'}",
        ]

    if sc.get("total", 0) > 0:
        sig_lines = "; ".join(f"{s['signature']} (x{s['count']})"
                              for s in (sc.get("top_signatures") or [])[:8])
        lines += [
            "",
            "=== SURICATA IDS ALERTS ===",
            f"Total alerts in window: {sc['total']}",
            f"Top signatures: {sig_lines or 'none'}",
        ]

    data_block = "\n".join(lines)

    if not intel.get("composition_available"):
        composition_hint = (
            "New-vs-returning breakdown is unavailable for this window; do NOT speculate "
            "about whether IPs are new or recurring. Describe the actors from their data "
            "(country, behaviour, scores) without making first-time/repeat claims."
        )
    else:
        new_count       = intel.get("new_top_count", 0)
        returning_count = intel.get("returning_top_count", 0)
        top_n           = intel.get("top_n_classified", 0)
        dominated_by_returning = returning_count > 0 and returning_count >= 3 * max(new_count, 1)
        composition_hint = (
            f"Among the top {top_n} actors today, {returning_count} are returning "
            f"and only {new_count} are new - the day is dominated by repeat offenders. "
            "Explicitly say so and highlight which recurring actors drove the traffic."
            if dominated_by_returning
            else
            f"Of the top {top_n} actors today, {new_count} are new (not seen in prior 7d) "
            f"and {returning_count} are returning. Comment on the mix - especially any "
            "first-time high-volume actors."
        )

    malware_required = bool((intel.get("malware") or {}).get("total", 0))
    malware_clause = (
        "REQUIRED: include a dedicated section titled '## Captured malware' "
        "as its own paragraph. Name every family from the CAPTURED MALWARE "
        "block above, give the file count per family, call out high-confidence "
        "detections by name (e.g. WannaCry, Emotet) with VT ratio if available. "
        "If a top IP delivered a file, link the IP to its family in prose."
        if malware_required
        else "Note: no malware was captured in this window; do not fabricate a malware section."
    )

    return (
        "You are a senior honeypot threat-intelligence analyst writing a "
        "professional SOC daily threat digest. Use ONLY the data provided. "
        "Do not invent IPs, malware families, TTPs, or numbers.\n\n"
        f"{data_block}\n\n"
        f"COMPOSITION GUIDANCE: {composition_hint}\n\n"
        "WRITING STYLE - match this exact format:\n"
        " - Flowing prose paragraphs, NOT bulleted lists.\n"
        " - 4 to 6 paragraphs total, separated by \\n\\n.\n"
        " - The ONLY markdown section header allowed is '## Captured malware' "
        "(use it once, as its own paragraph, when malware was captured).\n"
        " - Do not use '## Top Actors', '## Traffic Overview', '## Recommendation' "
        "or any other section headers. Weave those topics into the prose.\n"
        " - Name specific IPs INSIDE sentences, e.g. 'The highest-priority "
        "threats are associated with IPs 203.0.113.10 and 203.0.113.20, "
        "which have demonstrated critical threat levels due to network "
        "exploration and vulnerability scanning.'\n"
        " - Quote distinctive Suricata signatures by name when relevant.\n"
        " - Mention threat tags from enrichment (e.g. 'metadefender', 'Nextray', "
        "'MISP') when they are present, in single quotes.\n"
        " - Executive analyst tone - factual, dense, named. No marketing language, "
        "no bullet points, no inline lists with dashes.\n\n"
        "CONTENT COVERAGE - the paragraphs together must cover:\n"
        "  - dominant attack patterns and the highest-priority IPs (named explicitly)\n"
        "  - new vs returning composition with the specific counts\n"
        "  - notable Suricata signatures and the TTPs they imply\n"
        "  - captured malware (in the ## Captured malware section)\n"
        "  - one or two concluding paragraphs with defense focus areas\n\n"
        f"{malware_clause}\n\n"
        "Respond ONLY with valid JSON (no markdown fences around the JSON, no commentary):\n"
        "{\n"
        "  \"headline\": \"one sentence summarising the day. Analyst tone, "
        "factual. MUST be distinctive to this day's data - lead with the most "
        "notable aspect (a dominant attack pattern, a malware family, a "
        "specific actor, a volume change, a country focus, etc.). DO NOT use "
        "the formulaic 'Elevated threat landscape characterised by network "
        "exploration, exploitation, and malware activity' template - vary the "
        "wording. Examples of acceptable variety: 'Day dominated by Netherlands-"
        "based brute-force activity from 198.51.100.7 alongside three WannaCry "
        "captures', 'High-volume SSH scanning from mostly new actors, with "
        "Worm.Virut and WannaCry samples retrieved', 'Quiet day skewed toward "
        "returning offenders; one TLS-anomaly cluster from Suricata stands "
        "out'. Adapt freely - do NOT use any of those examples verbatim.\",\n"
        "  \"analysis\": \"4-6 prose paragraphs in the style described above, "
        "separated by \\n\\n. Use the '## Captured malware' header exactly once "
        "if malware was captured.\",\n"
        "  \"ttps\": [\"T1110\", \"T1046\", \"T1059\"],\n"
        "  \"risk_level\": \"low|medium|high|critical - based on combined volume, "
        "malware captures, IDS severity, and presence of known-malicious IPs\",\n"
        "  \"top_ip_count\": <integer: number of top IPs with threat_score>=60 OR vt_malicious>=5>\n"
        "}\n"
    )


# Report writers

def _parse_llm_json(text: str) -> dict:
    """Tolerant JSON parser for LLM output: strips fences, escapes raw newlines in strings."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        cleaned = re.sub(
            r'"((?:[^"\\]|\\.)*)"',
            lambda m: '"' + m.group(1).replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t') + '"',
            text,
            flags=re.DOTALL,
        )
        return json.loads(cleaned)


_RISK_ORDER = ["low", "medium", "high", "critical"]


def _floor_risk_level(llm_risk: str, intel: dict, high_threat_count: int) -> str:
    """
    Return the higher of the LLM's risk assessment and a deterministic floor
    derived from the day's raw data. The LLM can underestimate risk when it
    lacks context about score thresholds; hard data never lies.

    Escalation rules (applied in order, first match wins the floor):
      critical  - malware captured AND confirmed high-threat IPs present
      high      - malware captured OR confirmed high-threat IPs present
                  OR Suricata fired high-severity sigs (>= 5 distinct sigs)
      medium    - any Suricata alerts OR any OTX-tagged IPs in the top set
      (low)     - baseline, no escalation
    """
    malware_count    = (intel.get("malware") or {}).get("total", 0)
    suricata_total   = (intel.get("suricata") or {}).get("total", 0)
    suricata_sigs    = len((intel.get("suricata") or {}).get("top_signatures") or [])
    top_ips          = intel.get("top_ips") or []
    otx_tagged       = any((t.get("threat_tags") or []) for t in top_ips
                           if any("otx" in tag for tag in (t.get("threat_tags") or [])))

    if malware_count > 0 and high_threat_count > 0:
        floor = "critical"
    elif malware_count > 0 or high_threat_count > 0 or suricata_sigs >= 5:
        floor = "high"
    elif suricata_total > 0 or otx_tagged:
        floor = "medium"
    else:
        floor = "low"

    # Return whichever is higher - LLM or formula
    llm_idx   = _RISK_ORDER.index(llm_risk)   if llm_risk   in _RISK_ORDER else 0
    floor_idx = _RISK_ORDER.index(floor)
    return _RISK_ORDER[max(llm_idx, floor_idx)]


def _write_intel_report(
    es,
    date_str: str,
    since: datetime,
    until: datetime,
    notify: bool = True,
) -> bool:
    """
    Primary report path: build a rich AI-generated daily report from raw event
    intelligence. Works even when no fresh ip_narrative / campaign_summary
    docs exist for the window, because it pulls top IPs from raw events and
    annotates them with whatever enrichment / prior narratives are already
    in ES.

    Falls back to a heartbeat doc if:
      - the day had zero honeypot events (no inputs to summarise), or
      - the LLM call fails / budget is exhausted.
    """
    if es_client.has_report_today(es, date_str):
        log.debug("Daily report for %s already exists - skipping.", date_str)
        return False

    try:
        intel = _assemble_day_intelligence(es, date_str, since, until)
    except RuntimeError as e:
        log.error("%s", e)
        return False  # Leave slot empty - backfill will retry next cycle

    if intel["events"].get("total_events", 0) == 0:
        log.info("No events for %s - writing heartbeat instead.", date_str)
        return _write_heartbeat_report(es, date_str, since, until=until, notify=notify)

    prompt = _build_rich_prompt(intel)

    try:
        text   = gemini_client.generate(prompt)
        result = _parse_llm_json(text)
        if not isinstance(result, dict):
            raise ValueError("LLM returned non-object JSON")
    except gemini_client.DailyBudgetExceeded:
        log.warning("LLM budget exhausted for %s - falling back to heartbeat.", date_str)
        return _write_heartbeat_report(es, date_str, since, until=until, notify=notify)
    except Exception as e:
        err = str(e).lower()
        if "rate limit" in err or "429" in err or "quota" in err or "tokens per" in err:
            log.warning(
                "LLM rate-limited for %s - skipping report (slot stays empty, backfill will retry): %s",
                date_str, e,
            )
            return False  # don't write a heartbeat; let backfill retry next restart
        log.error("Rich report LLM call failed for %s: %s - falling back to heartbeat.", date_str, e)
        return _write_heartbeat_report(es, date_str, since, until=until, notify=notify)

    # Count narratives and campaigns that exist for the day's top IPs.
    # Using the top-IP set (not a time window) means a quiet day where all IPs
    # were already analyzed in a prior cycle still shows accurate counts.
    top_ip_set = {t["ip"] for t in intel.get("top_ips") or []}
    existing_narratives = es_client.get_latest_narrative_per_ip(es, top_ip_set)
    narrative_count  = len(existing_narratives)
    campaign_count   = es_client.count_campaigns_for_ips(es, top_ip_set)

    # Count high-threat IPs from assembled intel (enrichment scores + prior narrative
    # risk levels). This is accurate even on days when no new narratives were written
    # because all active IPs were already in the analysis index from prior cycles.
    high_threat_count = sum(
        1 for t in intel.get("top_ips") or []
        if (t.get("threat_score") or 0) >= config.HIGH_THREAT_THRESHOLD
        or t.get("prior_risk") in ("high", "critical")
    )
    # Fall back to the narrative-window count only if intel produced no top IPs
    # (e.g. ES event query returned nothing useful).
    if high_threat_count == 0 and not intel.get("top_ips"):
        high_threat_count = es_client.count_high_threat_ips_in_window(
            es, since, until, config.HIGH_THREAT_THRESHOLD
        )

    llm_risk  = result.get("risk_level", "low")
    risk_level = _floor_risk_level(llm_risk, intel, high_threat_count)
    if risk_level != llm_risk:
        log.info("Risk level upgraded from LLM '%s' → '%s' by data formula.", llm_risk, risk_level)

    doc = {
        "type":               "daily_report",
        "report_date":        date_str,
        "headline":           result.get("headline", "").strip(),
        "analysis":           result.get("analysis", "").strip(),
        "ttps":               mitre.validate_ttps(result.get("ttps") or []),
        "risk_level":         risk_level,
        "top_ip_count":       high_threat_count,
        "input_narratives":   narrative_count,
        "input_campaigns":    campaign_count,
        "captured_malware":    intel.get("malware") or {},
        "event_summary":       intel.get("events"),
        "new_top_count":       intel.get("new_top_count"),
        "returning_top_count": intel.get("returning_top_count"),
        "top_n_classified":    intel.get("top_n_classified"),
        "top_countries":       [{"country": c, "ip_count": n} for c, n in intel.get("top_countries") or []],
        "model":              gemini_client.active_model(),
        "analyzed_at":        until.isoformat(),
    }
    es_client.write_analysis(es, doc)
    log.info(
        "Daily report written for %s - risk=%s headline='%s'",
        date_str, doc["risk_level"], doc["headline"][:80],
    )
    if notify:
        try:
            alerting.alert_daily_report(
                date_str, doc["risk_level"], doc["headline"], doc.get("analysis", "")
            )
        except Exception as e:
            log.warning("Daily report alert failed: %s", e)
    return True


def _write_heartbeat_report(
    es,
    today_str: str,
    since: datetime,
    until: datetime | None = None,
    notify: bool = True,
) -> bool:
    """
    Last-resort fallback when the LLM path is unavailable or the day had no
    events. Writes a minimal daily_report doc built purely from raw ES
    aggregations, with no LLM call. The 'heartbeat' risk_level signals to
    the UI that this is not a real AI assessment.
    """
    events  = es_client.get_event_summary_since(es, since, until)
    malware = es_client.get_malware_summary_since(es, since, until)

    total    = events.get("total_events", 0)
    uniq     = events.get("unique_src_ips", 0)
    by_hp    = events.get("by_honeypot", [])
    top_ips  = events.get("top_src_ips", [])
    mw_total = (malware or {}).get("total", 0)

    hp_str  = ", ".join(f"{h['name']}={h['count']}" for h in by_hp) or "no honeypot events"
    top_str = ", ".join(f"{i['ip']} ({i['count']})" for i in top_ips) or "none"

    headline = (
        f"Heartbeat report - {total} events from {uniq} unique IPs; "
        f"no AI analysis available for this window."
    )
    analysis = (
        "AI analysis was unavailable for this window, so this report is a "
        "raw-event heartbeat rather than a SOC digest. Check "
        "`docker logs mirage-ai-engine` for the underlying error.\n\n"
        f"Events by honeypot: {hp_str}.\n"
        f"Top source IPs (by event count): {top_str}.\n"
        f"Captured malware files in window: {mw_total}.\n"
    )

    doc = {
        "type":             "daily_report",
        "report_date":      today_str,
        "headline":         headline,
        "analysis":         analysis,
        "ttps":             [],
        "risk_level":       "heartbeat",
        "top_ip_count":     0,
        "input_narratives": 0,
        "input_campaigns":  0,
        "captured_malware": malware or {},
        "event_summary":    events,
        "degraded":         True,
        "model":            "none",
        "analyzed_at":      (until or datetime.now(timezone.utc)).isoformat(),
    }
    es_client.write_analysis(es, doc)
    log.warning(
        "Daily heartbeat report written for %s (LLM unavailable; %d raw events).",
        today_str, total,
    )
    if notify:
        try:
            alerting.alert_daily_report(today_str, "heartbeat", headline, analysis)
        except Exception as e:
            log.warning("Heartbeat report alert failed: %s", e)
    return True


# Public entry points

def generate_daily_report(es) -> bool:
    """
    Generate today's daily report if one doesn't already exist.
    Returns True if written, False if skipped.
    """
    now       = datetime.now(timezone.utc)
    today_str = now.strftime("%Y-%m-%d")

    if es_client.has_report_today(es, today_str):
        log.debug("Daily report for %s already exists - skipping.", today_str)
        return False

    since = now - timedelta(hours=24)
    return _write_intel_report(es, today_str, since, until=now, notify=True)


def backfill_missing_reports(es, max_days: int = 14) -> int:
    """
    Fill the *contiguous* gap of missing reports immediately before today.
    Walks backward from yesterday and stops at the first day that already
    has a report - so older isolated gaps are NOT regenerated.

    This matches the operator intent: "fill from where the system stopped"
    rather than "rewrite arbitrary missing days in history".
    Capped at `max_days` so a never-existed-before install doesn't trigger
    an unbounded backfill.
    """
    today   = datetime.now(timezone.utc).date()
    written = 0
    for days_ago in range(1, max_days + 1):
        target   = today - timedelta(days=days_ago)
        date_str = target.strftime("%Y-%m-%d")
        if es_client.has_report_today(es, date_str):
            break  # contiguous gap ends here - don't touch older days
        until = datetime.combine(target, datetime.min.time(), tzinfo=timezone.utc).replace(hour=23)
        since = until - timedelta(hours=24)
        try:
            ok = _write_intel_report(es, date_str, since, until=until, notify=False)
            if ok:
                written += 1
            else:
                log.warning("Backfill for %s skipped (rate-limited or no data) - will retry.", date_str)
                break  # stop; retrying later dates won't help if tokens are exhausted
        except Exception as e:
            log.error("Backfill failed for %s: %s", date_str, e)
    if written:
        log.info("Backfilled %d missing daily report(s) (contiguous gap).", written)
    return written
