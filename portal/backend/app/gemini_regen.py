"""
On-demand report regeneration for heartbeat reports.

Provider cascade (all via stdlib urllib - no extra dependencies):
  1. Each GEMINI key in order (sleep 4 s on 429, then skip)
  2. Each GROQ key in order (Groq is OpenAI-compatible; rarely rate-limited for one-shot calls)

This means even when the ai-engine has exhausted today's Gemini quota, the
portal can still regenerate a heartbeat using one of the three Groq keys.
"""

import json
import logging
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta

from . import config

log = logging.getLogger(__name__)

_GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "{model}:generateContent?key={key}"
)
_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


class NoKeysConfigured(Exception):
    pass


class AllKeysFailed(Exception):
    pass


def _call_gemini(prompt: str, api_key: str) -> str:
    url = _GEMINI_URL.format(model=config.GEMINI_MODEL, key=api_key)
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 2048},
    }).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read())
    return data["candidates"][0]["content"]["parts"][0]["text"]


def _call_groq(prompt: str, api_key: str) -> str:
    from openai import OpenAI
    client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
    completion = client.chat.completions.create(
        model=config.GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.4,
        max_tokens=2048,
    )
    return completion.choices[0].message.content or ""


def generate(prompt: str) -> str:
    """
    Try Gemini keys first, then Groq keys.
    On 429 sleep 4 s and skip to the next key rather than failing immediately.
    Raises AllKeysFailed only when every available key has been tried.
    """
    gemini_keys = config.GEMINI_KEYS
    groq_keys   = [k for k in [
        config.GROQ_API_KEY,
        getattr(config, "GROQ_API_KEY1", ""),
        getattr(config, "GROQ_API_KEY2", ""),
    ] if k]

    if not gemini_keys and not groq_keys:
        raise NoKeysConfigured("No LLM API keys configured (GEMINI_API_KEY / GROQ_API_KEY)")

    last_exc = None

    for i, key in enumerate(gemini_keys):
        try:
            text = _call_gemini(prompt, key)
            log.info("Report regenerated via Gemini key #%d", i + 1)
            return text
        except urllib.error.HTTPError as e:
            if e.code in (429, 503):
                log.warning("Gemini key #%d rate-limited (%d) - sleeping 4 s then trying next", i + 1, e.code)
                time.sleep(4)
                last_exc = e
            else:
                log.warning("Gemini key #%d HTTP error %d - trying next", i + 1, e.code)
                last_exc = e
        except Exception as e:
            log.warning("Gemini key #%d failed: %s - trying next", i + 1, e)
            last_exc = e

    for i, key in enumerate(groq_keys):
        try:
            text = _call_groq(prompt, key)
            log.info("Report regenerated via Groq key #%d", i + 1)
            return text
        except urllib.error.HTTPError as e:
            if e.code in (429, 503):
                log.warning("Groq key #%d rate-limited (%d) - trying next", i + 1, e.code)
                last_exc = e
            else:
                log.warning("Groq key #%d HTTP error %d - trying next", i + 1, e.code)
                last_exc = e
        except Exception as e:
            log.warning("Groq key #%d failed: %s - trying next", i + 1, e)
            last_exc = e

    raise AllKeysFailed(
        f"All {len(gemini_keys)} Gemini + {len(groq_keys)} Groq key(s) failed"
    ) from last_exc


def _build_prompt(intel: dict) -> str:
    events     = intel["events"]
    top_ips    = intel["top_ips"]
    malware    = intel["malware"]
    geo        = intel["geo"]
    suricata   = intel["suricata"]
    narratives = intel.get("narratives", {})

    ip_lines = "\n".join(
        f"  - {t['ip']} (score {t.get('score', '?')}, country {t.get('country', '?')}, "
        f"events {t.get('events', '?')}, tags: {', '.join(t.get('tags', [])) or 'none'})"
        for t in top_ips[:15]
    )
    geo_lines = "\n".join(
        f"  - {g['country']}: {g['ip_count']} IPs"
        for g in geo[:8]
    )
    sig_lines = "\n".join(f"  - {s}" for s in (suricata or [])[:10]) or "  none"

    # Build behavioral profile section from existing ip_narrative docs
    profile_lines = []
    for t in top_ips[:12]:
        ip  = t["ip"]
        nar = narratives.get(ip)
        if not nar:
            continue
        excerpt = (nar.get("analysis") or "")[:500].replace("\n", " ").strip()
        raw_ttps = nar.get("ttps") or []
        ttp_ids  = [
            (x.get("id") if isinstance(x, dict) else x)
            for x in raw_ttps
        ]
        profile_lines.append(
            f"  [{ip}] risk={nar.get('risk_level', '?')}, "
            f"ttps=[{', '.join(str(x) for x in ttp_ids) or 'none'}]\n"
            f"    {excerpt}"
        )
    profile_section = (
        "\nATTACKER BEHAVIORAL PROFILES (AI-engine analysis):\n" + "\n".join(profile_lines)
        if profile_lines else ""
    )

    return f"""You are a senior SOC analyst. Write a structured JSON daily threat digest
for a honeypot intelligence platform based on the real observed data below.

EVENT SUMMARY (last 24 h):
  Total events : {events.get('total', 0):,}
  Cowrie SSH   : {events.get('cowrie', 0):,}
  Dionaea      : {events.get('dionaea', 0):,}
  Zeek network : {events.get('zeek', 0):,}
  Unique IPs   : {events.get('unique_ips', 0):,}
  High-threat  : {events.get('high_threat', 0)}

TOP ATTACKER IPs:
{ip_lines or '  none'}

GEO BREAKDOWN:
{geo_lines or '  none'}

MALWARE CAPTURES: {malware.get('count', 0)} files
  Families: {', '.join(malware.get('families', [])) or 'none'}

IDS SIGNATURES FIRED:
{sig_lines}{profile_section}

Instructions:
- Base the analysis DIRECTLY on the specific IPs, countries, malware families, and
  attacker behaviours listed above. Do NOT write generic filler.
- Reference specific IPs, attack patterns, and malware families by name.
- The "ttps" list must contain ONLY valid MITRE ATT&CK technique IDs (e.g. "T1110",
  "T1190", "T1059.003"). Do NOT invent names or add a "name" field.
- "risk_level" must be one of: low, medium, high, critical.

Respond with ONLY valid JSON (no markdown fences) matching this schema:
{{
  "headline": "<one-sentence summary referencing specific threats observed>",
  "analysis": "<4-6 paragraph SOC-style analysis grounded in the data above>",
  "risk_level": "low|medium|high|critical",
  "ttps": ["T1110", "T1190", "T1059.003"]
}}"""


def _assemble_intel(es, date_str: str, since: datetime, until: datetime) -> dict:
    from . import es_client as portal_es  # local import to avoid circular

    # Use wildcard index patterns + @timestamp range - avoids dot-vs-dash naming issues
    honeypot_indices = "mirage-cowrie-*,mirage-dionaea-*,mirage-zeek-*"
    time_filter = {"range": {"@timestamp": {"gte": since.isoformat(), "lte": until.isoformat()}}}

    agg_resp = es.search(
        index=honeypot_indices,
        body={
            "size": 0,
            "query": time_filter,
            "track_total_hits": True,
            "aggs": {
                "by_source": {"terms": {"field": "source_type", "size": 10}},
                "top_ips":   {"terms": {"field": "src_ip",     "size": 20}},
                "unique_ips": {"cardinality": {"field": "src_ip"}},
            },
        },
        ignore_unavailable=True,
    )
    total = agg_resp.get("hits", {}).get("total", {}).get("value", 0)
    by_source = {
        b["key"]: b["doc_count"]
        for b in agg_resp.get("aggregations", {}).get("by_source", {}).get("buckets", [])
    }
    top_ip_list = [b["key"] for b in agg_resp.get("aggregations", {}).get("top_ips", {}).get("buckets", [])]
    unique_ips  = agg_resp.get("aggregations", {}).get("unique_ips", {}).get("value", 0)

    # Enrichment for top IPs
    enr_resp = es.search(
        index="mirage-enrichment",
        body={
            "size": 20,
            "query": {"terms": {"ip": top_ip_list}},
            "_source": ["ip", "threat_score", "country", "threat_tags", "event_count"],
        },
        ignore_unavailable=True,
    ) if top_ip_list else {"hits": {"hits": []}}
    enrichment = {h["_source"]["ip"]: h["_source"] for h in enr_resp["hits"]["hits"]}
    high_threat = sum(1 for e in enrichment.values() if (e.get("threat_score") or 0) >= 60)

    top_ips_out = [
        {
            "ip":      ip,
            "score":   enrichment.get(ip, {}).get("threat_score"),
            "country": enrichment.get(ip, {}).get("country"),
            "events":  enrichment.get(ip, {}).get("event_count"),
            "tags":    enrichment.get(ip, {}).get("threat_tags") or [],
        }
        for ip in top_ip_list
    ]

    # Geo
    geo_resp = es.search(
        index=honeypot_indices,
        body={
            "size": 0,
            "query": time_filter,
            "aggs": {"by_country": {"terms": {"field": "country", "size": 10}}},
        },
        ignore_unavailable=True,
    )
    geo = [
        {"country": b["key"], "ip_count": b["doc_count"]}
        for b in geo_resp.get("aggregations", {}).get("by_country", {}).get("buckets", [])
    ]

    # Malware
    mal_resp = es.search(
        index="mirage-malware",
        body={
            "size": 0,
            "query": time_filter,
            "track_total_hits": True,
            "aggs": {"families": {"terms": {"field": "malware_family", "size": 5}}},
        },
        ignore_unavailable=True,
    )
    mal_count    = mal_resp.get("hits", {}).get("total", {}).get("value", 0)
    mal_families = [b["key"] for b in mal_resp.get("aggregations", {}).get("families", {}).get("buckets", [])]

    # Suricata signatures
    sur_resp = es.search(
        index="mirage-suricata-*",
        body={
            "size": 0,
            "query": time_filter,
            "aggs": {"sigs": {"terms": {"field": "alert.signature", "size": 10}}},
        },
        ignore_unavailable=True,
    )
    suricata = [b["key"] for b in sur_resp.get("aggregations", {}).get("sigs", {}).get("buckets", [])]

    # IP narratives - fetch the latest AI behavioral analysis for each top IP
    narratives: dict = {}
    if top_ip_list:
        try:
            nar_resp = es.search(
                index="mirage-ai-analysis",
                body={
                    "size": min(len(top_ip_list), 20),
                    "query": {
                        "bool": {
                            "must": [
                                {"term":  {"type": "ip_narrative"}},
                                {"terms": {"ip":   top_ip_list}},
                            ]
                        }
                    },
                    "_source": ["ip", "risk_level", "analysis", "ttps"],
                    "collapse": {"field": "ip"},
                    "sort": [{"analyzed_at": {"order": "desc"}}],
                },
                ignore_unavailable=True,
            )
            for h in nar_resp["hits"]["hits"]:
                src = h["_source"]
                ip = src.get("ip")
                if ip:
                    narratives[ip] = src
        except Exception as exc:
            log.warning("Failed to fetch ip_narratives: %s", exc)

    return {
        "events": {
            "total":       total,
            "cowrie":      by_source.get("cowrie", 0),
            "dionaea":     by_source.get("dionaea", 0),
            "zeek":        by_source.get("zeek", 0),
            "unique_ips":  unique_ips,
            "high_threat": high_threat,
        },
        "top_ips":   top_ips_out,
        "narratives": narratives,
        "geo":       geo,
        "malware":   {"count": mal_count, "families": mal_families},
        "suricata":  suricata,
    }


def regenerate_report(date_str: str) -> dict:
    """
    Delete the existing heartbeat report for date_str, call Gemini with rotating
    keys to generate a real SOC digest, write it to ES, and return the new doc.
    """
    from elasticsearch import Elasticsearch
    from . import config as app_config

    es = Elasticsearch(
        f"http://{app_config.ES_HOST}:{app_config.ES_PORT}",
        basic_auth=(app_config.ES_USER, app_config.ES_PASSWORD),
        request_timeout=30,
    )

    # Reconstruct the 24-hour window for this date
    try:
        date_dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError as e:
        raise ValueError(f"Invalid date format '{date_str}': {e}")
    since = date_dt
    until = date_dt + timedelta(hours=24)

    intel = _assemble_intel(es, date_str, since, until)

    if intel["events"]["total"] == 0:
        raise ValueError(f"No events found for {date_str} - cannot regenerate report.")

    prompt = _build_prompt(intel)
    raw    = generate(prompt)

    # Strip optional markdown fences the model sometimes adds
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        text = text.rsplit("```", 1)[0]

    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        import re
        m = re.search(r'\{.*\}', text, re.DOTALL)
        if not m:
            raise ValueError(f"LLM returned non-JSON: {text[:200]}")
        result = json.loads(m.group())

    # Normalise TTPs - model may return plain strings ["T1110"] or dicts [{"id":...}]
    import re as _re
    raw_ttps = result.get("ttps") or []
    ttps: list[dict] = []
    seen_ids: set[str] = set()
    for item in raw_ttps:
        if isinstance(item, dict):
            tid = (item.get("id") or "").strip().upper()
        else:
            tid = str(item).strip().upper()
        tid = _re.sub(r"\s+", "", tid)
        if not _re.match(r"^T\d{4}(\.\d{3})?$", tid):
            continue
        if tid in seen_ids:
            continue
        seen_ids.add(tid)
        # Use name/tactic from dict if present and non-trivial, else leave as ID
        name   = (item.get("name", "") if isinstance(item, dict) else "") or tid
        tactic = (item.get("tactic", "") if isinstance(item, dict) else "") or "Unknown"
        ttps.append({"id": tid, "name": name, "tactic": tactic})

    now = datetime.now(timezone.utc)
    doc = {
        "type":             "daily_report",
        "report_date":      date_str,
        "headline":         result.get("headline", "").strip(),
        "analysis":         result.get("analysis", "").strip(),
        "ttps":             ttps,
        "risk_level":       result.get("risk_level", "low"),
        "top_ip_count":     intel["events"]["high_threat"],
        "input_narratives": len(intel.get("narratives", {})),
        "input_campaigns":  0,
        "top_countries":    intel["geo"][:5],
        "event_summary":    intel["events"],
        "model":            f"{config.GEMINI_MODEL} (on-demand regen)",
        "analyzed_at":      now.isoformat(),
    }

    # Wipe all existing daily_report docs for this date, then write the new one
    es.delete_by_query(
        index=app_config.ANALYSIS_INDEX,
        body={"query": {"bool": {"must": [
            {"term": {"type":        "daily_report"}},
            {"term": {"report_date": date_str}},
        ]}}},
        refresh=True,
    )
    es.index(index=app_config.ANALYSIS_INDEX, document=doc, refresh=True)

    log.info("Regenerated report for %s - risk=%s headline=%r",
             date_str, doc["risk_level"], doc["headline"][:60])
    return doc
