"""
Analysis logic - prompt building, grouping, and response parsing.

Two analysis modes:
  1. Per-IP narrative (analyze_ip_batch): for high-threat IPs individually.
     Up to IP_BATCH_SIZE IPs per Gemini call to keep prompt size manageable.
  2. Campaign summary (analyze_campaign): for groups of IPs that share
     country + primary threat tag, suggesting coordinated or infrastructure-level
     activity rather than independent scanners.
"""

import json
import logging
from collections import defaultdict

from . import config, gemini_client, mitre

log = logging.getLogger(__name__)


# Prefixes for tags that reflect geo/infra facts rather than threat signals.
# These are excluded from the primary grouping key so campaign groups capture
# actual threat similarities, not just "these IPs are all in China".
_INFRA_TAG_PREFIXES = ("ipinfo:", "shodan:ports", "country:")


def _compact(doc: dict) -> dict:
    """
    Trim an enrichment doc to just the fields a model needs for analysis.
    Omits raw API blobs and lookup metadata that add noise to the prompt.
    """
    return {k: v for k, v in {
        "ip":                doc.get("ip"),
        "country":           doc.get("country"),
        "org":               doc.get("org"),
        "threat_score":      doc.get("threat_score"),
        "threat_tags":       doc.get("threat_tags") or [],
        "vt_malicious":      doc.get("vt_malicious"),
        "abuse_score":       doc.get("abuse_score"),
        "gn_classification": doc.get("gn_classification"),
        "gn_name":           doc.get("gn_name"),
        "otx_pulse_count":   doc.get("otx_pulse_count"),
        "mb_malware_families": doc.get("mb_malware_families"),
        "shodan_ports":        doc.get("shodan_ports"),
        "shodan_vulns":        doc.get("shodan_vulns"),
        "suricata_signatures": doc.get("suricata_signatures") or None,
        "captured_files":      doc.get("captured_files") or None,
    }.items() if v is not None}


def _strip_fences(text: str) -> str:
    """Remove markdown code fences if Gemini wraps its JSON response in them."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1]
        text = text.rsplit("```", 1)[0]
    return text.strip()


def analyze_ip_batch(docs: list[dict]) -> list[dict]:
    """
    Send a batch of enriched IP docs to Gemini and get per-IP narratives.
    Returns list of dicts: [{"ip": "...", "analysis": "...", "risk_level": "..."}, ...]

    Empty list is returned if the API call fails or the response can't be parsed -
    the worker logs the error and continues; no analysis is preferable to a crash.
    """
    ip_data = [_compact(d) for d in docs]

    prompt = (
        "You are a threat intelligence analyst reviewing honeypot sensor data.\n"
        "The following IPs attacked our honeypot sensors. For each IP, write a concise\n"
        "2-3 sentence threat narrative covering: threat category, observed behavior and\n"
        "likely objectives, and any notable indicators (malware families, botnets, CVEs).\n\n"
        f"IP data:\n{json.dumps(ip_data, indent=2)}\n\n"
        "Also identify the MITRE ATT&CK Enterprise technique IDs (e.g. T1110, T1059.004) "
        "that best describe the observed behavior. Use only real technique IDs in the format "
        "TXXXX or TXXXX.XXX - do not invent IDs.\n\n"
        "Respond ONLY with a valid JSON array, one object per IP:\n"
        '[{"ip": "1.2.3.4", "analysis": "...", "risk_level": "low|medium|high|critical", '
        '"confidence": 85, "false_positive_probability": 10, "ttps": ["T1110", "T1078"]}]\n\n'
        "risk_level: low (score<30), medium (30-59), high (60-79), critical (>=80)\n"
        "confidence: integer 0-100 reflecting certainty of the assessment "
        "(100 = strong multi-source confirmation, 50 = moderate, 20 = limited data)\n"
        "false_positive_probability: integer 0-100 - likelihood this is NOT a real threat "
        "(0 = definitely malicious, 100 = almost certainly benign). "
        "Flag high FP (>50) for: Shadowserver, Shodan, university/research orgs, known security vendors.\n"
        "If suricata_signatures is present and non-empty for an IP, reference the specific IDS signatures "
        "in your analysis narrative and use them to inform the risk_level and confidence scores.\n"
        "If mb_malware_families is present and non-empty for an IP, explicitly name those malware "
        "family/families in your analysis narrative (e.g. 'delivered Mirai', 'dropped Emotet').\n"
        "If captured_files is present, the honeypot captured actual malware binaries from this IP. "
        "You MUST include a sentence in the narrative naming each captured family, the number "
        "of files, and the VirusTotal detection ratio (vt_detections/vt_total). High ratios "
        "(>50/?) confirm active malware delivery and should drive risk_level=critical."
    )

    try:
        text = gemini_client.generate(prompt)
        results = json.loads(_strip_fences(text))
        if not isinstance(results, list):
            log.warning("IP batch response was not a JSON array - skipping.")
            return []
        for item in results:
            raw_ttps = item.pop("ttps", []) or []
            item["ttps"] = mitre.validate_ttps(raw_ttps)
        return results
    except gemini_client.DailyBudgetExceeded:
        raise  # propagate up to worker so it stops the cycle cleanly
    except Exception as e:
        log.error("Failed to parse IP batch response: %s", e)
        return []


def analyze_campaign(group_key: str, docs: list[dict]) -> dict | None:
    """
    Send a group of related IPs to Gemini and get a campaign-level summary.
    Returns a dict or None on failure.
    """
    ip_data = [_compact(d) for d in docs]
    parts = group_key.split(":", 1)
    country   = parts[0]
    shared_tag = parts[1] if len(parts) > 1 else "unknown"

    prompt = (
        f"You are a threat intelligence analyst reviewing honeypot sensor data.\n"
        f"The following {len(docs)} IPs were observed attacking our sensors. They share\n"
        f"common attributes: country={country}, primary threat indicator={shared_tag}.\n\n"
        f"Attacker data:\n{json.dumps(ip_data, indent=2)}\n\n"
        "Write a 3-4 sentence campaign summary covering: likely campaign or actor profile,\n"
        "common tactics and techniques observed across the group, and recommended defensive action.\n\n"
        "Also identify the MITRE ATT&CK Enterprise technique IDs (e.g. T1110, T1059.004) "
        "that best describe the observed behavior. Use only real technique IDs in the format "
        "TXXXX or TXXXX.XXX - do not invent IDs.\n\n"
        "Respond ONLY with valid JSON:\n"
        f'{{"group_key": "{group_key}", "analysis": "...", '
        '"ttps": ["T1110", "T1078"], "risk_level": "low|medium|high|critical", '
        '"confidence": 85, "false_positive_probability": 10}}\n\n'
        "confidence: integer 0-100 reflecting certainty of the campaign assessment\n"
        "false_positive_probability: integer 0-100 - likelihood this campaign is benign "
        "(0 = clearly malicious coordinated attack, 100 = likely internet background noise / research scanners)"
    )

    try:
        text = gemini_client.generate(prompt)
        result = json.loads(_strip_fences(text))
        if not isinstance(result, dict):
            log.warning("Campaign response for %s was not a JSON object - skipping.", group_key)
            return None
        raw_ttps = result.pop("ttps", []) or []
        result["ttps"] = mitre.validate_ttps(raw_ttps)
        return result
    except gemini_client.DailyBudgetExceeded:
        raise
    except Exception as e:
        log.error("Failed to parse campaign response for %s: %s", group_key, e)
        return None


def group_for_campaigns(docs: list[dict]) -> list[tuple[str, list[dict]]]:
    """
    Group IP docs by country + primary threat tag.
    Only groups with >= MIN_GROUP_SIZE IPs are returned.

    The grouping key is `country:top_threat_tag`. Infrastructure tags
    (ipinfo:*, shodan:ports, country:*) are skipped when selecting the
    top tag so the grouping reflects actual threat signal similarity.
    """
    groups: dict[str, list[dict]] = defaultdict(list)

    for doc in docs:
        country = doc.get("country") or "unknown"
        tags    = doc.get("threat_tags") or []
        top_tag = next(
            (t for t in tags if not any(t.startswith(p) for p in _INFRA_TAG_PREFIXES)),
            tags[0] if tags else "unknown",
        )
        groups[f"{country}:{top_tag}"].append(doc)

    return [
        (key, group)
        for key, group in groups.items()
        if len(group) >= config.MIN_GROUP_SIZE
    ]
