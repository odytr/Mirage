"""
Sigma detection rule generation - one optional LLM call per high-threat IP narrative.

Enabled by SIGMA_ENABLED=true in .env. Disabled by default to preserve the daily
LLM call budget. When enabled, fires after each ip_narrative is written.

The generated YAML follows the Sigma 1.0 specification and can be converted to
Elasticsearch Query DSL, Splunk SPL, or any other SIEM format via sigma-cli.
"""

import logging

from . import gemini_client
from .analyzer import _strip_fences

log = logging.getLogger(__name__)


def generate_sigma_rule(ip: str, analysis: str, ttps: list[dict]) -> str | None:
    """
    Generate a Sigma detection rule YAML for the given IP narrative.

    Returns raw YAML string, or None if generation fails.
    Propagates DailyBudgetExceeded so the worker can stop cleanly.
    """
    ttp_ids = [t["id"] for t in ttps] if ttps else []
    ttp_str = ", ".join(ttp_ids) if ttp_ids else "none identified"

    prompt = (
        f"You are a detection engineer writing Sigma rules for a honeypot intelligence platform.\n\n"
        f"An attacker at IP {ip} was analyzed. Threat summary:\n{analysis}\n\n"
        f"MITRE ATT&CK techniques: {ttp_str}\n\n"
        "Write a valid Sigma 1.0 rule YAML that detects this attacker's behavior in a SIEM.\n"
        "Requirements:\n"
        "- title: mention the IP and primary attack method (e.g. 'SSH Brute Force from 1.2.3.4')\n"
        "- id: generate a realistic UUID (e.g. a1b2c3d4-e5f6-7890-abcd-ef1234567890)\n"
        "- status: experimental\n"
        "- logsource: pick the most relevant product/service for the attack (auth, ssh, web, smb, etc.)\n"
        "- detection: include a realistic selection with the attacker IP and key indicators\n"
        "- level: map to the risk level of the threat (critical/high/medium/low)\n"
        "- tags: include the ATT&CK technique IDs in the format 'attack.tXXXX'\n"
        "- falsepositives: list at least one realistic false positive scenario\n\n"
        "Example structure (adapt fields to fit the actual attack):\n"
        "title: SSH Brute Force from 1.2.3.4\n"
        "id: a1b2c3d4-e5f6-7890-abcd-ef1234567890\n"
        "status: experimental\n"
        "description: Detects brute-force SSH login attempts from attacker 1.2.3.4\n"
        "logsource:\n"
        "    product: linux\n"
        "    service: auth\n"
        "detection:\n"
        "    selection:\n"
        "        SourceAddress: '1.2.3.4'\n"
        "        EventID:\n"
        "            - 4625\n"
        "    timeframe: 1m\n"
        "    condition: selection | count() > 10\n"
        "falsepositives:\n"
        "    - Legitimate admin from this IP\n"
        "level: high\n"
        "tags:\n"
        "    - attack.t1110\n"
        "    - attack.credential_access\n\n"
        "Respond ONLY with the raw YAML - no markdown fences, no preamble, no explanation."
    )

    try:
        yaml_text = _strip_fences(gemini_client.generate(prompt))
        log.info("Sigma rule generated for %s (%d bytes)", ip, len(yaml_text))
        return yaml_text
    except gemini_client.DailyBudgetExceeded:
        raise
    except Exception as e:
        log.warning("Sigma generation failed for %s: %s", ip, e)
        return None
