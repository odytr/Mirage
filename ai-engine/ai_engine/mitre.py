"""
MITRE ATT&CK lookup - loads enterprise-attack.json once at startup and
exposes validate_ttps() to enrich and validate technique IDs returned by Gemini.

Only Enterprise ATT&CK techniques are covered (no mobile/ICS), which is the
correct scope for the honeypot traffic Mirage captures.
"""

import json
import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

_STIX_PATH = Path("/app/enterprise-attack.json")

# Tactic shortname → display name (kill_chain_phase names from STIX)
_TACTIC_NAMES = {
    "initial-access":        "Initial Access",
    "execution":             "Execution",
    "persistence":           "Persistence",
    "privilege-escalation":  "Privilege Escalation",
    "defense-evasion":       "Defense Evasion",
    "credential-access":     "Credential Access",
    "discovery":             "Discovery",
    "lateral-movement":      "Lateral Movement",
    "collection":            "Collection",
    "command-and-control":   "Command and Control",
    "exfiltration":          "Exfiltration",
    "impact":                "Impact",
    "reconnaissance":        "Reconnaissance",
    "resource-development":  "Resource Development",
}

# Tactic → background color class (Tailwind) for the portal badges
TACTIC_COLORS = {
    "Initial Access":        "bg-red-500/15 text-red-400 border-red-500/20",
    "Execution":             "bg-orange-500/15 text-orange-400 border-orange-500/20",
    "Persistence":           "bg-yellow-500/15 text-yellow-400 border-yellow-500/20",
    "Privilege Escalation":  "bg-amber-500/15 text-amber-400 border-amber-500/20",
    "Defense Evasion":       "bg-lime-500/15 text-lime-400 border-lime-500/20",
    "Credential Access":     "bg-emerald-500/15 text-emerald-400 border-emerald-500/20",
    "Discovery":             "bg-teal-500/15 text-teal-400 border-teal-500/20",
    "Lateral Movement":      "bg-cyan-500/15 text-cyan-400 border-cyan-500/20",
    "Collection":            "bg-sky-500/15 text-sky-400 border-sky-500/20",
    "Command and Control":   "bg-blue-500/15 text-blue-400 border-blue-500/20",
    "Exfiltration":          "bg-violet-500/15 text-violet-400 border-violet-500/20",
    "Impact":                "bg-purple-500/15 text-purple-400 border-purple-500/20",
    "Reconnaissance":        "bg-fuchsia-500/15 text-fuchsia-400 border-fuchsia-500/20",
    "Resource Development":  "bg-pink-500/15 text-pink-400 border-pink-500/20",
}

_DEFAULT_COLOR = "bg-accent-500/15 text-accent-400 border-accent-500/20"

# Internal lookup: {"T1110": {"name": "Brute Force", "tactic": "Credential Access"}, ...}
_db: dict[str, dict] = {}


def _load() -> None:
    """Parse enterprise-attack.json and populate _db. Called once at import time."""
    if not _STIX_PATH.exists():
        log.warning("enterprise-attack.json not found at %s - MITRE validation disabled.", _STIX_PATH)
        return

    try:
        data = json.loads(_STIX_PATH.read_text())
    except Exception as e:
        log.error("Failed to parse enterprise-attack.json: %s", e)
        return

    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        # Extract ATT&CK ID (e.g. T1110 or T1110.003)
        attack_id = next(
            (ref["external_id"] for ref in obj.get("external_references", [])
             if ref.get("source_name") == "mitre-attack"),
            None,
        )
        if not attack_id:
            continue

        # Primary tactic - use the first kill chain phase
        phases = obj.get("kill_chain_phases", [])
        tactic_short = phases[0]["phase_name"] if phases else "unknown"
        tactic = _TACTIC_NAMES.get(tactic_short, tactic_short.replace("-", " ").title())

        _db[attack_id] = {
            "id":     attack_id,
            "name":   obj.get("name", ""),
            "tactic": tactic,
        }

    log.info("MITRE ATT&CK database loaded - %d techniques indexed.", len(_db))


def validate_ttps(ids: list[str]) -> list[dict]:
    """
    Validate a list of technique IDs returned by Gemini.
    Returns enriched dicts for valid IDs; silently drops anything not in the dataset.
    Deduplicates by ID.
    """
    if not _db:
        # Dataset not loaded - return minimal dicts so the pipeline doesn't break
        seen = set()
        out = []
        for raw in ids:
            tid = raw.strip().upper()
            if tid and tid not in seen:
                seen.add(tid)
                out.append({"id": tid, "name": tid, "tactic": "Unknown"})
        return out

    seen: set[str] = set()
    result: list[dict] = []

    for raw in ids:
        # Normalise - Gemini sometimes returns lowercase or with spaces
        tid = re.sub(r"\s+", "", raw).upper()
        if not re.match(r"^T\d{4}(\.\d{3})?$", tid):
            log.debug("Dropped invalid ATT&CK ID format: %r", raw)
            continue
        if tid in seen:
            continue
        seen.add(tid)
        entry = _db.get(tid)
        if entry:
            result.append(entry)
        else:
            log.debug("Dropped unknown ATT&CK ID: %s", tid)

    return result


def tactic_color(tactic: str) -> str:
    """Return the Tailwind color class for a tactic name."""
    return TACTIC_COLORS.get(tactic, _DEFAULT_COLOR)


# Load on import - happens once when the worker process starts.
_load()
