"""YARA-based static analysis for captured malware files.

Compiles all .yar / .yara rule files from the yara-rules/ directory once at
first use and caches the compiled ruleset. Gracefully degrades to a no-op if
yara-python is not installed or no rule files exist.
"""

import logging
from pathlib import Path

log = logging.getLogger(__name__)

RULES_DIR = Path(__file__).parent.parent / "yara-rules"

try:
    import yara as _yara
    _YARA_AVAILABLE = True
except ImportError:
    _yara = None
    _YARA_AVAILABLE = False
    log.warning("yara-python not installed - YARA scanning disabled")

_compiled_rules = None


def _load() -> object | None:
    global _compiled_rules
    if _compiled_rules is not None:
        return _compiled_rules
    if not _YARA_AVAILABLE:
        return None

    rule_files = sorted(RULES_DIR.glob("*.yar")) + sorted(RULES_DIR.glob("*.yara"))
    if not rule_files:
        log.warning("YARA: no rule files found in %s", RULES_DIR)
        return None

    try:
        filepaths = {f.stem: str(f) for f in rule_files}
        _compiled_rules = _yara.compile(filepaths=filepaths)
        log.info("YARA: compiled %d rule file(s) (%s)",
                 len(rule_files), ", ".join(f.name for f in rule_files))
        return _compiled_rules
    except Exception as exc:
        log.error("YARA: rule compilation failed: %s", exc)
        return None


def scan(file_path: str | Path) -> dict:
    """Scan a file and return YARA match metadata.

    Returns::

        {
            "yara_matches": ["Mirai_Botnet", "ELF_Dropper"],  # rule names hit
            "yara_family":  "Mirai",                          # best-guess family
        }

    Always returns the dict structure even on error so callers need no guard.
    """
    empty = {"yara_matches": [], "yara_family": None}
    rules = _load()
    if not rules:
        return empty

    try:
        matches = rules.match(str(file_path), timeout=30)
    except Exception as exc:
        # TimeoutError is a subclass of yara.Error
        log.warning("YARA: scan failed for %s: %s", Path(file_path).name, exc)
        return empty

    if not matches:
        return empty

    names = [m.rule for m in matches]

    # Derive family: prefer explicit meta.family, fall back to rule name
    family = None
    for m in matches:
        meta_family = m.meta.get("family") or m.meta.get("malware_family")
        if meta_family:
            family = str(meta_family)
            break
    if not family and names:
        # Strip generic prefixes and prettify: "ELF_Dropper" → "ELF Dropper"
        family = names[0].replace("_", " ").strip()

    log.info("YARA: %s matched %s → family=%s",
             Path(file_path).name, names, family)

    return {"yara_matches": names, "yara_family": family}
