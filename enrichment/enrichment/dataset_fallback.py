"""Offline dataset fallback for GreyNoise classification.

Loaded once at startup from datasets/scanned_dataset.csv. Used when the
GreyNoise community API quota is exhausted (429). The dataset provides
crowdsec_is_malicious and risk_level which we map to a GreyNoise-style
classification.
"""

import csv
import logging
import os

log = logging.getLogger(__name__)

# ip -> {"gn_classification": str}
_INDEX: dict[str, dict] = {}
_loaded = False

_DATASET_PATH = os.path.join(
    os.path.dirname(__file__), "..", "datasets", "scanned_dataset.csv"
)


def _load() -> None:
    global _loaded
    path = os.path.abspath(_DATASET_PATH)
    if not os.path.exists(path):
        log.warning("GreyNoise fallback dataset not found at %s", path)
        _loaded = True
        return
    count = 0
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if row.get("is_ip") != "1":
                continue
            ip = row.get("ioc", "").strip()
            if not ip:
                continue
            _INDEX[ip] = _classify(row)
            count += 1
    log.info("GreyNoise fallback dataset loaded: %d IPs", count)
    _loaded = True


def _classify(row: dict) -> dict:
    crowdsec_malicious = row.get("crowdsec_is_malicious", "0") == "1"
    risk_level = int(row.get("risk_level") or 0)

    if crowdsec_malicious or risk_level >= 4:
        classification = "malicious"
    elif risk_level == 0 and row.get("label", "1") == "0":
        classification = "benign"
    else:
        classification = "unknown"

    return {"gn_classification": classification, "gn_is_bot": False, "_from_dataset": True}


def lookup(ip: str) -> dict | None:
    """Return a GreyNoise-shaped dict for ip if present in the dataset, else None."""
    if not _loaded:
        _load()
    return _INDEX.get(ip)
