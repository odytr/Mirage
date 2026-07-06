"""VirusTotal file submission for samples not found by hash lookup.

Only called when a file returns 404 from the hash endpoint (genuinely novel).

Flow is non-blocking: submit() uploads the bytes and returns the analysis_id
immediately (no in-line polling - VT free-tier analysis often takes minutes,
and we don't want to stall the watcher thread). check_analysis() is a single,
non-blocking poll the malware watcher calls on later backfill cycles to see if
VT has finished; once it has, the record is updated with the verdict.

Rate limits: VT free tier allows ~4 file submissions/minute. We use only the
first configured key for submissions (hash lookups rotate across all keys).
"""

import logging
from pathlib import Path

import requests

from .. import config
from .utils import API_TIMEOUT

log = logging.getLogger(__name__)

BASE            = "https://www.virustotal.com/api/v3"
MAX_FILE_BYTES  = 32 * 1024 * 1024   # VT hard limit


def submit(file_path: str | Path) -> dict:
    """Upload a file to VirusTotal and return immediately (non-blocking).

    Returns {"vt_submitted": True, "vt_analysis_id": <id>} on a successful
    upload - the verdict is fetched later by check_analysis(). Returns an empty
    dict on any failure so the caller treats it as a no-op.
    """
    keys = config.VIRUSTOTAL_KEYS
    if not keys:
        return {}

    path = Path(file_path)
    try:
        size = path.stat().st_size
    except OSError:
        return {}

    if size == 0:
        return {}

    if size > MAX_FILE_BYTES:
        log.warning("VT submit: %s is too large (%d bytes), skipping", path.name, size)
        return {}

    key = keys[0]

    try:
        with open(path, "rb") as fh:
            resp = requests.post(
                f"{BASE}/files",
                headers={"x-apikey": key},
                files={"file": (path.name, fh)},
                timeout=60,
            )
    except Exception as exc:
        log.warning("VT submit: upload failed for %s: %s", path.name, exc)
        return {}

    if resp.status_code == 429:
        log.warning("VT submit: rate-limited, skipping %s", path.name)
        return {}

    if not resp.ok:
        log.warning("VT submit: HTTP %d for %s", resp.status_code, path.name)
        return {}

    analysis_id = resp.json().get("data", {}).get("id", "")
    if not analysis_id:
        return {}

    log.info("VT submit: queued %s → analysis %s (verdict pending)", path.name, analysis_id[:20])
    return {"vt_submitted": True, "vt_analysis_id": analysis_id}


def check_analysis(analysis_id: str) -> dict:
    """Single non-blocking poll of a pending analysis.

    Returns the parsed VT result dict once the analysis is completed, or an
    empty dict if it's still running, errored, or rate-limited (caller retries
    on the next backfill cycle). Counts come straight from the analysis stats
    (reliable the moment it completes); family/file-type/tags are enriched via
    the hash lookup, which may lag slightly behind but only adds detail.
    """
    keys = config.VIRUSTOTAL_KEYS
    if not keys or not analysis_id:
        return {}

    try:
        resp = requests.get(
            f"{BASE}/analyses/{analysis_id}",
            headers={"x-apikey": keys[0]},
            timeout=API_TIMEOUT,
        )
    except Exception as exc:
        log.debug("VT check_analysis %s failed: %s", analysis_id[:16], exc)
        return {}

    if not resp.ok:
        return {}

    data  = resp.json().get("data", {})
    attrs = data.get("attributes", {})
    if attrs.get("status") != "completed":
        return {}

    stats = attrs.get("stats", {})
    result = {
        "vt_detection_count": stats.get("malicious", 0),
        "vt_total_engines":   sum(v for v in stats.values() if isinstance(v, int)),
    }

    # Enrich with family / file type / tags via the hash report when available.
    sha256 = data.get("meta", {}).get("file_info", {}).get("sha256")
    if sha256:
        from .virustotal_hash import lookup
        report = lookup(sha256)
        # Prefer the hash report's counts only if it actually returned data;
        # otherwise keep the analysis-stats counts (hash may not have propagated).
        if report.get("vt_total_engines", 0) > 0:
            result.update(report)
        else:
            for k in ("vt_malware_family", "vt_file_type", "vt_tags"):
                if report.get(k):
                    result[k] = report[k]

    if result.get("vt_detection_count", 0) > 0 or result.get("vt_malware_family"):
        log.info("VT analysis %s completed - %d detections, family=%s",
                 analysis_id[:16], result.get("vt_detection_count", 0),
                 result.get("vt_malware_family"))
    else:
        log.info("VT analysis %s completed - no detections (novel/clean)", analysis_id[:16])
    return result
