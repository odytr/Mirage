"""IOC Reporting router - submit IPs to AbuseIPDB and hashes to MalwareBazaar.

Endpoints:
  GET  /api/submit/candidates/ips      Enriched IPs ready to review
  GET  /api/submit/candidates/hashes   Captured malware hashes ready to review
  GET  /api/submit/scanners            Known scanner list
  POST /api/submit/ip                  Submit IP to AbuseIPDB
  POST /api/submit/hash                Submit hash to MalwareBazaar
  GET  /api/submit/history             Past submissions
"""

import logging
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from .. import config, es_client, scanners
from ..auth import CurrentUser, CurrentEditor
from ..db import session_scope
from ..models import Report

router = APIRouter(prefix="/api/submit", tags=["submit"])
log = logging.getLogger(__name__)

# AbuseIPDB categories relevant to honeypot attacks
_CATEGORIES = {
    9:  "Open Proxy",
    14: "Port Scan",
    15: "Hacking",
    18: "Brute-Force",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}

_ABUSEIPDB_REPORT_URL   = "https://api.abuseipdb.com/api/v2/report"
_MALWAREBAZAAR_SUBMIT_URL = "https://mb-api.abuse.ch/api/v1/"


def _auto_categories(threat_tags: list[str], event_sources: list[str]) -> list[int]:
    cats: set[int] = set()
    tags_str = " ".join(threat_tags).lower()
    sources  = [s.lower() for s in event_sources]

    if any("cowrie" in s for s in sources):
        cats.update([22, 18])
    if any("dionaea" in s for s in sources):
        cats.update([14, 15])
    if any(s in ("suricata", "web", "zeek") for s in sources):
        cats.add(21)
    if "tor-exit-node" in tags_str:
        cats.add(9)
    if "vt:malicious" in tags_str:
        cats.add(15)
    if "metadefender:malicious" in tags_str:
        cats.add(20)
    if not cats:
        cats.add(14)
    return sorted(cats)


def _auto_comment(doc: dict, event_sources: list[str]) -> str:
    parts = []
    score = doc.get("threat_score", 0)
    parts.append(f"Threat score {score}/100 detected by Mirage Honeypot Platform.")

    if event_sources:
        parts.append(f"Observed on honeypots: {', '.join(sorted(set(event_sources)))}.")

    tags = [t for t in (doc.get("threat_tags") or [])
            if not any(t.startswith(p) for p in ("ssh ", "cowrie", "honeypot", "monthly"))]
    if tags:
        parts.append(f"Threat intelligence tags: {', '.join(tags[:8])}.")

    abuse = doc.get("abuse_score")
    if abuse:
        parts.append(f"AbuseIPDB confidence: {abuse}/100.")

    vt_mal = doc.get("vt_malicious")
    vt_tot = doc.get("vt_total")
    if vt_mal:
        parts.append(f"VirusTotal: {vt_mal}/{vt_tot} engines malicious.")

    country = doc.get("country_name") or doc.get("country", "")
    org     = doc.get("org", "")
    if country or org:
        parts.append(f"Origin: {', '.join(filter(None, [org, country]))}.")

    return " ".join(parts)


def _already_reported(ioc: str) -> bool:
    with session_scope() as s:
        return s.query(Report).filter(
            Report.ioc == ioc,
            Report.status == "submitted",
        ).first() is not None


def _get_event_sources(ip: str) -> list[str]:
    try:
        stats = es_client.get_ip_event_stats(ip)
        return [k for k, v in stats.items() if isinstance(v, int) and v > 0]
    except Exception:
        return []


# Candidates

@router.get("/scanners")
def list_scanners(_user: CurrentUser):
    return {"scanners": scanners.KNOWN_SCANNERS}


@router.get("/candidates/ips")
def candidate_ips(
    _user: CurrentUser,
    min_score: int = Query(default=40, ge=0, le=100),
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
):
    """Enriched IPs above min_score, annotated with scanner flag and reported status."""
    docs, total = es_client.search_threats(
        page=page, page_size=page_size,
        min_score=min_score,
    )
    already = set()
    iocs = [d.get("ip", "") for d in docs]
    with session_scope() as s:
        rows = s.query(Report.ioc).filter(
            Report.ioc.in_(iocs), Report.status == "submitted"
        ).all()
        already = {r.ioc for r in rows}

    result = []
    for d in docs:
        ip = d.get("ip", "")
        scanner = scanners.detect(
            d.get("org"), d.get("shodan_tags"), d.get("gn_classification")
        )
        result.append({
            **{k: d.get(k) for k in (
                "ip", "threat_score", "country", "country_name", "org",
                "threat_tags", "abuse_score", "vt_malicious", "vt_total",
                "gn_classification", "enriched_at", "first_seen", "last_seen",
            )},
            "scanner":  scanner,
            "reported": ip in already,
            "auto_categories": _auto_categories(
                d.get("threat_tags") or [], _get_event_sources(ip)
            ),
        })
    return {"total": total, "page": page, "items": result}


@router.get("/candidates/hashes")
def candidate_hashes(
    _user: CurrentUser,
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
):
    """Captured malware files, annotated with reported status."""
    docs, total = es_client.get_malware_files(page=page, page_size=page_size)
    iocs = [d.get("sha256", "") for d in docs]
    with session_scope() as s:
        rows = s.query(Report.ioc).filter(
            Report.ioc.in_(iocs), Report.status == "submitted"
        ).all()
        already = {r.ioc for r in rows}

    return {
        "total": total,
        "page": page,
        "items": [{**d, "reported": d.get("sha256", "") in already} for d in docs],
    }


@router.get("/categories")
def list_categories(_user: CurrentUser):
    return {"categories": [{"id": k, "label": v} for k, v in _CATEGORIES.items()]}


# Submission

class IpReportRequest(BaseModel):
    ip:         str
    categories: list[int]
    comment:    str


class BulkIpReportRequest(BaseModel):
    ips:        list[str]
    categories: list[int]
    comment:    str


class HashReportRequest(BaseModel):
    sha256:  str
    comment: str


@router.post("/ip")
def report_ip(req: IpReportRequest, user: CurrentEditor):  # user is a plain str (username)
    if not config.ABUSEIPDB_API_KEY:
        raise HTTPException(status_code=503, detail="ABUSEIPDB_API_KEY not configured")
    if not req.categories:
        raise HTTPException(status_code=422, detail="At least one category required")

    cats_str = ",".join(str(c) for c in req.categories)

    try:
        resp = httpx.post(
            _ABUSEIPDB_REPORT_URL,
            headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
            data={"ip": req.ip, "categories": cats_str, "comment": req.comment},
            timeout=15,
        )
        body = resp.json() if resp.content else {}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"AbuseIPDB unreachable: {e}")

    status = "submitted" if resp.status_code in (200, 201, 202) else (
        "duplicate" if resp.status_code == 422 else "failed"
    )
    msg = body.get("errors", [{}])[0].get("detail", "") if status == "failed" else ""

    with session_scope() as s:
        s.add(Report(
            report_type="ip",
            ioc=req.ip,
            destination="abuseipdb",
            categories=cats_str,
            comment=req.comment,
            submitted_by=user,
            status=status,
            response_code=resp.status_code,
            response_message=msg or None,
        ))

    if status == "failed":
        raise HTTPException(status_code=resp.status_code, detail=msg or "AbuseIPDB rejected the report")

    return {"status": status, "ip": req.ip, "abuseConfidenceScore": body.get("data", {}).get("abuseConfidenceScore")}


@router.post("/bulk/ips")
def bulk_report_ips(req: BulkIpReportRequest, user: CurrentEditor):
    """Submit multiple IPs to AbuseIPDB in one request. Returns per-IP results."""
    if not config.ABUSEIPDB_API_KEY:
        raise HTTPException(status_code=503, detail="ABUSEIPDB_API_KEY not configured")
    if not req.categories:
        raise HTTPException(status_code=422, detail="At least one category required")
    if not req.ips:
        raise HTTPException(status_code=422, detail="No IPs provided")

    cats_str = ",".join(str(c) for c in req.categories)
    results  = {"submitted": [], "duplicate": [], "failed": [], "skipped": []}

    for ip in req.ips:
        # Skip already-reported IPs silently
        with session_scope() as s:
            if s.query(Report).filter(Report.ioc == ip, Report.status == "submitted").first():
                results["skipped"].append(ip)
                continue

        try:
            resp = httpx.post(
                _ABUSEIPDB_REPORT_URL,
                headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                data={"ip": ip, "categories": cats_str, "comment": req.comment},
                timeout=15,
            )
            body   = resp.json() if resp.content else {}
            status = "submitted" if resp.status_code in (200, 201, 202) else (
                "duplicate" if resp.status_code == 422 else "failed"
            )
            msg = body.get("errors", [{}])[0].get("detail", "") if status == "failed" else ""
        except Exception as e:
            status = "failed"
            msg    = str(e)
            body   = {}

        with session_scope() as s:
            s.add(Report(
                report_type="ip",
                ioc=ip,
                destination="abuseipdb",
                categories=cats_str,
                comment=req.comment,
                submitted_by=user,
                status=status,
                response_code=getattr(resp, "status_code", None) if "resp" in dir() else None,
                response_message=msg or None,
            ))

        results[status].append(ip)

    return results


@router.post("/hash")
def report_hash(req: HashReportRequest, user: CurrentEditor):  # user is a plain str (username)
    if not config.MALWAREBAZAAR_API_KEY:
        raise HTTPException(status_code=503, detail="MALWAREBAZAAR_API_KEY not configured - set it in .env")

    try:
        resp = httpx.post(
            _MALWAREBAZAAR_SUBMIT_URL,
            data={"query": "submit_hash", "hash": req.sha256, "comment": req.comment},
            headers={"API-KEY": config.MALWAREBAZAAR_API_KEY},
            timeout=15,
        )
        body = resp.json() if resp.content else {}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"MalwareBazaar unreachable: {e}")

    query_status = body.get("query_status", "")
    status = "submitted" if query_status in ("ok", "hash_not_found") else (
        "duplicate" if "already" in query_status.lower() else "failed"
    )

    with session_scope() as s:
        s.add(Report(
            report_type="hash",
            ioc=req.sha256,
            destination="malwarebazaar",
            categories="",
            comment=req.comment,
            submitted_by=user,
            status=status,
            response_code=resp.status_code,
            response_message=query_status or None,
        ))

    if status == "failed":
        raise HTTPException(status_code=502, detail=query_status)

    return {"status": status, "sha256": req.sha256, "query_status": query_status}


# History

@router.get("/history")
def report_history(
    _user: CurrentUser,
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
):
    with session_scope() as s:
        total = s.query(Report).count()
        rows  = (
            s.query(Report)
            .order_by(Report.submitted_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        items = [
            {
                "id":               r.id,
                "report_type":      r.report_type,
                "ioc":              r.ioc,
                "destination":      r.destination,
                "categories":       r.categories,
                "comment":          r.comment,
                "submitted_by":     r.submitted_by,
                "submitted_at":     r.submitted_at.isoformat(),
                "status":           r.status,
                "response_code":    r.response_code,
                "response_message": r.response_message,
            }
            for r in rows
        ]
    return {"total": total, "page": page, "items": items}


# Preview helpers

@router.get("/preview/ip/{ip}")
def preview_ip(_user: CurrentUser, ip: str):
    """Full enrichment doc + auto-suggested categories and comment for review."""
    doc = es_client.get_threat_detail(ip)
    if not doc:
        raise HTTPException(status_code=404, detail=f"No enrichment data for {ip}")

    sources = _get_event_sources(ip)
    scanner = scanners.detect(doc.get("org"), doc.get("shodan_tags"), doc.get("gn_classification"))

    return {
        "doc":             doc,
        "scanner":         scanner,
        "reported":        _already_reported(ip),
        "auto_categories": _auto_categories(doc.get("threat_tags") or [], sources),
        "auto_comment":    _auto_comment(doc, sources),
        "event_sources":   sources,
        "categories_map":  _CATEGORIES,
    }


@router.get("/preview/hash/{sha256}")
def preview_hash(_user: CurrentUser, sha256: str):
    """Full malware doc for review before submission."""
    doc = es_client.get_malware_file(sha256)
    if not doc:
        raise HTTPException(status_code=404, detail=f"No record for hash {sha256}")
    return {
        "doc":      doc,
        "reported": _already_reported(sha256),
        "auto_comment": (
            f"Malware hash captured by Mirage honeypot on {doc.get('captured_at', 'unknown date')}. "
            f"File type: {doc.get('mb_file_type') or doc.get('file_type', 'unknown')}. "
            + (f"Family: {doc.get('malware_family')}. " if doc.get('malware_family') else "")
            + (f"Source IP: {doc.get('src_ip')}." if doc.get('src_ip') else "")
        ),
    }
