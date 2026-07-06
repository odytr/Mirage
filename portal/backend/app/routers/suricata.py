from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..auth import CurrentUser
from ..es_client import get_client
from .. import config

router = APIRouter(prefix="/api/suricata", tags=["suricata"])


class SuricataAlert(BaseModel):
    timestamp:     str
    src_ip:        str | None = None
    src_port:      int | None = None
    dst_ip:        str | None = None
    dst_port:      int | None = None
    proto:         str | None = None
    signature:     str | None = None
    signature_id:  int | None = None
    category:      str | None = None
    severity:      int | None = None
    action:        str | None = None
    flow_id:       int | None = None


class AlertsPage(BaseModel):
    alerts: list[SuricataAlert]
    total:  int
    page:   int
    pages:  int


@router.get("/alerts", response_model=AlertsPage)
def get_alerts(
    _user: CurrentUser,
    hours: int = Query(default=24, ge=1, le=168),
    severity: int | None = Query(default=None, ge=1, le=3, description="Exact severity (1/2/3)"),
    max_severity: int = Query(default=2, ge=1, le=3, description="Show severities 1 up to this value"),
    limit: int = Query(default=50, ge=1, le=200),
    page: int = Query(default=1, ge=1),
):
    """Recent Suricata IDS alerts. Severity: 1=critical, 2=major, 3=minor. Default: critical+major only."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    es = get_client()

    must: list[dict] = [{"range": {"@timestamp": {"gte": since.isoformat()}}}]
    if severity is not None:
        must.append({"term": {"alert.severity": severity}})
    else:
        must.append({"range": {"alert.severity": {"lte": max_severity}}})

    try:
        resp = es.search(
            index=config.SURICATA_INDEX,
            body={
                "size": limit,
                "from": (page - 1) * limit,
                "query": {"bool": {"must": must}},
                "sort": [{"@timestamp": "desc"}],
                "_source": [
                    "@timestamp", "src_ip", "src_port", "dst_ip", "dst_port",
                    "proto", "flow_id",
                    "alert.signature", "alert.signature_id", "alert.rev",
                    "alert.category", "alert.severity", "alert.action",
                ],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return AlertsPage(alerts=[], total=0, page=page, pages=1)

    total = resp["hits"]["total"]["value"]
    pages = max(1, (total + limit - 1) // limit)
    alerts = []
    for hit in resp["hits"]["hits"]:
        s = hit["_source"]
        alert_block = s.get("alert") or {}
        alerts.append(SuricataAlert(
            timestamp=s.get("@timestamp", ""),
            src_ip=s.get("src_ip"),
            src_port=s.get("src_port"),
            dst_ip=s.get("dst_ip"),
            dst_port=s.get("dst_port"),
            proto=s.get("proto"),
            flow_id=s.get("flow_id"),
            signature=_sanitize_str(alert_block.get("signature")),
            signature_id=alert_block.get("signature_id"),
            category=_sanitize_str(alert_block.get("category")),
            severity=alert_block.get("severity"),
            action=alert_block.get("action"),
        ))
    return AlertsPage(alerts=alerts, total=total, page=page, pages=pages)


def _sanitize_str(s) -> str:
    """Strip unpaired Unicode surrogates so JSON encoding never 500s.

    Suricata signatures occasionally pick up raw payload bytes that decode to
    lone-surrogate code points; default UTF-8 encoding refuses those.
    """
    if not isinstance(s, str):
        return s
    return s.encode("utf-8", "replace").decode("utf-8")


@router.get("/stats")
def get_stats(_user: CurrentUser, hours: int = Query(default=24, ge=1, le=168)):
    """Alert counts by severity for the last N hours."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    es = get_client()
    try:
        resp = es.search(
            index=config.SURICATA_INDEX,
            body={
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": since.isoformat()}}},
                "aggs": {
                    "by_severity": {
                        "terms": {"field": "alert.severity", "size": 3}
                    },
                    "top_signatures": {
                        "terms": {"field": "alert.signature", "size": 10}
                    },
                    "top_src_ips": {
                        "terms": {"field": "src_ip", "size": 10}
                    },
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {"total": 0, "by_severity": {}, "top_signatures": [], "top_src_ips": []}

    aggs = resp.get("aggregations", {})
    by_sev = {
        str(b["key"]): b["doc_count"]
        for b in aggs.get("by_severity", {}).get("buckets", [])
    }
    top_sigs = [
        {"signature": _sanitize_str(b["key"]), "count": b["doc_count"]}
        for b in aggs.get("top_signatures", {}).get("buckets", [])
    ]
    top_ips = [
        {"ip": _sanitize_str(b["key"]), "count": b["doc_count"]}
        for b in aggs.get("top_src_ips", {}).get("buckets", [])
    ]
    return {
        "total": resp["hits"]["total"]["value"],
        "by_severity": by_sev,
        "top_signatures": top_sigs,
        "top_src_ips": top_ips,
    }
