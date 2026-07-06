"""
Decoy capture endpoints - credential submissions and probe paths from the
public-facing fake VPN portal ("Nexus Secure Access") served at https://example.com.

Backed by the `mirage-decoy-*` index, written by the `decoy` service.
"""

from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..auth import CurrentEditor
from ..es_client import get_client

router = APIRouter(prefix="/api/decoy", tags=["decoy"])

INDEX = "mirage-decoy-*"


class CredentialCapture(BaseModel):
    timestamp:  str
    src_ip:     str | None = None
    username:   str | None = None
    password:   str | None = None
    user_agent: str | None = None
    path:       str | None = None
    referer:    str | None = None


class CredentialsPage(BaseModel):
    items: list[CredentialCapture]
    total: int
    page:  int
    pages: int


class ProbePath(BaseModel):
    timestamp:  str
    src_ip:     str | None = None
    method:     str | None = None
    path:       str | None = None
    user_agent: str | None = None
    form_data:  dict | None = None


class ProbesPage(BaseModel):
    items: list[ProbePath]
    total: int
    page:  int
    pages: int


def _since(hours: int) -> dict:
    return {"range": {"@timestamp": {"gte": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()}}}


@router.get("/credentials", response_model=CredentialsPage)
def list_credentials(
    _user: CurrentEditor,
    hours: int = Query(default=168, ge=1, le=720),
    limit: int = Query(default=50, ge=1, le=200),
    page:  int = Query(default=1, ge=1),
):
    """Paginated list of credential submissions to the decoy VPN portal login form."""
    es = get_client()
    must = [{"term": {"action": "credential_capture"}}, _since(hours)]

    try:
        resp = es.search(
            index=INDEX,
            body={
                "size": limit,
                "from": (page - 1) * limit,
                "query": {"bool": {"must": must}},
                "sort": [{"@timestamp": "desc"}],
                "_source": ["@timestamp", "src_ip", "captured_username",
                            "captured_password", "user_agent", "path", "referer"],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return CredentialsPage(items=[], total=0, page=page, pages=1)

    total = resp["hits"]["total"]["value"]
    pages = max(1, (total + limit - 1) // limit)
    items = []
    for hit in resp["hits"]["hits"]:
        s = hit["_source"]
        items.append(CredentialCapture(
            timestamp=s.get("@timestamp", ""),
            src_ip=s.get("src_ip"),
            username=s.get("captured_username"),
            password=s.get("captured_password"),
            user_agent=s.get("user_agent"),
            path=s.get("path"),
            referer=s.get("referer"),
        ))
    return CredentialsPage(items=items, total=total, page=page, pages=pages)


@router.get("/probes", response_model=ProbesPage)
def list_probes(
    _user: CurrentEditor,
    hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=50, ge=1, le=200),
    page:  int = Query(default=1, ge=1),
):
    """Paginated list of 404 probes - paths that scanners requested on the decoy."""
    es = get_client()
    must = [{"term": {"action": "probe_404"}}, _since(hours)]

    try:
        resp = es.search(
            index=INDEX,
            body={
                "size": limit,
                "from": (page - 1) * limit,
                "query": {"bool": {"must": must}},
                "sort": [{"@timestamp": "desc"}],
                "_source": ["@timestamp", "src_ip", "method", "path",
                            "user_agent", "form_data"],
            },
            ignore_unavailable=True,
        )
    except Exception:
        return ProbesPage(items=[], total=0, page=page, pages=1)

    total = resp["hits"]["total"]["value"]
    pages = max(1, (total + limit - 1) // limit)
    items = []
    for hit in resp["hits"]["hits"]:
        s = hit["_source"]
        items.append(ProbePath(
            timestamp=s.get("@timestamp", ""),
            src_ip=s.get("src_ip"),
            method=s.get("method"),
            path=s.get("path"),
            user_agent=s.get("user_agent"),
            form_data=s.get("form_data"),
        ))
    return ProbesPage(items=items, total=total, page=page, pages=pages)


@router.get("/stats")
def decoy_stats(_user: CurrentEditor, hours: int = Query(default=24, ge=1, le=720)):
    """Counters and top-N for the Decoy dashboard card."""
    es = get_client()
    since = _since(hours)

    try:
        resp = es.search(
            index=INDEX,
            body={
                "size": 0,
                "query": {"bool": {"must": [since]}},
                "aggs": {
                    "by_action":     {"terms": {"field": "action",   "size": 10}},
                    "top_src_ips":   {"terms": {"field": "src_ip",   "size": 10}},
                    "top_paths":     {"terms": {"field": "path",     "size": 15}},
                    "top_usernames": {
                        "filter": {"term": {"action": "credential_capture"}},
                        "aggs": {"u": {"terms": {"field": "captured_username", "size": 10}}},
                    },
                    "top_passwords": {
                        "filter": {"term": {"action": "credential_capture"}},
                        "aggs": {"p": {"terms": {"field": "captured_password", "size": 10}}},
                    },
                    "unique_ips": {"cardinality": {"field": "src_ip"}},
                },
            },
            ignore_unavailable=True,
        )
    except Exception:
        return {"total": 0, "by_action": {}, "unique_ips": 0,
                "top_src_ips": [], "top_paths": [],
                "top_usernames": [], "top_passwords": []}

    aggs = resp.get("aggregations", {})

    def _buckets(name, key="key", val_field="doc_count"):
        return [{key: b["key"], "count": b["doc_count"]}
                for b in aggs.get(name, {}).get("buckets", [])]

    by_action = {b["key"]: b["doc_count"]
                 for b in aggs.get("by_action", {}).get("buckets", [])}

    return {
        "total":          resp["hits"]["total"]["value"],
        "by_action":      by_action,
        "unique_ips":     aggs.get("unique_ips", {}).get("value", 0),
        "top_src_ips":    [{"ip": b["key"], "count": b["doc_count"]}
                           for b in aggs.get("top_src_ips", {}).get("buckets", [])],
        "top_paths":      [{"path": b["key"], "count": b["doc_count"]}
                           for b in aggs.get("top_paths", {}).get("buckets", [])],
        "top_usernames":  [{"value": b["key"], "count": b["doc_count"]}
                           for b in aggs.get("top_usernames", {}).get("u", {}).get("buckets", [])],
        "top_passwords":  [{"value": b["key"], "count": b["doc_count"]}
                           for b in aggs.get("top_passwords", {}).get("p", {}).get("buckets", [])],
    }
