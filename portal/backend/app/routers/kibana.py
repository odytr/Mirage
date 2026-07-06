"""
Kibana embed router - returns iframe-ready URLs for the portal frontend.

Kibana 8.13 embed URL format:
  {kibana_url}/app/dashboards#/view/{object_id}?embed=true
  &show-top-menu=false&show-query-input=false&show-time-filter=true
  &_g=(filters:!(),time:(from:now-24h,to:now))

The object IDs match those in elastic/kibana/dashboards/saved_objects.ndjson.
KIBANA_EXTERNAL_URL must be the URL the end-user's browser can reach -
127.0.0.1:5601 when accessing via SSH tunnel, or the portal's public hostname
with a /kibana proxy if one is configured.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..auth import CurrentUser
from .. import config

router = APIRouter(prefix="/api/kibana", tags=["kibana"])

# Map of public slug → Kibana saved-object ID
_DASHBOARDS: dict[str, dict] = {
    "overview":   {"id": "dash-mirage-overview",  "title": "Mirage - Overview"},
    "cowrie":     {"id": "dash-cowrie",            "title": "Cowrie - SSH Honeypot"},
    "zeek":       {"id": "dash-zeek",              "title": "Zeek - Network Monitor"},
    "dionaea":    {"id": "dash-dionaea",           "title": "Dionaea - Service Honeypot"},
    "enrichment": {"id": "dash-enrichment",        "title": "Enrichment Intelligence"},
    "ai":         {"id": "dash-ai-analysis",       "title": "AI Threat Analysis"},
    "suricata":   {"id": "dash-suricata",          "title": "Suricata - IDS Alerts"},
}

# Query string appended to every embed URL
_EMBED_PARAMS = (
    "embed=true"
    "&show-top-menu=false"
    "&show-query-input=false"
    "&show-time-filter=true"
    "&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-24h,to:now))"
)


class DashboardInfo(BaseModel):
    slug:   str
    id:     str
    title:  str
    embed_url: str


def _embed_url(object_id: str) -> str:
    base = config.KIBANA_EXTERNAL_URL.rstrip("/")
    return f"{base}/app/dashboards#/view/{object_id}?{_EMBED_PARAMS}"


@router.get("/dashboards", response_model=list[DashboardInfo])
def list_dashboards(_user: CurrentUser):
    """List all available Kibana dashboards with their embed URLs."""
    return [
        DashboardInfo(
            slug=slug,
            id=info["id"],
            title=info["title"],
            embed_url=_embed_url(info["id"]),
        )
        for slug, info in _DASHBOARDS.items()
    ]


@router.get("/embed/{slug}", response_model=DashboardInfo)
def get_embed_url(_user: CurrentUser, slug: str):
    """Return the embed URL for a named dashboard."""
    info = _DASHBOARDS.get(slug)
    if not info:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown dashboard '{slug}'. Available: {list(_DASHBOARDS)}",
        )
    return DashboardInfo(
        slug=slug,
        id=info["id"],
        title=info["title"],
        embed_url=_embed_url(info["id"]),
    )
