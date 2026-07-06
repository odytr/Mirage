from fastapi import APIRouter, HTTPException, Query

from ..auth import CurrentEditor
from .. import es_client
from .analysis import PaginatedResponse, _paginate

router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])


@router.get("", response_model=PaginatedResponse)
def list_campaigns(
    _user:     CurrentEditor,
    basis:     str | None = Query(default=None, description="malware_family | ssh_banner | credential"),
    q:         str | None = Query(default=None, description="Search in campaign name or signal key"),
    page:      int        = Query(default=1, ge=1),
    page_size: int        = Query(default=20, ge=1, le=100),
):
    docs, total = es_client.search_campaigns(basis=basis, q=q, page=page, page_size=page_size)
    return _paginate(docs, total, page, page_size)


@router.get("/{campaign_id}/ips", response_model=PaginatedResponse)
def campaign_member_ips(
    _user:       CurrentEditor,
    campaign_id: str,
    page:        int = Query(default=1, ge=1),
    page_size:   int = Query(default=50, ge=1, le=200),
):
    docs, total = es_client.get_campaign_ips(
        campaign_id=campaign_id, page=page, page_size=page_size
    )
    if total == 0 and not docs:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")
    return _paginate(docs, total, page, page_size)
