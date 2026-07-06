from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..auth import CurrentAdmin
from .. import es_client

router = APIRouter(prefix="/api/audit", tags=["audit"])


class AuditResponse(BaseModel):
    total:     int
    page:      int
    page_size: int
    pages:     int
    items:     list[dict]


@router.get("/", response_model=AuditResponse)
def list_audit_log(
    _user: CurrentAdmin,
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    action:    str | None = Query(default=None, description="Filter by action type"),
    user:      str | None = Query(default=None, description="Filter by username"),
):
    docs, total = es_client.get_audit_log(page, page_size, action, user)
    pages = max(1, (total + page_size - 1) // page_size)
    return AuditResponse(total=total, page=page, page_size=page_size, pages=pages, items=docs)
