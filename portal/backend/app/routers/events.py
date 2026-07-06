from fastapi import APIRouter, Query
from ..auth import CurrentUser
from .. import es_client

router = APIRouter(prefix="/api/events", tags=["events"])

_VALID_SOURCES = {"cowrie", "zeek", "dionaea", "honeyd"}


@router.get("/recent")
def recent_events(
    _user: CurrentUser,
    source: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
):
    """Most recent honeypot events, optionally filtered by source."""
    if source and source not in _VALID_SOURCES:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=f"source must be one of {_VALID_SOURCES}")
    return es_client.get_recent_events(source=source, limit=limit)
