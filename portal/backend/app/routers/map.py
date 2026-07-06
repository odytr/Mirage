from fastapi import APIRouter, Query
from ..auth import CurrentUser
from .. import es_client

router = APIRouter(prefix="/api/map", tags=["map"])


@router.get("/events")
def get_map_events(
    _user: CurrentUser,
    limit: int = Query(default=200, ge=1, le=500),
):
    """Recent attack events with country enrichment for the live attack map."""
    return es_client.get_map_events(limit=limit)
