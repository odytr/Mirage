from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..auth import CurrentUser
from .. import es_client

router = APIRouter(prefix="/api/stats", tags=["stats"])


class EventsBySource(BaseModel):
    cowrie:  int
    zeek:    int
    dionaea: int
    honeyd:  int


class OverviewStats(BaseModel):
    total_events:        int
    unique_attacker_ips: int
    events_by_source:    EventsBySource
    enriched_ips:        int
    high_threat_ips:     int
    critical_threat_ips: int
    medium_threat_ips:   int
    active_since:        str | None
    captured_malware:    int


@router.get("/overview", response_model=OverviewStats)
def overview(_user: CurrentUser):
    """Summary counts for the portal home page."""
    data = es_client.get_overview_stats()
    return OverviewStats(
        total_events=data["total_events"],
        unique_attacker_ips=data["unique_attacker_ips"],
        events_by_source=EventsBySource(**data["events_by_source"]),
        enriched_ips=data["enriched_ips"],
        high_threat_ips=data["high_threat_ips"],
        critical_threat_ips=data["critical_threat_ips"],
        medium_threat_ips=data["medium_threat_ips"],
        active_since=data["active_since"],
        captured_malware=data["captured_malware"],
    )


@router.get("/honeypots")
def honeypots(_user: CurrentUser):
    """Per-honeypot activity breakdown for the dashboard."""
    return es_client.get_honeypot_breakdown()


@router.get("/geo")
def geo(_user: CurrentUser, limit: int = Query(default=15, ge=1, le=50)):
    """Top attacker countries by enriched IP count."""
    return es_client.get_geo_stats(limit)


@router.get("/credentials")
def credentials(
    _user: CurrentUser,
    limit: int = Query(default=15, ge=1, le=50),
):
    """Top attempted usernames and passwords from Cowrie login events."""
    return es_client.get_credential_stats(limit)
