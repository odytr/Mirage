from fastapi import APIRouter
from ..auth import CurrentUser
from .. import es_client

router = APIRouter(prefix="/api/killchain", tags=["killchain"])


@router.get("")
def list_kill_chains(_user: CurrentUser):
    """IPs seen in ≥2 honeypot stages, mapped to MITRE ATT&CK kill chain."""
    return es_client.get_kill_chain_ips(limit=200)
