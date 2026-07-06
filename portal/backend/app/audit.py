import logging

from fastapi import Request

from . import es_client
from .metrics import audit_actions_total

log = logging.getLogger(__name__)


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (
        request.client.host if request.client else "unknown"
    )


def log_action(
    action: str,
    resource: str,
    user: str,
    request: Request,
    result: str = "ok",
) -> None:
    audit_actions_total.labels(action=action).inc()
    try:
        es_client.write_audit_event(action, resource, user, client_ip(request), result)
    except Exception as e:
        log.warning("Audit log write failed: %s", e)
