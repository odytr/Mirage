import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from pydantic import BaseModel

from . import config
from . import audit as _audit
from . import db, users as _users

router = APIRouter(prefix="/api/auth", tags=["auth"])

_oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

_RATE_WINDOW   = 300   # 5 min window
_RATE_MAX_FAIL = 5

_fail_log: dict[str, list[float]] = defaultdict(list)


def _check_rate_limit(ip: str) -> None:
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW
    attempts = [t for t in _fail_log[ip] if t > cutoff]
    _fail_log[ip] = attempts
    if len(attempts) >= _RATE_MAX_FAIL:
        retry_after = int(_RATE_WINDOW - (now - attempts[0]))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def _record_failure(ip: str) -> None:
    _fail_log[ip].append(time.monotonic())


def _clear_failures(ip: str) -> None:
    _fail_log.pop(ip, None)


def _is_admin_host(request: Request) -> bool:
    """Whether this request arrived on a host where admin role is permitted.

    Strips any port suffix (e.g. ``localhost:8000``) and compares against
    ``config.ADMIN_HOSTS``. Caddy preserves the original Host header, so this
    reflects the subdomain the browser used, not docker-internal routing.
    """
    host = (request.headers.get("host") or "").split(":")[0].lower()
    return host in config.ADMIN_HOSTS


def create_access_token(username: str, role: str = "admin") -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=config.JWT_EXPIRE_MINUTES)
    payload = {"sub": username, "role": role, "exp": expire}
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def _decode_payload(token: str) -> dict:
    try:
        return jwt.decode(token, config.JWT_SECRET, algorithms=[config.JWT_ALGORITHM])
    except JWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e


def decode_token(token: str) -> str:
    payload = _decode_payload(token)
    username: str | None = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return username


def decode_token_forbid_visitor(token: str) -> str:
    payload = _decode_payload(token)
    username: str | None = payload.get("sub")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    if payload.get("role", "admin") == "visitor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action is not available to visitor accounts.",
        )
    return username


def get_current_user(token: Annotated[str, Depends(_oauth2_scheme)]) -> str:
    """Any authenticated user (admin / analyst / visitor)."""
    return decode_token(token)


def get_current_role(token: Annotated[str, Depends(_oauth2_scheme)]) -> tuple[str, str]:
    payload = _decode_payload(token)
    username: str | None = payload.get("sub")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    role = payload.get("role", "admin")  # legacy tokens default to admin
    return username, role


def forbid_visitor(role: Annotated[tuple[str, str], Depends(get_current_role)]) -> str:
    """Allows admin/analyst, rejects visitor. Returns username."""
    username, r = role
    if r == "visitor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action is not available to visitor accounts.",
        )
    return username


def get_current_admin(request: Request, token: Annotated[str, Depends(_oauth2_scheme)]) -> str:
    payload = _decode_payload(token)
    username: str | None = payload.get("sub")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    role = payload.get("role", "admin")  # legacy tokens default to admin
    if role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )
    # Defence-in-depth: even a valid admin JWT cannot drive admin actions
    # from analyst.{DOMAIN} or any other non-admin host.
    if not _is_admin_host(request):
        _audit.log_action("admin_route_wrong_host", username, username, request, result="denied")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin actions must use the admin host",
        )
    return username


CurrentUser   = Annotated[str, Depends(get_current_user)]
CurrentAdmin  = Annotated[str, Depends(get_current_admin)]
CurrentEditor = Annotated[str, Depends(forbid_visitor)]


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str
    username: str


@router.post("/login", response_model=TokenResponse)
def login(request: Request, form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    client_ip = _audit.client_ip(request)
    _check_rate_limit(client_ip)

    with db.session_scope() as s:
        result = _users.verify_login(s, form.username, form.password, client_ip)

        if not result.ok:
            _record_failure(client_ip)
            audit_action = {
                "no_such_user":  "login_failed",
                "bad_password":  "login_failed",
                "disabled":      "login_disabled_account",
                "ip_not_allowed":"login_ip_blocked",
            }.get(result.reason, "login_failed")
            _audit.log_action(audit_action, form.username, form.username, request, result="denied")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )

        user = result.user
        assert user is not None

        # Admin login is only valid from an admin host. Reject with the same
        # error text as a wrong password so a probing attacker cannot tell
        # whether the admin password is correct from the analyst portal.
        if user.role == "admin" and not _is_admin_host(request):
            _record_failure(client_ip)
            _audit.log_action("admin_login_wrong_host", user.username, user.username, request, result="denied")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )

        _users.record_login(s, user, client_ip)
        _clear_failures(client_ip)
        token = create_access_token(user.username, user.role)
        _audit.log_action("login", user.username, user.username, request)

        return TokenResponse(
            access_token=token,
            expires_in=config.JWT_EXPIRE_MINUTES * 60,
            role=user.role,
            username=user.username,
        )


@router.get("/me")
def me(request: Request, token: Annotated[str, Depends(_oauth2_scheme)]):
    """Return the caller's username + role + IP allowlist (self-service)."""
    payload = _decode_payload(token)
    username = payload.get("sub")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    with db.session_scope() as s:
        user = _users.get_by_username(s, username)
        if user is None:
            # Token signed for a deleted user - treat as auth failure.
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account no longer exists")
        return {
            "username":      user.username,
            "role":          user.role,
            "ip_allowlist":  user.ip_allowlist,
            "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
            "last_login_ip": user.last_login_ip,
        }
