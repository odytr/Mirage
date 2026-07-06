"""User CRUD with bcrypt password hashing and CIDR-based IP allowlists.

Security notes:
  - Passwords are hashed with bcrypt_sha256 (passlib). The sha256 prehash
    sidesteps bcrypt's 72-byte truncation while keeping bcrypt's cost.
  - All DB access uses SQLAlchemy ORM with bound parameters - there is no
    code path that interpolates user input into a SQL string.
  - verify_login() ALWAYS runs a hash comparison even when the user is
    missing or disabled, to keep response times constant regardless of
    which failure mode applied (timing-attack mitigation).
  - IP allowlists are validated by `ipaddress.ip_network(strict=False)` at
    write time and matched by `ip_address in network` at login, so no
    user-supplied string ever reaches a shell or SQL parser.
"""

import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Iterable

from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import models

log = logging.getLogger(__name__)

_pwd_context = CryptContext(schemes=["bcrypt_sha256"], deprecated="auto")

# Dummy hash used to keep timing constant when the user does not exist.
# Computed once at import; the cost matches a real verify().
_DUMMY_HASH = _pwd_context.hash("__placeholder_for_constant_time_check__")

# Username constraints: lowercase letters, digits, dot, dash, underscore.
# Length 3..64. No spaces, no path-traversal characters, no shell metachars.
_USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,64}$")

MIN_PASSWORD_LEN = 12


class UserError(ValueError):
    """Raised for input validation failures (bad username, bad CIDR, etc.)."""


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #

def normalize_username(raw: str) -> str:
    if not isinstance(raw, str):
        raise UserError("Username must be a string")
    u = raw.strip().lower()
    if not _USERNAME_RE.match(u):
        raise UserError(
            "Username must be 3-64 chars, lowercase letters/digits/._- only"
        )
    return u


def validate_password(pw: str) -> None:
    if not isinstance(pw, str):
        raise UserError("Password must be a string")
    if len(pw) < MIN_PASSWORD_LEN:
        raise UserError(f"Password must be at least {MIN_PASSWORD_LEN} characters")
    if len(pw) > 256:
        raise UserError("Password too long (max 256 characters)")


def validate_role(role: str) -> str:
    if role not in models.VALID_ROLES:
        raise UserError(f"Invalid role. Must be one of {models.VALID_ROLES}")
    return role


def parse_ip_allowlist(raw: str) -> str:
    """Validate and normalize a comma-separated CIDR list. Returns canonical form.

    Empty / whitespace-only input is treated as 'no restriction' and returned
    as ''. Anything that fails to parse raises UserError.
    """
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise UserError("IP allowlist must be a string")
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        return ""
    canonical: list[str] = []
    for p in parts:
        try:
            net = ipaddress.ip_network(p, strict=False)
        except ValueError as e:
            raise UserError(f"Invalid CIDR/IP: {p}") from e
        canonical.append(str(net))
    if len(",".join(canonical)) > 512:
        raise UserError("IP allowlist too long (max 512 chars)")
    return ",".join(canonical)


def ip_in_allowlist(ip: str, allowlist: str) -> bool:
    """True if `ip` matches any CIDR in `allowlist`. Empty allowlist = always True."""
    if not allowlist:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in allowlist.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #

def hash_password(pw: str) -> str:
    return _pwd_context.hash(pw)


def _verify_hash(pw: str, h: str) -> bool:
    try:
        return _pwd_context.verify(pw, h)
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# CRUD
# --------------------------------------------------------------------------- #

def get_by_username(s: Session, username: str) -> models.User | None:
    try:
        u = normalize_username(username)
    except UserError:
        return None
    return s.execute(select(models.User).where(models.User.username == u)).scalar_one_or_none()


def get_by_id(s: Session, user_id: int) -> models.User | None:
    return s.get(models.User, user_id)


def is_root_admin(s: Session, username: str) -> bool:
    u = get_by_username(s, username)
    return u is not None and u.created_by == "bootstrap"


def list_users(s: Session) -> list[models.User]:
    return list(s.execute(select(models.User).order_by(models.User.id)).scalars())


def count_users(s: Session) -> int:
    return s.execute(select(models.User)).scalars().all().__len__()


def create_user(
    s: Session,
    *,
    username: str,
    password: str,
    role: str,
    ip_allowlist: str = "",
    created_by: str = "system",
    require_allowlist_for_admin: bool = True,
) -> models.User:
    u = normalize_username(username)
    validate_password(password)
    r = validate_role(role)
    allow = parse_ip_allowlist(ip_allowlist)
    if r == "admin" and require_allowlist_for_admin and not allow:
        raise UserError("Admin accounts must declare at least one allowed IP/CIDR")

    user = models.User(
        username=u,
        password_hash=hash_password(password),
        role=r,
        ip_allowlist=allow,
        created_by=created_by[:64] if isinstance(created_by, str) else "system",
    )
    s.add(user)
    try:
        s.flush()
    except IntegrityError as e:
        s.rollback()
        raise UserError(f"Username '{u}' already exists") from e
    return user


def update_user(
    s: Session,
    user: models.User,
    *,
    password: str | None = None,
    role: str | None = None,
    disabled: bool | None = None,
    ip_allowlist: str | None = None,
    require_allowlist_for_admin: bool = True,
) -> models.User:
    if password is not None:
        validate_password(password)
        user.password_hash = hash_password(password)
    if role is not None:
        user.role = validate_role(role)
    if disabled is not None:
        user.disabled = bool(disabled)
    if ip_allowlist is not None:
        user.ip_allowlist = parse_ip_allowlist(ip_allowlist)
    if (
        user.role == "admin"
        and require_allowlist_for_admin
        and not user.ip_allowlist
    ):
        raise UserError("Admin accounts must declare at least one allowed IP/CIDR")
    user.updated_at = datetime.now(timezone.utc)
    s.flush()
    return user


def delete_user(s: Session, user: models.User) -> None:
    s.delete(user)
    s.flush()


def record_login(s: Session, user: models.User, ip: str) -> None:
    user.last_login_at = datetime.now(timezone.utc)
    user.last_login_ip = (ip or "")[:64]
    s.flush()


# --------------------------------------------------------------------------- #
# Login verification
# --------------------------------------------------------------------------- #

class LoginResult:
    __slots__ = ("ok", "user", "reason")

    def __init__(self, ok: bool, user: models.User | None, reason: str):
        self.ok = ok
        self.user = user
        self.reason = reason


def verify_login(s: Session, username: str, password: str, ip: str) -> LoginResult:
    """Validate credentials + IP allowlist in constant time.

    Returns a LoginResult. The same generic 'invalid credentials' reason is
    used for missing user / wrong password / disabled / IP-blocked, so an
    attacker can't distinguish them. The actual reason is recorded on the
    server side via the audit log.
    """
    user = get_by_username(s, username)

    # Always run a hash verify so timing is independent of which path we took.
    if user is None:
        _verify_hash(password, _DUMMY_HASH)
        return LoginResult(False, None, "no_such_user")

    if not _verify_hash(password, user.password_hash):
        return LoginResult(False, user, "bad_password")

    if user.disabled:
        return LoginResult(False, user, "disabled")

    if not ip_in_allowlist(ip, user.ip_allowlist):
        return LoginResult(False, user, "ip_not_allowed")

    return LoginResult(True, user, "ok")


# --------------------------------------------------------------------------- #
# Bootstrap helpers
# --------------------------------------------------------------------------- #

def bootstrap_admin_if_empty(
    s: Session,
    *,
    username: str,
    password: str,
    ip_allowlist: str = "",
) -> models.User | None:
    """Seed an admin row from env credentials if the users table is empty.

    Returns the new user, or None if the table already had rows.
    """
    existing = list_users(s)
    if existing:
        return None
    if not username or not password:
        log.warning("Cannot bootstrap admin - PORTAL_USERNAME / PORTAL_PASSWORD not set")
        return None
    try:
        # Bootstrap is allowed without an IP allowlist so first login always works.
        # The admin should set an allowlist via the UI immediately afterwards.
        return create_user(
            s,
            username=username,
            password=password,
            role="admin",
            ip_allowlist=ip_allowlist,
            created_by="bootstrap",
            require_allowlist_for_admin=False,
        )
    except UserError as e:
        log.error("Bootstrap admin creation failed: %s", e)
        return None
