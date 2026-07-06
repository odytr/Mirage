"""Admin-only user management.

All write operations are audited. The current admin cannot disable or delete
their own account from this router (so they can't lock themselves out).
"""

import logging

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..auth import CurrentAdmin
from .. import audit as _audit, db, es_client, users as _users
from ..users import UserError

router = APIRouter(prefix="/api/admin/users", tags=["users"])
log = logging.getLogger(__name__)


class UserOut(BaseModel):
    id:            int
    username:      str
    role:          str
    disabled:      bool
    ip_allowlist:  str
    created_at:    str
    updated_at:    str
    created_by:    str
    last_login_at: str | None
    last_login_ip: str | None


def _to_out(u) -> UserOut:
    return UserOut(
        id=u.id,
        username=u.username,
        role=u.role,
        disabled=u.disabled,
        ip_allowlist=u.ip_allowlist,
        created_at=u.created_at.isoformat(),
        updated_at=u.updated_at.isoformat(),
        created_by=u.created_by,
        last_login_at=u.last_login_at.isoformat() if u.last_login_at else None,
        last_login_ip=u.last_login_ip,
    )


class CreateUserBody(BaseModel):
    username:     str  = Field(min_length=3, max_length=64)
    password:     str  = Field(min_length=12, max_length=256)
    role:         str  = Field(pattern=r"^(admin|analyst|visitor)$")
    ip_allowlist: str  = Field(default="", max_length=512)


class UpdateUserBody(BaseModel):
    password:     str  | None = Field(default=None, min_length=12, max_length=256)
    role:         str  | None = Field(default=None, pattern=r"^(admin|analyst|visitor)$")
    disabled:     bool | None = None
    ip_allowlist: str  | None = Field(default=None, max_length=512)


class LoginHistoryResponse(BaseModel):
    total:     int
    page:      int
    page_size: int
    pages:     int
    items:     list[dict]


# NOTE: keep specific paths (/login-history) registered BEFORE the
# parameterised /{user_id} routes - FastAPI matches in registration order.

@router.get("/login-history", response_model=LoginHistoryResponse)
def login_history(
    _user: CurrentAdmin,
    page:      int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user:      str | None = Query(default=None, max_length=64),
):
    docs, total = es_client.get_login_history(page, page_size, user)
    pages = max(1, (total + page_size - 1) // page_size)
    return LoginHistoryResponse(total=total, page=page, page_size=page_size, pages=pages, items=docs)


@router.get("", response_model=list[UserOut])
def list_users_endpoint(_user: CurrentAdmin):
    with db.session_scope() as s:
        return [_to_out(u) for u in _users.list_users(s)]


@router.post("", response_model=UserOut, status_code=201)
def create_user_endpoint(body: CreateUserBody, request: Request, current: CurrentAdmin):
    try:
        with db.session_scope() as s:
            if body.role == "admin" and not _users.is_root_admin(s, current):
                raise HTTPException(status_code=403, detail="Only the root admin can create admin accounts")
            user = _users.create_user(
                s,
                username=body.username,
                password=body.password,
                role=body.role,
                ip_allowlist=body.ip_allowlist,
                created_by=current,
            )
            _audit.log_action("user_create", user.username, current, request)
            return _to_out(user)
    except UserError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/{user_id}", response_model=UserOut)
def update_user_endpoint(user_id: int, body: UpdateUserBody, request: Request, current: CurrentAdmin):
    try:
        with db.session_scope() as s:
            user = _users.get_by_id(s, user_id)
            if user is None:
                raise HTTPException(status_code=404, detail="User not found")

            # Only the root admin can mutate admin accounts (mirror of create/delete gates).
            if (
                body.role is not None
                and body.role != user.role
                and (user.role == "admin" or body.role == "admin")
                and not _users.is_root_admin(s, current)
            ):
                raise HTTPException(status_code=403, detail="Only the root admin can change a user's role to or from admin")
            if (
                body.disabled is not None
                and user.role == "admin"
                and user.username != current
                and not _users.is_root_admin(s, current)
            ):
                raise HTTPException(status_code=403, detail="Only the root admin can change an admin account's enabled state")
            if (
                body.password is not None
                and user.role == "admin"
                and user.username != current
                and not _users.is_root_admin(s, current)
            ):
                raise HTTPException(status_code=403, detail="Only the root admin can reset another admin's password")

            # Prevent the current admin from disabling themselves or
            # demoting themselves out of admin (would lock them out).
            if user.username == current:
                if body.disabled is True:
                    raise HTTPException(status_code=400, detail="You cannot disable your own account")
                if body.role is not None and body.role != "admin":
                    raise HTTPException(status_code=400, detail="You cannot change your own role")

            _users.update_user(
                s,
                user,
                password=body.password,
                role=body.role,
                disabled=body.disabled,
                ip_allowlist=body.ip_allowlist,
            )

            changes = [k for k, v in body.model_dump(exclude_none=True).items() if k != "password"]
            if body.password is not None:
                changes.append("password")
            _audit.log_action(
                "user_update",
                f"{user.username}({','.join(changes) or 'noop'})",
                current,
                request,
            )
            return _to_out(user)
    except UserError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/{user_id}", status_code=204)
def delete_user_endpoint(user_id: int, request: Request, current: CurrentAdmin):
    with db.session_scope() as s:
        user = _users.get_by_id(s, user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        if user.username == current:
            raise HTTPException(status_code=400, detail="You cannot delete your own account")

        # Only the root admin (bootstrap account) can delete admin accounts.
        if user.role == "admin" and not _users.is_root_admin(s, current):
            raise HTTPException(status_code=403, detail="Only the root admin can delete admin accounts")

        # Refuse to delete the last admin so the system isn't left ungovernable.
        if user.role == "admin":
            admin_count = sum(1 for u in _users.list_users(s) if u.role == "admin" and not u.disabled)
            if admin_count <= 1:
                raise HTTPException(status_code=400, detail="Cannot delete the last active admin")

        deleted_username = user.username
        _users.delete_user(s, user)
        _audit.log_action("user_delete", deleted_username, current, request)
    return
