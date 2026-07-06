"""Auth tests against the DB-backed user store.

Each test gets a fresh tmp SQLite DB via the `users_db` fixture so tests are
isolated from each other and from the host /data path.
"""

import os
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient
from fastapi import HTTPException

from app import config, db, users as _users


_ADMIN_USER = "testadmin"
_ADMIN_PASS = "testpassword12345"          # ≥12 chars (new policy)
_ANALYST_USER = "analystuser"
_ANALYST_PASS = "analystpass12345"
_VISITOR_USER = "viewuser"
_VISITOR_PASS = "viewerpass12345"


@pytest.fixture
def users_db(tmp_path, monkeypatch):
    """Fresh per-test SQLite DB seeded with one user of each role."""
    db_path = str(tmp_path / "users.db")
    monkeypatch.setattr(config, "USERS_DB_PATH", db_path)
    # Reset the engine so init_db() picks up the patched path.
    monkeypatch.setattr(db, "_engine", None)
    monkeypatch.setattr(db, "_SessionFactory", None)
    db.init_db()
    with db.session_scope() as s:
        _users.create_user(s, username=_ADMIN_USER,   password=_ADMIN_PASS,
                           role="admin", ip_allowlist="0.0.0.0/0",
                           require_allowlist_for_admin=False)
        _users.create_user(s, username=_ANALYST_USER, password=_ANALYST_PASS, role="analyst")
        _users.create_user(s, username=_VISITOR_USER, password=_VISITOR_PASS, role="visitor")
    yield db_path


@pytest.fixture
def client(users_db):
    """TestClient with audit writes mocked out (no ES required)."""
    from app.main import app
    with patch("app.audit.es_client.write_audit_event"):
        yield TestClient(app, raise_server_exceptions=False)


def _login(client, user, pw):
    return client.post("/api/auth/login", data={"username": user, "password": pw})


def test_login_wrong_password(client):
    assert _login(client, _ADMIN_USER, "wrongpass12345").status_code == 401


def test_login_wrong_username(client):
    assert _login(client, "ghost", _ADMIN_PASS).status_code == 401


def test_login_admin_success(client):
    r = _login(client, _ADMIN_USER, _ADMIN_PASS)
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "admin"
    assert body["username"] == _ADMIN_USER
    assert "access_token" in body


def test_login_analyst_success(client):
    r = _login(client, _ANALYST_USER, _ANALYST_PASS)
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"


def test_login_visitor_success(client):
    r = _login(client, _VISITOR_USER, _VISITOR_PASS)
    assert r.status_code == 200
    assert r.json()["role"] == "visitor"


def test_disabled_user_cannot_login(client):
    with db.session_scope() as s:
        u = _users.get_by_username(s, _ANALYST_USER)
        u.disabled = True
    assert _login(client, _ANALYST_USER, _ANALYST_PASS).status_code == 401


def test_jwt_decode_tampered():
    from app.auth import create_access_token, decode_token
    token = create_access_token("admin", "admin")
    with pytest.raises(HTTPException) as exc:
        decode_token(token[:-5] + "XXXXX")
    assert exc.value.status_code == 401


def test_protected_endpoint_no_token(client):
    assert client.get("/api/analysis/narratives").status_code == 401


def test_health_no_auth(client):
    r = client.get("/health")
    assert r.status_code == 200


def test_analyst_blocked_from_admin_endpoint(client):
    from app.auth import create_access_token
    token = create_access_token(_ANALYST_USER, role="analyst")
    r = client.post("/api/blocklist/", json={"ip": "1.2.3.4"},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_visitor_blocked_from_threat_export(client):
    from app.auth import create_access_token
    token = create_access_token(_VISITOR_USER, role="visitor")
    with patch("app.es_client.search_threats", return_value=([], 0)):
        r = client.get("/api/threats/export",
                       headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_visitor_can_read_dashboard(client):
    """Visitor must keep read access to non-export endpoints."""
    from app.auth import create_access_token
    token = create_access_token(_VISITOR_USER, role="visitor")
    with patch("app.es_client.get_client"):
        r = client.get("/api/threats/top",
                       headers={"Authorization": f"Bearer {token}"})
    assert r.status_code not in (401, 403)


# ---- IP allowlist enforcement -----------------------------------------------

def test_ip_allowlist_blocks_outside_range(client):
    with db.session_scope() as s:
        u = _users.get_by_username(s, _ANALYST_USER)
        u.ip_allowlist = "10.0.0.0/8"
    # TestClient default client IP is 127.0.0.1, not in 10.0.0.0/8.
    r = _login(client, _ANALYST_USER, _ANALYST_PASS)
    assert r.status_code == 401


def test_ip_allowlist_allows_inside_range(client):
    with db.session_scope() as s:
        u = _users.get_by_username(s, _ANALYST_USER)
        u.ip_allowlist = "127.0.0.0/8"
    r = _login(client, _ANALYST_USER, _ANALYST_PASS)
    assert r.status_code == 200


# ---- Validation -------------------------------------------------------------

def test_create_user_rejects_short_password(users_db):
    with db.session_scope() as s, pytest.raises(_users.UserError):
        _users.create_user(s, username="weakpw", password="short", role="visitor")


def test_create_user_rejects_bad_username(users_db):
    with db.session_scope() as s, pytest.raises(_users.UserError):
        _users.create_user(s, username="Bad User!", password="goodpassword12345",
                           role="visitor")


def test_create_admin_requires_ip_allowlist(users_db):
    with db.session_scope() as s, pytest.raises(_users.UserError):
        _users.create_user(s, username="admin2", password="goodpassword12345",
                           role="admin", ip_allowlist="")


def test_parse_ip_allowlist_rejects_garbage():
    with pytest.raises(_users.UserError):
        _users.parse_ip_allowlist("notanip")
    with pytest.raises(_users.UserError):
        _users.parse_ip_allowlist("'; DROP TABLE users; --")


def test_parse_ip_allowlist_canonicalises():
    assert _users.parse_ip_allowlist("10.0.0.5, 192.168.1.0/24") == "10.0.0.5/32,192.168.1.0/24"
    assert _users.parse_ip_allowlist("") == ""
