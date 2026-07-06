"""Tests for analysis endpoints - pagination shape and risk_level validation."""

from unittest.mock import patch

from starlette.testclient import TestClient

from app.main import app
from app.auth import create_access_token

client = TestClient(app, raise_server_exceptions=False)


def _auth_headers():
    return {"Authorization": f"Bearer {create_access_token('admin')}"}


def _mock_docs():
    return patch(
        "app.es_client.get_analysis_docs",
        return_value=([{"ip": "1.2.3.4", "type": "ip_narrative", "risk_level": "high"}], 1),
    )


def test_narratives_invalid_risk_level():
    r = client.get("/api/analysis/narratives?risk_level=extreme", headers=_auth_headers())
    assert r.status_code == 400


def test_campaigns_invalid_risk_level():
    r = client.get("/api/analysis/campaigns?risk_level=unknown", headers=_auth_headers())
    assert r.status_code == 400


def test_sigma_invalid_risk_level():
    r = client.get("/api/analysis/sigma?risk_level=bad", headers=_auth_headers())
    assert r.status_code == 400


def test_narratives_valid_risk_level():
    with _mock_docs():
        r = client.get("/api/analysis/narratives?risk_level=high", headers=_auth_headers())
    assert r.status_code == 200


def test_narratives_paginated_shape():
    with _mock_docs():
        r = client.get("/api/analysis/narratives", headers=_auth_headers())
    assert r.status_code == 200
    body = r.json()
    assert "total" in body
    assert "page" in body
    assert "page_size" in body
    assert "pages" in body
    assert "items" in body
    assert isinstance(body["items"], list)


def test_narratives_page_size_limit():
    r = client.get("/api/analysis/narratives?page_size=999", headers=_auth_headers())
    assert r.status_code == 422


def test_narratives_page_minimum():
    r = client.get("/api/analysis/narratives?page=0", headers=_auth_headers())
    assert r.status_code == 422


def test_all_valid_risk_levels():
    for level in ("low", "medium", "high", "critical"):
        with _mock_docs():
            r = client.get(f"/api/analysis/narratives?risk_level={level}", headers=_auth_headers())
        assert r.status_code == 200, f"Expected 200 for risk_level={level}"
