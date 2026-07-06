"""Tests for the IOC feed endpoints - response format and caching."""

import time
from unittest.mock import patch

from starlette.testclient import TestClient

from app.main import app
import app.routers.feeds as feeds_module

client = TestClient(app, raise_server_exceptions=False)

_SAMPLE_DOCS = [
    {"ip": "1.2.3.4", "threat_score": 85, "country": "CN", "threat_tags": ["vt:malicious"], "enriched_at": "2026-05-01T00:00:00Z"},
    {"ip": "5.6.7.8", "threat_score": 72, "country": "RU", "threat_tags": ["abuse:high-confidence"], "enriched_at": "2026-05-01T01:00:00Z"},
]


def _mock_feed():
    return patch("app.es_client.get_ioc_feed", return_value=_SAMPLE_DOCS)


def setup_function():
    # Reset cache before each test so tests don't bleed into each other
    feeds_module._cache = (0.0, [])


def test_txt_feed_status():
    with _mock_feed():
        r = client.get("/api/feeds/iocs.txt")
    assert r.status_code == 200
    assert "text/plain" in r.headers["content-type"]


def test_txt_feed_contains_ips():
    with _mock_feed():
        r = client.get("/api/feeds/iocs.txt")
    assert "1.2.3.4" in r.text
    assert "5.6.7.8" in r.text


def test_txt_feed_has_comment_header():
    with _mock_feed():
        r = client.get("/api/feeds/iocs.txt")
    lines = r.text.splitlines()
    assert lines[0].startswith("#")


def test_json_feed_status():
    with _mock_feed():
        r = client.get("/api/feeds/iocs.json")
    assert r.status_code == 200


def test_json_feed_shape():
    with _mock_feed():
        r = client.get("/api/feeds/iocs.json")
    body = r.json()
    assert "generated_at" in body
    assert "count" in body
    assert "indicators" in body
    assert body["count"] == 2
    first = body["indicators"][0]
    assert "ip" in first
    assert "threat_score" in first
    assert "country" in first
    assert "threat_tags" in first


def test_cache_avoids_second_es_call():
    with _mock_feed() as mock_fn:
        client.get("/api/feeds/iocs.txt")
        client.get("/api/feeds/iocs.txt")
    # ES should only be called once - second request hits cache
    assert mock_fn.call_count == 1
