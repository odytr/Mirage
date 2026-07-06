"""
Mirage Decoy - fake corporate VPN portal that captures attacker interactions.

Poses as "Nexus Secure Access", a generic enterprise remote-access gateway,
to attract credential stuffers and phishing kits targeting VPN portals
(Pulse Secure, Cisco AnyConnect, Citrix-style logins).

Public surface served at https://example.com. Every page view, form submission,
and 404 probe is indexed into Elasticsearch (mirage-decoy-YYYY.MM.dd) so the
portal/AI engine can correlate it with honeypot data.

This service has NO connection to the real admin portal - it lives on its own
network slice and only has outbound access to Elasticsearch.
"""

import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from elasticsearch import Elasticsearch
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("decoy")

ES_HOST = os.getenv("ES_HOST", "elasticsearch")
ES_PORT = int(os.getenv("ES_PORT", "9200"))
ES_USER = os.getenv("ES_USER", "elastic")
ES_PASSWORD = os.getenv("ELASTIC_PASSWORD", "")

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=BASE_DIR / "templates")

app = FastAPI(title="Nexus Secure Access", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

_es: Elasticsearch | None = None


def es() -> Elasticsearch:
    """Lazy-init ES client. Reused across requests."""
    global _es
    if _es is None:
        _es = Elasticsearch(
            f"http://{ES_HOST}:{ES_PORT}",
            basic_auth=(ES_USER, ES_PASSWORD),
            request_timeout=5,
        )
    return _es


def client_ip(request: Request) -> str:
    """Trust X-Forwarded-For from Caddy (single hop). Fall back to socket peer."""
    xff = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def log_event(request: Request, action: str, **extra) -> None:
    """Index one decoy interaction. Failures are swallowed - never break the page."""
    now = datetime.now(timezone.utc)
    doc = {
        "@timestamp": now.isoformat(),
        "source_type": "decoy",
        "action": action,
        "src_ip": client_ip(request),
        "method": request.method,
        "path": request.url.path,
        "query": str(request.url.query) if request.url.query else None,
        "user_agent": request.headers.get("user-agent", ""),
        "referer": request.headers.get("referer", ""),
        "accept_language": request.headers.get("accept-language", ""),
        "host": request.headers.get("host", ""),
        **extra,
    }
    try:
        es().index(index=f"mirage-decoy-{now:%Y.%m.%d}", document=doc)
    except Exception as e:
        log.warning("ES index failed: %s", e)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    log_event(request, "page_view")
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str | None = None):
    log_event(request, "page_view")
    return templates.TemplateResponse("login.html", {"request": request, "error": error})


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
):
    log_event(
        request,
        "credential_capture",
        captured_username=username[:200],
        captured_password=password[:200],
    )
    # Always fail. Vary the message so scrapers can't trivially fingerprint.
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": "Authentication failed. Check your credentials and try again.",
            "username": username[:64],
        },
        status_code=401,
    )


@app.get("/about", response_class=HTMLResponse)
def about(request: Request):
    log_event(request, "page_view")
    return templates.TemplateResponse("about.html", {"request": request})


@app.get("/services", response_class=HTMLResponse)
def services(request: Request):
    log_event(request, "page_view")
    return templates.TemplateResponse("services.html", {"request": request})


@app.get("/contact", response_class=HTMLResponse)
def contact(request: Request):
    log_event(request, "page_view")
    return templates.TemplateResponse("contact.html", {"request": request})


@app.get("/forgot-password", response_class=HTMLResponse)
def forgot_password(request: Request):
    log_event(request, "page_view")
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": "Self-service password reset is disabled. Contact IT support or call 1-800-555-0191."},
    )


# Robots.txt that exposes "interesting" paths - bait for scanners
@app.get("/robots.txt")
def robots(request: Request):
    log_event(request, "page_view")
    body = (
        "User-agent: *\n"
        "Disallow: /admin/\n"
        "Disallow: /api/\n"
        "Disallow: /internal/\n"
        "Disallow: /config/\n"
        "Disallow: /vpn/\n"
        "Disallow: /remote/\n"
        "Disallow: /dana-na/\n"
        "Disallow: /+CSCOE+/\n"
    )
    return HTMLResponse(body, media_type="text/plain")


# Health probe used by the docker healthcheck - does NOT log to ES
@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}


# Catch-all probe logger
# Anything that didn't match above ends up here. Scanners hit /wp-login.php,
# /.env, /phpmyadmin/, /admin.php, etc. - capture them all.

_PROBE_404 = """<!doctype html>
<html><head><title>Page not found</title>
<link rel="stylesheet" href="/static/style.css">
</head><body class="page-404">
<div class="card">
<h1>404</h1>
<p>The page you requested was not found.</p>
<p><a href="/">Return to homepage</a></p>
</div></body></html>
"""


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
async def catch_all(request: Request, full_path: str):
    extra = {}
    if request.method == "POST":
        try:
            form = await request.form()
            # Truncate any single value to avoid runaway logs from binary uploads
            extra["form_data"] = {k: str(v)[:500] for k, v in form.items()}
        except Exception:
            pass
    log_event(request, "probe_404", **extra)
    return HTMLResponse(_PROBE_404, status_code=404)
