import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from prometheus_fastapi_instrumentator import Instrumentator

from . import config as cfg
from .middleware import RateLimitMiddleware
from .auth import router as auth_router
from .routers.stats import router as stats_router
from .routers.threats import router as threats_router
from .routers.events import router as events_router
from .routers.reports import router as reports_router
from .routers.analysis import router as analysis_router
from .routers.alerts import router as alerts_router
from .routers.kibana import router as kibana_router
from .routers.admin import router as admin_router
from .routers.users import router as users_router
from .routers.sessions import router as sessions_router
from .routers.pcaps import router as pcaps_router
from .routers.malware import router as malware_router
from .routers.blocklist import router as blocklist_router
from .routers.suricata import router as suricata_router
from .routers.stix import router as stix_router
from .routers.feeds import router as feeds_router
from .routers.audit import router as audit_router
from .routers.ws import router as ws_router, events_broadcaster
from .routers.map import router as map_router
from .routers.decoy import router as decoy_router
from .routers.honeyd import router as honeyd_router
from .routers.submit import router as submit_router
from .routers.campaigns import router as campaigns_router
from .routers.killchain import router as killchain_router
from .routers.mail import router as mail_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio
    _KNOWN_WEAK_SECRETS = {"change-me", "changeme_very_long_random_secret_string"}
    if cfg.JWT_SECRET in _KNOWN_WEAK_SECRETS or len(cfg.JWT_SECRET) < 32:
        log.warning(
            "SECURITY WARNING: JWT_SECRET is weak or still set to the default value. "
            "Generate a strong secret (e.g. openssl rand -hex 32) and set it in .env."
        )

    from . import db, users as _users
    db.init_db()
    with db.session_scope() as s:
        seeded = _users.bootstrap_admin_if_empty(
            s,
            username=cfg.PORTAL_USERNAME,
            password=cfg.PORTAL_PASSWORD,
            ip_allowlist=cfg.BOOTSTRAP_ADMIN_IP_ALLOWLIST,
        )
    if seeded is not None:
        log.warning(
            "Bootstrapped admin user '%s' from PORTAL_USERNAME/PORTAL_PASSWORD. "
            "Set an IP allowlist via the admin UI as soon as possible.",
            seeded.username,
        )

    log.info("Mirage portal backend starting.")
    broadcaster = asyncio.create_task(events_broadcaster())
    yield
    broadcaster.cancel()
    try:
        await broadcaster
    except asyncio.CancelledError:
        pass
    log.info("Mirage portal backend shutting down.")


app = FastAPI(
    title="Mirage Portal API",
    description="Honeypot intelligence platform - backend API",
    version="0.3.0",
    lifespan=lifespan,
    debug=False,
    # enable with ENABLE_DOCS=true in .env
    docs_url="/docs"          if cfg.ENABLE_DOCS else None,
    redoc_url="/redoc"        if cfg.ENABLE_DOCS else None,
    openapi_url="/openapi.json" if cfg.ENABLE_DOCS else None,
)

_cors_origins = ["http://localhost:8080", "http://127.0.0.1:8080"]
if cfg.DOMAIN and cfg.DOMAIN not in ("localhost", "127.0.0.1"):
    _cors_origins += [
        f"https://{cfg.DOMAIN}",
        f"https://admin.{cfg.DOMAIN}",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(RateLimitMiddleware)

app.include_router(auth_router)
app.include_router(stats_router)
app.include_router(threats_router)
app.include_router(events_router)
app.include_router(reports_router)
app.include_router(analysis_router)
app.include_router(alerts_router)
app.include_router(kibana_router)
app.include_router(admin_router)
app.include_router(users_router)
app.include_router(sessions_router)
app.include_router(pcaps_router)
app.include_router(malware_router)
app.include_router(blocklist_router)
app.include_router(suricata_router)
app.include_router(stix_router)
app.include_router(feeds_router)
app.include_router(audit_router)
app.include_router(map_router)
app.include_router(decoy_router)
app.include_router(honeyd_router)
app.include_router(submit_router)
app.include_router(campaigns_router)
app.include_router(killchain_router)
app.include_router(mail_router)
app.include_router(ws_router)

Instrumentator(
    should_group_status_codes=True,
    excluded_handlers=["/health", "/health/full", "/metrics"],
).instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)


@app.get("/health", tags=["health"])
def health():
    return {"status": "ok"}


@app.get("/health/full", tags=["health"])
def health_full():
    from .es_client import get_client
    from . import config as cfg

    components: dict[str, dict] = {}
    overall_ok = True

    try:
        es = get_client()
        info = es.cluster.health(timeout="3s")
        status_str = info.get("status", "unknown")
        components["elasticsearch"] = {
            "status": "ok" if status_str in ("green", "yellow") else "degraded",
            "cluster_status": status_str,
        }
        if status_str == "red":
            overall_ok = False
    except Exception as exc:
        components["elasticsearch"] = {"status": "error", "detail": str(exc)}
        overall_ok = False

    components["discord"] = {
        "status": "configured" if cfg.DISCORD_WEBHOOK_URL else "not_configured"
    }

    components["email"] = {
        "status": "configured" if (cfg.ALERT_EMAIL and cfg.SMTP_HOST) else "not_configured"
    }

    from fastapi.responses import JSONResponse
    payload = {"status": "ok" if overall_ok else "degraded", "components": components}
    return JSONResponse(content=payload, status_code=200 if overall_ok else 503)
