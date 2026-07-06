"""
Session replay endpoints - Cowrie SSH session listing and event retrieval.

GET    /api/sessions                      - paginated list of sessions with metadata
GET    /api/sessions/{id}                 - all events for one session, sorted by time
GET    /api/sessions/{id}/tags            - get pin/favorite/analyze state
POST   /api/sessions/{id}/tags            - update tags (pin/favorite/analyze)
DELETE /api/sessions/{id}/tags            - remove all tags
POST   /api/sessions/{id}/analyze         - trigger AI analysis of the session
"""

import time
import requests
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from ..auth import CurrentUser
from .. import es_client, config

router = APIRouter(prefix="/api/sessions", tags=["sessions"])


@router.get("")
def list_sessions(
    _user: CurrentUser,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    src_ip: str | None = Query(default=None),
    src_ips: str | None = Query(default=None, description="Comma-separated list of IPs (campaign mode)"),
    breach_only: bool | None = Query(default=None),
):
    """
    Return a paginated list of Cowrie SSH sessions, newest first.

    Optional filters:
      src_ip      - exact IP address match
      src_ips     - comma-separated IPs (matches any; used by campaign drill-down)
      breach_only - true = only sessions with a successful login
    """
    ip_list = [ip.strip() for ip in src_ips.split(",") if ip.strip()] if src_ips else None
    sessions, total = es_client.get_sessions(
        page=page, page_size=page_size,
        src_ip=src_ip, src_ips=ip_list, breach_only=breach_only,
    )
    pages = max(1, (total + page_size - 1) // page_size)
    return {"items": sessions, "total": total, "page": page, "pages": pages}


# Session tagging

class TagUpdate(BaseModel):
    tags:          list[str]
    src_ip:        str = ""
    started_at:    str | None = None
    login_success: bool | None = None
    command_count: int | None = None
    event_count:   int | None = None


# /tagged must be registered BEFORE /{session_id} so Starlette doesn't
# swallow it as a dynamic path parameter.
@router.get("/tagged")
def list_tagged(_user: CurrentUser, tag: str | None = Query(default=None)):
    """Return all tagged sessions, optionally filtered by tag name (pinned, favorite, analyze)."""
    return es_client.list_session_tags(tag=tag)


@router.get("/{session_id}")
def get_session(
    session_id: str,
    _user: CurrentUser,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=500),
):
    """
    Return a page of events for a single Cowrie session, sorted by timestamp ascending.
    Used by the frontend terminal replay. Paginate with offset/limit for long sessions.
    """
    events, total = es_client.get_session_events(session_id, offset=offset, limit=limit)
    return {"session_id": session_id, "events": events, "total": total, "offset": offset, "limit": limit}


@router.get("/{session_id}/tags")
def get_tags(session_id: str, _user: CurrentUser):
    doc = es_client.get_session_tag(session_id)
    return doc or {"session_id": session_id, "tags": [], "src_ip": "", "analysis": None}


@router.post("/{session_id}/tags")
def set_tags(session_id: str, body: TagUpdate, _user: CurrentUser):
    allowed = {"pinned", "favorite", "analyze"}
    tags = [t for t in body.tags if t in allowed]
    return es_client.upsert_session_tag(
        session_id,
        src_ip        = body.src_ip,
        tags          = tags,
        started_at    = body.started_at,
        login_success = body.login_success,
        command_count = body.command_count,
        event_count   = body.event_count,
    )


@router.delete("/{session_id}/tags")
def clear_tags(session_id: str, _user: CurrentUser):
    es_client.delete_session_tag(session_id)
    return {"cleared": session_id}


# Session AI analysis

def _format_session_for_prompt(session_id: str, events: list[dict]) -> str:
    lines = [f"Session ID: {session_id}"]
    for ev in events:
        eid = ev.get("eventid", "")
        ts  = ev.get("@timestamp", "")[:19].replace("T", " ")
        if eid == "cowrie.session.connect":
            lines.append(f"[{ts}] CONNECT from {ev.get('src_ip', '?')} port {ev.get('src_port', '?')}")
        elif eid == "cowrie.login.failed":
            lines.append(f"[{ts}] LOGIN FAILED  user={ev.get('username', '')} pass={ev.get('password', '')}")
        elif eid == "cowrie.login.success":
            lines.append(f"[{ts}] LOGIN SUCCESS  user={ev.get('username', '')} pass={ev.get('password', '')}")
        elif eid == "cowrie.command.input":
            lines.append(f"[{ts}] CMD  {ev.get('message', '')}")
        elif eid == "cowrie.session.file_download":
            lines.append(f"[{ts}] DOWNLOAD  {ev.get('url', ev.get('outfile', '?'))}")
        elif eid == "cowrie.session.closed":
            lines.append(f"[{ts}] CLOSED  duration={ev.get('duration', '?')}s")
    return "\n".join(lines)


@router.post("/{session_id}/analyze")
def analyze_session(session_id: str, _user: CurrentUser, src_ip: str = Query(default="")):
    if not config.GROQ_API_KEY:
        raise HTTPException(status_code=503, detail="GROQ_API_KEY not configured")

    events, _ = es_client.get_session_events(session_id, offset=0, limit=500)
    if not events:
        raise HTTPException(status_code=404, detail="No events found for this session")

    session_text = _format_session_for_prompt(session_id, events)
    prompt = (
        "You are a threat intelligence analyst reviewing a captured SSH honeypot session.\n"
        "Analyze the attacker's behavior and provide a concise assessment.\n\n"
        f"SESSION LOG:\n{session_text}\n\n"
        "Respond with a JSON object:\n"
        "{\n"
        '  "summary": "2-3 sentence overview of what the attacker did",\n'
        '  "intent": "credential_testing | reconnaissance | exploitation | malware_deployment | unknown",\n'
        '  "risk": "low | medium | high | critical",\n'
        '  "techniques": ["T1110 - Brute Force", ...],\n'
        '  "indicators": ["notable usernames, commands, or URLs seen"]\n'
        "}"
    )

    import json as _json

    last_exc = None
    for attempt in range(3):
        try:
            resp = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {config.GROQ_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": config.GROQ_MODEL,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.3,
                    "max_tokens": 600,
                },
                timeout=30,
            )
            if resp.status_code == 429:
                retry_after = int(resp.headers.get("retry-after", 10))
                wait = min(retry_after, 30) * (attempt + 1)
                time.sleep(wait)
                last_exc = f"Rate limited by Groq (attempt {attempt + 1}/3)"
                continue
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"].strip()
            if content.startswith("```"):
                content = content.split("\n", 1)[1].rsplit("```", 1)[0].strip()
            result = _json.loads(content)
            break
        except Exception as exc:
            last_exc = str(exc)
            if attempt < 2:
                time.sleep(5 * (attempt + 1))
    else:
        raise HTTPException(
            status_code=429,
            detail="Groq API is rate limited right now. Wait a minute and try again.",
        )

    existing = es_client.get_session_tag(session_id) or {}
    tags = list(set(existing.get("tags", []) + ["analyze"]))
    doc = es_client.upsert_session_tag(
        session_id,
        src_ip   = src_ip or existing.get("src_ip", ""),
        tags     = tags,
        analysis = _json.dumps(result),
    )
    doc["analysis_result"] = result
    return doc
