"""
WebSocket live events feed.

GET /ws/events?token=<jwt>  →  WebSocket connection

The backend polls Elasticsearch every 5 seconds for new honeypot events
and pushes them to all connected clients as JSON messages:

  {"type": "events", "data": [{...}, ...]}   - new events arrived
  {"type": "ping"}                            - keepalive every 25s
"""

import asyncio
import json
import logging
from collections import deque
from datetime import datetime, timezone

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from .. import es_client

router = APIRouter(tags=["websocket"])
log = logging.getLogger(__name__)

# Ring buffer of recent events - used to give new clients an immediate replay
# so the map isn't empty when someone opens it for the first time.
# Sized to hold ~4 minutes of non-zeek events at ~45 events/min.
_REPLAY_BUFFER: deque = deque(maxlen=200)


def _build_replay() -> list[dict]:
    """Return up to 50 most-recent events (deduplicated by source IP)."""
    seen: set[str] = set()
    out: list[dict] = []
    for ev in reversed(_REPLAY_BUFFER):   # newest first
        ip = ev.get("src_ip")
        if ip and ip not in seen:
            seen.add(ip)
            out.append(ev)
            if len(out) >= 50:
                break
    return list(reversed(out))            # oldest first so arcs draw in order


_MAX_CONNECTIONS = 30  # hard cap - prevents memory exhaustion under load


class _ConnectionManager:
    def __init__(self):
        self._connections: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> bool:
        if len(self._connections) >= _MAX_CONNECTIONS:
            await ws.close(code=4008, reason="Too many concurrent connections")
            return False
        await ws.accept()
        self._connections.append(ws)
        return True

    def disconnect(self, ws: WebSocket):
        if ws in self._connections:
            self._connections.remove(ws)

    @property
    def count(self) -> int:
        return len(self._connections)

    async def broadcast(self, payload: dict):
        text = json.dumps(payload, default=str)
        dead = []
        for ws in list(self._connections):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = _ConnectionManager()

# Per-source-type cursor; the broadcaster advances each source independently as
# its own new events arrive. A single shared cursor would let cowrie's bleeding
# edge race ahead and permanently skip the slightly-lagging sources (honeyd /
# dionaea ingest a few seconds behind cowrie), starving them from the live feed.
_MAP_SOURCE_TYPES = ["cowrie", "dionaea", "honeyd", "decoy"]
_last_ts: dict[str, str] = {
    st: datetime.now(timezone.utc).isoformat() for st in _MAP_SOURCE_TYPES
}


@router.websocket("/ws/events")
async def ws_events(ws: WebSocket, token: str = Query(default="")):
    """WebSocket endpoint - authenticates via JWT query parameter."""
    from ..auth import decode_token
    from fastapi import HTTPException

    try:
        decode_token(token)
    except HTTPException:
        await ws.close(code=4001)
        return

    if not await manager.connect(ws):
        return
    try:
        # Send recent events immediately so the map isn't blank on first load
        replay = _build_replay()
        if replay:
            await ws.send_text(json.dumps({"type": "replay", "data": replay}, default=str))
        while True:
            await asyncio.sleep(25)
            await ws.send_text('{"type":"ping"}')
    except WebSocketDisconnect:
        manager.disconnect(ws)
    except Exception:
        manager.disconnect(ws)


async def events_broadcaster():
    """
    Long-running background task started in the app lifespan.
    Polls ES every 5 seconds and keeps _REPLAY_BUFFER and _last_ts current
    at all times - even when no clients are connected - so that when someone
    opens the attack map they get an immediate replay of recent activity
    rather than an empty globe that only builds up from zero.
    """
    global _last_ts
    now_init = datetime.now(timezone.utc).isoformat()
    _last_ts = {st: now_init for st in _MAP_SOURCE_TYPES}

    while True:
        await asyncio.sleep(5)
        try:
            events = await asyncio.to_thread(es_client.get_recent_events_since, dict(_last_ts))
            if events:
                # Advance EACH source's cursor by its own newest event - never
                # past "now" (a future-dated event from clock skew must not push
                # a cursor ahead of real time). Per-source advancement is what
                # keeps a lagging source (honeyd/dionaea) from being skipped by
                # cowrie's faster edge.
                now_iso = datetime.now(timezone.utc).isoformat()
                for ev in events:
                    st = ev.get("source_type")
                    ts = ev.get("@timestamp")
                    if st in _last_ts and ts and ts <= now_iso and ts > _last_ts[st]:
                        _last_ts[st] = ts
                # Fill replay buffer (add in chronological order)
                for ev in reversed(events):
                    _REPLAY_BUFFER.append(ev)
                # Only push to connected clients; buffer is always kept warm
                if manager.count > 0:
                    await manager.broadcast({"type": "events", "data": events})
        except Exception as exc:
            log.debug("WS broadcaster: %s", exc)
