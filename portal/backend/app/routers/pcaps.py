"""PCAP file listing and download - files written by Zeek to the shared /pcaps volume."""

import logging
import re
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..auth import CurrentEditor, CurrentAdmin, decode_token_forbid_visitor
from .. import db, users as _users

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/pcaps", tags=["pcaps"])

PCAP_DIR = Path("/pcaps")


def _resolve(filename: str) -> Path:
    if not re.fullmatch(r"[\w.\-]+", filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    path = (PCAP_DIR / filename).resolve()
    if path.parent != PCAP_DIR.resolve():
        raise HTTPException(status_code=400, detail="Invalid filename")
    return path


def _pcap_auth(request: Request, token: str = Query(default=None)) -> str:
    """Accept JWT from Authorization header OR ?token= query param. Rejects visitors."""
    bearer = request.headers.get("Authorization", "")
    raw = bearer[7:] if bearer.startswith("Bearer ") else token
    if not raw:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return decode_token_forbid_visitor(raw)


PcapUser = Annotated[str, Depends(_pcap_auth)]


@router.get("/")
def list_pcaps(_user: CurrentEditor):
    """List all PCAP files captured by Zeek, newest first."""
    if not PCAP_DIR.exists():
        return []
    files = []
    for f in sorted(PCAP_DIR.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True):
        stat = f.stat()
        files.append({
            "filename":    f.name,
            "size_bytes":  stat.st_size,
            "modified_at": stat.st_mtime,
        })
    log.info("PCAP list requested - %d file(s)", len(files))
    return files


class DeleteRequest(BaseModel):
    password: str


@router.delete("/{filename}")
def delete_pcap(filename: str, body: DeleteRequest, user: CurrentAdmin):
    """Delete a PCAP file from disk. Admin only - requires admin password confirmation."""
    with db.session_scope() as s:
        account = _users.get_by_username(s, user)
        if account is None or not _users._verify_hash(body.password, account.password_hash):
            raise HTTPException(status_code=403, detail="Incorrect password")

    path = _resolve(filename)
    if not path.exists():
        raise HTTPException(status_code=404, detail="File not found")
    path.unlink()
    log.info("PCAP deleted: %s by %s", filename, user)
    return {"deleted": filename}


@router.get("/{filename}")
def download_pcap(filename: str, _user: PcapUser):
    """
    Download a single PCAP file.
    Accepts auth via Authorization: Bearer header or ?token= query param.
    The query param form lets the browser download directly without JS buffering.

    Streams the file in 1 MiB chunks and serves exactly the byte count seen at
    request time. Today's PCAP can be many GB and Zeek may be appending to it,
    so we cannot read it into memory and we must clamp the response to the
    snapshot size - otherwise the browser sees a Content-Length mismatch and
    pops a second download dialog.
    """
    path = _resolve(filename)
    if not path.exists():
        raise HTTPException(status_code=404, detail="File not found")

    file_size = path.stat().st_size

    def iter_bytes(limit: int):
        sent = 0
        with path.open("rb") as fh:
            while sent < limit:
                chunk = fh.read(min(1 << 20, limit - sent))
                if not chunk:
                    break
                sent += len(chunk)
                yield chunk

    log.info("PCAP download: %s (%d bytes) by %s", filename, file_size, _user)
    return StreamingResponse(
        iter_bytes(file_size),
        media_type="application/vnd.tcpdump.pcap",
        headers={
            "Content-Length":      str(file_size),
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
