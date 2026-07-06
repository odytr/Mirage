#!/usr/bin/env python3
"""
Mirage Firewall Agent - manages iptables rules for the blocklist.
Runs with network_mode: host and CAP_NET_ADMIN so it can modify the host's
iptables rules directly.

Endpoints (plain HTTP on 0.0.0.0:8765):
  POST /block          {"ip": "1.2.3.4"}      - add DROP rule
  POST /unblock        {"ip": "1.2.3.4"}      - remove DROP rule
  GET  /list           - return list of blocked IPs
  GET  /health         - liveness probe
  GET  /services       - list restartable container statuses
  POST /restart        {"service": "ai-engine"} - restart a whitelisted container
  GET  /admin-allowlist                         - read Caddy admin IP allowlist
  PUT  /admin-allowlist {"ips": ["1.2.3.4"]}   - rewrite allowlist + caddy reload

All mutating endpoints require the header:
  X-Agent-Token: <FIREWALL_AGENT_TOKEN from .env>
"""

import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [firewall-agent] %(message)s",
)
log = logging.getLogger(__name__)

PORT          = int(os.environ.get("FIREWALL_AGENT_PORT", 8765))
CHAIN         = "MIRAGE_BLOCK"
TOKEN         = os.environ.get("FIREWALL_AGENT_TOKEN", "")
CADDYFILE     = os.environ.get("CADDYFILE_PATH", "/caddy/Caddyfile")
CADDY_CONTAINER = "mirage-caddy"

if not TOKEN:
    log.error(
        "FATAL: FIREWALL_AGENT_TOKEN is not set. "
        "Refusing to start without an auth token - iptables would be unprotected. "
        "Set FIREWALL_AGENT_TOKEN in .env."
    )
    raise SystemExit(1)


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True)


# System info

def get_sysinfo() -> dict:
    info = {}

    # CPU - load averages + core count
    try:
        with open("/proc/loadavg") as f:
            parts = f.read().split()
        info["cpu_load_1"]  = float(parts[0])
        info["cpu_load_5"]  = float(parts[1])
        info["cpu_load_15"] = float(parts[2])
    except Exception:
        pass
    try:
        with open("/proc/cpuinfo") as f:
            info["cpu_cores"] = f.read().count("processor\t:")
    except Exception:
        pass

    # RAM - from /proc/meminfo (kilobytes → bytes)
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mem[k.strip()] = int(v.split()[0]) * 1024
        info["mem_total"]     = mem.get("MemTotal", 0)
        info["mem_available"] = mem.get("MemAvailable", 0)
        info["mem_used"]      = mem.get("MemTotal", 0) - mem.get("MemAvailable", 0)
        info["mem_cached"]    = mem.get("Cached", 0) + mem.get("Buffers", 0)
        info["swap_total"]    = mem.get("SwapTotal", 0)
        info["swap_used"]     = mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)
    except Exception:
        pass

    # Disk - root filesystem
    try:
        result = _run(["df", "-B1", "--output=size,used,avail,pcent", "/"])
        lines  = result.stdout.strip().splitlines()
        if len(lines) >= 2:
            size, used, avail, pcent = lines[1].split()
            info["disk_total"] = int(size)
            info["disk_used"]  = int(used)
            info["disk_free"]  = int(avail)
            info["disk_pct"]   = int(pcent.rstrip("%"))
    except Exception:
        pass

    # ES data volume if mounted separately
    try:
        result = _run(["df", "-B1", "--output=size,used,avail,pcent", "/opt/mirage/es-data"])
        lines  = result.stdout.strip().splitlines()
        if len(lines) >= 2:
            size, used, avail, pcent = lines[1].split()
            info["esdata_total"] = int(size)
            info["esdata_used"]  = int(used)
            info["esdata_free"]  = int(avail)
            info["esdata_pct"]   = int(pcent.rstrip("%"))
    except Exception:
        pass

    # Uptime
    try:
        with open("/proc/uptime") as f:
            info["uptime_seconds"] = int(float(f.read().split()[0]))
    except Exception:
        pass

    return info


def ensure_chain() -> None:
    _run(["iptables", "-N", CHAIN])
    result = _run(["iptables", "-C", "INPUT", "-j", CHAIN])
    if result.returncode != 0:
        _run(["iptables", "-I", "INPUT", "1", "-j", CHAIN])
    result = _run(["iptables", "-C", "FORWARD", "-j", CHAIN])
    if result.returncode != 0:
        _run(["iptables", "-I", "FORWARD", "1", "-j", CHAIN])

    # Allow Docker bridge networks (172.x.x.x) to reach this agent's port.
    # UFW's default INPUT DROP would otherwise block container→host connections.
    result = _run(["iptables", "-C", "INPUT", "-p", "tcp", "--dport", str(PORT),
                   "-s", "172.0.0.0/8", "-j", "ACCEPT"])
    if result.returncode != 0:
        _run(["iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", str(PORT),
              "-s", "172.0.0.0/8", "-j", "ACCEPT"])

    log.info("iptables chain %s ready", CHAIN)


def _validate_ip(ip: str) -> str:
    return str(ipaddress.ip_address(ip))


def block(ip: str) -> str:
    ip = _validate_ip(ip)
    result = _run(["iptables", "-C", CHAIN, "-s", ip, "-j", "DROP"])
    if result.returncode == 0:
        return "already_blocked"
    _run(["iptables", "-A", CHAIN, "-s", ip, "-j", "DROP"])
    log.info("Blocked %s", ip)
    return "blocked"


def unblock(ip: str) -> str:
    ip = _validate_ip(ip)
    result = _run(["iptables", "-D", CHAIN, "-s", ip, "-j", "DROP"])
    if result.returncode != 0:
        return "not_found"
    log.info("Unblocked %s", ip)
    return "unblocked"


# Docker socket helpers

DOCKER_SOCKET = "/var/run/docker.sock"

# Only these services may be restarted via the API
RESTARTABLE = {"ai-engine", "enrichment", "portal-backend", "portal-frontend"}


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str):
        super().__init__("localhost")
        self._socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._socket_path)


def _docker(method: str, path: str, body: bytes | None = None) -> tuple[int, dict]:
    try:
        conn = _UnixHTTPConnection(DOCKER_SOCKET)
        headers: dict = {"Content-Type": "application/json"}
        if body:
            headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, json.loads(data) if data else {}
    except Exception as e:
        raise RuntimeError(f"Docker API error: {e}") from e


def caddy_reload() -> None:
    """Restart the Caddy container so it re-mounts the Caddyfile with the new inode.
    'caddy reload' is not enough because the Edit tool replaces the file inode,
    which the running container's bind mount cannot follow.
    """
    import time
    status, _ = _docker("POST", f"/containers/{CADDY_CONTAINER}/restart")
    if status == 404:
        raise RuntimeError(f"Container {CADDY_CONTAINER} not found")
    if status not in (204, 200):
        raise RuntimeError(f"Caddy restart returned HTTP {status}")
    # Wait for Caddy to come back up
    for _ in range(20):
        time.sleep(0.5)
        s, _ = _docker("GET", f"/containers/{CADDY_CONTAINER}/json")
        if s == 200:
            log.info("Caddy restarted successfully")
            return
    raise RuntimeError("Caddy did not come back after restart")


# Caddy allowlist

_ALLOWLIST_RE = re.compile(r'(@allowed\s+remote_ip\s+)(.+)')


def read_caddy_allowlist() -> list[str]:
    with open(CADDYFILE) as f:
        content = f.read()
    m = _ALLOWLIST_RE.search(content)
    if not m:
        raise RuntimeError("Could not find @allowed remote_ip in Caddyfile")
    return m.group(2).strip().split()


def write_caddy_allowlist(ips: list[str]) -> None:
    for ip in ips:
        ipaddress.ip_address(ip)  # validate - raises ValueError on bad input
    with open(CADDYFILE) as f:
        content = f.read()
    new_content = _ALLOWLIST_RE.sub(
        lambda m: m.group(1) + " ".join(ips),
        content,
    )
    if new_content == content:
        return  # nothing changed
    with open(CADDYFILE, "w") as f:
        f.write(new_content)
    log.info("Caddyfile allowlist updated: %s", ips)
    caddy_reload()


def list_services() -> list[dict]:
    status, data = _docker("GET", "/containers/json?all=true")
    if status != 200:
        raise RuntimeError(f"Docker API returned {status}")
    out = []
    for c in data:
        names = [n.lstrip("/") for n in c.get("Names", [])]
        for name in names:
            service = name.removeprefix("mirage-")
            if service in RESTARTABLE:
                out.append({
                    "service": service,
                    "container": name,
                    "status":  c.get("Status", "unknown"),
                    "state":   c.get("State",  "unknown"),
                })
    return sorted(out, key=lambda x: x["service"])


def restart_service(service: str) -> str:
    if service not in RESTARTABLE:
        raise ValueError(f"Service '{service}' is not in the restart allowlist")
    container = f"mirage-{service}"
    status, _ = _docker("POST", f"/containers/{container}/restart")
    if status == 404:
        raise ValueError(f"Container {container} not found")
    if status not in (204, 200):
        raise RuntimeError(f"Docker restart returned HTTP {status}")
    log.info("Restarted container %s", container)
    return "restarted"


def list_blocked() -> list[str]:
    result = _run(["iptables", "-L", CHAIN, "-n"])
    ips = []
    for line in result.stdout.splitlines():
        m = re.search(r"DROP\s+\S+\s+--\s+(\S+)", line)
        if m and m.group(1) != "0.0.0.0/0":
            ips.append(m.group(1))
    return ips


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        log.debug(fmt, *args)

    def _send(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length)) if length else {}

    def _authorized(self) -> bool:
        if not TOKEN:
            return False
        return self.headers.get("X-Agent-Token", "") == TOKEN

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        elif self.path == "/list":
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, {"blocked": list_blocked()})
        elif self.path == "/services":
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            try:
                self._send(200, {"services": list_services()})
            except Exception as e:
                self._send(500, {"error": str(e)})
        elif self.path == "/sysinfo":
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, get_sysinfo())
        elif self.path == "/admin-allowlist":
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            try:
                self._send(200, {"ips": read_caddy_allowlist()})
            except Exception as e:
                self._send(500, {"error": str(e)})
        else:
            self._send(404, {"error": "not found"})

    def do_PUT(self):
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        body = self._read_body()
        try:
            if self.path == "/admin-allowlist":
                ips = body.get("ips", [])
                if not isinstance(ips, list) or not ips:
                    self._send(400, {"error": "ips must be a non-empty list"})
                    return
                write_caddy_allowlist(ips)
                self._send(200, {"ips": ips, "status": "reloaded"})
            else:
                self._send(404, {"error": "not found"})
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            log.error("PUT %s error: %s", self.path, e)
            self._send(500, {"error": str(e)})

    def do_POST(self):
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        body = self._read_body()
        try:
            if self.path == "/block":
                ip = body.get("ip", "")
                status = block(ip)
                self._send(200, {"status": status, "ip": ip})
            elif self.path == "/unblock":
                ip = body.get("ip", "")
                status = unblock(ip)
                self._send(200, {"status": status, "ip": ip})
            elif self.path == "/restart":
                service = body.get("service", "")
                status = restart_service(service)
                self._send(200, {"status": status, "service": service})
            else:
                self._send(404, {"error": "not found"})
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            log.error("Error processing %s: %s", self.path, e)
            self._send(500, {"error": str(e)})


if __name__ == "__main__":
    ensure_chain()
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    log.info("Firewall agent listening on 0.0.0.0:%d", PORT)
    server.serve_forever()
