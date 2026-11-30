#!/usr/bin/env python3
"""Per-session QEMU broker for the Strat9 OS browser demo.

Creates one disposable guest per visitor, exposes the VNC framebuffer through a
tokenised WebSocket path, and reaps sessions when they expire or go idle.

Ports (all loopback):
  8090  HTTP API   POST /session, DELETE /session/<id>, GET /health
  8091  WS proxy   /ws/<slot>-<token>  ->  127.0.0.1:7000+slot (websockify)

The WS proxy validates the token before splicing bytes, so a visitor cannot
attach to somebody else's slot by guessing the path.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_SESSIONS = int(os.environ.get("DEMO_MAX_SESSIONS", "8"))
GUEST_MEM = os.environ.get("DEMO_GUEST_MEM", "128M")
VNC_BASE = 5900
WS_BASE = 7000
TTL = int(os.environ.get("DEMO_SESSION_TTL", "600"))
IMAGE = os.environ.get("DEMO_IMAGE", "/var/lib/strat9-demo/strat9-os-uefi.img")
OVMF_CODE = os.environ.get("DEMO_OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_VARS = os.environ.get("DEMO_OVMF_VARS", "/usr/share/OVMF/OVMF_VARS_4M.fd")
RUN_DIR = os.environ.get("DEMO_RUN_DIR", "/run/strat9-demo")
ORIGIN = os.environ.get("DEMO_ORIGIN", "https://api.strat9-os.org")

_lock = threading.Lock()
_sessions: dict[str, dict] = {}


def _log(msg: str) -> None:
    print(f"[broker] {msg}", flush=True)


def _wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _slot_in_use(slot: int) -> bool:
    return any(s["slot"] == slot for s in _sessions.values())


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _destroy(session_id: str) -> None:
    with _lock:
        sess = _sessions.pop(session_id, None)
    if not sess:
        return
    for proc in sess["procs"]:
        _kill(proc)
    shutil.rmtree(sess["dir"], ignore_errors=True)
    _log(f"session {session_id} destroyed (slot {sess['slot']})")


def _janitor() -> None:
    while True:
        time.sleep(15)
        now = time.time()
        for sid, sess in list(_sessions.items()):
            if now - sess["last_seen"] > TTL:
                _destroy(sid)
            elif sess.get("ws_closed_at") and now - sess["ws_closed_at"] > 30:
                # The viewer went away: free the slot quickly instead of
                # waiting for the full TTL.
                _destroy(sid)


def create_session() -> dict:
    with _lock:
        if len(_sessions) >= MAX_SESSIONS:
            raise RuntimeError("capacity")
        slot = next(i for i in range(MAX_SESSIONS) if not _slot_in_use(i))
        sid = secrets.token_hex(8)
        token = secrets.token_hex(16)
        workdir = os.path.join(RUN_DIR, sid)
        os.makedirs(workdir, mode=0o700, exist_ok=True)
        vars_file = os.path.join(workdir, "OVMF_VARS.fd")
        shutil.copyfile(OVMF_VARS, vars_file)
        os.chmod(vars_file, 0o600)

        vnc_port = VNC_BASE + slot
        ws_port = WS_BASE + slot
        qemu = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-cpu", "host" if os.access("/dev/kvm", os.R_OK) else "qemu64",
            "-smp", "1",
            "-m", GUEST_MEM,
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={IMAGE},format=raw",
            "-snapshot",
            "-device", "VGA",
            "-vnc", f"127.0.0.1:{slot}",
            "-display", "none",
            "-no-reboot",
            "-serial", f"file:{workdir}/serial.log",
        ]
        if os.access("/dev/kvm", os.R_OK):
            qemu.append("-enable-kvm")
        env = dict(os.environ, TMPDIR=workdir)
        procs = [
            subprocess.Popen(
                qemu,
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        ]
        procs.append(
            subprocess.Popen(
                ["websockify", f"127.0.0.1:{ws_port}", f"127.0.0.1:{vnc_port}"],
                cwd=workdir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )
        sess = {
            "slot": slot,
            "token": token,
            "ws_port": ws_port,
            "procs": procs,
            "dir": workdir,
            "created": time.time(),
            "last_seen": time.time(),
            "ws_closed_at": None,
        }
        _sessions[sid] = sess

    if not _wait_port(sess["ws_port"]):
        _destroy(sid)
        raise RuntimeError("timeout")

    _log(f"session {sid} ready on slot {slot}")
    return {
        "id": sid,
        "ws": f"/websockify/{slot}-{token}",
        "ttl": TTL,
        "slot": slot,
    }


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "strat9-demo-broker"

    def log_message(self, fmt: str, *args) -> None:  # noqa: D401 - stdlib hook
        _log(f"{self.client_address[0]} {fmt % args}")

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802 - stdlib hook
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 - stdlib hook
        if self.path == "/health":
            with _lock:
                active = len(_sessions)
            self._json(200, {"active": active, "max": MAX_SESSIONS, "ttl": TTL})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib hook
        if self.path != "/session":
            self._json(404, {"error": "not found"})
            return
        try:
            self._json(200, create_session())
        except RuntimeError as exc:
            self._json(503 if str(exc) == "capacity" else 500, {"error": str(exc)})

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib hook
        sid = self.path.rsplit("/", 1)[-1]
        with _lock:
            known = sid in _sessions
        if not known:
            self._json(404, {"error": "unknown session"})
            return
        _destroy(sid)
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.write_eof()
        except (AttributeError, OSError):
            pass


async def _handle_ws(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
        writer.close()
        return

    request_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
    parts = request_line.split(" ")
    path = parts[1] if len(parts) > 1 else ""
    # The edge proxy only forwards WebSocket upgrades under /websockify/, so
    # both spellings are accepted; /ws/ stays available for direct testing.
    for prefix in ("/websockify/", "/ws/"):
        if path.startswith(prefix):
            path = "/" + path[len(prefix):]
            break
    else:
        writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return

    try:
        slot_s, token = path[1:].split("-", 1)
        slot = int(slot_s)
    except ValueError:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return

    with _lock:
        match = next(
            (s for s in _sessions.values() if s["slot"] == slot and s["token"] == token),
            None,
        )
        if match:
            match["last_seen"] = time.time()
    if not match:
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return

    # Rewrite the path for websockify (it serves at "/").
    rewritten = head.replace(path.encode(), b"/", 1)
    try:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", match["ws_port"])
    except OSError:
        writer.close()
        return
    with _lock:
        if match:
            match["ws_closed_at"] = None
            match["last_seen"] = time.time()
    up_writer.write(rewritten)
    await up_writer.drain()
    await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
    with _lock:
        if match:
            match["ws_closed_at"] = time.time()


async def main_ws() -> None:
    server = await asyncio.start_server(_handle_ws, "127.0.0.1", 8091)
    async with server:
        await server.serve_forever()


def main() -> int:
    os.makedirs(RUN_DIR, exist_ok=True)
    for name, path in (("image", IMAGE), ("OVMF code", OVMF_CODE), ("OVMF vars", OVMF_VARS)):
        if not os.path.isfile(path):
            print(f"missing {name}: {path}", file=sys.stderr)
            return 1
    threading.Thread(target=_janitor, daemon=True).start()
    threading.Thread(target=lambda: asyncio.run(main_ws()), daemon=True).start()
    api = ThreadingHTTPServer(("127.0.0.1", 8090), ApiHandler)
    _log(f"api on 127.0.0.1:8090, ws proxy on 127.0.0.1:8091, max {MAX_SESSIONS} sessions")
    try:
        api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for sid in list(_sessions):
            _destroy(sid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
