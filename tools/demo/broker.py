#!/usr/bin/env python3
"""Per-session QEMU broker for the Strat9 OS browser demo.

Each visitor gets a private, disposable guest. Guests are kept in a small
pre-warmed pool so a new session is handed over already booted; QEMU serves
VNC over WebSocket natively (no websockify), and this process only validates
the session token before splicing bytes.

Ports (all loopback):
  8090  HTTP API   POST /session, DELETE /session/<id>, GET /health
  8091  WS proxy   /websockify/<slot>-<token> -> 127.0.0.1:7000+slot (QEMU)
  5900+slot         VNC TCP (internal, not exposed)
  7000+slot         VNC over WebSocket (QEMU `-vnc ...,websocket=`)
"""

from __future__ import annotations

import asyncio
import hmac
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
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_SESSIONS = int(os.environ.get("DEMO_MAX_SESSIONS", "4"))
POOL_SIZE = int(os.environ.get("DEMO_POOL_SIZE", "2"))
POOL_MAX_AGE = int(os.environ.get("DEMO_POOL_MAX_AGE", "600"))
QUEUE_WAIT = float(os.environ.get("DEMO_QUEUE_WAIT", "20"))
GUEST_MEM = os.environ.get("DEMO_GUEST_MEM", "256M")
TTL = int(os.environ.get("DEMO_SESSION_TTL", "600"))
IDLE_GRACE = int(os.environ.get("DEMO_IDLE_GRACE", "30"))
# A guest is only handed out once it had time to finish booting.
WARM_DELAY = float(os.environ.get("DEMO_WARM_DELAY", "75"))
# An assigned session that never opens its WebSocket is a slot leak.
CONNECT_GRACE = float(os.environ.get("DEMO_CONNECT_GRACE", "30"))
VNC_BASE = 5900
WS_BASE = 7000
IMAGE = os.environ.get("DEMO_IMAGE", "/var/lib/strat9-demo/strat9-os-uefi.img")
OVMF_CODE = os.environ.get("DEMO_OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_VARS = os.environ.get("DEMO_OVMF_VARS", "/usr/share/OVMF/OVMF_VARS_4M.fd")
RUN_DIR = os.environ.get("DEMO_RUN_DIR", "/var/lib/strat9-demo/run")
ORIGIN = os.environ.get("DEMO_ORIGIN", "https://api.strat9-os.org")

_lock = threading.Lock()
_cond = threading.Condition(_lock)
_sessions: dict[str, dict] = {}
_ready: deque[str] = deque()
_slots = threading.BoundedSemaphore(MAX_SESSIONS)


def _log(msg: str) -> None:
    print(f"[broker] {msg}", flush=True)


def origin_allowed(origin: str | None) -> bool:
    """Allow same-origin browser requests, and non-browser clients with no Origin."""
    return origin is None or origin.rstrip("/") == ORIGIN.rstrip("/")


def qemu_path(value: str) -> str:
    """Escape commas so a path cannot inject extra QEMU options."""
    return value.replace(",", ",,")


def token_matches(expected: str, supplied: str) -> bool:
    return hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))


def expiry_reason(sess: dict, now: float) -> str | None:
    """Return why an inactive session should be destroyed, or None."""
    if sess["assigned"]:
        assigned_at = sess.get("assigned_at")
        if assigned_at is None:
            assigned_at = sess["created"]
        if not sess["ws_opened"] and now - assigned_at > CONNECT_GRACE:
            return "connect-grace"
        if now - sess["last_seen"] > TTL:
            return "ttl"
        if sess.get("ws_closed_at") and now - sess["ws_closed_at"] > IDLE_GRACE:
            return "idle-grace"
    elif now - sess["created"] > POOL_MAX_AGE:
        return "pool-age"
    return None


def _wait_port(port: int, timeout: float = 25.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _slot_in_use(slot: int) -> bool:
    return any(s["slot"] == slot for s in _sessions.values())


def _kill(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _take_session(session_id: str) -> dict | None:
    with _cond:
        sess = _sessions.pop(session_id, None)
        if sess is not None:
            try:
                _ready.remove(session_id)
            except ValueError:
                pass
        _cond.notify_all()
    return sess


def _cleanup_session(session_id: str, sess: dict, release: bool = True) -> None:
    for proc in sess["procs"]:
        _kill(proc)
    shutil.rmtree(sess["dir"], ignore_errors=True)
    if release:
        try:
            _slots.release()
        except ValueError:
            pass
    _log(f"session {session_id} destroyed (slot {sess['slot']}, assigned={sess['assigned']})")


def _destroy(session_id: str, release: bool = True) -> None:
    sess = _take_session(session_id)
    if sess:
        _cleanup_session(session_id, sess, release)


def _spawn(assigned: bool) -> str | None:
    """Create one guest. Returns its id once its WebSocket port accepts."""
    sid = secrets.token_hex(8)
    token = secrets.token_hex(16)
    workdir = os.path.join(RUN_DIR, sid)
    vars_file = os.path.join(workdir, "OVMF_VARS.fd")
    proc = None
    try:
        os.makedirs(workdir, mode=0o700, exist_ok=True)
        shutil.copyfile(OVMF_VARS, vars_file)
        os.chmod(vars_file, 0o600)

        with _cond:
            if len(_sessions) >= MAX_SESSIONS:
                raise RuntimeError("capacity")
            slot = next((i for i in range(MAX_SESSIONS) if not _slot_in_use(i)), None)
            if slot is None:
                raise RuntimeError("capacity")
            ws_port = WS_BASE + slot
            qemu = [
                "qemu-system-x86_64",
                "-machine", "q35",
                "-cpu", "host" if os.access("/dev/kvm", os.R_OK) else "qemu64",
                "-smp", "1",
                "-m", GUEST_MEM,
                "-drive", f"if=pflash,format=raw,readonly=on,file={qemu_path(OVMF_CODE)}",
                "-drive", f"if=pflash,format=raw,file={qemu_path(vars_file)}",
                "-drive", f"file={qemu_path(IMAGE)},format=raw,cache=unsafe",
                "-snapshot",
                "-device", "VGA",
                # Absolute pointer + keyboard: QEMU then drives its VNC server
                # in absolute mode, so the browser pointer maps 1:1.
                "-device", "qemu-xhci",
                "-device", "usb-kbd",
                "-device", "usb-tablet",
                "-vnc", f"127.0.0.1:{slot},websocket={ws_port}",
                "-display", "none",
                "-no-reboot",
                "-serial", "null",
            ]
            if os.access("/dev/kvm", os.R_OK):
                qemu.append("-enable-kvm")
            env = dict(os.environ, TMPDIR=RUN_DIR)
            proc = subprocess.Popen(
                qemu,
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            created = time.time()
            sess = {
                "slot": slot,
                "token": token,
                "ws_port": ws_port,
                "procs": [proc],
                "dir": workdir,
                "created": created,
                "assigned_at": created if assigned else None,
                "last_seen": created,
                "ws_closed_at": None,
                "assigned": assigned,
                "warm_at": created + WARM_DELAY,
                "ws_opened": False,
            }
            _sessions[sid] = sess
            _cond.notify_all()
    except Exception:
        if proc is not None:
            _kill(proc)
        shutil.rmtree(workdir, ignore_errors=True)
        raise

    if not _wait_port(ws_port, proc=proc):
        _destroy(sid)
        _log(f"session {sid} failed to open ws port {ws_port}")
        return None

    with _cond:
        sess = _sessions.get(sid)
        if sess is None:
            return None
        sess["last_seen"] = time.time()
        if not assigned:
            _ready.append(sid)
    _log(f"session {sid} ready on slot {slot} (assigned={assigned})")
    return sid


def _prewarm() -> None:
    """Keep POOL_SIZE unassigned guests booted and ready."""
    while True:
        time.sleep(2)
        with _cond:
            need = POOL_SIZE - len(_ready)
        if need <= 0:
            continue
        if not _slots.acquire(blocking=False):
            continue
        try:
            _spawn(assigned=False)
        except Exception as exc:  # noqa: BLE001 - keep the pool alive
            _slots.release()
            _log(f"prewarm failed: {exc}")


def _janitor() -> None:
    while True:
        time.sleep(10)
        now = time.time()
        with _cond:
            candidates = list(_sessions)
        for sid in candidates:
            with _cond:
                sess = _sessions.get(sid)
                if sess is None:
                    continue
                reason = expiry_reason(sess, now)
                if reason is None:
                    continue
                _sessions.pop(sid, None)
                try:
                    _ready.remove(sid)
                except ValueError:
                    pass
                _cond.notify_all()
            _log(f"session {sid} expired ({reason})")
            _cleanup_session(sid, sess)


def _assign() -> dict:
    now = time.time()
    with _cond:
        for sid in list(_ready):
            sess = _sessions.get(sid)
            if sess is None:
                _ready.remove(sid)
                continue
            if now < sess["warm_at"]:
                continue  # still booting; do not hand it out yet
            _ready.remove(sid)
            sess["assigned"] = True
            sess["assigned_at"] = now
            sess["last_seen"] = now
            _cond.notify_all()
            return _info(sid, sess)
    # Pool empty: take a slot (waiting behind the queue), then boot one.
    if not _slots.acquire(timeout=QUEUE_WAIT):
        raise RuntimeError("capacity")
    try:
        sid = _spawn(assigned=True)
    except Exception:
        _slots.release()
        raise
    if sid is None:
        raise RuntimeError("timeout")
    with _cond:
        sess = _sessions.get(sid)
        if sess is None:
            raise RuntimeError("session vanished")
        return _info(sid, sess)


def _info(sid: str, sess: dict) -> dict:
    return {
        "id": sid,
        "ws": f"/websockify/{sess['slot']}-{sess['token']}",
        "ttl": TTL,
        "slot": sess["slot"],
    }


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "strat9-demo-broker"

    def log_message(self, fmt: str, *args) -> None:  # noqa: D401 - stdlib hook
        _log(f"{self.client_address[0]} {fmt % args}")

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")

    def _origin_ok(self) -> bool:
        return origin_allowed(self.headers.get("Origin"))

    def _reject_origin(self) -> bool:
        if self._origin_ok():
            return False
        self._json(403, {"error": "origin not allowed"})
        return True

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802 - stdlib hook
        if not self._origin_ok():
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 - stdlib hook
        if self.path == "/health":
            with _lock:
                active = sum(1 for s in _sessions.values() if s["assigned"])
                ready = len(_ready)
                total = len(_sessions)
            self._json(200, {"active": active, "ready": ready, "total": total,
                             "max": MAX_SESSIONS, "ttl": TTL})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib hook
        # The edge proxy rejects DELETE, so clients may also end a session
        # with POST /session/<id>/end.
        if self.path.startswith("/session/") and self.path.endswith("/end"):
            sid = self.path[len("/session/"):-len("/end")]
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
            return
        if self.path != "/session":
            self._json(404, {"error": "not found"})
            return
        if self._reject_origin():
            return
        try:
            self._json(200, _assign())
        except RuntimeError as exc:
            self._json(503, {"error": str(exc)})

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib hook
        prefix = "/session/"
        if not self.path.startswith(prefix):
            self._json(404, {"error": "not found"})
            return
        sid = self.path[len(prefix):]
        if not sid or "/" in sid or "?" in sid:
            self._json(404, {"error": "not found"})
            return
        if self._reject_origin():
            return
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
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.write_eof()
        except (AttributeError, OSError, RuntimeError):
            pass


def _header_origin(head: bytes) -> str | None:
    for line in head.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")
        if separator and name.strip().lower() == b"origin":
            return value.strip().decode("latin1")
    return None


async def _handle_ws(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
    except (
        asyncio.TimeoutError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        ConnectionError,
    ):
        writer.close()
        return

    request_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
    parts = request_line.split(" ")
    path = parts[1] if len(parts) > 1 else ""

    for prefix in ("/websockify/", "/ws/"):
        if path.startswith(prefix):
            path = "/" + path[len(prefix):]
            break
    else:
        writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return

    if not origin_allowed(_header_origin(head)):
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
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

    with _cond:
        match = next(
            (s for s in _sessions.values()
             if s["slot"] == slot and token_matches(s["token"], token)),
            None,
        )
        if match:
            match["last_seen"] = time.time()
            match["ws_closed_at"] = None
            match["ws_opened"] = True
    if not match:
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return

    # QEMU serves the WebSocket itself and only answers on "/", so the request
    # line is rewritten while every other header is forwarded untouched.
    try:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", match["ws_port"])
    except OSError:
        writer.close()
        return
    try:
        lines = head.split(b"\r\n")
        req = lines[0].split(b" ")
        if len(req) >= 3:
            req[1] = b"/"
            lines[0] = b" ".join(req)
        up_writer.write(b"\r\n".join(lines))
        await up_writer.drain()
        tasks = [
            asyncio.create_task(_pipe(reader, up_writer)),
            asyncio.create_task(_pipe(up_reader, writer)),
        ]
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    except (ConnectionError, OSError):
        pass
    finally:
        up_writer.close()
        writer.close()
        with _cond:
            if match:
                match["ws_closed_at"] = time.time()


async def main_ws() -> None:
    server = await asyncio.start_server(_handle_ws, "127.0.0.1", 8091)
    async with server:
        await server.serve_forever()


class ApiServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    os.makedirs(RUN_DIR, exist_ok=True)
    for name, path in (("image", IMAGE), ("OVMF code", OVMF_CODE), ("OVMF vars", OVMF_VARS)):
        if not os.path.isfile(path):
            print(f"missing {name}: {path}", file=sys.stderr)
            return 1
    threading.Thread(target=_janitor, daemon=True).start()
    threading.Thread(target=_prewarm, daemon=True).start()
    threading.Thread(target=lambda: asyncio.run(main_ws()), daemon=True).start()
    api = ApiServer(("127.0.0.1", 8090), ApiHandler)
    _log(f"api 127.0.0.1:8090, ws 127.0.0.1:8091, max {MAX_SESSIONS}, pool {POOL_SIZE}")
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
