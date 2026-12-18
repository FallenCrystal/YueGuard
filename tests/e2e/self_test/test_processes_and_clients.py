"""Self-tests for processes, API/WS/SSE/Control clients, WebhookSpy, crypto, and Android helpers."""

from __future__ import annotations

import base64
import hashlib
import http.client
import inspect
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest
import websocket

from harness.android_helpers import (
    discover_aapt2,
    inspect_apk_zip,
    parse_junit_xml_dir,
    resolve_gradle_cmd,
)
from harness.api_client import (
    AdminWSClient,
    AgentControlClient,
    DeviceWSClient,
    GuardianContext,
    GuardianSSEClient,
    GuardianWSClient,
    SSEConnectionError,
    WSClosedError,
    WSHandshakeError,
    YueGuardAPIClient,
)
from harness.config import AGENT_CLI_FLAGS, SERVER_ENV_VARS
from harness.crypto_helpers import (
    OFFLINE_UNLOCK_SLOT_SECONDS,
    SUPPORTED_UNLOCK_BUCKETS,
    compute_slot,
    generate_offline_unlock_code,
    match_offline_unlock_code,
    verify_offline_unlock_code,
)
from harness.processes import (
    AgentProcess,
    ProcessExitedEarlyError,
    ServerProcess,
)
from harness.webhook_spy import WebhookSpy

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_frame(payload: bytes, opcode: int = 0x1, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n <= 125:
        hdr = bytes([b0, n])
    elif n <= 65535:
        hdr = struct.pack("!BBH", b0, 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, 127, n)
    return hdr + payload


def _read_ws_client_frame(sock: socket.socket) -> tuple[int, bytes]:
    def _exact(n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            c = sock.recv(n - len(out))
            if not c:
                raise EOFError("client closed")
            out.extend(c)
        return bytes(out)

    b0, b1 = _exact(2)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _exact(8))[0]
    mask = _exact(4) if masked else None
    data = _exact(length) if length else b""
    if mask is not None:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


def test_server_process_env_isolation_readiness_large_stdout_and_early_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify ServerProcess strips ambient YUEGUARD_*, passes all 13 vars, handles >128KiB stdout, and detects early crash."""
    mock_server_script = tmp_path / "mock_server.py"
    mock_server_script.write_text(
        """
import json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Dump >140 KiB immediately to stdout (would deadlock 64 KiB pipes!).
sys.stdout.write("LOG_LINE " * 16000 + "\\n")
sys.stdout.flush()

host, port_s = os.environ["YUEGUARD_ADDR"].rsplit(":", 1)

class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.path == "/healthz":
            body = json.dumps({"status": "ok", "db": "ok"}).encode("utf-8")
        elif self.path == "/env":
            yg = {k: v for k, v in os.environ.items() if k.startswith("YUEGUARD_")}
            body = json.dumps(yg).encode("utf-8")
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer((host, int(port_s)), H).serve_forever()
""",
        encoding="utf-8",
    )

    monkeypatch.setenv("YUEGUARD_STALE_AMBIENT_VAR", "must-not-leak")
    monkeypatch.setenv("YUEGUARD_GRACE_WINDOW_SEC", "999")

    srv = ServerProcess(
        work_dir=tmp_path / "srv_work",
        command=[sys.executable, str(mock_server_script)],
        env_overrides={"YUEGUARD_PAIRING_TTL_SEC": 45},
        webhook_url="http://127.0.0.1:9999/hook",
    )
    with srv:
        assert srv.is_running
        assert srv.pid is not None
        client = YueGuardAPIClient(srv.base_url)
        client.healthz().assert_status(200)
        env_map = client.request("GET", "/env").assert_status(200).json()
        assert "YUEGUARD_STALE_AMBIENT_VAR" not in env_map
        for var in SERVER_ENV_VARS:
            assert var in env_map, f"Missing server env var {var}"
        assert env_map["YUEGUARD_GRACE_WINDOW_SEC"] == "1"
        assert env_map["YUEGUARD_PAIRING_TTL_SEC"] == "45"
        assert env_map["YUEGUARD_WEBHOOK_URL"] == "http://127.0.0.1:9999/hook"
        assert env_map["YUEGUARD_ADDR"] == srv.addr
        assert len(srv.stdout) > 131072
    assert not srv.is_running

    # Early-exit diagnostic verification.
    crash_script = tmp_path / "crash_server.py"
    crash_script.write_text(
        'import sys; sys.stderr.write("fatal_boot_error_marker\\n"); sys.exit(42)\n',
        encoding="utf-8",
    )
    bad = ServerProcess(
        work_dir=tmp_path / "bad_srv",
        command=[sys.executable, str(crash_script)],
    )
    with pytest.raises(ProcessExitedEarlyError) as exc_info:
        bad.start(timeout=5.0)
    assert exc_info.value.returncode == 42
    assert "fatal_boot_error_marker" in exc_info.value.stderr


def test_agent_process_cli_flags_signals_sigstop_reap_and_restart(
    tmp_path: Path,
) -> None:
    """Verify AgentProcess CLI flags, control auto-wiring, SIGSTOP+stop immediate reap, SIGCONT, SIGKILL, and restart."""
    mock_agent_script = tmp_path / "mock_agent.py"
    mock_agent_script.write_text(
        """
import argparse, json, os, signal, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--server-url", required=True)
parser.add_argument("--data-dir", required=True)
parser.add_argument("--control-addr", default="127.0.0.1:0")
parser.add_argument("--control-addr-file", default="")
parser.add_argument("--pair-code", default="")
parser.add_argument("--device-name", default="yueguard-agent")
parser.add_argument("--platform", default="linux")
args = parser.parse_args()

data_dir = Path(args.data_dir)
data_dir.mkdir(parents=True, exist_ok=True)
counter_file = data_dir / "boot_count.txt"
boot_count = int(counter_file.read_text()) + 1 if counter_file.exists() else 1
counter_file.write_text(str(boot_count))

host, port_s = args.control_addr.rsplit(":", 1)
shutdown_ev = threading.Event()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.path == "/control/status":
            body = json.dumps({
                "paired": bool(args.pair_code) or boot_count > 1,
                "boot_count": boot_count,
                "pid": os.getpid(),
                "server_url": args.server_url,
                "data_dir": str(data_dir),
                "pair_code": args.pair_code,
                "device_name": args.device_name,
                "platform": args.platform,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

httpd = ThreadingHTTPServer((host, int(port_s)), H)
bound_host, bound_port = httpd.server_address
if args.control_addr_file:
    tmp_file = Path(args.control_addr_file + ".tmp")
    tmp_file.write_text(f"{bound_host}:{bound_port}\\n")
    tmp_file.replace(args.control_addr_file)

def _on_term(signum, frame):
    shutdown_ev.set()
    threading.Thread(target=httpd.shutdown, daemon=True).start()

signal.signal(signal.SIGTERM, _on_term)
httpd.serve_forever(poll_interval=0.05)
httpd.server_close()
sys.exit(0)
""",
        encoding="utf-8",
    )

    assert len(AGENT_CLI_FLAGS) == 7
    data_dir = tmp_path / "agent_data"
    agent = AgentProcess(
        server_url="http://127.0.0.1:18080",
        data_dir=data_dir,
        work_dir=tmp_path / "agent_work",
        command=[sys.executable, str(mock_agent_script)],
        pair_code="YUE-1234-AB",
        device_name="pixel-test",
        platform="android",
    )
    try:
        agent.start(timeout=10.0)
        assert agent.is_running
        assert agent.control_url == agent.control_base_url
        st1 = agent.control.status().assert_status(200).json()
        assert st1["boot_count"] == 1
        assert st1["server_url"] == "http://127.0.0.1:18080"
        assert st1["pair_code"] == "YUE-1234-AB"
        assert st1["device_name"] == "pixel-test"
        assert st1["platform"] == "android"
        first_pid = agent.pid
        first_addr = agent.control_addr

        # SIGSTOP freezes process; SIGCONT resumes it.
        agent.sigstop()
        assert agent.is_stopped
        with pytest.raises((OSError, http.client.HTTPException, TimeoutError)):
            agent.control.request("GET", "/control/status", timeout=0.3)
        agent.sigcont()
        assert not agent.is_stopped
        assert agent.control.status().assert_status(200).json()["pid"] == first_pid

        # SIGSTOP + stop() MUST reap immediately on Linux (not hang on SIGTERM!).
        agent.sigstop()
        t0 = time.monotonic()
        rc = agent.stop(timeout=5.0)
        elapsed = time.monotonic() - t0
        assert rc == -9
        assert elapsed < 1.5
        assert not agent.is_running

        # restart() preserves --data-dir, omits --pair-code by default, refreshes control client!
        agent.restart(timeout=10.0)
        assert agent.is_running
        assert agent.pid != first_pid
        assert agent.control_addr != first_addr
        st2 = agent.control.status().assert_status(200).json()
        assert st2["boot_count"] == 2
        assert st2["pair_code"] == ""
        assert st2["data_dir"] == str(data_dir)

        # SIGKILL + restart() + terminate_graceful().
        kill_rc = agent.sigkill(timeout=3.0)
        assert kill_rc == -9
        agent.restart(timeout=10.0)
        assert agent.control.status().assert_status(200).json()["boot_count"] == 3
        term_rc = agent.terminate_graceful(timeout=5.0)
        assert term_rc == 0
    finally:
        agent.stop()


def test_api_client_headers_etag_304_error_envelope_and_agent_control_client() -> None:
    """Verify YueGuardAPIClient (all 53 methods), APIResponse, and AgentControlClient (all 15 methods)."""
    recorded: list[dict[str, Any]] = []

    class _MockAPI(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _handle(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(cl) if cl > 0 else b""
            parsed_url = urllib.parse.urlsplit(self.path)
            recorded.append(
                {
                    "method": self.command,
                    "path": parsed_url.path,
                    "query": parsed_url.query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw": raw,
                }
            )

            if parsed_url.path.endswith("/policy") and self.command == "GET":
                if self.headers.get("If-None-Match") == '"sha256-abc"':
                    self.send_response(304)
                    self.send_header("ETag", '"sha256-abc"')
                    self.end_headers()
                    return
                body = b'{"policy_version":2,"policy_hash":"sha256-abc"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("ETag", '"sha256-abc"')
                self.send_header("X-Multi", "a")
                self.send_header("X-Multi", "b")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed_url.path == "/control/flush":
                body = json.dumps(
                    {"error": {"code": "STANDBY_NETWORK_BLOCKED", "message": "in standby"}}
                ).encode("utf-8")
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed_url.path == "/bad-envelope":
                body = b'{"error":{"code":"ONLY_CODE"}}'
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = json.dumps({"ok": True, "path": parsed_url.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_PATCH = _handle
        do_DELETE = _handle

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockAPI)
    httpd.block_on_close = False
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        pub = YueGuardAPIClient(base_url)
        authed = pub.with_token("tok-guardian")
        assert pub.token is None
        assert authed.token == "tok-guardian"

        # 200 policy + case-insensitive headers + multi-header get_all + ETag -> 304 (0 bytes)
        r1 = authed.get_policy("dev-1").assert_status(200)
        assert r1.etag == '"sha256-abc"'
        assert r1.headers["ETAG"] == '"sha256-abc"'
        assert r1.headers.get_all("x-multi") == ["a", "b"]
        assert "application/json" in (r1.content_type or "")

        r304 = authed.get_policy("dev-1", if_none_match=r1.etag).assert_status(304)
        assert r304.body == b""

        # Public endpoints must NOT leak Bearer token.
        authed.healthz().assert_status(200)
        assert "authorization" not in recorded[-1]["headers"]
        authed.pair_device("YUE-1111-22", "phone").assert_status(200)
        assert "authorization" not in recorded[-1]["headers"]
        assert json.loads(recorded[-1]["raw"])["code"] == "YUE-1111-22"

        # Query bool serialization -> lowercase "true"/"false" and URL path quoting.
        authed.list_alerts("grp/1", acknowledged=False, limit=10).assert_status(200)
        assert recorded[-1]["path"] == "/api/v1/groups/grp%2F1/alerts"
        assert "acknowledged=false" in recorded[-1]["query"]
        assert "limit=10" in recorded[-1]["query"]

        # Explicit Authorization override + raw_body verbatim.
        authed.request(
            "POST",
            "/raw",
            raw_body="{not valid json",
            headers={"Authorization": "Basic custom"},
        ).assert_status(200)
        assert recorded[-1]["headers"]["authorization"] == "Basic custom"
        assert recorded[-1]["raw"] == b"{not valid json"

        # If-Match & expected_policy_version forwarding.
        authed.create_policy_rule(
            "dev-1",
            "app_usage",
            "daily_quota",
            {"package_id": "com.game", "daily_limit_sec": 600},
            if_match='"sha256-abc"',
            expected_policy_version=2,
        ).assert_status(200)
        assert recorded[-1]["headers"]["if-match"] == '"sha256-abc"'
        assert json.loads(recorded[-1]["raw"])["expected_policy_version"] == 2

        # Strict error envelope validation.
        with pytest.raises(AssertionError, match="error.message"):
            pub.request("GET", "/bad-envelope").assert_error(400)

        # AgentControlClient contract verification: pairing_code vs code, 409 standby block.
        ctrl = AgentControlClient(base_url)
        ctrl.pair("YUE-9999-ZZ", device_name="agent-1").assert_status(200)
        assert recorded[-1]["path"] == "/control/pair"
        assert json.loads(recorded[-1]["raw"]) == {
            "pairing_code": "YUE-9999-ZZ",
            "device_name": "agent-1",
        }
        err_data = ctrl.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")
        assert err_data["error"]["code"] == "STANDBY_NETWORK_BLOCKED"

        # Verify all 53 documented REST methods exist on YueGuardAPIClient and all 15 on AgentControlClient.
        expected_api_methods = [
            "healthz", "health", "register", "login", "refresh", "logout", "me",
            "get_group", "add_group_member", "set_protection_pin",
            "create_pairing_token", "pair_device", "list_devices", "get_device",
            "pause_device", "resume_device", "unpair_device", "verify_pin",
            "get_interruptions", "get_policy", "create_policy_rule",
            "update_policy_rule", "delete_policy_rule", "put_extension_config",
            "create_grant", "delete_grant", "generate_offline_unlock_code",
            "post_telemetry", "list_alerts", "ack_alert", "ack_all_alerts",
            "list_modules", "register_module", "patch_module", "post_extension_event",
            "sync_apps", "list_apps", "update_app_category", "list_app_groups",
            "create_app_group", "update_app_group", "delete_app_group",
            "get_usage_summary", "get_usage_timeline", "export_usage",
            "create_unlock_request", "list_unlock_requests", "decide_unlock_request",
            "admin_overview", "admin_fleet", "admin_audit", "admin_metrics",
            "admin_revoke_device",
        ]
        assert len(expected_api_methods) == 53
        for m in expected_api_methods:
            assert callable(getattr(pub, m)), f"Missing YueGuardAPIClient.{m}"

        expected_ctrl_methods = [
            "status", "pair", "app_switch", "tick", "standby_enter", "standby_wake",
            "set_permissions", "set_clock_skew", "unlock_request", "offline_unlock",
            "verify_pin", "soft_block_bypass", "extension_event", "flush", "terminate",
        ]
        assert len(expected_ctrl_methods) == 15
        for m in expected_ctrl_methods:
            assert callable(getattr(ctrl, m)), f"Missing AgentControlClient.{m}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)


def test_ws_client_auth_modes_close_codes_and_abort_socket() -> None:
    """Verify Bearer & ?token= auth, 401 handshake error, 4003 close capture on immediate TCP RST, and abort_socket()."""
    seen_opcodes_on_abort: list[int] = []
    abort_saw_reset = threading.Event()
    auth_log: list[tuple[str, str]] = []

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(16)
    srv_sock.settimeout(0.1)
    port = srv_sock.getsockname()[1]
    stop_ev = threading.Event()

    def _serve_client(conn: socket.socket) -> None:
        conn.settimeout(3.0)
        try:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            lines = bytes(buf[: buf.find(b"\r\n\r\n")]).decode("latin-1").split("\r\n")
            _, target, _ = lines[0].split(" ", 2)
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            parsed = urllib.parse.urlsplit(target)
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            auth_hdr = hdrs.get("authorization", "")
            token = auth_hdr[7:] if auth_hdr.startswith("Bearer ") else qs.get("token", "")
            auth_log.append((parsed.path, token))

            if token != "valid-tok":
                body = b'{"error":{"code":"UNAUTHORIZED","message":"bad ws token"}}'
                conn.sendall(
                    (
                        "HTTP/1.1 401 Unauthorized\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n"
                    ).encode("ascii")
                    + body
                )
                return

            accept = base64.b64encode(
                hashlib.sha1((hdrs["sec-websocket-key"] + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )

            if parsed.path == "/api/v1/ws/guardian":
                conn.sendall(_ws_frame(json.dumps({"type": "snapshot", "devices": []}).encode()))
                conn.sendall(
                    _ws_frame(
                        json.dumps({"type": "alert.created", "severity": "critical"}).encode()
                    )
                )
                _read_ws_client_frame(conn)
                return

            if parsed.path == "/api/v1/ws/admin":
                conn.sendall(_ws_frame(json.dumps({"type": "snapshot", "total": 1}).encode()))
                _read_ws_client_frame(conn)
                return

            if parsed.path == "/ws-close-immediate-rst":
                # Send 4003 DEVICE_UNPAIRED and IMMEDIATELY RST TCP (stresses close-code race!).
                conn.sendall(
                    _ws_frame(struct.pack("!H", 4003) + b"DEVICE_UNPAIRED", opcode=0x8)
                )
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return

            if parsed.path == "/ws-abort-test":
                try:
                    while True:
                        op, _ = _read_ws_client_frame(conn)
                        seen_opcodes_on_abort.append(op)
                except (EOFError, ConnectionResetError, OSError):
                    abort_saw_reset.set()
                return

            # Standard /api/v1/ws/device handshake echo
            op, data = _read_ws_client_frame(conn)
            if op == 0x1:
                hello = json.loads(data.decode("utf-8"))
                ack = {"type": "hello_ack", "connection_id": hello["connection_id"]}
                conn.sendall(_ws_frame(json.dumps(ack).encode("utf-8")))
            _read_ws_client_frame(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept() -> None:
        while not stop_ev.is_set():
            try:
                c, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_serve_client, args=(c,), daemon=True).start()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"

        # 1. Invalid token -> WSHandshakeError (subclass of WebSocketBadStatusException)
        with pytest.raises(WSHandshakeError) as exc_info:
            DeviceWSClient(base_url, token="wrong-tok", auth_mode="header")
        assert isinstance(exc_info.value, websocket.WebSocketBadStatusException)
        assert exc_info.value.status_code == 401
        assert exc_info.value.json()["error"]["code"] == "UNAUTHORIZED"

        # 2. DeviceWSClient Bearer header auth + hello -> hello_ack
        with DeviceWSClient(base_url, token="valid-tok", auth_mode="header") as dws:
            cid = dws.send_hello(connection_id="c-123")
            ack = dws.recv_type("hello_ack", timeout=3.0)
            assert ack["connection_id"] == cid

        # 3. GuardianWSClient ?token= query auth + snapshot + wait_for_event
        with GuardianWSClient(base_url, token="valid-tok", auth_mode="query") as gws:
            snap = gws.wait_for_snapshot(timeout=3.0)
            assert snap["type"] == "snapshot"
            ev = gws.wait_for_event(
                "alert.created", lambda m: m.get("severity") == "critical", timeout=3.0
            )
            assert ev["severity"] == "critical"

        # 4. AdminWSClient
        with AdminWSClient(base_url, token="valid-tok", auth_mode="query") as aws:
            assert aws.wait_for_snapshot(timeout=3.0)["total"] == 1

        # 5. Immediate close 4003 followed by peer TCP RST MUST preserve (4003, "DEVICE_UNPAIRED")!
        with DeviceWSClient(
            base_url, token="valid-tok", path="/ws-close-immediate-rst"
        ) as cws:
            code, reason = cws.wait_for_close(timeout=3.0)
            assert code == 4003
            assert reason == "DEVICE_UNPAIRED"

        # 6. abort_socket() triggers immediate TCP RST with ZERO WS close frame!
        abort_ws = DeviceWSClient(base_url, token="valid-tok", path="/ws-abort-test")
        abort_ws.abort_socket()
        assert abort_saw_reset.wait(timeout=3.0)
        assert 0x8 not in seen_opcodes_on_abort
    finally:
        stop_ev.set()
        srv_sock.close()
        t.join(timeout=2.0)


def test_guardian_sse_client_chunked_multiline_auth_error_and_race_free_close() -> None:
    """Verify chunked SSE parsing, CRLF multi-line data, 401 SSEConnectionError, and race-free close()."""
    sse_stop = threading.Event()

    class _MockSSE(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            auth = self.headers.get("Authorization", "")
            tok = auth[7:] if auth.startswith("Bearer ") else qs.get("token", "")
            if tok != "sse-secret":
                body = b'{"error":{"code":"UNAUTHORIZED","message":"bad sse token"}}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            def _send_chunk(payload: bytes) -> None:
                self.wfile.write(f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n")
                self.wfile.flush()

            try:
                _send_chunk(b": keepalive\r\n\r\n")
                _send_chunk(
                    b'event: snapshot\nid: 1\nretry: 1500\ndata: {"devices":[]}\n\n'
                )
                time.sleep(0.05)
                _send_chunk(b'event: alert.created\r\ndata: {"multi":\r\n')
                time.sleep(0.05)
                _send_chunk(b'data: "line"}\r\n\r\n')
                sse_stop.wait(timeout=5.0)
            except OSError:
                pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockSSE)
    httpd.block_on_close = False
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        with pytest.raises(SSEConnectionError) as exc_info:
            GuardianSSEClient(base_url, token="bad-tok")
        assert exc_info.value.status == 401
        assert exc_info.value.json()["error"]["code"] == "UNAUTHORIZED"

        client = GuardianSSEClient(base_url, token="sse-secret", auth_mode="query")
        try:
            ev1 = client.wait_for(lambda e: e.event == "snapshot", timeout=2.0)
            assert ev1.id == "1"
            assert ev1.retry == 1500
            assert ev1.json() == {"devices": []}

            ev2 = client.wait_for(lambda e: e.event == "alert.created", timeout=2.0)
            assert ev2.json() == {"multi": "line"}
            assert len(client.events) == 2
        finally:
            t0 = time.monotonic()
            client.close()
            assert time.monotonic() - t0 < 1.0
    finally:
        sse_stop.set()
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)


def test_webhook_spy_chunked_wait_for_failures_delay_interrupt_and_rst() -> None:
    """Verify WebhookSpy POST capture, chunked decoding, wait_for, fail_next, delay interrupt, and RST."""
    with WebhookSpy() as spy:
        # 1. Standard JSON POST
        c = http.client.HTTPConnection(spy.host, spy.port, timeout=3.0)
        c.request(
            "POST",
            "/webhook",
            body=b'{"alert":"killed"}',
            headers={"Content-Type": "application/json", "X-Test": "yes"},
        )
        r = c.getresponse()
        assert r.status == 200
        r.read()
        c.close()

        ev = spy.wait_for(lambda e: (e.json_body or {}).get("alert") == "killed", timeout=2.0)
        assert ev.headers["x-test"] == "yes"
        assert len(spy.events) == 1 and len(spy.requests) == 1

        # 2. Chunked Transfer-Encoding POST
        raw_sock = socket.create_connection((spy.host, spy.port), timeout=3.0)
        raw_sock.sendall(
            b"POST /webhook HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'a\r\n{"chunk": \r\n'
            b"5\r\ntrue}\r\n"
            b"0\r\n\r\n"
        )
        assert b"200 OK" in raw_sock.recv(4096)
        raw_sock.close()
        ev_chunk = spy.wait_for(lambda e: (e.json_body or {}).get("chunk") is True, timeout=2.0)
        assert ev_chunk.json_body == {"chunk": True}

        # 3. clear() / reset()
        spy.reset()
        assert spy.events == []

        # 4. fail_next(2, status=503) auto-recovers to 200
        spy.fail_next(2, status=503)
        statuses: list[int] = []
        for i in range(3):
            c = http.client.HTTPConnection(spy.host, spy.port, timeout=3.0)
            c.request("POST", "/webhook", body=f'{{"n":{i}}}'.encode())
            resp = c.getresponse()
            statuses.append(resp.status)
            resp.read()
            c.close()
        assert statuses == [503, 503, 200]

        # 5. set_failure(500) + reset_behavior()
        spy.set_failure(500)
        c = http.client.HTTPConnection(spy.host, spy.port, timeout=3.0)
        c.request("POST", "/webhook", body=b"{}")
        assert c.getresponse().status == 500
        c.close()
        spy.reset_behavior()

        # 6. reset_connection=True causes immediate TCP RST
        spy.fail_next(1, reset_connection=True)
        c = http.client.HTTPConnection(spy.host, spy.port, timeout=2.0)
        with pytest.raises((OSError, http.client.HTTPException)):
            c.request("POST", "/webhook", body=b'{"rst":true}')
            c.getresponse()
        c.close()
        ev_rst = spy.wait_for(lambda e: (e.json_body or {}).get("rst") is True, timeout=2.0)
        assert ev_rst.status_returned == 0

    # 7. Interruptible delay_sec: stop() wakes sleeping handler immediately!
    spy2 = WebhookSpy().start()
    spy2.set_response(200, delay_sec=10.0)
    req_thread = threading.Thread(
        target=lambda: _fire_and_forget(spy2.host, spy2.port), daemon=True
    )
    req_thread.start()
    spy2.wait_for(lambda e: e.path == "/slow", timeout=2.0)
    t0 = time.monotonic()
    spy2.stop()
    assert time.monotonic() - t0 < 1.5
    req_thread.join(timeout=2.0)


def _fire_and_forget(host: str, port: int) -> None:
    try:
        c = http.client.HTTPConnection(host, port, timeout=3.0)
        c.request("POST", "/slow", body=b'{"slow":true}')
        c.getresponse().read()
        c.close()
    except Exception:
        pass


def test_offline_hmac_unlock_all_reference_vectors_and_edge_cases() -> None:
    """Verify all 7 deterministic reference vectors (incl. high-bit & leading zeros) + window/replay/Unicode checks."""
    assert OFFLINE_UNLOCK_SLOT_SECONDS == 300
    assert SUPPORTED_UNLOCK_BUCKETS == (15, 30, 60)

    secret = "yueguard-test-secret-0123456789abcdef"
    device_id = "dev-00000000-0000-4000-8000-000000000001"

    vectors = [
        (1700000000, 5666666, 15, "19661998"),
        (1700000000, 5666666, 30, "94568146"),
        (1700000000, 5666666, 60, "02276171"),
        (1700000100, 5666667, 30, "45792628"),
        (1700000399.9, 5666667, 60, "32656780"),
        (1700003400, 5666678, 15, "01127766"),  # high-bit set + leading zero
        (1700010000, 5666700, 15, "00306305"),  # double leading zero
    ]
    for ts, expected_slot, bucket, expected_code in vectors:
        assert compute_slot(ts) == expected_slot
        code = generate_offline_unlock_code(secret, device_id, bucket, unix_now=ts)
        assert code == expected_code
        assert len(code) == 8 and code.isascii() and code.isdigit()

        # Matches current slot and slot+1 (i.e. code was from slot-1 relative to verifier).
        m_cur = match_offline_unlock_code(secret, device_id, code, unix_now=ts)
        assert m_cur is not None
        assert m_cur.duration_bucket_min == bucket
        assert m_cur.matched_slot == expected_slot

        m_prev = match_offline_unlock_code(
            secret, device_id, code, slot=expected_slot + 1
        )
        assert m_prev is not None and m_prev.matched_slot == expected_slot

        # Rejects slot - 2 and slot + 1 (future).
        assert match_offline_unlock_code(secret, device_id, code, slot=expected_slot + 2) is None
        assert match_offline_unlock_code(secret, device_id, code, slot=expected_slot - 1) is None

    # slot_offset support: 1700000100 is slot 5666667, so slot_offset=-1 -> slot 5666666 ("19661998")
    prev_code = generate_offline_unlock_code(
        secret, device_id, 15, unix_now=1700000100, slot_offset=-1
    )
    assert prev_code == "19661998"

    # Single-use replay tracking
    redeemed: set[tuple[int, str]] = set()
    assert verify_offline_unlock_code(
        secret, device_id, "00306305", unix_now=1700010000, redeemed=redeemed, record_redemption=True
    )
    assert not verify_offline_unlock_code(
        secret, device_id, "00306305", unix_now=1700010000, redeemed=redeemed, record_redemption=True
    )

    # Tampered digit, wrong secret, wrong device, Unicode Arabic-Indic digits
    assert not verify_offline_unlock_code(secret, device_id, "00306306", unix_now=1700010000)
    assert not verify_offline_unlock_code("wrong-secret", device_id, "00306305", unix_now=1700010000)
    assert not verify_offline_unlock_code(secret, "other-device", "00306305", unix_now=1700010000)
    assert not verify_offline_unlock_code(secret, device_id, "١٢٣٤٥٦٧٨", unix_now=1700010000)
    assert not verify_offline_unlock_code(secret, device_id, "1234567", unix_now=1700010000)

    # Unsupported duration bucket raises ValueError when validate_bucket=True
    with pytest.raises(ValueError, match="Unsupported duration_bucket_min"):
        generate_offline_unlock_code(secret, device_id, 45, unix_now=1700000000)


def test_android_helpers_apk_zip_ndk_detection_and_junit_xml_parsing(
    tmp_path: Path,
) -> None:
    """Verify inspect_apk_zip (clean vs NDK .so), parse_junit_xml_dir, discover_aapt2, and resolve_gradle_cmd."""
    clean_apk = tmp_path / "clean-debug.apk"
    with zipfile.ZipFile(clean_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"binary-xml")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("resources.arsc", b"res")

    rep_clean = inspect_apk_zip(clean_apk)
    assert rep_clean.has_android_manifest is True
    assert rep_clean.has_classes_dex is True
    assert rep_clean.dex_files == ("classes.dex",)
    assert rep_clean.has_native_so is False
    assert rep_clean.native_so_files == ()

    ndk_apk = tmp_path / "ndk-debug.apk"
    with zipfile.ZipFile(ndk_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"binary-xml")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")

    rep_ndk = inspect_apk_zip(ndk_apk)
    assert rep_ndk.has_native_so is True
    assert rep_ndk.native_so_files == ("lib/arm64-v8a/libnative.so",)

    # Synthetic JUnit XML reports
    junit_dir = tmp_path / "junit"
    junit_dir.mkdir()
    (junit_dir / "TEST-com.yueguard.OneTest.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.yueguard.OneTest" tests="2" skipped="0" failures="0" errors="0" time="0.125">
  <testcase name="testA" classname="com.yueguard.OneTest" time="0.050"/>
  <testcase name="testB" classname="com.yueguard.OneTest" time="0.075"/>
</testsuite>
""",
        encoding="utf-8",
    )
    (junit_dir / "TEST-com.yueguard.TwoTest.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="com.yueguard.TwoTest" tests="3" skipped="1" failures="1" errors="0" time="0.200">
    <testcase name="testPass" classname="com.yueguard.TwoTest" time="0.050"/>
    <testcase name="testFail" classname="com.yueguard.TwoTest" time="0.100">
      <failure message="boom">stacktrace</failure>
    </testcase>
    <testcase name="testSkip" classname="com.yueguard.TwoTest" time="0.050">
      <skipped message="ignored"/>
    </testcase>
  </testsuite>
</testsuites>
""",
        encoding="utf-8",
    )
    jrep = parse_junit_xml_dir(junit_dir)
    assert len(jrep.xml_files) == 2
    assert jrep.total_tests == 5
    assert jrep.passed == 3
    assert jrep.failures == 1
    assert jrep.errors == 0
    assert jrep.skipped == 1
    assert any(tc.name == "testFail" and tc.status == "failed" and tc.message == "boom" for tc in jrep.testcases)

    # Pre-installed Android tooling discovery on devbox
    aapt2 = discover_aapt2()
    assert aapt2 is not None and aapt2.is_file()
    gradle_cmd = resolve_gradle_cmd(tmp_path)
    assert len(gradle_cmd) == 1 and "gradle" in gradle_cmd[0]


def test_webhook_spy_20_thread_barrier_storm_and_interrupted_delay_keepalive() -> None:
    """Regressions (BUG-2, BUG-3): 20-thread simultaneous POST storm has 0 drops, and interrupted delay_sec unblocks HTTP/1.1 keep-alive clients cleanly."""
    # 1. 20-thread barrier-synchronized simultaneous POST storm (verifies request_queue_size=128).
    with WebhookSpy() as spy:
        barrier = threading.Barrier(20)
        errors: list[str] = []
        statuses: list[int] = []
        res_lock = threading.Lock()

        def _post_worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                conn = http.client.HTTPConnection(spy.host, spy.port, timeout=5.0)
                try:
                    conn.request(
                        "POST",
                        f"/webhook/storm/{idx}",
                        body=json.dumps({"worker": idx}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    resp = conn.getresponse()
                    resp.read()
                    with res_lock:
                        statuses.append(resp.status)
                finally:
                    conn.close()
            except Exception as exc:
                with res_lock:
                    errors.append(f"worker {idx}: {type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=_post_worker, args=(i,)) for i in range(20)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=10.0)

        assert errors == [], f"20-thread POST storm failed: {errors}"
        assert statuses == [200] * 20
        assert len(spy.events) == 20

    # 2. Interrupted delay_sec=30.0 on HTTP/1.1 keep-alive client MUST unblock client & leak 0 FDs/threads.
    fd_dir = Path("/proc/self/fd")
    baseline_fds = len(list(fd_dir.iterdir())) if fd_dir.is_dir() else None

    spy2 = WebhookSpy().start()
    spy2.set_response(200, delay_sec=30.0)
    client_exc: list[BaseException] = []

    def _keepalive_client() -> None:
        conn = http.client.HTTPConnection(spy2.host, spy2.port, timeout=15.0)
        try:
            conn.request(
                "POST",
                "/slow-ka",
                body=b'{"keepalive":true}',
                headers={"Content-Type": "application/json"},
            )
            conn.getresponse().read()
        except BaseException as exc:
            client_exc.append(exc)
        finally:
            conn.close()

    cli_thread = threading.Thread(target=_keepalive_client, daemon=True)
    cli_thread.start()
    spy2.wait_for(lambda e: e.path == "/slow-ka", timeout=2.0)

    t0 = time.monotonic()
    spy2.stop()
    stop_dt = time.monotonic() - t0
    assert stop_dt < 1.0, f"spy2.stop() took {stop_dt:.3f}s"

    cli_thread.join(timeout=1.5)
    assert not cli_thread.is_alive(), (
        "HTTP/1.1 keep-alive client deadlocked after spy.stop() interrupted delay_sec!"
    )
    assert len(client_exc) == 1

    # Give OS/daemon handler thread a brief moment to finish closing FDs.
    if baseline_fds is not None:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and len(list(fd_dir.iterdir())) > baseline_fds:
            time.sleep(0.02)
        assert len(list(fd_dir.iterdir())) <= baseline_fds


def _wait_pid_dead(pid: int, timeout: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.02)
    return False


def test_process_grandchild_sweep_and_server_addr_override(tmp_path: Path) -> None:
    """Regressions (BUG-4, Reviewer 1 #2): external SIGKILL & clean SIGTERM sweep grandchildren in pgid; ServerProcess parses YUEGUARD_ADDR overrides."""
    # Grandchild-spawning mock agent script (grandchild ignores SIGTERM!).
    gc_agent_script = tmp_path / "gc_agent.py"
    gc_agent_script.write_text(
        """
import argparse, json, os, signal, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--server-url", required=True)
parser.add_argument("--data-dir", required=True)
parser.add_argument("--control-addr", default="127.0.0.1:0")
parser.add_argument("--control-addr-file", default="")
parser.add_argument("--pair-code", default="")
parser.add_argument("--device-name", default="yueguard-agent")
parser.add_argument("--platform", default="linux")
args = parser.parse_args()

gc = subprocess.Popen(
    [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"]
)
(Path(args.data_dir) / "grandchild.pid").write_text(str(gc.pid))

host, port_s = args.control_addr.rsplit(":", 1)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

httpd = ThreadingHTTPServer((host, int(port_s)), H)
bound_host, bound_port = httpd.server_address
if args.control_addr_file:
    Path(args.control_addr_file).write_text(f"{bound_host}:{bound_port}\\n")

def _on_term(signum, frame):
    threading.Thread(target=httpd.shutdown, daemon=True).start()

signal.signal(signal.SIGTERM, _on_term)
httpd.serve_forever(poll_interval=0.05)
httpd.server_close()
sys.exit(0)
""",
        encoding="utf-8",
    )

    # 1a. AgentProcess: external os.kill(pid, SIGKILL) followed by stop() MUST reap grandchild in pgid.
    ag1_data = tmp_path / "ag1_data"
    ag1 = AgentProcess(
        server_url="http://127.0.0.1:18080",
        data_dir=ag1_data,
        work_dir=tmp_path / "ag1_work",
        command=[sys.executable, str(gc_agent_script)],
    )
    gc1_pid: int | None = None
    try:
        ag1.start(timeout=10.0)
        gc1_pid = int((ag1_data / "grandchild.pid").read_text().strip())
        assert ag1.pid is not None
        os.kill(ag1.pid, signal.SIGKILL)
        ag1.wait(timeout=3.0)
        # Grandchild survived external parent SIGKILL until stop() sweeps pgid.
        ag1.stop()
        assert _wait_pid_dead(gc1_pid), f"Grandchild {gc1_pid} survived AgentProcess.stop() after external SIGKILL"
    finally:
        ag1.stop()
        if gc1_pid is not None:
            try:
                os.kill(gc1_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # 1b. AgentProcess: clean SIGTERM exit MUST still sweep SIGTERM-ignoring grandchild.
    ag2_data = tmp_path / "ag2_data"
    ag2 = AgentProcess(
        server_url="http://127.0.0.1:18080",
        data_dir=ag2_data,
        work_dir=tmp_path / "ag2_work",
        command=[sys.executable, str(gc_agent_script)],
    )
    gc2_pid: int | None = None
    try:
        ag2.start(timeout=10.0)
        gc2_pid = int((ag2_data / "grandchild.pid").read_text().strip())
        rc = ag2.stop(timeout=3.0)
        assert rc == 0
        assert _wait_pid_dead(gc2_pid), f"SIGTERM-ignoring grandchild {gc2_pid} survived clean AgentProcess.stop()"
    finally:
        ag2.stop()
        if gc2_pid is not None:
            try:
                os.kill(gc2_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # 2. ServerProcess: grandchild sweep + explicit YUEGUARD_ADDR overrides (":port" & "0.0.0.0:port").
    gc_srv_script = tmp_path / "gc_srv.py"
    gc_srv_script.write_text(
        """
import json, os, signal, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

gc = subprocess.Popen(
    [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"]
)
Path("srv_grandchild.pid").write_text(str(gc.pid))

raw_addr = os.environ["YUEGUARD_ADDR"]
host_part, port_s = raw_addr.rsplit(":", 1)
bind_host = "0.0.0.0" if host_part == "" else host_part

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        body = json.dumps({"status": "ok", "addr": raw_addr}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

httpd = ThreadingHTTPServer((bind_host, int(port_s)), H)
def _on_term(signum, frame):
    threading.Thread(target=httpd.shutdown, daemon=True).start()
signal.signal(signal.SIGTERM, _on_term)
httpd.serve_forever(poll_interval=0.05)
httpd.server_close()
sys.exit(0)
""",
        encoding="utf-8",
    )

    from harness.processes import allocate_free_port

    custom_port = allocate_free_port("127.0.0.1")
    srv_work = tmp_path / "srv_override_work"
    srv = ServerProcess(
        work_dir=srv_work,
        command=[sys.executable, str(gc_srv_script)],
        env_overrides={"YUEGUARD_ADDR": f":{custom_port}"},
    )
    assert srv.host == "127.0.0.1"
    assert srv.port == custom_port
    assert srv.base_url == f"http://127.0.0.1:{custom_port}"
    srv_gc_pid: int | None = None
    try:
        srv.start(timeout=10.0)
        srv_gc_pid = int((srv_work / "srv_grandchild.pid").read_text().strip())
        hz = YueGuardAPIClient(srv.base_url).healthz().assert_status(200).json()
        assert hz["addr"] == f":{custom_port}"
        rc = srv.stop(timeout=3.0)
        assert rc == 0
        assert _wait_pid_dead(srv_gc_pid), f"Server grandchild {srv_gc_pid} survived clean ServerProcess.stop()"
    finally:
        srv.stop()
        if srv_gc_pid is not None:
            try:
                os.kill(srv_gc_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # Verify "0.0.0.0:port" maps loopback host, starts cleanly, and sweeps grandchild after external SIGKILL.
    p2 = allocate_free_port("127.0.0.1")
    srv2_work = tmp_path / "srv2_work"
    srv2 = ServerProcess(
        work_dir=srv2_work,
        command=[sys.executable, str(gc_srv_script)],
        env_overrides={"YUEGUARD_ADDR": f"0.0.0.0:{p2}"},
    )
    assert srv2.host == "127.0.0.1" and srv2.port == p2
    srv2_gc_pid: int | None = None
    try:
        srv2.start(timeout=10.0)
        srv2_gc_pid = int((srv2_work / "srv_grandchild.pid").read_text().strip())
        hz2 = YueGuardAPIClient(srv2.base_url).healthz().assert_status(200).json()
        assert hz2["addr"] == f"0.0.0.0:{p2}"
        assert srv2.pid is not None
        os.kill(srv2.pid, signal.SIGKILL)
        srv2.wait(timeout=3.0)
        srv2.stop()
        assert _wait_pid_dead(srv2_gc_pid), (
            f"Server grandchild {srv2_gc_pid} survived ServerProcess.stop() after external SIGKILL"
        )
    finally:
        srv2.stop()
        if srv2_gc_pid is not None:
            try:
                os.kill(srv2_gc_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    with pytest.raises(ValueError, match="YUEGUARD_ADDR"):
        ServerProcess(
            work_dir=tmp_path / "srv_bad_addr",
            command=[sys.executable, str(gc_srv_script)],
            env_overrides={"YUEGUARD_ADDR": "not-an-addr"},
        )


def test_ws_client_abort_race_repeated_recv_after_close_and_admin_query_default() -> None:
    """Regressions (BLOCKING-1, Reviewer 2 #3/#4, Challenger 2 B3): zero startup EBADF on abort_socket, persistent WSClosedError on repeated recv_*, and AdminWSClient default ?token=."""
    admin_requests: list[tuple[str, str]] = []
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(32)
    srv_sock.settimeout(0.1)
    port = srv_sock.getsockname()[1]
    stop_ev = threading.Event()

    def _serve(conn: socket.socket) -> None:
        conn.settimeout(3.0)
        try:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            lines = bytes(buf[: buf.find(b"\r\n\r\n")]).decode("latin-1").split("\r\n")
            _, target, _ = lines[0].split(" ", 2)
            hdrs: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            parsed = urllib.parse.urlsplit(target)
            accept = base64.b64encode(
                hashlib.sha1((hdrs["sec-websocket-key"] + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )

            if parsed.path == "/api/v1/ws/admin":
                admin_requests.append((parsed.query, hdrs.get("authorization", "")))
                conn.sendall(_ws_frame(json.dumps({"type": "snapshot", "ok": True}).encode()))
                _read_ws_client_frame(conn)
                return

            if parsed.path == "/close-4005":
                conn.sendall(
                    _ws_frame(struct.pack("!H", 4005) + b"MONITORING_PAUSED", opcode=0x8)
                )
                return

            # Idle socket (never sends peer close reply so local close() timeout path is exercised).
            while not stop_ev.is_set():
                try:
                    data = conn.recv(1024)
                    if not data:
                        return
                except socket.timeout:
                    continue
                except OSError:
                    return
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept() -> None:
        while not stop_ev.is_set():
            try:
                c, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_serve, args=(c,), daemon=True).start()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"

        # 1. Rapid startup abort_socket() race loop (15 iterations, zero thread exceptions).
        for _ in range(15):
            ws = DeviceWSClient(base_url, token="tok", path="/idle")
            ws.abort_socket()
            # Subsequent recv_raw after abort_socket raises WSClosedError immediately.
            with pytest.raises(WSClosedError):
                ws.recv_raw(timeout=0.5)

        # 2. Repeated recv_raw / recv_json / recv_until after peer close 4005 ALL raise WSClosedError fast!
        with DeviceWSClient(base_url, token="tok", path="/close-4005") as ws_peer:
            for call in (
                lambda: ws_peer.recv_raw(timeout=1.0),
                lambda: ws_peer.recv_json(timeout=1.0),
                lambda: ws_peer.recv_until(lambda _: True, timeout=1.0),
            ):
                t0 = time.monotonic()
                with pytest.raises(WSClosedError) as ei:
                    call()
                assert time.monotonic() - t0 < 0.5
                assert ei.value.code == 4005
                assert ei.value.reason == "MONITORING_PAUSED"

        # 3. Repeated recv_* after local close() on an idle peer immediately raises WSClosedError!
        ws_local = DeviceWSClient(base_url, token="tok", path="/idle")
        ws_local.close(code=4001, reason="STANDBY_QUIESCE")
        for call in (
            lambda: ws_local.recv_raw(timeout=1.0),
            lambda: ws_local.recv_json(timeout=1.0),
        ):
            t0 = time.monotonic()
            with pytest.raises(WSClosedError) as ei:
                call()
            assert time.monotonic() - t0 < 0.25
            assert ei.value.code == 4001
            assert ei.value.reason == "STANDBY_QUIESCE"

        # 4. AdminWSClient & GuardianContext.ws_admin default to auth_mode="query" (?token=).
        with AdminWSClient(base_url, token="admin-jwt-123") as aws:
            snap = aws.wait_for_snapshot(timeout=2.0)
            assert snap["ok"] is True
        assert admin_requests == [("token=admin-jwt-123", "")]
        assert (
            inspect.signature(GuardianContext.ws_admin).parameters["auth_mode"].default
            == "query"
        )
    finally:
        stop_ev.set()
        srv_sock.close()
        t.join(timeout=2.0)


def test_guardian_sse_client_connection_close_lone_cr_and_utf8_bom() -> None:
    """Regressions (Reviewer 2 #2, Challenger 2 B1): Connection:close idle survival & fast close(), plus W3C lone-CR live delivery, split CRLF, and UTF-8 BOM."""
    send_second_ev = threading.Event()
    sse_done = threading.Event()

    class _AdversarialSSE(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/sse-conn-close":
                # Explicit Connection: close (causes HTTPConnection to set conn.sock = None).
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(b'event: first\ndata: {"n":1}\n\n')
                    self.wfile.flush()
                    if send_second_ev.wait(timeout=4.0):
                        self.wfile.write(b'event: second\ndata: {"n":2}\n\n')
                        self.wfile.flush()
                    sse_done.wait(timeout=4.0)
                except OSError:
                    pass
                return

            if parsed.path == "/sse-bom-lone-cr":
                # Chunked stream starting with 3-byte UTF-8 BOM + lone \r events + cross-chunk \r\n,
                # delivered 1 byte per HTTP chunk while keeping stream OPEN!
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()

                payload = (
                    b"\xef\xbb\xbf"
                    + "event: cr_only\rid: cr-42\rdata: 月宝\rdata: line2\r\r".encode("utf-8")
                    + b"data: split\r\ndata: crlf\r\n\r\n"
                )
                try:
                    for i in range(len(payload)):
                        byte = payload[i : i + 1]
                        self.wfile.write(b"1\r\n" + byte + b"\r\n")
                        self.wfile.flush()
                    sse_done.wait(timeout=4.0)
                except OSError:
                    pass
                return

            self.send_response(404)
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _AdversarialSSE)
    httpd.block_on_close = False
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"

        # 1. Connection: close stream survives idle period strictly longer than connect_timeout AND closes <0.5s!
        c1 = GuardianSSEClient(
            base_url, path="/sse-conn-close", auth_mode="none", connect_timeout=0.3
        )
        try:
            ev1 = c1.wait_for(lambda e: e.event == "first", timeout=2.0)
            assert ev1.json() == {"n": 1}
            # Sleep past connect_timeout=0.3s to prove timeout was cleared on _raw_sock.
            time.sleep(0.5)
            assert not c1._eof, "Connection: close SSE stream died prematurely on connect_timeout!"
            send_second_ev.set()
            ev2 = c1.wait_for(lambda e: e.event == "second", timeout=2.0)
            assert ev2.json() == {"n": 2}
        finally:
            t0 = time.monotonic()
            c1.close()
            assert time.monotonic() - t0 < 0.5, "close() hung on Connection: close SSE stream!"

        # 2. 1-byte chunked UTF-8 BOM + lone \r + split \r\n delivered LIVE while stream stays open.
        c2 = GuardianSSEClient(
            base_url, path="/sse-bom-lone-cr", auth_mode="none", connect_timeout=2.0
        )
        try:
            ev_cr = c2.wait_for(lambda e: e.event == "cr_only", timeout=2.0)
            assert ev_cr.id == "cr-42"
            assert ev_cr.data == "月宝\nline2"
            ev_crlf = c2.wait_for(lambda e: e.event == "message", timeout=2.0)
            assert ev_crlf.id == "cr-42"
            assert ev_crlf.data == "split\ncrlf"
        finally:
            t0 = time.monotonic()
            c2.close()
            assert time.monotonic() - t0 < 0.5
    finally:
        sse_done.set()
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)


def test_android_junit_nested_omitted_attrs_aapt2_sdk_root_and_runner_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    guardian_factory: Callable[..., GuardianContext],
) -> None:
    """Regressions (B2, B6, Reviewer 1 #4, Reviewer 2 polish #3, has_ndk_libs): JUnit nested/omitted attrs, ANDROID_SDK_ROOT, run_e2e.sh -r, and lazy guardian_factory."""
    # 1. ApkZipReport.has_ndk_libs alias matches has_native_so.
    apk_clean = tmp_path / "c.apk"
    with zipfile.ZipFile(apk_clean, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("classes.dex", b"x")
    assert inspect_apk_zip(apk_clean).has_ndk_libs is False

    apk_ndk = tmp_path / "n.apk"
    with zipfile.ZipFile(apk_ndk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("classes.dex", b"x")
        zf.writestr("lib/armeabi-v7a/libx.so", b"\x7fELF")
    assert inspect_apk_zip(apk_ndk).has_ndk_libs is True

    # 2. JUnit XML with omitted <testsuite> summary attributes MUST count testcase statuses accurately!
    junit_omitted = tmp_path / "junit_omitted"
    junit_omitted.mkdir()
    (junit_omitted / "TEST-Minimal.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="MinimalSuite">
  <testcase name="tc_pass" classname="MinimalSuite" time="0.1"/>
  <testcase name="tc_fail" classname="MinimalSuite" time="0.2"><failure message="bad"/></testcase>
  <testcase name="tc_err" classname="MinimalSuite" time="0.3"><error message="crash"/></testcase>
  <testcase name="tc_skip" classname="MinimalSuite" time="0.0"><skipped message="skip"/></testcase>
</testsuite>
""",
        encoding="utf-8",
    )
    rep_om = parse_junit_xml_dir(junit_omitted)
    assert rep_om.total_tests == 4
    assert rep_om.passed == 1
    assert rep_om.failures == 1
    assert rep_om.errors == 1
    assert rep_om.skipped == 1
    assert rep_om.total_time_sec == pytest.approx(0.6)

    # 3. Deeply nested <testsuite> inside <testsuite> (both omitted & aggregated outer attrs -> zero drops, zero double-count!).
    junit_nested = tmp_path / "junit_nested"
    junit_nested.mkdir()
    (junit_nested / "TEST-NestedNoAttrs.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="OuterNoAttrs">
  <testcase name="outer_ok" classname="OuterNoAttrs"/>
  <testsuite name="InnerNoAttrs">
    <testcase name="inner_fail" classname="InnerNoAttrs"><failure message="boom"/></testcase>
    <testsuite name="DeepInner">
      <testcase name="deep_err" classname="DeepInner"><error message="err"/></testcase>
    </testsuite>
  </testsuite>
</testsuite>
""",
        encoding="utf-8",
    )
    (junit_nested / "TEST-NestedAggAttrs.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="OuterAgg" tests="2" failures="1" errors="0" skipped="0" time="0.5">
  <testcase name="agg_ok" classname="OuterAgg" time="0.2"/>
  <testsuite name="InnerAgg" tests="1" failures="1" errors="0" skipped="0" time="0.3">
    <testcase name="agg_fail" classname="InnerAgg" time="0.3"><failure message="nope"/></testcase>
  </testsuite>
</testsuite>
""",
        encoding="utf-8",
    )
    rep_nest = parse_junit_xml_dir(junit_nested)
    assert rep_nest.total_tests == 5
    assert rep_nest.passed == 2
    assert rep_nest.failures == 2
    assert rep_nest.errors == 1
    assert rep_nest.skipped == 0
    assert {tc.name for tc in rep_nest.testcases} == {
        "outer_ok",
        "inner_fail",
        "deep_err",
        "agg_ok",
        "agg_fail",
    }

    # 4. discover_aapt2 checks ANDROID_SDK_ROOT when ANDROID_HOME is unset.
    fake_sdk = tmp_path / "fake_sdk"
    fake_aapt2 = fake_sdk / "build-tools" / "36.0.0" / "aapt2"
    fake_aapt2.parent.mkdir(parents=True)
    fake_aapt2.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.delenv("YUEGUARD_AAPT2_PATH", raising=False)
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(fake_sdk))
    assert discover_aapt2() == fake_aapt2

    # 5. run_e2e.sh accepts space-separated `-r f` and `--report-chars f` from any working directory!
    run_e2e = Path(__file__).resolve().parents[1] / "run_e2e.sh"
    for flag in ("-r", "--report-chars"):
        proc = subprocess.run(
            [str(run_e2e), flag, "f", "self_test/test_counting_proxy.py", "--collect-only"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        assert proc.returncode == 0, f"run_e2e.sh {flag} f failed: {proc.stderr}\n{proc.stdout}"

    # 6. Lazy guardian_factory works with custom server_url WITHOUT starting running_server / Go binary!
    class _RegHandler(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(cl).decode("utf-8"))
            body = json.dumps(
                {
                    "user": {"id": "u-1", "email": req["email"], "role": "OWNER", "is_admin": True},
                    "group": {"id": "g-1", "name": "MockFam", "has_protection_pin": False},
                    "access_token": "tok-lazy-1",
                    "refresh_token": "ref-lazy-1",
                }
            ).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RegHandler)
    httpd.block_on_close = False
    t_srv = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t_srv.start()
    try:
        gctx = guardian_factory(server_url=f"http://127.0.0.1:{httpd.server_address[1]}")
        assert gctx.user_id == "u-1"
        assert gctx.group_id == "g-1"
        assert gctx.access_token == "tok-lazy-1"
        assert gctx.is_admin is True
    finally:
        httpd.shutdown()
        httpd.server_close()
        t_srv.join(timeout=2.0)

