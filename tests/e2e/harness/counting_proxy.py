"""Transparent TCP/HTTP/1.1/WebSocket counting reverse proxy for E2E network auditing.

Provides thread-safe monotonic counters, resettable snapshots, RFC 6455 incremental
frame parsing across arbitrary TCP chunk boundaries, and airplane-mode simulation
(`cut_network()` / `restore_network()`).
"""

from __future__ import annotations

import errno
import selectors
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable

_HIGH_WATER_MARK = 256 * 1024
_RECV_CHUNK_SIZE = 65536
_MAX_HEADER_BYTES = 1_048_576
_MAX_ACCEPTS_PER_TICK = 64


class _ConnectionMode(IntEnum):
    HTTP = 1
    WEBSOCKET = 2


class _WsState(IntEnum):
    HEADER_2 = 0
    EXT_LEN_16 = 1
    EXT_LEN_64 = 2
    MASK_KEY = 3
    PAYLOAD = 4


class _HttpState(IntEnum):
    READING_HEADERS = 0
    READING_FIXED_BODY = 1
    READING_CHUNKED_SIZE = 2
    READING_CHUNKED_DATA = 3
    READING_CHUNKED_DATA_CRLF = 4
    READING_CHUNKED_TRAILERS = 5
    AWAITING_UPGRADE_DECISION = 6
    READING_UNTIL_EOF = 7
    PASSTHROUGH = 8


def _abort_socket(sock: socket.socket) -> None:
    """Close socket immediately with SO_LINGER(1, 0) to trigger a kernel TCP RST."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _close_socket_quietly(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _parse_headers(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key in headers:
            headers[key] = f"{headers[key]}, {val}"
        else:
            headers[key] = val
    return headers


def _parse_content_length(raw: str) -> int | None:
    first = raw.split(",", 1)[0].strip()
    if not first:
        return None
    try:
        val = int(first, 10)
    except ValueError:
        return None
    return val if val >= 0 else None


class WsFrameParser:
    """O(1)-memory incremental RFC 6455 WebSocket frame counter.

    Handles arbitrary 1-byte TCP fragmentation, coalesced multi-frame chunks,
    7/16/64-bit payload lengths, masked and unmasked frames, control frames,
    continuation frames, and zero-length frames at chunk boundaries.
    """

    def __init__(self) -> None:
        self._state: _WsState = _WsState.HEADER_2
        self._hdr_buf = bytearray()
        self._masked: bool = False
        self._payload_remaining: int = 0
        self._total_frames: int = 0

    @property
    def total_frames(self) -> int:
        return self._total_frames

    def feed(self, data: bytes | bytearray | memoryview) -> int:
        """Feed raw wire bytes and return the number of frames completed in this chunk."""
        mv = memoryview(data)
        n = len(mv)
        pos = 0
        completed = 0

        while True:
            if self._state == _WsState.HEADER_2:
                if pos >= n:
                    break
                need = 2 - len(self._hdr_buf)
                take = min(need, n - pos)
                self._hdr_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._hdr_buf) < 2:
                    break
                b1 = self._hdr_buf[1]
                self._hdr_buf.clear()
                self._masked = bool(b1 & 0x80)
                len7 = b1 & 0x7F
                if len7 <= 125:
                    self._payload_remaining = len7
                    self._state = (
                        _WsState.MASK_KEY if self._masked else _WsState.PAYLOAD
                    )
                elif len7 == 126:
                    self._state = _WsState.EXT_LEN_16
                else:
                    self._state = _WsState.EXT_LEN_64

            elif self._state == _WsState.EXT_LEN_16:
                if pos >= n:
                    break
                need = 2 - len(self._hdr_buf)
                take = min(need, n - pos)
                self._hdr_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._hdr_buf) < 2:
                    break
                self._payload_remaining = struct.unpack("!H", self._hdr_buf)[0]
                self._hdr_buf.clear()
                self._state = _WsState.MASK_KEY if self._masked else _WsState.PAYLOAD

            elif self._state == _WsState.EXT_LEN_64:
                if pos >= n:
                    break
                need = 8 - len(self._hdr_buf)
                take = min(need, n - pos)
                self._hdr_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._hdr_buf) < 8:
                    break
                self._payload_remaining = struct.unpack("!Q", self._hdr_buf)[0]
                self._hdr_buf.clear()
                self._state = _WsState.MASK_KEY if self._masked else _WsState.PAYLOAD

            elif self._state == _WsState.MASK_KEY:
                if pos >= n:
                    break
                need = 4 - len(self._hdr_buf)
                take = min(need, n - pos)
                self._hdr_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._hdr_buf) < 4:
                    break
                self._hdr_buf.clear()
                self._state = _WsState.PAYLOAD

            elif self._state == _WsState.PAYLOAD:
                if self._payload_remaining == 0:
                    completed += 1
                    self._total_frames += 1
                    self._state = _WsState.HEADER_2
                    continue
                if pos >= n:
                    break
                take = min(self._payload_remaining, n - pos)
                pos += take
                self._payload_remaining -= take
                if self._payload_remaining == 0:
                    completed += 1
                    self._total_frames += 1
                    self._state = _WsState.HEADER_2

        return completed


@dataclass(frozen=True)
class _HttpReqMeta:
    method: str
    path: str
    is_ws_upgrade: bool


class _HttpRequestStreamParser:
    """Incremental HTTP/1.1 client -> server request stream parser."""

    def __init__(self, on_request: Callable[[str, str, bool], None]) -> None:
        self._on_request = on_request
        self._state: _HttpState = _HttpState.READING_HEADERS
        self._buf = bytearray()
        self._body_remaining: int = 0
        self._chunk_remaining: int = 0

    def feed(self, data: bytes) -> None:
        if self._state == _HttpState.PASSTHROUGH:
            return
        self._buf.extend(data)
        if self._state == _HttpState.AWAITING_UPGRADE_DECISION:
            return
        self._process()

    def drain_buffer(self) -> bytes:
        trailing = bytes(self._buf)
        self._buf.clear()
        self._state = _HttpState.PASSTHROUGH
        return trailing

    def reject_upgrade(self) -> None:
        if self._state == _HttpState.AWAITING_UPGRADE_DECISION:
            self._state = _HttpState.READING_HEADERS
            self._process()

    def _process(self) -> None:
        while True:
            if self._state == _HttpState.READING_HEADERS:
                while self._buf.startswith(b"\r\n"):
                    del self._buf[:2]
                idx = self._buf.find(b"\r\n\r\n")
                if idx == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                header_block = bytes(self._buf[:idx])
                del self._buf[: idx + 4]
                lines = header_block.decode("latin-1").split("\r\n")
                if not lines:
                    continue
                parts = lines[0].split(" ", 2)
                if len(parts) < 2:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                method, path = parts[0], parts[1]
                headers = _parse_headers(lines[1:])
                is_ws_upgrade = "websocket" in headers.get("upgrade", "").lower()
                self._on_request(method, path, is_ws_upgrade)

                if is_ws_upgrade:
                    self._state = _HttpState.AWAITING_UPGRADE_DECISION
                    return
                if "chunked" in headers.get("transfer-encoding", "").lower():
                    self._state = _HttpState.READING_CHUNKED_SIZE
                elif "content-length" in headers:
                    cl = _parse_content_length(headers["content-length"])
                    if cl is None:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                        return
                    if cl > 0:
                        self._body_remaining = cl
                        self._state = _HttpState.READING_FIXED_BODY
                continue

            elif self._state == _HttpState.READING_FIXED_BODY:
                if not self._buf:
                    return
                take = min(self._body_remaining, len(self._buf))
                del self._buf[:take]
                self._body_remaining -= take
                if self._body_remaining == 0:
                    self._state = _HttpState.READING_HEADERS
                continue

            elif self._state == _HttpState.READING_CHUNKED_SIZE:
                crlf = self._buf.find(b"\r\n")
                if crlf == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                size_line = bytes(self._buf[:crlf]).decode("latin-1")
                del self._buf[: crlf + 2]
                size_hex = size_line.split(";", 1)[0].strip()
                try:
                    chunk_size = int(size_hex, 16)
                except ValueError:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                if chunk_size < 0:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                if chunk_size == 0:
                    self._state = _HttpState.READING_CHUNKED_TRAILERS
                else:
                    self._chunk_remaining = chunk_size
                    self._state = _HttpState.READING_CHUNKED_DATA
                continue

            elif self._state == _HttpState.READING_CHUNKED_DATA:
                if not self._buf:
                    return
                take = min(self._chunk_remaining, len(self._buf))
                del self._buf[:take]
                self._chunk_remaining -= take
                if self._chunk_remaining == 0:
                    self._state = _HttpState.READING_CHUNKED_DATA_CRLF
                continue

            elif self._state == _HttpState.READING_CHUNKED_DATA_CRLF:
                if len(self._buf) < 2:
                    return
                if self._buf[:2] == b"\r\n":
                    del self._buf[:2]
                    self._state = _HttpState.READING_CHUNKED_SIZE
                    continue
                self._buf.clear()
                self._state = _HttpState.PASSTHROUGH
                return

            elif self._state == _HttpState.READING_CHUNKED_TRAILERS:
                if len(self._buf) < 2:
                    return
                if self._buf.startswith(b"\r\n"):
                    del self._buf[:2]
                    self._state = _HttpState.READING_HEADERS
                    continue
                idx = self._buf.find(b"\r\n\r\n")
                if idx == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                del self._buf[: idx + 4]
                self._state = _HttpState.READING_HEADERS
                continue

            else:
                return


class _HttpResponseStreamParser:
    """Incremental HTTP/1.1 server -> client response stream parser."""

    def __init__(
        self,
        pending_requests: deque[_HttpReqMeta],
        on_ws_upgrade: Callable[[bytes], None],
        on_ws_upgrade_rejected: Callable[[], None],
    ) -> None:
        self._pending_requests = pending_requests
        self._on_ws_upgrade = on_ws_upgrade
        self._on_ws_upgrade_rejected = on_ws_upgrade_rejected
        self._state: _HttpState = _HttpState.READING_HEADERS
        self._buf = bytearray()
        self._body_remaining: int = 0
        self._chunk_remaining: int = 0

    def feed(self, data: bytes) -> None:
        if self._state in (_HttpState.PASSTHROUGH, _HttpState.READING_UNTIL_EOF):
            return
        self._buf.extend(data)
        self._process()

    def _process(self) -> None:
        while True:
            if self._state == _HttpState.READING_HEADERS:
                idx = self._buf.find(b"\r\n\r\n")
                if idx == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                header_block = bytes(self._buf[:idx])
                del self._buf[: idx + 4]
                lines = header_block.decode("latin-1").split("\r\n")
                if not lines:
                    continue
                parts = lines[0].split(" ", 2)
                if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                try:
                    status_code = int(parts[1], 10)
                except ValueError:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return

                headers = _parse_headers(lines[1:])

                if status_code == 101:
                    req_meta = (
                        self._pending_requests.popleft()
                        if self._pending_requests
                        else None
                    )
                    if "websocket" in headers.get("upgrade", "").lower() or (
                        req_meta is not None and req_meta.is_ws_upgrade
                    ):
                        trailing = bytes(self._buf)
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                        self._on_ws_upgrade(trailing)
                        return
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return

                if 100 <= status_code < 200:
                    # Interim 1xx (e.g., 100 Continue): bodyless, final response still pending.
                    continue

                req_meta = (
                    self._pending_requests.popleft()
                    if self._pending_requests
                    else None
                )
                if req_meta is not None and req_meta.is_ws_upgrade:
                    self._on_ws_upgrade_rejected()

                if (
                    (req_meta is not None and req_meta.method.upper() == "HEAD")
                    or status_code in (204, 304)
                ):
                    continue
                if "chunked" in headers.get("transfer-encoding", "").lower():
                    self._state = _HttpState.READING_CHUNKED_SIZE
                elif "content-length" in headers:
                    cl = _parse_content_length(headers["content-length"])
                    if cl is None:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                        return
                    if cl > 0:
                        self._body_remaining = cl
                        self._state = _HttpState.READING_FIXED_BODY
                else:
                    self._buf.clear()
                    self._state = _HttpState.READING_UNTIL_EOF
                    return
                continue

            elif self._state == _HttpState.READING_FIXED_BODY:
                if not self._buf:
                    return
                take = min(self._body_remaining, len(self._buf))
                del self._buf[:take]
                self._body_remaining -= take
                if self._body_remaining == 0:
                    self._state = _HttpState.READING_HEADERS
                continue

            elif self._state == _HttpState.READING_CHUNKED_SIZE:
                crlf = self._buf.find(b"\r\n")
                if crlf == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                size_line = bytes(self._buf[:crlf]).decode("latin-1")
                del self._buf[: crlf + 2]
                size_hex = size_line.split(";", 1)[0].strip()
                try:
                    chunk_size = int(size_hex, 16)
                except ValueError:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                if chunk_size < 0:
                    self._buf.clear()
                    self._state = _HttpState.PASSTHROUGH
                    return
                if chunk_size == 0:
                    self._state = _HttpState.READING_CHUNKED_TRAILERS
                else:
                    self._chunk_remaining = chunk_size
                    self._state = _HttpState.READING_CHUNKED_DATA
                continue

            elif self._state == _HttpState.READING_CHUNKED_DATA:
                if not self._buf:
                    return
                take = min(self._chunk_remaining, len(self._buf))
                del self._buf[:take]
                self._chunk_remaining -= take
                if self._chunk_remaining == 0:
                    self._state = _HttpState.READING_CHUNKED_DATA_CRLF
                continue

            elif self._state == _HttpState.READING_CHUNKED_DATA_CRLF:
                if len(self._buf) < 2:
                    return
                if self._buf[:2] == b"\r\n":
                    del self._buf[:2]
                    self._state = _HttpState.READING_CHUNKED_SIZE
                    continue
                self._buf.clear()
                self._state = _HttpState.PASSTHROUGH
                return

            elif self._state == _HttpState.READING_CHUNKED_TRAILERS:
                if len(self._buf) < 2:
                    return
                if self._buf.startswith(b"\r\n"):
                    del self._buf[:2]
                    self._state = _HttpState.READING_HEADERS
                    continue
                idx = self._buf.find(b"\r\n\r\n")
                if idx == -1:
                    if len(self._buf) > _MAX_HEADER_BYTES:
                        self._buf.clear()
                        self._state = _HttpState.PASSTHROUGH
                    return
                del self._buf[: idx + 4]
                self._state = _HttpState.READING_HEADERS
                continue

            else:
                return


@dataclass(frozen=True)
class ProxyStats:
    """Immutable snapshot (or delta) of CountingProxy network traffic counters."""

    total_connections: int
    active_connections: int
    bytes_client_to_server: int
    bytes_server_to_client: int
    http_requests: int
    ws_frames_client_to_server: int
    ws_frames_server_to_client: int
    request_log: tuple[tuple[float, str, str], ...] = ()
    dropped_connections: int = 0
    total_bytes: int = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "total_bytes",
            self.bytes_client_to_server + self.bytes_server_to_client,
        )


class _ProxyConn:
    """Internal per-TCP-connection state owned exclusively by the selector thread."""

    def __init__(
        self,
        proxy: "CountingProxy",
        client_sock: socket.socket,
        upstream_sock: socket.socket,
        *,
        connecting: bool,
    ) -> None:
        self.proxy = proxy
        self.client_sock = client_sock
        self.upstream_sock = upstream_sock
        self.connecting = connecting
        self.closed = False
        self.counted_active = False

        self.c2s_buf = bytearray()
        self.s2c_buf = bytearray()
        self.client_eof = False
        self.upstream_eof = False
        self.client_shut_wr = False
        self.upstream_shut_wr = False
        self.client_events = 0
        self.upstream_events = 0

        self.mode: _ConnectionMode = _ConnectionMode.HTTP
        self.pending_requests: deque[_HttpReqMeta] = deque()
        self.ws_c2s_parser = WsFrameParser()
        self.ws_s2c_parser = WsFrameParser()
        self.http_req_parser = _HttpRequestStreamParser(self._on_http_request)
        self.http_resp_parser = _HttpResponseStreamParser(
            self.pending_requests,
            self._on_ws_upgrade,
            self._on_ws_upgrade_rejected,
        )

    def _on_http_request(self, method: str, path: str, is_ws_upgrade: bool) -> None:
        self.pending_requests.append(_HttpReqMeta(method, path, is_ws_upgrade))
        self.proxy._record_http_request(method, path)

    def _on_ws_upgrade(self, resp_trailing: bytes) -> None:
        self.mode = _ConnectionMode.WEBSOCKET
        if resp_trailing:
            frames_s2c = self.ws_s2c_parser.feed(resp_trailing)
            if frames_s2c:
                self.proxy._record_ws_frames_s2c(frames_s2c)
        req_trailing = self.http_req_parser.drain_buffer()
        if req_trailing:
            frames_c2s = self.ws_c2s_parser.feed(req_trailing)
            if frames_c2s:
                self.proxy._record_ws_frames_c2s(frames_c2s)

    def _on_ws_upgrade_rejected(self) -> None:
        self.http_req_parser.reject_upgrade()


class CountingProxy:
    """Single-thread selector-driven transparent TCP/HTTP/WS counting reverse proxy."""

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        *,
        listen_host: str | None = None,
        listen_port: int | None = None,
        bind_host: str | None = None,
        bind_port: int | None = None,
    ) -> None:
        if listen_host is not None and bind_host is not None and listen_host != bind_host:
            raise ValueError("Conflicting listen_host and bind_host arguments")
        if listen_port is not None and bind_port is not None and listen_port != bind_port:
            raise ValueError("Conflicting listen_port and bind_port arguments")

        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self._listen_host = (
            listen_host if listen_host is not None else (bind_host if bind_host is not None else "127.0.0.1")
        )
        self._requested_port = (
            int(listen_port) if listen_port is not None else (int(bind_port) if bind_port is not None else 0)
        )
        self._bound_port: int = 0

        self._lock = threading.Lock()
        self._total_connections = 0
        self._active_connections = 0
        self._bytes_client_to_server = 0
        self._bytes_server_to_client = 0
        self._http_requests = 0
        self._ws_frames_client_to_server = 0
        self._ws_frames_server_to_client = 0
        self._dropped_connections = 0
        self._request_log: list[tuple[float, str, str]] = []
        self._reset_epoch = 0
        self._network_cut = False

        self._selector: selectors.BaseSelector | None = None
        self._listen_sock: socket.socket | None = None
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._cmd_queue: deque[tuple[str, threading.Event]] = deque()
        self._conns: set[_ProxyConn] = set()
        self._thread: threading.Thread | None = None
        self._running = False

    @property
    def host(self) -> str:
        return self._listen_host

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def listen_addr(self) -> str:
        return f"{self._listen_host}:{self._bound_port}"

    @property
    def base_url(self) -> str:
        return f"http://{self._listen_host}:{self._bound_port}"

    @property
    def ws_url(self) -> str:
        return f"ws://{self._listen_host}:{self._bound_port}"

    @property
    def is_network_cut(self) -> bool:
        with self._lock:
            return self._network_cut

    def start(self) -> "CountingProxy":
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self

        sel = selectors.DefaultSelector()
        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        wake_r: socket.socket | None = None
        wake_w: socket.socket | None = None
        try:
            listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listen_sock.setblocking(False)
            listen_sock.bind((self._listen_host, self._requested_port))
            listen_sock.listen(128)
            bound_port = int(listen_sock.getsockname()[1])

            wake_r, wake_w = socket.socketpair()
            wake_r.setblocking(False)
            wake_w.setblocking(False)

            sel.register(listen_sock, selectors.EVENT_READ, ("listen", None))
            sel.register(wake_r, selectors.EVENT_READ, ("wake", None))
        except Exception:
            sel.close()
            _close_socket_quietly(listen_sock)
            if wake_r is not None:
                _close_socket_quietly(wake_r)
            if wake_w is not None:
                _close_socket_quietly(wake_w)
            raise

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                sel.close()
                _close_socket_quietly(listen_sock)
                _close_socket_quietly(wake_r)
                _close_socket_quietly(wake_w)
                return self
            self._bound_port = bound_port
            self._selector = sel
            self._listen_sock = listen_sock
            self._wake_r = wake_r
            self._wake_w = wake_w
            self._cmd_queue.clear()
            self._running = True
            thread = threading.Thread(
                target=self._run_loop,
                name="yueguard-counting-proxy",
                daemon=True,
            )
            self._thread = thread
            thread.start()
        return self

    def stop(self) -> None:
        done: threading.Event | None = None
        with self._lock:
            thread = self._thread
            if thread is None:
                return
            if self._running:
                done = threading.Event()
                self._cmd_queue.append(("stop", done))
        if done is not None:
            self._signal_wake()
            done.wait(timeout=5.0)
        if thread.is_alive():
            thread.join(timeout=5.0)
        with self._lock:
            if self._thread is thread:
                self._thread = None

    def __enter__(self) -> "CountingProxy":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    def snapshot(self) -> ProxyStats:
        with self._lock:
            stats = ProxyStats(
                total_connections=self._total_connections,
                active_connections=self._active_connections,
                bytes_client_to_server=self._bytes_client_to_server,
                bytes_server_to_client=self._bytes_server_to_client,
                http_requests=self._http_requests,
                ws_frames_client_to_server=self._ws_frames_client_to_server,
                ws_frames_server_to_client=self._ws_frames_server_to_client,
                request_log=tuple(self._request_log),
                dropped_connections=self._dropped_connections,
            )
            object.__setattr__(stats, "_reset_epoch", self._reset_epoch)
            return stats

    def delta_since(self, snap: ProxyStats) -> ProxyStats:
        cur = self.snapshot()
        cur_epoch = getattr(cur, "_reset_epoch", 0)
        snap_epoch = getattr(snap, "_reset_epoch", cur_epoch)
        if snap_epoch != cur_epoch:
            raise ValueError(
                "Cannot compute delta_since across a proxy.reset() boundary"
            )
        delta = ProxyStats(
            total_connections=cur.total_connections - snap.total_connections,
            active_connections=cur.active_connections,
            bytes_client_to_server=(
                cur.bytes_client_to_server - snap.bytes_client_to_server
            ),
            bytes_server_to_client=(
                cur.bytes_server_to_client - snap.bytes_server_to_client
            ),
            http_requests=cur.http_requests - snap.http_requests,
            ws_frames_client_to_server=(
                cur.ws_frames_client_to_server - snap.ws_frames_client_to_server
            ),
            ws_frames_server_to_client=(
                cur.ws_frames_server_to_client - snap.ws_frames_server_to_client
            ),
            request_log=cur.request_log[len(snap.request_log) :],
            dropped_connections=cur.dropped_connections - snap.dropped_connections,
        )
        object.__setattr__(delta, "_reset_epoch", cur_epoch)
        return delta

    def reset(self) -> None:
        """Zero monotonic counters without closing active connections or resetting parsers."""
        with self._lock:
            self._total_connections = 0
            self._bytes_client_to_server = 0
            self._bytes_server_to_client = 0
            self._http_requests = 0
            self._ws_frames_client_to_server = 0
            self._ws_frames_server_to_client = 0
            self._dropped_connections = 0
            self._request_log.clear()
            self._reset_epoch += 1

    def cut_network(self) -> None:
        """Abort all active connections immediately and reject new connections with TCP RST."""
        done = threading.Event()
        with self._lock:
            self._network_cut = True
            running = self._running
            if running:
                self._cmd_queue.append(("cut", done))
        if running:
            self._signal_wake()
            done.wait(timeout=5.0)

    def restore_network(self) -> None:
        """Re-enable forwarding on the same listening host:port."""
        with self._lock:
            self._network_cut = False

    def wait_for(
        self,
        predicate: Callable[[ProxyStats], bool],
        timeout: float = 2.0,
        poll_interval: float = 0.01,
    ) -> ProxyStats:
        """Poll snapshot() until predicate(stats) is truthy or raise TimeoutError."""
        deadline = time.monotonic() + timeout
        last = self.snapshot()
        while True:
            if predicate(last):
                return last
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"CountingProxy wait_for timed out after {timeout:.2f}s; "
                    f"last snapshot={last}"
                )
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
            last = self.snapshot()

    def _signal_wake(self) -> None:
        wake_w = self._wake_w
        if wake_w is None:
            return
        try:
            wake_w.send(b"\x01")
        except (BlockingIOError, OSError):
            pass

    def _record_http_request(self, method: str, path: str) -> None:
        ts = time.time()
        with self._lock:
            self._http_requests += 1
            self._request_log.append((ts, method, path))

    def _record_ws_frames_c2s(self, count: int) -> None:
        with self._lock:
            self._ws_frames_client_to_server += count

    def _record_ws_frames_s2c(self, count: int) -> None:
        with self._lock:
            self._ws_frames_server_to_client += count

    def _has_pending_commands(self) -> bool:
        with self._lock:
            return bool(self._cmd_queue)

    def _run_loop(self) -> None:
        sel = self._selector
        assert sel is not None
        try:
            while self._running:
                if self._has_pending_commands():
                    self._handle_wake()
                    if not self._running:
                        break
                try:
                    events = sel.select(timeout=0.5)
                except OSError:
                    if not self._running:
                        break
                    continue

                # Always drain wake/control commands BEFORE processing accepts or socket I/O.
                if self._has_pending_commands() or any(
                    key.data[0] == "wake" for key, _ in events
                ):
                    self._handle_wake()
                    if not self._running:
                        break

                for key, mask in events:
                    if not self._running:
                        break
                    if self._has_pending_commands():
                        self._handle_wake()
                        if not self._running:
                            break
                    kind, obj = key.data
                    if kind == "wake":
                        continue
                    elif kind == "listen":
                        self._handle_accept()
                    elif kind == "client":
                        self._handle_client_event(obj, mask)
                    elif kind == "upstream":
                        self._handle_upstream_event(obj, mask)
        finally:
            for conn in list(self._conns):
                self._close_conn(conn, abort=True)
            with self._lock:
                self._running = False
                while self._cmd_queue:
                    _, ev = self._cmd_queue.popleft()
                    ev.set()
            if self._listen_sock is not None:
                try:
                    sel.unregister(self._listen_sock)
                except Exception:
                    pass
                _close_socket_quietly(self._listen_sock)
                self._listen_sock = None
            if self._wake_r is not None:
                try:
                    sel.unregister(self._wake_r)
                except Exception:
                    pass
                _close_socket_quietly(self._wake_r)
                self._wake_r = None
            if self._wake_w is not None:
                _close_socket_quietly(self._wake_w)
                self._wake_w = None
            try:
                sel.close()
            except Exception:
                pass
            self._selector = None

    def _handle_wake(self) -> None:
        wake_r = self._wake_r
        if wake_r is not None:
            while True:
                try:
                    chunk = wake_r.recv(1024)
                    if not chunk:
                        break
                except BlockingIOError:
                    break
                except OSError:
                    break

        while True:
            with self._lock:
                if not self._cmd_queue:
                    break
                cmd, ev = self._cmd_queue.popleft()

            if cmd == "cut":
                for conn in list(self._conns):
                    self._close_conn(conn, abort=True)
                ev.set()
            elif cmd == "stop":
                with self._lock:
                    self._running = False
                for conn in list(self._conns):
                    self._close_conn(conn, abort=True)
                ev.set()
                break

    def _handle_accept(self) -> None:
        listen_sock = self._listen_sock
        if listen_sock is None:
            return
        for _ in range(_MAX_ACCEPTS_PER_TICK):
            with self._lock:
                if not self._running or self._cmd_queue:
                    break
            try:
                client_sock, _ = listen_sock.accept()
            except BlockingIOError:
                break
            except OSError:
                break

            with self._lock:
                if not self._running:
                    _abort_socket(client_sock)
                    break
                cut = self._network_cut
                if cut:
                    self._total_connections += 1
                    self._dropped_connections += 1

            if cut:
                _abort_socket(client_sock)
                continue

            try:
                client_sock.setblocking(False)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                _abort_socket(client_sock)
                continue

            upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                upstream_sock.setblocking(False)
                upstream_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                err = upstream_sock.connect_ex((self.upstream_host, self.upstream_port))
            except OSError:
                _abort_socket(client_sock)
                _close_socket_quietly(upstream_sock)
                continue

            if err == 0:
                connecting = False
            elif err in (errno.EINPROGRESS, errno.EWOULDBLOCK):
                connecting = True
            else:
                with self._lock:
                    self._total_connections += 1
                    self._dropped_connections += 1
                _abort_socket(client_sock)
                _close_socket_quietly(upstream_sock)
                continue

            conn = _ProxyConn(
                self, client_sock, upstream_sock, connecting=connecting
            )
            aborted_for_cut = False
            with self._lock:
                if not self._running or self._network_cut:
                    self._total_connections += 1
                    self._dropped_connections += 1
                    aborted_for_cut = True
                else:
                    self._total_connections += 1
                    self._active_connections += 1
                    conn.counted_active = True
            if aborted_for_cut:
                _abort_socket(client_sock)
                _close_socket_quietly(upstream_sock)
                continue
            self._conns.add(conn)
            self._update_registrations(conn)

    def _update_registrations(self, conn: _ProxyConn) -> None:
        if conn.closed or self._selector is None:
            return

        c_events = 0
        if not conn.connecting and not conn.client_eof and len(conn.c2s_buf) < _HIGH_WATER_MARK:
            c_events |= selectors.EVENT_READ
        if len(conn.s2c_buf) > 0:
            c_events |= selectors.EVENT_WRITE

        u_events = 0
        if not conn.connecting and not conn.upstream_eof and len(conn.s2c_buf) < _HIGH_WATER_MARK:
            u_events |= selectors.EVENT_READ
        if conn.connecting or len(conn.c2s_buf) > 0:
            u_events |= selectors.EVENT_WRITE

        self._set_sock_events(conn, "client", conn.client_sock, conn.client_events, c_events)
        if conn.closed:
            return
        conn.client_events = c_events
        self._set_sock_events(conn, "upstream", conn.upstream_sock, conn.upstream_events, u_events)
        if conn.closed:
            return
        conn.upstream_events = u_events

    def _set_sock_events(
        self,
        conn: _ProxyConn,
        side: str,
        sock: socket.socket,
        current: int,
        desired: int,
    ) -> None:
        if current == desired or self._selector is None:
            return
        try:
            if current == 0 and desired != 0:
                self._selector.register(sock, desired, (side, conn))
            elif current != 0 and desired == 0:
                self._selector.unregister(sock)
            else:
                self._selector.modify(sock, desired, (side, conn))
        except (KeyError, ValueError, OSError):
            self._close_conn(conn, abort=True)

    def _handle_client_event(self, conn: _ProxyConn, mask: int) -> None:
        if conn.closed:
            return

        if mask & selectors.EVENT_READ:
            try:
                data = conn.client_sock.recv(_RECV_CHUNK_SIZE)
            except BlockingIOError:
                data = None
            except OSError:
                self._close_conn(conn, abort=True)
                return

            if data is not None:
                if data == b"":
                    conn.client_eof = True
                    if not conn.c2s_buf and not conn.upstream_shut_wr:
                        try:
                            conn.upstream_sock.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        conn.upstream_shut_wr = True
                else:
                    # Count bytes and parse protocol BEFORE queuing outbound data.
                    with self._lock:
                        self._bytes_client_to_server += len(data)
                    if conn.mode == _ConnectionMode.HTTP:
                        conn.http_req_parser.feed(data)
                    else:
                        frames = conn.ws_c2s_parser.feed(data)
                        if frames:
                            self._record_ws_frames_c2s(frames)
                    conn.c2s_buf.extend(data)

        if not conn.closed and (mask & selectors.EVENT_WRITE) and conn.s2c_buf:
            try:
                sent = conn.client_sock.send(conn.s2c_buf)
            except BlockingIOError:
                sent = 0
            except OSError:
                self._close_conn(conn, abort=True)
                return
            if sent > 0:
                del conn.s2c_buf[:sent]
            if not conn.s2c_buf and conn.upstream_eof and not conn.client_shut_wr:
                try:
                    conn.client_sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                conn.client_shut_wr = True

        self._maybe_finish_or_update(conn)

    def _handle_upstream_event(self, conn: _ProxyConn, mask: int) -> None:
        if conn.closed:
            return

        if conn.connecting and (mask & selectors.EVENT_WRITE):
            try:
                so_err = conn.upstream_sock.getsockopt(
                    socket.SOL_SOCKET, socket.SO_ERROR
                )
            except OSError:
                self._close_conn(conn, abort=True)
                return
            if so_err != 0:
                self._close_conn(conn, abort=True)
                return
            conn.connecting = False

        if not conn.closed and (mask & selectors.EVENT_READ):
            try:
                data = conn.upstream_sock.recv(_RECV_CHUNK_SIZE)
            except BlockingIOError:
                data = None
            except OSError:
                self._close_conn(conn, abort=True)
                return

            if data is not None:
                if data == b"":
                    conn.upstream_eof = True
                    if not conn.s2c_buf and not conn.client_shut_wr:
                        try:
                            conn.client_sock.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        conn.client_shut_wr = True
                else:
                    # Count bytes and parse protocol BEFORE queuing outbound data.
                    with self._lock:
                        self._bytes_server_to_client += len(data)
                    if conn.mode == _ConnectionMode.HTTP:
                        conn.http_resp_parser.feed(data)
                    else:
                        frames = conn.ws_s2c_parser.feed(data)
                        if frames:
                            self._record_ws_frames_s2c(frames)
                    conn.s2c_buf.extend(data)

        if not conn.closed and (mask & selectors.EVENT_WRITE) and conn.c2s_buf:
            try:
                sent = conn.upstream_sock.send(conn.c2s_buf)
            except BlockingIOError:
                sent = 0
            except OSError:
                self._close_conn(conn, abort=True)
                return
            if sent > 0:
                del conn.c2s_buf[:sent]
            if not conn.c2s_buf and conn.client_eof and not conn.upstream_shut_wr:
                try:
                    conn.upstream_sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                conn.upstream_shut_wr = True

        self._maybe_finish_or_update(conn)

    def _maybe_finish_or_update(self, conn: _ProxyConn) -> None:
        if conn.closed:
            return
        if (
            conn.client_eof
            and conn.upstream_eof
            and not conn.c2s_buf
            and not conn.s2c_buf
        ):
            self._close_conn(conn, abort=False)
            return
        self._update_registrations(conn)

    def _close_conn(self, conn: _ProxyConn, *, abort: bool = False) -> None:
        if conn.closed:
            return
        conn.closed = True
        sel = self._selector
        if sel is not None:
            if conn.client_events:
                try:
                    sel.unregister(conn.client_sock)
                except Exception:
                    pass
                conn.client_events = 0
            if conn.upstream_events:
                try:
                    sel.unregister(conn.upstream_sock)
                except Exception:
                    pass
                conn.upstream_events = 0
        self._conns.discard(conn)

        if abort:
            _abort_socket(conn.client_sock)
            _abort_socket(conn.upstream_sock)
        else:
            _close_socket_quietly(conn.client_sock)
            _close_socket_quietly(conn.upstream_sock)

        if conn.counted_active:
            conn.counted_active = False
            with self._lock:
                self._active_connections -= 1


TransparentCountingProxy = CountingProxy
