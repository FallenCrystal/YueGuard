"""Ephemeral local HTTP webhook spy for AlertDispatcher E2E verification."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable


@dataclass(frozen=True)
class WebhookEvent:
    """Captured inbound webhook HTTP request."""

    received_at: float
    monotonic_at: float
    method: str
    path: str
    headers: dict[str, str]
    raw_body: bytes
    json_body: Any
    status_returned: int


@dataclass(frozen=True)
class _ResponseRule:
    status: int = 200
    body: bytes = b'{"ok":true}'
    content_type: str = "application/json"
    delay_sec: float = 0.0
    reset_connection: bool = False


class _WebhookHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        spy: "WebhookSpy",
    ) -> None:
        self.spy = spy
        super().__init__(server_address, handler_cls)


def _read_chunked_body(rfile: Any) -> bytes:
    chunks: list[bytes] = []
    while True:
        line = rfile.readline()
        if not line:
            break
        size_str = line.decode("latin-1").split(";", 1)[0].strip()
        if not size_str:
            continue
        size = int(size_str, 16)
        if size == 0:
            # Drain optional trailers until blank line.
            while True:
                trailer = rfile.readline()
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        chunk = rfile.read(size)
        chunks.append(chunk)
        # Consume trailing CRLF after chunk payload.
        rfile.readline()
    return b"".join(chunks)


class _WebhookRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def _handle(self) -> None:
        # Every response sends `Connection: close`; set close_connection upfront so
        # interrupted or failed handlers never loop back into keep-alive readline().
        self.close_connection = True
        server: _WebhookHTTPServer = self.server  # type: ignore[assignment]
        spy = server.spy

        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            raw_body = _read_chunked_body(self.rfile)
        else:
            cl_raw = self.headers.get("Content-Length")
            length = int(cl_raw) if cl_raw and cl_raw.strip().isdigit() else 0
            raw_body = self.rfile.read(length) if length > 0 else b""

        json_body: Any = None
        if raw_body:
            try:
                json_body = json.loads(raw_body.decode("utf-8"))
            except Exception:
                json_body = None

        headers = {k.lower(): v for k, v in self.headers.items()}
        rule = spy._record_and_select_rule(
            method=self.command,
            path=self.path,
            headers=headers,
            raw_body=raw_body,
            json_body=json_body,
        )

        if rule.delay_sec > 0:
            if spy._stop_event.wait(timeout=rule.delay_sec):
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    self.connection.close()
                except OSError:
                    pass
                return

        if rule.reset_connection:
            try:
                self.connection.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
            except OSError:
                pass
            try:
                self.connection.close()
            except OSError:
                pass
            self.close_connection = True
            return

        try:
            self.send_response(rule.status)
            self.send_header("Content-Type", rule.content_type)
            self.send_header("Content-Length", str(len(rule.body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if rule.body:
                self.wfile.write(rule.body)
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True


class WebhookSpy:
    """Thread-safe ephemeral loopback HTTP receiver for AlertDispatcher E2E tests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._host = host
        self._requested_port = int(port)
        self._port = 0

        self._cond = threading.Condition(threading.Lock())
        self._stop_event = threading.Event()
        self._events: list[WebhookEvent] = []
        self._default_rule = _ResponseRule()
        self._next_rules: deque[_ResponseRule] = deque()

        self._httpd: _WebhookHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    @property
    def base_url(self) -> str:
        return f"http://{self._host}:{self._port}"

    @property
    def url(self) -> str:
        return f"http://{self._host}:{self._port}/webhook"

    @property
    def events(self) -> list[WebhookEvent]:
        with self._cond:
            return list(self._events)

    @property
    def requests(self) -> list[WebhookEvent]:
        """Alias for `.events`."""
        return self.events

    def start(self) -> "WebhookSpy":
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        httpd = _WebhookHTTPServer(
            (self._host, self._requested_port), _WebhookRequestHandler, self
        )
        self._port = int(httpd.server_address[1])
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="yueguard-webhook-spy",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

    def __enter__(self) -> "WebhookSpy":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    def clear(self) -> None:
        with self._cond:
            self._events.clear()

    def reset(self) -> None:
        """Alias for `.clear()`."""
        self.clear()

    def set_response(
        self,
        status: int = 200,
        *,
        body: bytes | str = b'{"ok":true}',
        content_type: str = "application/json",
        delay_sec: float = 0.0,
        reset_connection: bool = False,
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        with self._cond:
            self._default_rule = _ResponseRule(
                status=int(status),
                body=payload,
                content_type=content_type,
                delay_sec=float(delay_sec),
                reset_connection=bool(reset_connection),
            )

    def set_failure(
        self,
        status: int = 500,
        *,
        body: bytes | str = b'{"error":"injected failure"}',
        delay_sec: float = 0.0,
    ) -> None:
        self.set_response(status=status, body=body, delay_sec=delay_sec)

    def fail_next(
        self,
        count: int = 1,
        *,
        status: int = 503,
        body: bytes | str = b'{"error":"transient failure"}',
        delay_sec: float = 0.0,
        reset_connection: bool = False,
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        rule = _ResponseRule(
            status=int(status),
            body=payload,
            content_type="application/json",
            delay_sec=float(delay_sec),
            reset_connection=bool(reset_connection),
        )
        with self._cond:
            for _ in range(int(count)):
                self._next_rules.append(rule)

    def reset_behavior(self) -> None:
        with self._cond:
            self._next_rules.clear()
            self._default_rule = _ResponseRule()

    def wait_for(
        self,
        predicate: Callable[[WebhookEvent], bool] | None = None,
        timeout: float = 5.0,
        *,
        min_count: int = 1,
    ) -> WebhookEvent:
        if min_count < 1:
            raise ValueError("min_count must be >= 1")
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                matches = [
                    ev
                    for ev in self._events
                    if predicate is None or predicate(ev)
                ]
                if len(matches) >= min_count:
                    return matches[min_count - 1]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    summary = [
                        (ev.method, ev.path, ev.status_returned, ev.json_body)
                        for ev in self._events
                    ]
                    raise TimeoutError(
                        f"WebhookSpy timed out after {timeout:.2f}s waiting for "
                        f"min_count={min_count} matching event(s); "
                        f"received {len(self._events)} event(s): {summary!r}"
                    )
                self._cond.wait(timeout=remaining)

    def _record_and_select_rule(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
        raw_body: bytes,
        json_body: Any,
    ) -> _ResponseRule:
        now = time.time()
        mono = time.monotonic()
        with self._cond:
            rule = self._next_rules.popleft() if self._next_rules else self._default_rule
            status_returned = 0 if rule.reset_connection else rule.status
            self._events.append(
                WebhookEvent(
                    received_at=now,
                    monotonic_at=mono,
                    method=method,
                    path=path,
                    headers=headers,
                    raw_body=raw_body,
                    json_body=json_body,
                    status_returned=status_returned,
                )
            )
            self._cond.notify_all()
            return rule
