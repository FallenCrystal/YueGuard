"""Self-tests for CountingProxy and WsFrameParser against loopback raw HTTP/1.1 & WS servers."""

from __future__ import annotations

import base64
import hashlib
import http.client
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

import pytest

from harness.counting_proxy import CountingProxy, WsFrameParser

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _build_ws_frame(
    payload: bytes,
    *,
    opcode: int = 0x1,
    fin: bool = True,
    rsv1: bool = False,
    mask_key: bytes | None = None,
) -> bytes:
    b0 = (0x80 if fin else 0x00) | (0x40 if rsv1 else 0x00) | (opcode & 0x0F)
    mask_bit = 0x80 if mask_key is not None else 0x00
    n = len(payload)
    if n <= 125:
        header = bytes([b0, mask_bit | n])
    elif n <= 65535:
        header = struct.pack("!BBH", b0, mask_bit | 126, n)
    else:
        header = struct.pack("!BBQ", b0, mask_bit | 127, n)

    if mask_key is not None:
        assert len(mask_key) == 4
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return header + mask_key + masked
    return header + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Expected {n} bytes, got EOF after {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def _read_ws_frame(sock: socket.socket) -> tuple[int, bool, bytes]:
    b0, b1 = _recv_exact(sock, 2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    mask = _recv_exact(sock, 4) if masked else None
    payload = _recv_exact(sock, length) if length else b""
    if mask is not None:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, fin, payload


class _LoopbackMockServer:
    """Raw TCP HTTP/1.1 keep-alive + chunked + RFC 6455 WS echo server."""

    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.1)
        self.host = "127.0.0.1"
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._clients: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> "_LoopbackMockServer":
        self._accept_thread.start()
        return self

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._clients.append(conn)
            t = threading.Thread(target=self._run_client, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _run_client(self, conn: socket.socket) -> None:
        try:
            self._handler(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        for c in self._clients:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=1.0)

    def __enter__(self) -> "_LoopbackMockServer":
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()


def _standard_http_ws_handler(
    conn: socket.socket, *, coalesce_greeting: bytes | None = None
) -> None:
    conn.settimeout(5.0)
    # Use a persistent buffered reader so coalesced HTTP requests on the same socket work!
    buf = bytearray()

    def _read_more() -> bytes:
        chunk = conn.recv(65536)
        if not chunk:
            return b""
        buf.extend(chunk)
        return chunk

    while True:
        while b"\r\n\r\n" not in buf:
            if not _read_more():
                return
        idx = buf.find(b"\r\n\r\n")
        head = bytes(buf[:idx]).decode("latin-1")
        del buf[: idx + 4]
        lines = head.split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if "chunked" in headers.get("transfer-encoding", "").lower():
            body = bytearray()
            while True:
                while b"\r\n" not in buf:
                    if not _read_more():
                        return
                crlf = buf.find(b"\r\n")
                size = int(bytes(buf[:crlf]).decode("latin-1").split(";", 1)[0].strip(), 16)
                del buf[: crlf + 2]
                if size == 0:
                    while len(buf) < 2:
                        if not _read_more():
                            return
                    if buf[:2] == b"\r\n":
                        del buf[:2]
                    else:
                        while b"\r\n\r\n" not in buf:
                            if not _read_more():
                                return
                        end_idx = buf.find(b"\r\n\r\n")
                        del buf[: end_idx + 4]
                    break
                while len(buf) < size + 2:
                    if not _read_more():
                        return
                body.extend(buf[:size])
                del buf[: size + 2]
            req_body = bytes(body)
        else:
            cl = int(headers.get("content-length", "0"))
            while len(buf) < cl:
                if not _read_more():
                    return
            req_body = bytes(buf[:cl])
            del buf[:cl]

        if path == "/ws-reject":
            payload = b'{"error":{"code":"UNAUTHORIZED","message":"denied"}}'
            conn.sendall(
                (
                    "HTTP/1.1 401 Unauthorized\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: keep-alive\r\n\r\n"
                ).encode("ascii")
                + payload
            )
            continue

        if path.startswith("/ws") and headers.get("upgrade", "").lower() == "websocket":
            key = headers["sec-websocket-key"]
            accept = base64.b64encode(
                hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            if coalesce_greeting is not None:
                resp += _build_ws_frame(coalesce_greeting, opcode=0x1)
            conn.sendall(resp)
            # Switch to WS echo loop (handles arbitrary frames).
            while True:
                try:
                    opcode, fin, payload = _read_ws_frame(conn)
                except (EOFError, OSError):
                    return
                if opcode == 0x8:
                    conn.sendall(_build_ws_frame(payload, opcode=0x8))
                    return
                if opcode == 0x9:
                    conn.sendall(_build_ws_frame(payload, opcode=0xA))
                elif opcode in (0x0, 0x1, 0x2):
                    conn.sendall(_build_ws_frame(payload, opcode=opcode, fin=fin))
            return

        if path == "/empty":
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
        elif path == "/cached":
            conn.sendall(
                b'HTTP/1.1 304 Not Modified\r\nETag: "v1"\r\nConnection: keep-alive\r\n\r\n'
            )
        elif method == "HEAD":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\nConnection: keep-alive\r\n\r\n"
            )
        elif path == "/chunked":
            echo = b"chunked:" + req_body
            chunk_hex = f"{len(echo):x}".encode("ascii")
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                + chunk_hex
                + b"\r\n"
                + echo
                + b"\r\n0\r\n\r\n"
            )
        else:
            resp_body = f"{method} {path} len={len(req_body)}".encode("utf-8")
            conn.sendall(
                (
                    "HTTP/1.1 200 OK\r\n"
                    f"Content-Length: {len(resp_body)}\r\n"
                    "Connection: keep-alive\r\n\r\n"
                ).encode("ascii")
                + resp_body
            )


def test_ws_frame_parser_edge_cases() -> None:
    """Verify WsFrameParser across 7/16/64-bit lengths, masking, 1-byte splits, and zero-length frames."""
    mask = b"\x12\x34\x56\x78"
    frames = [
        _build_ws_frame(b"hi", opcode=0x1, mask_key=mask),  # 7-bit masked
        _build_ws_frame(b"", opcode=0x9),  # zero-length unmasked ping
        _build_ws_frame(b"", opcode=0x9, mask_key=mask),  # zero-length masked ping
        _build_ws_frame(b"A" * 300, opcode=0x2, mask_key=mask),  # 16-bit (126) masked
        _build_ws_frame(b"B" * 70000, opcode=0x2),  # 64-bit (127) unmasked
        _build_ws_frame(b"part1", opcode=0x1, fin=False, rsv1=True),  # fragmented start + RSV1
        _build_ws_frame(b"part2", opcode=0x0, fin=True),  # continuation end
        _build_ws_frame(struct.pack("!H", 4001) + b"STANDBY", opcode=0x8, mask_key=mask),  # close
    ]
    wire = b"".join(frames)

    # 1. Coalesced single feed.
    p_all = WsFrameParser()
    assert p_all.feed(wire) == len(frames)
    assert p_all.total_frames == len(frames)

    # 2. Byte-by-byte fragmentation (1-byte chunks across every boundary!).
    p_byte = WsFrameParser()
    total = 0
    for i in range(len(wire)):
        total += p_byte.feed(wire[i : i + 1])
    assert total == len(frames)
    assert p_byte.total_frames == len(frames)

    # 3. Zero-length frame ending exactly at chunk boundary completes immediately.
    p_zero = WsFrameParser()
    assert p_zero.feed(b"\x89\x00") == 1
    assert p_zero.feed(b"\x89\x80\x01\x02\x03\x04") == 1


def test_http_keepalive_chunked_bodyless_and_fragmented_headers() -> None:
    """Verify exact HTTP/1.1 keep-alive request counting, chunked parsing, 204/304/HEAD, and wire bytes."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        with CountingProxy(upstream.host, upstream.port) as proxy:
            sock = socket.create_connection((proxy.host, proxy.port), timeout=5.0)
            sock.settimeout(5.0)
            try:
                # 1. GET split across 1-byte TCP sends
                req1 = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
                for i in range(len(req1)):
                    sock.sendall(req1[i : i + 1])
                resp1 = sock.recv(4096)
                assert b"GET /healthz len=0" in resp1

                # 2. POST with Content-Length
                body2 = b'{"hello":"world"}'
                req2 = (
                    f"POST /items?x=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body2)}\r\n\r\n"
                ).encode("ascii") + body2
                sock.sendall(req2)
                resp2 = sock.recv(4096)
                assert b"POST /items?x=1 len=17" in resp2

                # 3 + 4. Chunked POST (with empty trailer 0\r\n\r\n) coalesced with next GET /empty (204)
                req3_and_4 = (
                    b"POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                    b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                    b"GET /empty HTTP/1.1\r\nHost: localhost\r\n\r\n"
                )
                # Send byte-by-byte to stress 0\r\n\r\n trailer boundary before coalesced request!
                for i in range(len(req3_and_4)):
                    sock.sendall(req3_and_4[i : i + 1])
                received = bytearray()
                while b"204 No Content\r\n" not in received:
                    received.extend(sock.recv(4096))
                assert b"chunked:hello world" in received

                # 5. 304 Not Modified
                req5 = b"GET /cached HTTP/1.1\r\nHost: localhost\r\n\r\n"
                sock.sendall(req5)
                resp5 = sock.recv(4096)
                assert b"304 Not Modified" in resp5

                # 6. HEAD with Content-Length: 9999 (bodyless!)
                req6 = b"HEAD /info HTTP/1.1\r\nHost: localhost\r\n\r\n"
                sock.sendall(req6)
                resp6 = sock.recv(4096)
                assert b"Content-Length: 9999" in resp6

                expected_c2s = len(req1) + len(req2) + len(req3_and_4) + len(req5) + len(req6)
                snap = proxy.snapshot()
                assert snap.total_connections == 1
                assert snap.active_connections == 1
                assert snap.http_requests == 6
                assert snap.bytes_client_to_server == expected_c2s
                assert snap.bytes_server_to_client > 0
                assert snap.total_bytes == snap.bytes_client_to_server + snap.bytes_server_to_client
                assert snap.ws_frames_client_to_server == 0
                assert snap.ws_frames_server_to_client == 0
                assert [(m, p) for _, m, p in snap.request_log] == [
                    ("GET", "/healthz"),
                    ("POST", "/items?x=1"),
                    ("POST", "/chunked"),
                    ("GET", "/empty"),
                    ("GET", "/cached"),
                    ("HEAD", "/info"),
                ]
            finally:
                sock.close()

            proxy.wait_for(lambda s: s.active_connections == 0, timeout=2.0)


def test_ws_upgrade_coalesced_trailing_fragmented_and_extended_frames() -> None:
    """Verify 101 upgrade with coalesced greeting frame, 1-byte fragmented & 126/127 extended WS frames."""
    greeting = b'{"type":"welcome"}'

    def _handler(conn: socket.socket) -> None:
        _standard_http_ws_handler(conn, coalesce_greeting=greeting)

    with _LoopbackMockServer(_handler) as upstream:
        with CountingProxy(upstream.host, upstream.port) as proxy:
            sock = socket.create_connection((proxy.host, proxy.port), timeout=5.0)
            sock.settimeout(5.0)
            try:
                key = base64.b64encode(b"0123456789abcdef").decode("ascii")
                upgrade_req = (
                    "GET /ws/device HTTP/1.1\r\n"
                    f"Host: {proxy.host}:{proxy.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
                sock.sendall(upgrade_req)

                # Read 101 headers + coalesced greeting frame.
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    buf.extend(sock.recv(4096))
                hdr_end = buf.find(b"\r\n\r\n")
                assert b"101 Switching Protocols" in buf[:hdr_end]
                extra = bytes(buf[hdr_end + 4 :])

                # Parse coalesced greeting frame (remaining bytes may arrive on next recv).
                while len(extra) < 2 + len(greeting):
                    extra += sock.recv(4096)
                assert extra[2 : 2 + len(greeting)] == greeting

                # Send 1: 1-byte fragmented small frame
                f1 = _build_ws_frame(b"tiny", opcode=0x1, mask_key=b"\x01\x02\x03\x04")
                for i in range(len(f1)):
                    sock.sendall(f1[i : i + 1])
                op, _, payload = _read_ws_frame(sock)
                assert op == 0x1 and payload == b"tiny"

                # Send 2 + 3: Coalesced 16-bit (126) frame + zero-length ping
                p16 = b"x" * 500
                f2 = _build_ws_frame(p16, opcode=0x2, mask_key=b"\xaa\xbb\xcc\xdd")
                f3 = _build_ws_frame(b"", opcode=0x9, mask_key=b"\x11\x22\x33\x44")
                sock.sendall(f2 + f3)
                op2, _, pl2 = _read_ws_frame(sock)
                op3, _, pl3 = _read_ws_frame(sock)
                assert op2 == 0x2 and pl2 == p16
                assert op3 == 0xA and pl3 == b""

                # Send 4: 64-bit (127) >65535-byte frame
                p64 = b"z" * 70000
                f4 = _build_ws_frame(p64, opcode=0x2, mask_key=b"\x05\x06\x07\x08")
                sock.sendall(f4)
                op4, _, pl4 = _read_ws_frame(sock)
                assert op4 == 0x2 and pl4 == p64

                # Send 5: Close 4001
                f5 = _build_ws_frame(
                    struct.pack("!H", 4001) + b"STANDBY_QUIESCE",
                    opcode=0x8,
                    mask_key=b"\x09\x0a\x0b\x0c",
                )
                sock.sendall(f5)
                op5, _, pl5 = _read_ws_frame(sock)
                assert op5 == 0x8 and struct.unpack("!H", pl5[:2])[0] == 4001

                snap = proxy.snapshot()
                assert snap.http_requests == 1
                assert snap.ws_frames_client_to_server == 5
                # Server sent: 1 coalesced greeting + 5 echoed/pong/close replies = 6
                assert snap.ws_frames_server_to_client == 6
            finally:
                sock.close()


def test_rejected_ws_upgrade_recovers_for_subsequent_keepalive_http() -> None:
    """Verify non-101 rejected WS upgrade (401) returns parser cleanly to HTTP keep-alive mode."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        with CountingProxy(upstream.host, upstream.port) as proxy:
            sock = socket.create_connection((proxy.host, proxy.port), timeout=5.0)
            sock.settimeout(5.0)
            try:
                req1 = (
                    "GET /ws-reject HTTP/1.1\r\n"
                    "Host: localhost\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req1)
                resp1 = sock.recv(4096)
                assert b"401 Unauthorized" in resp1

                # Follow up with normal HTTP request on the exact same TCP connection.
                req2 = b"GET /after-reject HTTP/1.1\r\nHost: localhost\r\n\r\n"
                sock.sendall(req2)
                resp2 = sock.recv(4096)
                assert b"GET /after-reject len=0" in resp2

                snap = proxy.snapshot()
                assert snap.total_connections == 1
                assert snap.http_requests == 2
                assert snap.ws_frames_client_to_server == 0
                assert snap.ws_frames_server_to_client == 0
                assert [(m, p) for _, m, p in snap.request_log] == [
                    ("GET", "/ws-reject"),
                    ("GET", "/after-reject"),
                ]
            finally:
                sock.close()


def test_non_destructive_reset_snapshot_delta_and_zero_idle_traffic() -> None:
    """Verify reset() preserves active WS connections, delta_since guards reset epoch, and idle == 0 bytes."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        with CountingProxy(upstream.host, upstream.port) as proxy:
            sock = socket.create_connection((proxy.host, proxy.port), timeout=5.0)
            sock.settimeout(5.0)
            try:
                key = base64.b64encode(b"fedcba9876543210").decode("ascii")
                sock.sendall(
                    (
                        "GET /ws/idle HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii")
                )
                assert b"101 Switching Protocols" in sock.recv(4096)

                sock.sendall(_build_ws_frame(b"before-reset", mask_key=b"\x01\x01\x01\x01"))
                assert _read_ws_frame(sock)[2] == b"before-reset"

                pre_reset = proxy.snapshot()
                assert pre_reset.active_connections == 1
                assert pre_reset.http_requests == 1
                assert pre_reset.ws_frames_client_to_server == 1
                assert pre_reset.ws_frames_server_to_client == 1

                # Non-destructive reset: live socket stays open!
                proxy.reset()
                with pytest.raises(ValueError, match="reset"):
                    proxy.delta_since(pre_reset)

                snap_zero = proxy.snapshot()
                assert snap_zero.active_connections == 1
                assert snap_zero.total_connections == 0
                assert snap_zero.http_requests == 0
                assert snap_zero.bytes_client_to_server == 0
                assert snap_zero.bytes_server_to_client == 0
                assert snap_zero.total_bytes == 0
                assert snap_zero.ws_frames_client_to_server == 0
                assert snap_zero.ws_frames_server_to_client == 0
                assert snap_zero.request_log == ()

                # Idle window must remain literally 0 bytes/requests/frames.
                time.sleep(0.15)
                idle_delta = proxy.delta_since(snap_zero)
                assert idle_delta.active_connections == 1
                assert idle_delta.total_bytes == 0
                assert idle_delta.total_connections == 0
                assert idle_delta.http_requests == 0
                assert idle_delta.ws_frames_client_to_server == 0
                assert idle_delta.ws_frames_server_to_client == 0

                # Same open WS socket still forwards & counts frames accurately after reset!
                sock.sendall(_build_ws_frame(b"after-reset", mask_key=b"\x02\x02\x02\x02"))
                assert _read_ws_frame(sock)[2] == b"after-reset"

                after_delta = proxy.delta_since(snap_zero)
                assert after_delta.active_connections == 1
                assert after_delta.ws_frames_client_to_server == 1
                assert after_delta.ws_frames_server_to_client == 1
                assert after_delta.bytes_client_to_server > 0
                assert after_delta.bytes_server_to_client > 0
            finally:
                sock.close()


def test_cut_network_and_restore_network_airplane_mode() -> None:
    """Verify cut_network() drives active_connections to 0 synchronously, RSTs new connects, and restores cleanly."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        with CountingProxy(upstream.host, upstream.port) as proxy:
            sock = socket.create_connection((proxy.host, proxy.port), timeout=5.0)
            sock.settimeout(2.0)
            try:
                sock.sendall(b"GET /before-cut HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert b"GET /before-cut" in sock.recv(4096)
                assert proxy.snapshot().active_connections == 1

                # Synchronous cut_network() guarantees active_connections == 0 on return!
                proxy.cut_network()
                assert proxy.is_network_cut is True
                assert proxy.snapshot().active_connections == 0

                # Active client immediately sees RST/EOF.
                try:
                    data = sock.recv(1024)
                    assert data == b""
                except OSError:
                    pass
            finally:
                sock.close()

            # Reset counters while cut, attempt a new HTTP request -> rejected with 0 bytes forwarded.
            proxy.reset()
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=2.0)
            with pytest.raises((OSError, http.client.HTTPException)):
                conn.request("GET", "/while-cut")
                conn.getresponse()
            conn.close()

            cut_stats = proxy.wait_for(lambda s: s.dropped_connections >= 1, timeout=2.0)
            assert cut_stats.total_connections >= 1
            assert cut_stats.active_connections == 0
            assert cut_stats.bytes_client_to_server == 0
            assert cut_stats.bytes_server_to_client == 0
            assert cut_stats.http_requests == 0

            # Restore network on the exact same host:port.
            proxy.restore_network()
            assert proxy.is_network_cut is False
            conn2 = http.client.HTTPConnection(proxy.host, proxy.port, timeout=2.0)
            try:
                conn2.request("GET", "/after-restore")
                resp = conn2.getresponse()
                assert resp.status == 200
                assert b"GET /after-restore" in resp.read()
            finally:
                conn2.close()


def test_concurrent_connections_thread_safety_and_clean_stop() -> None:
    """Verify thread safety under 8 concurrent workers × 5 requests and clean stop() teardown."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        proxy = CountingProxy(upstream.host, upstream.port).start()
        try:
            def _worker(tid: int) -> None:
                for i in range(5):
                    c = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5.0)
                    try:
                        c.request("GET", f"/t/{tid}/{i}", headers={"Connection": "close"})
                        r = c.getresponse()
                        body = r.read()
                        assert r.status == 200
                        assert f"/t/{tid}/{i}".encode("ascii") in body
                    finally:
                        c.close()

            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = [pool.submit(_worker, tid) for tid in range(8)]
                for f in futs:
                    f.result()

            stats = proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
            assert stats.http_requests == 40
            assert stats.total_connections == 40
            assert len(stats.request_log) == 40
        finally:
            proxy.stop()
            # Idempotent second stop.
            proxy.stop()
            assert proxy._thread is None


def test_cut_network_and_stop_under_16_thread_reconnect_storm() -> None:
    """Regression (BUG-1): cut_network() (<0.5s, active==0) and stop() (<1.0s, dead thread) never starve under a 16-thread reconnect storm."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        proxy = CountingProxy(upstream.host, upstream.port).start()
        storm_stop = threading.Event()
        workers: list[threading.Thread] = []

        def _storm_worker() -> None:
            while not storm_stop.is_set():
                sock: socket.socket | None = None
                try:
                    sock = socket.create_connection((proxy.host, proxy.port), timeout=0.25)
                    sock.settimeout(0.25)
                    sock.sendall(
                        b"GET /storm HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    )
                    sock.recv(512)
                except OSError:
                    pass
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass

        try:
            for i in range(16):
                t = threading.Thread(
                    target=_storm_worker, name=f"storm-worker-{i}", daemon=True
                )
                workers.append(t)
                t.start()

            proxy.wait_for(lambda s: s.total_connections >= 16, timeout=3.0)

            for cycle in range(5):
                t0 = time.monotonic()
                proxy.cut_network()
                cut_dt = time.monotonic() - t0
                snap = proxy.snapshot()
                assert cut_dt < 0.5, (
                    f"cycle {cycle}: cut_network() starved for {cut_dt:.3f}s"
                )
                assert snap.active_connections == 0, (
                    f"cycle {cycle}: active_connections={snap.active_connections} after cut_network()"
                )
                time.sleep(0.03)
                proxy.restore_network()
                time.sleep(0.03)

            # Enter cut state while all 16 threads hammer reconnects, then stop() MUST finish fast!
            proxy.cut_network()
            assert proxy.snapshot().active_connections == 0
            time.sleep(0.05)

            selector_thread = proxy._thread
            assert selector_thread is not None
            t_stop = time.monotonic()
            proxy.stop()
            stop_dt = time.monotonic() - t_stop
            assert stop_dt < 1.0, f"stop() starved under reconnect storm: {stop_dt:.3f}s"
            assert proxy._running is False
            assert proxy._thread is None
            assert not selector_thread.is_alive()
        finally:
            storm_stop.set()
            proxy.stop()
            for t in workers:
                t.join(timeout=2.0)


def test_concurrent_stop_and_cut_network_race_and_clean_restart() -> None:
    """Regression (BUG-5): concurrent stop() + cut_network() never hangs 5s or poisons _cmd_queue across restarts."""
    with _LoopbackMockServer(_standard_http_ws_handler) as upstream:
        proxy = CountingProxy(upstream.host, upstream.port).start()
        try:
            for iteration in range(15):
                # Keep an active connection open on alternating iterations to widen the _handle_wake() race window.
                active_sock: socket.socket | None = None
                if iteration % 2 == 1:
                    active_sock = socket.create_connection(
                        (proxy.host, proxy.port), timeout=2.0
                    )
                    active_sock.settimeout(2.0)
                    active_sock.sendall(
                        f"GET /pre-race/{iteration} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                    assert f"/pre-race/{iteration}".encode("ascii") in active_sock.recv(
                        4096
                    )

                barrier = threading.Barrier(5)
                durations: list[float] = [0.0] * 5
                errors: list[BaseException] = []
                err_lock = threading.Lock()

                def _racer(idx: int) -> None:
                    try:
                        barrier.wait(timeout=5.0)
                        t0 = time.monotonic()
                        if idx < 4:
                            proxy.stop()
                        else:
                            proxy.cut_network()
                        durations[idx] = time.monotonic() - t0
                    except BaseException as exc:
                        with err_lock:
                            errors.append(exc)

                threads = [
                    threading.Thread(
                        target=_racer,
                        args=(i,),
                        name=f"proxy-stop-racer-{iteration}-{i}",
                        daemon=True,
                    )
                    for i in range(5)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=6.0)

                if active_sock is not None:
                    try:
                        active_sock.close()
                    except OSError:
                        pass

                assert not errors, f"iter={iteration}: racer exceptions: {errors!r}"
                assert all(not t.is_alive() for t in threads), (
                    f"iter={iteration}: racer thread hung"
                )
                assert all(dt < 0.5 for dt in durations), (
                    f"iter={iteration}: concurrent stop()/cut_network() hung: "
                    f"dts={[round(d, 4) for d in durations]}"
                )
                assert len(proxy._cmd_queue) == 0, (
                    f"iter={iteration}: orphaned commands left in _cmd_queue: "
                    f"{len(proxy._cmd_queue)}"
                )
                assert proxy._running is False
                assert proxy._thread is None

                # Restart the exact same proxy instance and verify it stays alive and forwards live HTTP traffic.
                proxy.restore_network()
                proxy.start()
                assert proxy._running is True
                assert proxy._thread is not None and proxy._thread.is_alive()

                conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=3.0)
                try:
                    conn.request(
                        "GET",
                        f"/after-restart/{iteration}",
                        headers={"Connection": "close"},
                    )
                    resp = conn.getresponse()
                    body = resp.read()
                    assert resp.status == 200
                    assert f"GET /after-restart/{iteration}".encode("ascii") in body
                finally:
                    conn.close()

                assert proxy._running is True
                assert proxy._thread is not None and proxy._thread.is_alive()
                assert len(proxy._cmd_queue) == 0
        finally:
            proxy.stop()
