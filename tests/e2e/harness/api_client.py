"""Opaque-box REST, WebSocket, SSE, and Agent Control HTTP clients for YueGuard E2E tests.

Built directly on Python's stdlib `http.client` (for HTTP/1.1 REST and chunked SSE) and
`websocket-client` (using raw frame reading via `recv_frame()` so RFC 6455 close codes
4001-4005 are never lost when peers immediately close TCP).
"""

from __future__ import annotations

import codecs
import http.client
import json
import queue
import socket
import struct
import threading
import time
import urllib.parse
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Literal

import websocket
from websocket import ABNF

_UNSET = object()
_USE_DEFAULT = object()


def _q(segment: Any) -> str:
    return urllib.parse.quote(str(segment), safe="")


def _encode_query(params: Mapping[str, Any] | None) -> str:
    if not params:
        return ""
    pairs: list[tuple[str, str]] = []
    for k, v in params.items():
        if v is None:
            continue
        if isinstance(v, bool):
            pairs.append((str(k), "true" if v else "false"))
        elif isinstance(v, (list, tuple)):
            for item in v:
                if item is None:
                    continue
                if isinstance(item, bool):
                    pairs.append((str(k), "true" if item else "false"))
                else:
                    pairs.append((str(k), str(item)))
        else:
            pairs.append((str(k), str(v)))
    return urllib.parse.urlencode(pairs)


def http_to_ws_url(base_url: str, path: str = "") -> str:
    """Convert an HTTP(S) base URL + path into a WS(S) URL."""
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme == "http":
        ws_scheme = "ws"
    elif parts.scheme == "https":
        ws_scheme = "wss"
    elif parts.scheme in ("ws", "wss"):
        ws_scheme = parts.scheme
    else:
        raise ValueError(f"Unsupported URL scheme in {base_url!r}")

    base_path = parts.path.rstrip("/")
    if path:
        rel_parts = urllib.parse.urlsplit(path)
        joined_path = f"{base_path}/{rel_parts.path.lstrip('/')}"
        query = rel_parts.query or parts.query
    else:
        joined_path = base_path or "/"
        query = parts.query

    return urllib.parse.urlunsplit((ws_scheme, parts.netloc, joined_path, query, ""))


class CaseInsensitiveHeaders(Mapping[str, str]):
    """Case-insensitive HTTP header mapping preserving original names and multi-value raw list."""

    def __init__(self, raw_headers: Sequence[tuple[str, str]]) -> None:
        self.raw_headers: list[tuple[str, str]] = [(str(k), str(v)) for k, v in raw_headers]
        merged: dict[str, str] = {}
        all_map: dict[str, list[str]] = {}
        for k, v in self.raw_headers:
            lk = k.lower()
            all_map.setdefault(lk, []).append(v)
            if lk in merged:
                merged[lk] = f"{merged[lk]}, {v}"
            else:
                merged[lk] = v
        self._data: dict[str, str] = merged
        self._all: dict[str, list[str]] = all_map

    def __getitem__(self, key: str) -> str:
        return self._data[key.lower()]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return key.lower() in self._data

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key.lower(), default)

    def get_all(self, key: str) -> list[str]:
        return list(self._all.get(key.lower(), ()))

    def __repr__(self) -> str:
        return f"CaseInsensitiveHeaders({self.raw_headers!r})"


@dataclass(frozen=True)
class APIResponse:
    """Raw HTTP response wrapper with strict status and YueGuard error-envelope assertions."""

    status: int
    headers: CaseInsensitiveHeaders
    body: bytes
    method: str = ""
    url: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def etag(self) -> str | None:
        return self.headers.get("etag")

    @property
    def content_type(self) -> str | None:
        return self.headers.get("content-type")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except Exception as exc:
            preview = self.text[:300]
            raise ValueError(
                f"Failed to decode JSON from {self.method} {self.url} "
                f"(status={self.status}, body={preview!r}): {exc}"
            ) from exc

    def assert_status(self, *expected: int) -> "APIResponse":
        assert self.status in expected, (
            f"Expected HTTP status in {expected} for {self.method} {self.url}, "
            f"got {self.status}. Body: {self.text[:500]!r}"
        )
        return self

    def assert_error(
        self,
        status: int | tuple[int, ...],
        code: str | None = None,
    ) -> dict[str, Any]:
        expected = (status,) if isinstance(status, int) else tuple(status)
        self.assert_status(*expected)
        data = self.json()
        assert isinstance(data, dict), (
            f"Error body must be JSON object, got {type(data).__name__}: {data!r}"
        )
        assert "error" in data and isinstance(data["error"], dict), (
            f"Missing or non-object 'error' envelope in {self.method} {self.url}: {data!r}"
        )
        err = data["error"]
        assert isinstance(err.get("code"), str) and err["code"].strip(), (
            f"Error envelope 'error.code' must be a non-empty string: {data!r}"
        )
        assert isinstance(err.get("message"), str) and err["message"].strip(), (
            f"Error envelope 'error.message' must be a non-empty string: {data!r}"
        )
        if code is not None:
            assert err["code"] == code, (
                f"Expected error.code={code!r}, got {err['code']!r} (full body={data!r})"
            )
        return data


def _http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    params: Mapping[str, Any] | None = None,
    json_body: Any = _UNSET,
    raw_body: bytes | str | None = None,
    headers: Mapping[str, str] | None = None,
    token: str | None = None,
    timeout: float = 10.0,
) -> APIResponse:
    base_parts = urllib.parse.urlsplit(base_url)
    scheme = base_parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported base_url scheme: {base_url!r}")
    host = base_parts.hostname
    if not host:
        raise ValueError(f"Missing hostname in base_url: {base_url!r}")
    port = base_parts.port or (443 if scheme == "https" else 80)

    path_parts = urllib.parse.urlsplit(path)
    base_path = base_parts.path.rstrip("/")
    req_path = f"{base_path}/{path_parts.path.lstrip('/')}"
    if not req_path.startswith("/"):
        req_path = "/" + req_path

    query_pieces = [q for q in (path_parts.query, _encode_query(params)) if q]
    target = f"{req_path}?{'&'.join(query_pieces)}" if query_pieces else req_path
    full_url = urllib.parse.urlunsplit((scheme, base_parts.netloc, req_path, "&".join(query_pieces), ""))

    req_headers: dict[str, str] = {}
    if headers:
        req_headers.update({str(k): str(v) for k, v in headers.items()})
    lower_keys = {k.lower() for k in req_headers}

    if token is not None and "authorization" not in lower_keys:
        req_headers["Authorization"] = f"Bearer {token}"

    body_bytes: bytes | None
    if raw_body is not None:
        body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    elif json_body is not _UNSET:
        body_bytes = json.dumps(json_body).encode("utf-8")
        if "content-type" not in lower_keys:
            req_headers["Content-Type"] = "application/json; charset=utf-8"
    else:
        body_bytes = None

    if "connection" not in lower_keys:
        req_headers["Connection"] = "close"

    conn_cls = (
        http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(method.upper(), target, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read()
        resp_headers = CaseInsensitiveHeaders(resp.getheaders())
        return APIResponse(
            status=resp.status,
            headers=resp_headers,
            body=body,
            method=method.upper(),
            url=full_url,
        )
    finally:
        try:
            conn.close()
        except Exception:
            pass


class YueGuardAPIClient:
    """Typed opaque-box REST client covering all 53 endpoints in PROJECT.md §2.1-2.7."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = float(timeout)

    def with_token(self, token: str | None) -> "YueGuardAPIClient":
        """Return a shallow clone bound to `token` without mutating `self`."""
        return YueGuardAPIClient(self.base_url, token=token, timeout=self.timeout)

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = _UNSET,
        raw_body: bytes | str | None = None,
        headers: Mapping[str, str] | None = None,
        token: Any = _USE_DEFAULT,
        timeout: float | None = None,
    ) -> APIResponse:
        resolved_token = self.token if token is _USE_DEFAULT else token
        return _http_request(
            self.base_url,
            method,
            path,
            params=params,
            json_body=json_body,
            raw_body=raw_body,
            headers=headers,
            token=resolved_token,
            timeout=self.timeout if timeout is None else float(timeout),
        )

    # --- §2.1 System & Health (2 endpoints) ---

    def healthz(self) -> APIResponse:
        return self.request("GET", "/healthz", token=None)

    def health(self) -> APIResponse:
        return self.request("GET", "/api/v1/health", token=None)

    # --- §2.2 Auth, Guard Groups & Guardian PIN (8 endpoints) ---

    def register(
        self,
        email: str,
        password: str,
        display_name: str,
        group_name: str | None = None,
    ) -> APIResponse:
        payload: dict[str, Any] = {
            "email": email,
            "password": password,
            "display_name": display_name,
        }
        if group_name is not None:
            payload["group_name"] = group_name
        return self.request("POST", "/api/v1/auth/register", json_body=payload, token=None)

    def login(self, email: str, password: str) -> APIResponse:
        return self.request(
            "POST",
            "/api/v1/auth/login",
            json_body={"email": email, "password": password},
            token=None,
        )

    def refresh(self, refresh_token: str) -> APIResponse:
        return self.request(
            "POST",
            "/api/v1/auth/refresh",
            json_body={"refresh_token": refresh_token},
            token=None,
        )

    def logout(self, refresh_token: str | None = None) -> APIResponse:
        payload: dict[str, Any] = {}
        if refresh_token is not None:
            payload["refresh_token"] = refresh_token
        return self.request("POST", "/api/v1/auth/logout", json_body=payload)

    def me(self) -> APIResponse:
        return self.request("GET", "/api/v1/auth/me")

    def get_group(self, gid: str) -> APIResponse:
        return self.request("GET", f"/api/v1/groups/{_q(gid)}")

    def add_group_member(
        self, gid: str, email: str, role: str = "GUARDIAN"
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/groups/{_q(gid)}/members",
            json_body={"email": email, "role": role},
        )

    def set_protection_pin(self, gid: str, pin: str) -> APIResponse:
        return self.request(
            "PUT",
            f"/api/v1/groups/{_q(gid)}/protection-pin",
            json_body={"pin": pin},
        )

    # --- §2.3 Device Pairing & Fleet Management (9 endpoints) ---

    def create_pairing_token(
        self,
        gid: str,
        *,
        ttl_sec: int = 600,
        label: str | None = None,
    ) -> APIResponse:
        payload: dict[str, Any] = {"ttl_sec": ttl_sec}
        if label is not None:
            payload["label"] = label
        return self.request(
            "POST",
            f"/api/v1/groups/{_q(gid)}/pairing-tokens",
            json_body=payload,
        )

    def pair_device(
        self,
        code: str,
        device_name: str,
        *,
        platform: str = "linux",
        app_version: str = "1.0.0",
        capabilities: Sequence[str] | None = None,
    ) -> APIResponse:
        caps = ["app_usage.v1"] if capabilities is None else list(capabilities)
        return self.request(
            "POST",
            "/api/v1/devices/pair",
            json_body={
                "code": code,
                "device_name": device_name,
                "platform": platform,
                "app_version": app_version,
                "capabilities": caps,
            },
            token=None,
        )

    def list_devices(self, gid: str) -> APIResponse:
        return self.request("GET", f"/api/v1/groups/{_q(gid)}/devices")

    def get_device(self, device_id: str) -> APIResponse:
        return self.request("GET", f"/api/v1/devices/{_q(device_id)}")

    def pause_device(
        self,
        device_id: str,
        *,
        duration_sec: int = 1800,
        reason: str = "",
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/pause",
            json_body={"duration_sec": duration_sec, "reason": reason},
        )

    def resume_device(self, device_id: str) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/resume",
            json_body={},
        )

    def unpair_device(
        self, device_id: str, *, pin: str | None = None
    ) -> APIResponse:
        payload: dict[str, Any] = {}
        if pin is not None:
            payload["pin"] = pin
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/unpair",
            json_body=payload,
        )

    def verify_pin(self, device_id: str, pin: str) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/verify-pin",
            json_body={"pin": pin},
        )

    def get_interruptions(self, device_id: str) -> APIResponse:
        return self.request("GET", f"/api/v1/devices/{_q(device_id)}/interruptions")

    # --- §2.4 Generic Versioned Policy & Grants (8 endpoints) ---

    def get_policy(
        self, device_id: str, *, if_none_match: str | None = None
    ) -> APIResponse:
        hdrs = {"If-None-Match": if_none_match} if if_none_match is not None else None
        return self.request(
            "GET",
            f"/api/v1/devices/{_q(device_id)}/policy",
            headers=hdrs,
        )

    def create_policy_rule(
        self,
        device_id: str,
        module_id: str,
        rule_type: str,
        payload: Mapping[str, Any],
        *,
        schema_version: int = 1,
        enabled: bool = True,
        priority: int = 100,
        if_match: str | None = None,
        expected_policy_version: int | None = None,
    ) -> APIResponse:
        body: dict[str, Any] = {
            "module_id": module_id,
            "rule_type": rule_type,
            "schema_version": schema_version,
            "enabled": enabled,
            "priority": priority,
            "payload": dict(payload),
        }
        if expected_policy_version is not None:
            body["expected_policy_version"] = expected_policy_version
        hdrs = {"If-Match": if_match} if if_match is not None else None
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/policy/rules",
            json_body=body,
            headers=hdrs,
        )

    def update_policy_rule(
        self,
        device_id: str,
        rule_id: str,
        body: Mapping[str, Any],
        *,
        if_match: str | None = None,
        expected_policy_version: int | None = None,
    ) -> APIResponse:
        payload = dict(body)
        if expected_policy_version is not None:
            payload["expected_policy_version"] = expected_policy_version
        hdrs = {"If-Match": if_match} if if_match is not None else None
        return self.request(
            "PUT",
            f"/api/v1/devices/{_q(device_id)}/policy/rules/{_q(rule_id)}",
            json_body=payload,
            headers=hdrs,
        )

    def delete_policy_rule(
        self,
        device_id: str,
        rule_id: str,
        *,
        if_match: str | None = None,
        expected_policy_version: int | None = None,
    ) -> APIResponse:
        hdrs = {"If-Match": if_match} if if_match is not None else None
        params = (
            {"expected_policy_version": expected_policy_version}
            if expected_policy_version is not None
            else None
        )
        return self.request(
            "DELETE",
            f"/api/v1/devices/{_q(device_id)}/policy/rules/{_q(rule_id)}",
            params=params,
            headers=hdrs,
        )

    def put_extension_config(
        self,
        device_id: str,
        module_id: str,
        config: Mapping[str, Any],
    ) -> APIResponse:
        return self.request(
            "PUT",
            f"/api/v1/devices/{_q(device_id)}/extensions/{_q(module_id)}/config",
            json_body={"config": dict(config)},
        )

    def create_grant(
        self,
        device_id: str,
        module_id: str,
        grant_type: str,
        duration_sec: int,
        payload: Mapping[str, Any] | None = None,
        *,
        override_hard_block: bool = False,
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/grants",
            json_body={
                "module_id": module_id,
                "grant_type": grant_type,
                "duration_sec": duration_sec,
                "override_hard_block": override_hard_block,
                "payload": dict(payload) if payload is not None else {},
            },
        )

    def delete_grant(self, device_id: str, grant_id: str) -> APIResponse:
        return self.request(
            "DELETE",
            f"/api/v1/devices/{_q(device_id)}/grants/{_q(grant_id)}",
        )

    def generate_offline_unlock_code(
        self, device_id: str, duration_bucket_min: int = 15
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/offline-unlock-code",
            json_body={"duration_bucket_min": duration_bucket_min},
        )

    # --- §2.5 Telemetry, Alerts & Extensibility Modules (8 endpoints) ---

    def post_telemetry(
        self,
        device_id: str,
        events: Sequence[Mapping[str, Any]],
        *,
        batch_id: str | None = None,
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/telemetry",
            json_body={
                "batch_id": batch_id or str(uuid.uuid4()),
                "events": [dict(e) for e in events],
            },
        )

    def list_alerts(
        self,
        gid: str,
        *,
        severity: str | None = None,
        acknowledged: bool | None = None,
        device_id: str | None = None,
        module_id: str | None = None,
        limit: int | None = None,
    ) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/groups/{_q(gid)}/alerts",
            params={
                "severity": severity,
                "acknowledged": acknowledged,
                "device_id": device_id,
                "module_id": module_id,
                "limit": limit,
            },
        )

    def ack_alert(self, alert_id: str) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/alerts/{_q(alert_id)}/ack",
            json_body={},
        )

    def ack_all_alerts(self, gid: str) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/groups/{_q(gid)}/alerts/ack-all",
            json_body={},
        )

    def list_modules(self) -> APIResponse:
        return self.request("GET", "/api/v1/modules")

    def register_module(self, descriptor: Mapping[str, Any]) -> APIResponse:
        return self.request("POST", "/api/v1/modules", json_body=dict(descriptor))

    def patch_module(
        self,
        module_id: str,
        *,
        enabled: bool | None = None,
        config_schema: Mapping[str, Any] | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> APIResponse:
        body: dict[str, Any] = {}
        if enabled is not None:
            body["enabled"] = enabled
        if config_schema is not None:
            body["config_schema"] = dict(config_schema)
        if extra:
            body.update(extra)
        return self.request(
            "PATCH",
            f"/api/v1/modules/{_q(module_id)}",
            json_body=body,
        )

    def post_extension_event(
        self,
        device_id: str,
        module_id: str,
        event_type: str,
        *,
        severity: str = "info",
        title: str = "",
        payload: Mapping[str, Any] | None = None,
        event_id: str | None = None,
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/devices/{_q(device_id)}/extensions/{_q(module_id)}/events",
            json_body={
                "event_id": event_id or str(uuid.uuid4()),
                "event_type": event_type,
                "severity": severity,
                "title": title,
                "payload": dict(payload) if payload is not None else {},
            },
        )

    # --- §2.6 Built-in `app_usage` Module Routes (13 endpoints) ---

    def sync_apps(
        self, device_id: str, apps: Sequence[Mapping[str, Any]]
    ) -> APIResponse:
        return self.request(
            "PUT",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/apps",
            json_body={"apps": [dict(a) for a in apps]},
        )

    def list_apps(self, device_id: str) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/apps",
        )

    def update_app_category(
        self, device_id: str, package_id: str, category: str
    ) -> APIResponse:
        return self.request(
            "PUT",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/apps/{_q(package_id)}/category",
            json_body={"category": category},
        )

    def list_app_groups(self, gid: str) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/groups/{_q(gid)}/app-groups",
        )

    def create_app_group(
        self, gid: str, name: str, packages: Sequence[str]
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/modules/app_usage/groups/{_q(gid)}/app-groups",
            json_body={"name": name, "packages": list(packages)},
        )

    def update_app_group(
        self, gid: str, agid: str, name: str, packages: Sequence[str]
    ) -> APIResponse:
        return self.request(
            "PUT",
            f"/api/v1/modules/app_usage/groups/{_q(gid)}/app-groups/{_q(agid)}",
            json_body={"name": name, "packages": list(packages)},
        )

    def delete_app_group(self, gid: str, agid: str) -> APIResponse:
        return self.request(
            "DELETE",
            f"/api/v1/modules/app_usage/groups/{_q(gid)}/app-groups/{_q(agid)}",
        )

    def get_usage_summary(
        self,
        device_id: str,
        *,
        period: str = "daily",
        date: str | None = None,
    ) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/summary",
            params={"period": period, "date": date},
        )

    def get_usage_timeline(
        self,
        device_id: str,
        *,
        from_ts: str | None = None,
        to_ts: str | None = None,
        package_id: str | None = None,
        category: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/timeline",
            params={
                "from": from_ts,
                "to": to_ts,
                "package_id": package_id,
                "category": category,
                "cursor": cursor,
                "limit": limit,
            },
        )

    def export_usage(
        self,
        device_id: str,
        *,
        fmt: str = "json",
        from_ts: str | None = None,
        to_ts: str | None = None,
    ) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/export",
            params={"format": fmt, "from": from_ts, "to": to_ts},
        )

    def create_unlock_request(
        self,
        device_id: str,
        package_id: str,
        requested_sec: int,
        reason: str = "",
    ) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/modules/app_usage/devices/{_q(device_id)}/unlock-requests",
            json_body={
                "package_id": package_id,
                "requested_sec": requested_sec,
                "reason": reason,
            },
        )

    def list_unlock_requests(
        self, gid: str, *, status: str | None = None
    ) -> APIResponse:
        return self.request(
            "GET",
            f"/api/v1/modules/app_usage/groups/{_q(gid)}/unlock-requests",
            params={"status": status},
        )

    def decide_unlock_request(
        self,
        rid: str,
        decision: str,
        *,
        granted_sec: int | None = None,
        note: str = "",
    ) -> APIResponse:
        body: dict[str, Any] = {"decision": decision, "note": note}
        if granted_sec is not None:
            body["granted_sec"] = granted_sec
        return self.request(
            "POST",
            f"/api/v1/modules/app_usage/unlock-requests/{_q(rid)}/decision",
            json_body=body,
        )

    # --- §2.7 Backend Management Console Admin API (5 endpoints) ---

    def admin_overview(self) -> APIResponse:
        return self.request("GET", "/api/v1/admin/overview")

    def admin_fleet(self) -> APIResponse:
        return self.request("GET", "/api/v1/admin/fleet")

    def admin_audit(
        self,
        *,
        severity: str | None = None,
        module_id: str | None = None,
        device_id: str | None = None,
        limit: int | None = None,
    ) -> APIResponse:
        return self.request(
            "GET",
            "/api/v1/admin/audit",
            params={
                "severity": severity,
                "module_id": module_id,
                "device_id": device_id,
                "limit": limit,
            },
        )

    def admin_metrics(self) -> APIResponse:
        return self.request("GET", "/api/v1/admin/metrics")

    def admin_revoke_device(self, device_id: str) -> APIResponse:
        return self.request(
            "POST",
            f"/api/v1/admin/devices/{_q(device_id)}/revoke",
            json_body={},
        )


class AgentControlClient:
    """Typed HTTP client covering all 15 `/control/*` endpoints of `yueguard-agent`."""

    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = _UNSET,
        raw_body: bytes | str | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> APIResponse:
        return _http_request(
            self.base_url,
            method,
            path,
            json_body=json_body,
            raw_body=raw_body,
            headers=headers,
            token=None,
            timeout=self.timeout if timeout is None else float(timeout),
        )

    def status(self) -> APIResponse:
        return self.request("GET", "/control/status")

    def pair(
        self, pairing_code: str, device_name: str | None = None
    ) -> APIResponse:
        body: dict[str, Any] = {"pairing_code": pairing_code}
        if device_name is not None:
            body["device_name"] = device_name
        return self.request("POST", "/control/pair", json_body=body)

    def app_switch(
        self,
        package_id: str,
        *,
        display_name: str = "",
        category: str = "other",
        advance_sec: int = 0,
    ) -> APIResponse:
        return self.request(
            "POST",
            "/control/app-switch",
            json_body={
                "package_id": package_id,
                "display_name": display_name,
                "category": category,
                "advance_sec": advance_sec,
            },
        )

    def tick(self, elapsed_sec: int) -> APIResponse:
        return self.request(
            "POST",
            "/control/tick",
            json_body={"elapsed_sec": elapsed_sec},
        )

    def standby_enter(self) -> APIResponse:
        return self.request("POST", "/control/standby/enter", json_body={})

    def standby_wake(self) -> APIResponse:
        return self.request("POST", "/control/standby/wake", json_body={})

    def set_permissions(
        self,
        *,
        usage_stats: bool = True,
        overlay: bool = True,
        accessibility: bool = True,
    ) -> APIResponse:
        return self.request(
            "POST",
            "/control/permissions",
            json_body={
                "usage_stats": usage_stats,
                "overlay": overlay,
                "accessibility": accessibility,
            },
        )

    def set_clock_skew(self, skew_sec: int) -> APIResponse:
        return self.request(
            "POST",
            "/control/clock-skew",
            json_body={"skew_sec": skew_sec},
        )

    def unlock_request(
        self,
        package_id: str,
        requested_sec: int = 900,
        reason: str = "",
    ) -> APIResponse:
        return self.request(
            "POST",
            "/control/unlock-request",
            json_body={
                "package_id": package_id,
                "requested_sec": requested_sec,
                "reason": reason,
            },
        )

    def offline_unlock(self, code: str, package_id: str) -> APIResponse:
        return self.request(
            "POST",
            "/control/offline-unlock",
            json_body={"code": code, "package_id": package_id},
        )

    def verify_pin(self, pin: str) -> APIResponse:
        return self.request(
            "POST",
            "/control/verify-pin",
            json_body={"pin": pin},
        )

    def soft_block_bypass(self, package_id: str) -> APIResponse:
        return self.request(
            "POST",
            "/control/soft-block-bypass",
            json_body={"package_id": package_id},
        )

    def extension_event(
        self,
        module_id: str,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
    ) -> APIResponse:
        return self.request(
            "POST",
            "/control/extension-event",
            json_body={
                "module_id": module_id,
                "event_type": event_type,
                "payload": dict(payload) if payload is not None else {},
            },
        )

    def flush(self) -> APIResponse:
        return self.request("POST", "/control/flush", json_body={})

    def terminate(self, reason: str = "task_removed") -> APIResponse:
        return self.request(
            "POST",
            "/control/terminate",
            json_body={"reason": reason},
        )


class WSHandshakeError(websocket.WebSocketBadStatusException):
    """Raised when a WebSocket HTTP upgrade handshake is rejected (e.g., 401/403)."""

    def __init__(
        self,
        message: str,
        status_code: int,
        status_message: str | None = None,
        resp_headers: dict[str, str] | None = None,
        resp_body: bytes | None = None,
    ) -> None:
        super().__init__(message, status_code, status_message, resp_headers, resp_body)

    @property
    def text(self) -> str:
        raw = self.resp_body or b""
        return raw.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class WSClosedError(Exception):
    """Raised when a WebSocket closes before the expected message arrives."""

    def __init__(self, code: int | None, reason: str = "") -> None:
        self.code = code
        self.reason = reason
        super().__init__(f"WebSocket closed (code={code!r}, reason={reason!r})")


class RawWSClient:
    """Thread-safe RFC 6455 WebSocket client capturing 4001-4005 close codes reliably."""

    def __init__(
        self,
        url: str,
        *,
        token: str | None = None,
        auth_mode: Literal["header", "query", "none"] = "header",
        extra_headers: Mapping[str, str] | None = None,
        connect_timeout: float = 5.0,
    ) -> None:
        if auth_mode not in ("header", "query", "none"):
            raise ValueError(f"Invalid auth_mode: {auth_mode!r}")

        connect_url = url
        headers: dict[str, str] = {}
        if extra_headers:
            headers.update({str(k): str(v) for k, v in extra_headers.items()})

        if token is not None and auth_mode == "query":
            parts = urllib.parse.urlsplit(connect_url)
            q_items = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            q_items.append(("token", token))
            connect_url = urllib.parse.urlunsplit(
                (
                    parts.scheme,
                    parts.netloc,
                    parts.path,
                    urllib.parse.urlencode(q_items),
                    parts.fragment,
                )
            )
        elif token is not None and auth_mode == "header":
            if not any(k.lower() == "authorization" for k in headers):
                headers["Authorization"] = f"Bearer {token}"

        try:
            self._ws = websocket.create_connection(
                connect_url,
                timeout=connect_timeout,
                header=headers or None,
                http_proxy_host=None,
                http_no_proxy=["127.0.0.1", "localhost"],
            )
        except websocket.WebSocketBadStatusException as exc:
            raise WSHandshakeError(
                str(exc),
                exc.status_code,
                exc.status_message,
                exc.resp_headers,
                exc.resp_body,
            ) from exc

        self.url = connect_url
        self._send_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._closed_event = threading.Event()
        self._close_code: int | None = None
        self._close_reason: str = ""
        self._aborted = False
        self._closed = False

        self._queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.raw_history: list[str | bytes] = []
        self.history: list[dict[str, Any]] = []

        # Set read timeout synchronously BEFORE starting reader thread so immediate
        # abort_socket() / close() cannot race with _reader_loop() calling settimeout().
        self._ws.settimeout(0.2)

        self._reader_thread = threading.Thread(
            target=self._reader_loop,
            name="yueguard-ws-reader",
            daemon=True,
        )
        self._reader_thread.start()

    @property
    def close_code(self) -> int | None:
        with self._state_lock:
            return self._close_code

    @property
    def close_reason(self) -> str:
        with self._state_lock:
            return self._close_reason

    def _record_close(self, code: int | None, reason: str) -> None:
        should_enqueue = False
        with self._state_lock:
            if self._close_code is None and code is not None:
                self._close_code = code
            if not self._close_reason and reason:
                self._close_reason = reason
            final_code = self._close_code
            final_reason = self._close_reason
            if not self._closed_event.is_set():
                self._closed_event.set()
                should_enqueue = True
        if should_enqueue:
            self._queue.put(("closed", (final_code, final_reason)))

    def _reader_loop(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            while not self._stop_event.is_set():
                try:
                    frame = self._ws.recv_frame()
                except (websocket.WebSocketTimeoutException, TimeoutError):
                    continue
                except (
                    websocket.WebSocketConnectionClosedException,
                    ConnectionResetError,
                    BrokenPipeError,
                    OSError,
                ):
                    self._record_close(None, "")
                    return
                except Exception:
                    self._record_close(None, "")
                    return

                if frame is None:
                    self._record_close(None, "")
                    return

                if frame.opcode in (
                    ABNF.OPCODE_TEXT,
                    ABNF.OPCODE_BINARY,
                    ABNF.OPCODE_CONT,
                ):
                    try:
                        self._ws.cont_frame.validate(frame)
                        self._ws.cont_frame.add(frame)
                        if self._ws.cont_frame.is_fire(frame):
                            opcode, assembled = self._ws.cont_frame.extract(frame)
                            payload: str | bytes = (
                                assembled.data.decode("utf-8", errors="replace")
                                if opcode == ABNF.OPCODE_TEXT
                                else bytes(assembled.data)
                            )
                            self.raw_history.append(payload)
                            self._queue.put(("msg", payload))
                    except Exception:
                        self._record_close(None, "")
                        return
                elif frame.opcode == ABNF.OPCODE_PING:
                    try:
                        with self._send_lock:
                            self._ws.pong(frame.data)
                    except Exception:
                        pass
                elif frame.opcode == ABNF.OPCODE_PONG:
                    continue
                elif frame.opcode == ABNF.OPCODE_CLOSE:
                    data = frame.data or b""
                    code = struct.unpack("!H", data[:2])[0] if len(data) >= 2 else None
                    reason = (
                        data[2:].decode("utf-8", errors="replace")
                        if len(data) > 2
                        else ""
                    )
                    # Store close code/reason BEFORE attempting close reply so an
                    # immediate peer TCP teardown can never discard the close code.
                    self._record_close(code, reason)
                    try:
                        with self._send_lock:
                            self._ws.send_close()
                    except Exception:
                        pass
                    return
        except Exception:
            self._record_close(None, "")
            return

    def send_json(self, obj: Any) -> None:
        text = json.dumps(obj)
        with self._send_lock:
            self._ws.send(text, opcode=ABNF.OPCODE_TEXT)

    def send_raw(self, data: str | bytes, *, opcode: int | None = None) -> None:
        if opcode is None:
            resolved_opcode = (
                ABNF.OPCODE_TEXT if isinstance(data, str) else ABNF.OPCODE_BINARY
            )
        else:
            resolved_opcode = opcode
        with self._send_lock:
            self._ws.send(data, opcode=resolved_opcode)

    def recv_raw(self, timeout: float = 5.0) -> str | bytes:
        try:
            kind, payload = self._queue.get(timeout=timeout)
        except queue.Empty as exc:
            raise TimeoutError(
                f"WebSocket recv_raw timed out after {timeout:.2f}s (url={self.url})"
            ) from exc
        if kind == "closed":
            # Re-enqueue sentinel so repeated recv_* calls after close immediately
            # raise WSClosedError instead of hanging until timeout.
            self._queue.put((kind, payload))
            with self._state_lock:
                code = self._close_code
                reason = self._close_reason
            if code is None:
                payload_code, payload_reason = payload
                code = payload_code
                if not reason:
                    reason = payload_reason
            raise WSClosedError(code, reason)
        return payload

    def recv_json(self, timeout: float = 5.0) -> dict[str, Any]:
        raw = self.recv_raw(timeout=timeout)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            self.history.append(parsed)
        return parsed

    def recv_until(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        seen: list[Any] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"WebSocket recv_until timed out after {timeout:.2f}s "
                    f"(url={self.url}); seen={seen!r}"
                )
            try:
                raw = self.recv_raw(timeout=remaining)
            except TimeoutError as exc:
                raise TimeoutError(
                    f"WebSocket recv_until timed out after {timeout:.2f}s "
                    f"(url={self.url}); seen={seen!r}"
                ) from exc

            text = (
                raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
            )
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                seen.append(raw)
                continue

            seen.append(msg)
            if isinstance(msg, dict):
                self.history.append(msg)
                if predicate(msg):
                    return msg

    def recv_all_buffered(self) -> list[dict[str, Any]]:
        drained: list[dict[str, Any]] = []
        requeue: list[tuple[str, Any]] = []
        while True:
            try:
                kind, payload = self._queue.get_nowait()
            except queue.Empty:
                break
            if kind == "closed":
                requeue.append((kind, payload))
                break
            text = (
                payload.decode("utf-8", errors="replace")
                if isinstance(payload, bytes)
                else payload
            )
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                self.history.append(msg)
                drained.append(msg)
        for item in requeue:
            self._queue.put(item)
        return drained

    def wait_for_close(self, timeout: float = 5.0) -> tuple[int | None, str]:
        if not self._closed_event.wait(timeout=timeout):
            raise TimeoutError(
                f"WebSocket did not close within {timeout:.2f}s (url={self.url})"
            )
        with self._state_lock:
            return self._close_code, self._close_reason

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed or self._aborted:
            return
        self._closed = True
        reason_bytes = reason.encode("utf-8") if isinstance(reason, str) else reason
        try:
            with self._send_lock:
                self._ws.send_close(status=code, reason=reason_bytes)
        except Exception:
            pass
        # Allow reader thread a brief window to receive peer close reply without
        # racing on recv_frame() from the main thread.
        self._closed_event.wait(timeout=0.3)
        self._stop_event.set()
        if self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.5)
        try:
            self._ws.shutdown()
        except Exception:
            pass
        self._record_close(code, reason)

    def abort_socket(self) -> None:
        """Abruptly drop the TCP socket via SO_LINGER(1, 0) RST without any WS close frame."""
        if self._aborted:
            return
        self._aborted = True
        self._closed = True
        self._stop_event.set()
        sock = getattr(self._ws, "sock", None)
        if sock is not None:
            try:
                sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
            except OSError:
                pass
            self._ws.connected = False
            try:
                sock.close()
            except OSError:
                pass
        if self._reader_thread.is_alive():
            self._reader_thread.join(timeout=1.0)
        self._record_close(None, "")

    def __enter__(self) -> "RawWSClient":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class DeviceWSClient(RawWSClient):
    """Typed WebSocket client for `/api/v1/ws/device`."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        auth_mode: Literal["header", "query", "none"] = "header",
        path: str = "/api/v1/ws/device",
        extra_headers: Mapping[str, str] | None = None,
        connect_timeout: float = 5.0,
    ) -> None:
        super().__init__(
            http_to_ws_url(base_url, path),
            token=token,
            auth_mode=auth_mode,
            extra_headers=extra_headers,
            connect_timeout=connect_timeout,
        )

    def send_hello(
        self,
        *,
        connection_id: str | None = None,
        capabilities: Sequence[str] | None = None,
        policy_version: int = 0,
        timezone_offset_min: int = 0,
        device_wall_time: str | None = None,
        monotonic_uptime_ms: int = 1000,
        permissions: Mapping[str, bool] | None = None,
        last_exit_info: Mapping[str, Any] | None = None,
    ) -> str:
        conn_id = connection_id or f"conn-{uuid.uuid4().hex[:12]}"
        wall_time = device_wall_time or datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        )
        perms = (
            {
                "usage_stats": True,
                "overlay": True,
                "accessibility": True,
            }
            if permissions is None
            else dict(permissions)
        )
        caps = ["app_usage.v1"] if capabilities is None else list(capabilities)
        msg: dict[str, Any] = {
            "type": "hello",
            "connection_id": conn_id,
            "capabilities": caps,
            "policy_version": policy_version,
            "timezone_offset_min": timezone_offset_min,
            "device_wall_time": wall_time,
            "monotonic_uptime_ms": monotonic_uptime_ms,
            "permissions": perms,
        }
        if last_exit_info is not None:
            msg["last_exit_info"] = dict(last_exit_info)
        self.send_json(msg)
        return conn_id

    def send_ping(self, seq: int = 1) -> None:
        self.send_json({"type": "ping", "seq": seq})

    def send_telemetry_batch(
        self,
        events: Sequence[Mapping[str, Any]],
        *,
        batch_id: str | None = None,
    ) -> str:
        bid = batch_id or str(uuid.uuid4())
        self.send_json(
            {
                "type": "telemetry_batch",
                "batch_id": bid,
                "events": [dict(e) for e in events],
            }
        )
        return bid

    def send_state_transition(
        self,
        to_state: str,
        *,
        state_seq: int = 1,
        reason: str = "",
        missing_permissions: Sequence[str] | None = None,
    ) -> None:
        self.send_json(
            {
                "type": "state_transition",
                "state_seq": state_seq,
                "to_state": to_state,
                "reason": reason,
                "missing_permissions": list(missing_permissions or ()),
            }
        )

    def send_client_terminating(self, reason: str = "task_removed") -> None:
        self.send_json({"type": "client_terminating", "reason": reason})

    def send_policy_ack(self, policy_version: int) -> None:
        self.send_json({"type": "policy_ack", "policy_version": policy_version})

    def recv_type(self, msg_type: str, timeout: float = 5.0) -> dict[str, Any]:
        return self.recv_until(lambda m: m.get("type") == msg_type, timeout=timeout)


class GuardianWSClient(RawWSClient):
    """Typed WebSocket client for `/api/v1/ws/guardian`."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        auth_mode: Literal["header", "query", "none"] = "header",
        path: str = "/api/v1/ws/guardian",
        extra_headers: Mapping[str, str] | None = None,
        connect_timeout: float = 5.0,
    ) -> None:
        super().__init__(
            http_to_ws_url(base_url, path),
            token=token,
            auth_mode=auth_mode,
            extra_headers=extra_headers,
            connect_timeout=connect_timeout,
        )

    def wait_for_event(
        self,
        event_type: str,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        def _match(m: dict[str, Any]) -> bool:
            if m.get("type") != event_type and m.get("event") != event_type:
                return False
            return True if predicate is None else bool(predicate(m))

        return self.recv_until(_match, timeout=timeout)

    def wait_for_snapshot(self, timeout: float = 5.0) -> dict[str, Any]:
        return self.wait_for_event("snapshot", timeout=timeout)


class AdminWSClient(GuardianWSClient):
    """Typed WebSocket client for `/api/v1/ws/admin`."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        auth_mode: Literal["header", "query", "none"] = "query",
        path: str = "/api/v1/ws/admin",
        extra_headers: Mapping[str, str] | None = None,
        connect_timeout: float = 5.0,
    ) -> None:
        super().__init__(
            base_url,
            token=token,
            auth_mode=auth_mode,
            path=path,
            extra_headers=extra_headers,
            connect_timeout=connect_timeout,
        )


@dataclass(frozen=True)
class SSEEvent:
    """Single W3C Server-Sent Event parsed from `GuardianSSEClient`."""

    event: str
    data: str
    id: str | None = None
    retry: int | None = None

    def json(self) -> Any:
        return json.loads(self.data)


class SSEConnectionError(Exception):
    """Raised when an SSE stream endpoint returns a non-200 HTTP response."""

    def __init__(
        self,
        status: int,
        headers: CaseInsensitiveHeaders,
        body: bytes,
    ) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        super().__init__(f"SSE connection rejected with HTTP {status}: {self.text[:300]!r}")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class GuardianSSEClient:
    """Thread-safe stdlib `http.client` W3C SSE client for `/api/v1/stream/guardian`."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        auth_mode: Literal["header", "query", "none"] = "header",
        path: str = "/api/v1/stream/guardian",
        connect_timeout: float = 5.0,
    ) -> None:
        if auth_mode not in ("header", "query", "none"):
            raise ValueError(f"Invalid auth_mode: {auth_mode!r}")

        base_parts = urllib.parse.urlsplit(base_url.rstrip("/"))
        scheme = base_parts.scheme.lower()
        host = base_parts.hostname
        if scheme not in ("http", "https") or not host:
            raise ValueError(f"Invalid base_url: {base_url!r}")
        port = base_parts.port or (443 if scheme == "https" else 80)

        path_parts = urllib.parse.urlsplit(path)
        req_path = f"{base_parts.path.rstrip('/')}/{path_parts.path.lstrip('/')}"
        q_items = urllib.parse.parse_qsl(path_parts.query, keep_blank_values=True)
        headers: dict[str, str] = {
            "Accept": "text/event-stream",
            "Cache-Control": "no-cache",
        }
        if token is not None and auth_mode == "query":
            q_items.append(("token", token))
        elif token is not None and auth_mode == "header":
            headers["Authorization"] = f"Bearer {token}"

        target = (
            f"{req_path}?{urllib.parse.urlencode(q_items)}" if q_items else req_path
        )
        conn_cls = (
            http.client.HTTPSConnection
            if scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(host, port, timeout=connect_timeout)
        try:
            conn.request("GET", target, headers=headers)
            resp = conn.getresponse()
            resp_headers = CaseInsensitiveHeaders(resp.getheaders())
            if resp.status != 200:
                body = resp.read()
                conn.close()
                raise SSEConnectionError(resp.status, resp_headers, body)
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise

        # Capture the live socket even when `Connection: close` causes HTTPConnection
        # to detach `conn.sock = None` while leaving the FD alive in `resp.fp.raw._sock`.
        raw_sock = conn.sock or getattr(
            getattr(getattr(resp, "fp", None), "raw", None), "_sock", None
        )
        # Clear read timeout after response headers so idle streams do not timeout.
        if raw_sock is not None:
            try:
                raw_sock.settimeout(None)
            except OSError:
                pass

        self.headers = resp_headers
        self._conn = conn
        self._resp = resp
        self._raw_sock = raw_sock
        self._cond = threading.Condition(threading.Lock())
        self._stop_event = threading.Event()
        self._closed = False
        self._events: list[SSEEvent] = []
        self._eof = False

        self._reader_thread = threading.Thread(
            target=self._reader_loop,
            name="yueguard-sse-reader",
            daemon=True,
        )
        self._reader_thread.start()

    @property
    def events(self) -> list[SSEEvent]:
        with self._cond:
            return list(self._events)

    def _reader_loop(self) -> None:
        event_name: str | None = None
        data_lines: list[str] = []
        last_event_id: str | None = None
        retry_ms: int | None = None

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        checked_bom = False
        skip_next_lf = False
        line_buf: list[str] = []

        def _process_line(line: str) -> None:
            nonlocal event_name, data_lines, last_event_id, retry_ms
            if line == "":
                if data_lines:
                    ev = SSEEvent(
                        event=event_name or "message",
                        data="\n".join(data_lines),
                        id=last_event_id,
                        retry=retry_ms,
                    )
                    with self._cond:
                        self._events.append(ev)
                        self._cond.notify_all()
                event_name = None
                data_lines = []
                retry_ms = None
                return

            if line.startswith(":"):
                return

            if ":" in line:
                field_name, field_val = line.split(":", 1)
                if field_val.startswith(" "):
                    field_val = field_val[1:]
            else:
                field_name, field_val = line, ""

            if field_name == "event":
                event_name = field_val
            elif field_name == "data":
                data_lines.append(field_val)
            elif field_name == "id":
                if "\x00" not in field_val:
                    last_event_id = field_val
            elif field_name == "retry":
                if field_val.isascii() and field_val.isdigit():
                    retry_ms = int(field_val, 10)

        def _feed_text(text: str) -> None:
            nonlocal checked_bom, skip_next_lf
            if not text:
                return
            if not checked_bom:
                checked_bom = True
                if text.startswith("\ufeff"):
                    text = text[1:]
                    if not text:
                        return

            pos = 0
            n = len(text)
            if skip_next_lf:
                skip_next_lf = False
                if text[0] == "\n":
                    pos = 1

            while pos < n:
                idx_r = text.find("\r", pos)
                idx_n = text.find("\n", pos)
                if idx_r == -1 and idx_n == -1:
                    line_buf.append(text[pos:])
                    break
                if idx_r != -1 and (idx_n == -1 or idx_r < idx_n):
                    if idx_r > pos:
                        line_buf.append(text[pos:idx_r])
                    _process_line("".join(line_buf))
                    line_buf.clear()
                    pos = idx_r + 1
                    if pos < n:
                        if text[pos] == "\n":
                            pos += 1
                    else:
                        skip_next_lf = True
                else:
                    if idx_n > pos:
                        line_buf.append(text[pos:idx_n])
                    _process_line("".join(line_buf))
                    line_buf.clear()
                    pos = idx_n + 1

        try:
            while not self._stop_event.is_set():
                chunk = self._resp.read1(4096)
                if not chunk:
                    _feed_text(decoder.decode(b"", final=True))
                    break
                _feed_text(decoder.decode(chunk, final=False))
        except (OSError, http.client.HTTPException, ValueError, EOFError):
            pass
        finally:
            with self._cond:
                self._eof = True
                self._cond.notify_all()

    def wait_for(
        self,
        predicate: Callable[[SSEEvent], bool],
        timeout: float = 5.0,
        *,
        start_index: int = 0,
    ) -> SSEEvent:
        deadline = time.monotonic() + timeout
        with self._cond:
            idx = max(0, start_index)
            while True:
                while idx < len(self._events):
                    ev = self._events[idx]
                    idx += 1
                    if predicate(ev):
                        return ev
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._eof:
                    seen = [(e.event, e.data[:120]) for e in self._events]
                    raise TimeoutError(
                        f"GuardianSSEClient wait_for timed out (eof={self._eof}) "
                        f"after {timeout:.2f}s; received={seen!r}"
                    )
                self._cond.wait(timeout=remaining)

    def close(self) -> None:
        """Race-free shutdown: stop flag -> socket shutdown -> join thread -> close resp/conn."""
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()
        seen_socks: list[socket.socket] = []
        for sock in (getattr(self._conn, "sock", None), self._raw_sock):
            if sock is not None and sock not in seen_socks:
                seen_socks.append(sock)
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        if self._reader_thread.is_alive():
            self._reader_thread.join(timeout=2.0)
        try:
            self._resp.close()
        except Exception:
            pass
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> "GuardianSSEClient":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


@dataclass
class GuardianContext:
    """Registered Guardian user + group context with authenticated REST/WS/SSE helpers."""

    user: dict[str, Any]
    group: dict[str, Any]
    user_id: str
    group_id: str
    email: str
    password: str
    display_name: str
    access_token: str
    refresh_token: str
    is_admin: bool
    client: YueGuardAPIClient

    def ws_guardian(
        self, *, auth_mode: Literal["header", "query", "none"] = "header"
    ) -> GuardianWSClient:
        return GuardianWSClient(
            self.client.base_url,
            token=self.access_token,
            auth_mode=auth_mode,
        )

    def sse_guardian(
        self, *, auth_mode: Literal["header", "query", "none"] = "header"
    ) -> GuardianSSEClient:
        return GuardianSSEClient(
            self.client.base_url,
            token=self.access_token,
            auth_mode=auth_mode,
        )

    def ws_admin(
        self, *, auth_mode: Literal["header", "query", "none"] = "query"
    ) -> AdminWSClient:
        return AdminWSClient(
            self.client.base_url,
            token=self.access_token,
            auth_mode=auth_mode,
        )


@dataclass
class PairedDeviceContext:
    """Paired Guarded device credentials and scoped REST/WS helpers."""

    device: dict[str, Any]
    device_id: str
    device_name: str
    platform: str
    device_token: str
    offline_unlock_secret: str
    policy_bundle: dict[str, Any]
    pairing_code: str
    qr_uri: str
    guardian: GuardianContext
    client: YueGuardAPIClient

    def ws_device(
        self, *, auth_mode: Literal["header", "query", "none"] = "header"
    ) -> DeviceWSClient:
        return DeviceWSClient(
            self.client.base_url,
            token=self.device_token,
            auth_mode=auth_mode,
        )
