"""Shared pytest fixtures and hooks for the YueGuard opaque-box E2E test suite.

ZERO autouse fixtures depend on compiled Go binaries, Playwright, or Android Gradle so
`tests/e2e/self_test/` executes independently of product builds.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Browser, BrowserContext, Page, sync_playwright

from harness.android_helpers import (
    AndroidBuildResult,
    AndroidTestResult,
    run_android_build,
    run_android_unit_tests,
)
from harness.api_client import (
    GuardianContext,
    PairedDeviceContext,
    YueGuardAPIClient,
)
from harness.config import DEFAULT_ACCELERATED_SERVER_ENV, E2EConfig
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from harness.ui_helpers import BrowserAuditCollector
from harness.webhook_spy import WebhookSpy

_TIER_DIR_MARKERS = frozenset({"self_test", "tier1", "tier2", "tier3", "tier4"})


@dataclass
class AuditedPage:
    """Playwright Page paired with an attached BrowserAuditCollector and isolated BrowserContext.

    Supports both attribute access (`audited_page.page`, `audited_page.audit`) and
    2-tuple unpacking (`page, audit = audited_page`).
    """

    page: Page
    audit: BrowserAuditCollector
    context: BrowserContext

    def __iter__(self) -> Iterator[Any]:
        yield self.page
        yield self.audit


def pytest_configure(config: pytest.Config) -> None:
    cfg = E2EConfig.from_env()
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(cfg.playwright_browsers_path))


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    for item in items:
        path_parts = set(Path(str(item.path)).parts)
        for marker_name in _TIER_DIR_MARKERS:
            if marker_name in path_parts and item.get_closest_marker(marker_name) is None:
                item.add_marker(getattr(pytest.mark, marker_name))


@pytest.fixture(scope="session")
def e2e_config() -> E2EConfig:
    return E2EConfig.from_env()


@pytest.fixture(scope="session")
def repo_root(e2e_config: E2EConfig) -> Path:
    return e2e_config.repo_root


@pytest.fixture
def accelerated_server_env() -> dict[str, str]:
    return dict(DEFAULT_ACCELERATED_SERVER_ENV)


@pytest.fixture
def webhook_spy() -> Iterator[WebhookSpy]:
    spy = WebhookSpy().start()
    try:
        yield spy
    finally:
        spy.stop()


@pytest.fixture
def server_factory(
    e2e_config: E2EConfig,
    tmp_path: Path,
    accelerated_server_env: dict[str, str],
) -> Iterator[Callable[..., ServerProcess]]:
    spawned: list[ServerProcess] = []
    counter = 0

    def _spawn(
        *,
        env_overrides: Mapping[str, Any] | None = None,
        db_path: Path | str | None = None,
        webhook_url: str | None = None,
        binary_path: Path | str | None = None,
        command: Sequence[str] | None = None,
        start_timeout: float | None = None,
    ) -> ServerProcess:
        nonlocal counter
        counter += 1
        work_dir = tmp_path / f"server_{counter}"
        proc = ServerProcess(
            work_dir=work_dir,
            executable=binary_path if binary_path is not None else e2e_config.server_binary,
            command=command,
            db_path=db_path,
            base_env=accelerated_server_env,
            env_overrides=env_overrides,
            webhook_url=webhook_url,
            name=f"yueguard-server-{counter}",
        )
        spawned.append(proc)
        proc.start(
            timeout=(
                e2e_config.server_start_timeout_sec
                if start_timeout is None
                else float(start_timeout)
            )
        )
        return proc

    try:
        yield _spawn
    finally:
        errors: list[Exception] = []
        for proc in reversed(spawned):
            try:
                proc.stop()
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise errors[0]


@pytest.fixture
def running_server(server_factory: Callable[..., ServerProcess]) -> ServerProcess:
    return server_factory()


@pytest.fixture
def counting_proxy_factory() -> Iterator[Callable[..., CountingProxy]]:
    proxies: list[CountingProxy] = []

    def _create(
        upstream_host: str,
        upstream_port: int,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
    ) -> CountingProxy:
        proxy = CountingProxy(
            upstream_host,
            upstream_port,
            listen_host=listen_host,
            listen_port=listen_port,
        ).start()
        proxies.append(proxy)
        return proxy

    try:
        yield _create
    finally:
        errors: list[Exception] = []
        for proxy in reversed(proxies):
            try:
                proxy.stop()
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise errors[0]


@pytest.fixture
def counting_proxy(
    running_server: ServerProcess,
    counting_proxy_factory: Callable[..., CountingProxy],
) -> CountingProxy:
    return counting_proxy_factory(running_server.host, running_server.port)


@pytest.fixture
def agent_factory(
    e2e_config: E2EConfig,
    tmp_path: Path,
) -> Iterator[Callable[..., AgentProcess]]:
    spawned: list[AgentProcess] = []
    counter = 0

    def _spawn(
        server_url: str,
        *,
        pair_code: str | None = None,
        device_name: str = "e2e-agent",
        platform: str = "linux",
        data_dir: Path | str | None = None,
        extra_env: Mapping[str, Any] | None = None,
        binary_path: Path | str | None = None,
        command: Sequence[str] | None = None,
        start_timeout: float | None = None,
    ) -> AgentProcess:
        nonlocal counter
        counter += 1
        agent_work = tmp_path / f"agent_{counter}"
        resolved_data = (
            Path(data_dir) if data_dir is not None else agent_work / "data"
        )
        proc = AgentProcess(
            server_url=server_url,
            data_dir=resolved_data,
            work_dir=agent_work,
            executable=binary_path if binary_path is not None else e2e_config.agent_binary,
            command=command,
            pair_code=pair_code,
            device_name=device_name,
            platform=platform,
            env_overrides=extra_env,
            http_timeout=e2e_config.http_timeout_sec,
            name=f"yueguard-agent-{counter}",
        )
        spawned.append(proc)
        proc.start(
            timeout=(
                e2e_config.agent_start_timeout_sec
                if start_timeout is None
                else float(start_timeout)
            )
        )
        return proc

    try:
        yield _spawn
    finally:
        errors: list[Exception] = []
        for proc in reversed(spawned):
            try:
                proc.stop()
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise errors[0]


@pytest.fixture
def api_client(
    running_server: ServerProcess, e2e_config: E2EConfig
) -> YueGuardAPIClient:
    return YueGuardAPIClient(
        running_server.base_url,
        timeout=e2e_config.http_timeout_sec,
    )


@pytest.fixture
def guardian_factory(
    request: pytest.FixtureRequest, e2e_config: E2EConfig
) -> Callable[..., GuardianContext]:
    counter = 0

    def _register(
        *,
        email: str | None = None,
        password: str = "GuardianPass#2026!",
        display_name: str | None = None,
        group_name: str | None = None,
        server_url: str | None = None,
    ) -> GuardianContext:
        nonlocal counter
        counter += 1
        suffix = uuid.uuid4().hex[:8]
        resolved_email = email or f"guardian_{counter}_{suffix}@yueguard.test"
        resolved_name = display_name or f"Guardian {counter}"
        base_url = (
            server_url
            if server_url is not None
            else request.getfixturevalue("running_server").base_url
        )

        pub_client = YueGuardAPIClient(base_url, timeout=e2e_config.http_timeout_sec)
        resp = pub_client.register(
            resolved_email,
            password,
            resolved_name,
            group_name=group_name,
        ).assert_status(201)
        data = resp.json()
        user = data["user"]
        group = data["group"]
        access_token = data["access_token"]
        refresh_token = data["refresh_token"]
        is_admin = bool(
            user.get("is_admin") or str(user.get("role", "")).upper() == "ADMIN"
        )
        return GuardianContext(
            user=user,
            group=group,
            user_id=user["id"],
            group_id=group["id"],
            email=resolved_email,
            password=password,
            display_name=resolved_name,
            access_token=access_token,
            refresh_token=refresh_token,
            is_admin=is_admin,
            client=pub_client.with_token(access_token),
        )

    return _register


@pytest.fixture
def admin_guardian(
    guardian_factory: Callable[..., GuardianContext],
) -> GuardianContext:
    return guardian_factory(display_name="Primary Admin Guardian", group_name="Family Alpha")


@pytest.fixture
def pair_device_factory() -> Callable[..., PairedDeviceContext]:
    def _pair(
        guardian: GuardianContext,
        *,
        device_name: str = "e2e-device",
        platform: str = "linux",
        app_version: str = "1.0.0",
        capabilities: Sequence[str] | None = None,
        ttl_sec: int = 600,
    ) -> PairedDeviceContext:
        tok_resp = guardian.client.create_pairing_token(
            guardian.group_id, ttl_sec=ttl_sec
        ).assert_status(201)
        tok_data = tok_resp.json()
        code = tok_data["code"]
        qr_uri = tok_data.get("qr_uri", "")

        pair_resp = guardian.client.pair_device(
            code,
            device_name,
            platform=platform,
            app_version=app_version,
            capabilities=capabilities,
        ).assert_status(201)
        pair_data = pair_resp.json()
        device = pair_data["device"]
        device_token = pair_data["device_token"]
        return PairedDeviceContext(
            device=device,
            device_id=device["id"],
            device_name=device_name,
            platform=platform,
            device_token=device_token,
            offline_unlock_secret=pair_data["offline_unlock_secret"],
            policy_bundle=pair_data["policy_bundle"],
            pairing_code=code,
            qr_uri=qr_uri,
            guardian=guardian,
            client=guardian.client.with_token(device_token),
        )

    return _pair


@pytest.fixture
def paired_device(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> PairedDeviceContext:
    return pair_device_factory(admin_guardian)


@pytest.fixture(scope="session")
def playwright_browser(e2e_config: E2EConfig) -> Iterator[Browser]:
    os.environ.setdefault(
        "PLAYWRIGHT_BROWSERS_PATH", str(e2e_config.playwright_browsers_path)
    )
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=["--disable-dev-shm-usage"],
        )
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture
def browser_context_factory(
    playwright_browser: Browser, e2e_config: E2EConfig
) -> Iterator[Callable[..., BrowserContext]]:
    contexts: list[BrowserContext] = []

    def _create(**kwargs: Any) -> BrowserContext:
        ctx = playwright_browser.new_context(**kwargs)
        ctx.set_default_timeout(e2e_config.ui_timeout_ms)
        ctx.set_default_navigation_timeout(e2e_config.ui_timeout_ms)
        contexts.append(ctx)
        return ctx

    try:
        yield _create
    finally:
        for ctx in reversed(contexts):
            try:
                ctx.close()
            except Exception:
                pass


@pytest.fixture
def audited_page(
    browser_context_factory: Callable[..., BrowserContext],
) -> Iterator[AuditedPage]:
    ctx = browser_context_factory()
    page = ctx.new_page()
    audit = BrowserAuditCollector(page)
    try:
        yield AuditedPage(page=page, audit=audit, context=ctx)
    finally:
        audit.detach()
        try:
            page.close()
        except Exception:
            pass


@pytest.fixture(scope="session")
def android_build_result(e2e_config: E2EConfig) -> AndroidBuildResult:
    return run_android_build(
        e2e_config.android_dir,
        aapt2_path=e2e_config.aapt2_path,
        timeout_sec=e2e_config.gradle_timeout_sec,
    )


@pytest.fixture(scope="session")
def android_test_result(e2e_config: E2EConfig) -> AndroidTestResult:
    return run_android_unit_tests(
        e2e_config.android_dir,
        timeout_sec=e2e_config.gradle_timeout_sec,
    )
