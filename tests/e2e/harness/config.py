"""Configuration constants and runtime discovery for YueGuard E2E tests."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

E2E_DIR: Path = Path(__file__).resolve().parents[1]
REPO_ROOT: Path = Path(
    os.environ.get("YUEGUARD_E2E_REPO_ROOT", str(E2E_DIR.parents[1]))
).resolve()

# Exact 13 YUEGUARD_* environment variables defined in PROJECT.md §1.
SERVER_ENV_VARS: tuple[str, ...] = (
    "YUEGUARD_ADDR",
    "YUEGUARD_DB_PATH",
    "YUEGUARD_JWT_SECRET",
    "YUEGUARD_HEARTBEAT_INTERVAL_SEC",
    "YUEGUARD_HEARTBEAT_TIMEOUT_SEC",
    "YUEGUARD_GRACE_WINDOW_SEC",
    "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC",
    "YUEGUARD_BATCH_MAX_EVENTS",
    "YUEGUARD_STANDBY_DEBOUNCE_MS",
    "YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS",
    "YUEGUARD_PAIRING_TTL_SEC",
    "YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC",
    "YUEGUARD_WEBHOOK_URL",
)
ALL_SERVER_ENV_VARS: tuple[str, ...] = SERVER_ENV_VARS

# Exact 7 yueguard-agent CLI flags defined in PROJECT.md §1.
AGENT_CLI_FLAGS: tuple[str, ...] = (
    "--server-url",
    "--data-dir",
    "--control-addr",
    "--control-addr-file",
    "--pair-code",
    "--device-name",
    "--platform",
)

# Accelerated deterministic timers for E2E tests (TEST_INFRA.md §1).
# YUEGUARD_ADDR and YUEGUARD_DB_PATH are assigned per isolated server instance.
DEFAULT_ACCELERATED_SERVER_ENV: dict[str, str] = {
    "YUEGUARD_JWT_SECRET": "yueguard-e2e-jwt-secret-0123456789abcdef",
    "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
    "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "3",
    "YUEGUARD_GRACE_WINDOW_SEC": "1",
    "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "2",
    "YUEGUARD_BATCH_MAX_EVENTS": "20",
    "YUEGUARD_STANDBY_DEBOUNCE_MS": "100",
    "YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS": "500",
    "YUEGUARD_PAIRING_TTL_SEC": "600",
    "YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC": "60",
    "YUEGUARD_WEBHOOK_URL": "",
}


def _version_sort_key(name: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in name.replace("-", ".").split("."):
        try:
            parts.append(int(token))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _find_aapt2_in_sdk(sdk_root: Path) -> Path | None:
    build_tools = sdk_root / "build-tools"
    if not build_tools.is_dir():
        return None

    candidates: list[tuple[tuple[int, ...], Path]] = []
    for child in build_tools.iterdir():
        if not child.is_dir():
            continue
        binary = child / "aapt2"
        if binary.is_file():
            candidates.append((_version_sort_key(child.name), binary))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def discover_aapt2(android_home: Path | str | None = None) -> Path | None:
    """Locate the highest versioned aapt2 binary under ANDROID_HOME/ANDROID_SDK_ROOT/build-tools."""
    env_override = os.environ.get("YUEGUARD_AAPT2_PATH")
    if env_override:
        p = Path(env_override)
        return p if p.is_file() else None

    if android_home is not None:
        return _find_aapt2_in_sdk(Path(android_home))

    sdk_roots: list[Path] = []
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(var)
        if val:
            sdk_roots.append(Path(val))
    sdk_roots.append(Path("/opt/android-sdk"))

    seen: set[Path] = set()
    for root in sdk_roots:
        if root in seen:
            continue
        seen.add(root)
        found = _find_aapt2_in_sdk(root)
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class E2EConfig:
    """Resolved paths and timeouts for the YueGuard E2E test harness."""

    repo_root: Path
    e2e_dir: Path
    server_binary: Path
    agent_binary: Path
    android_dir: Path
    playwright_browsers_path: Path
    android_home: Path
    aapt2_path: Path | None
    server_start_timeout_sec: float = 15.0
    agent_start_timeout_sec: float = 15.0
    http_timeout_sec: float = 10.0
    ws_timeout_sec: float = 8.0
    ui_timeout_ms: int = 15000
    gradle_timeout_sec: float = 300.0

    @classmethod
    def from_env(cls) -> "E2EConfig":
        repo_root = Path(
            os.environ.get("YUEGUARD_E2E_REPO_ROOT", str(REPO_ROOT))
        ).resolve()
        e2e_dir = E2E_DIR.resolve()
        server_binary = Path(
            os.environ.get(
                "YUEGUARD_SERVER_BIN",
                str(repo_root / "backend" / "bin" / "yueguard-server"),
            )
        ).resolve()
        agent_binary = Path(
            os.environ.get(
                "YUEGUARD_AGENT_BIN",
                str(repo_root / "backend" / "bin" / "yueguard-agent"),
            )
        ).resolve()
        android_dir = Path(
            os.environ.get("YUEGUARD_ANDROID_DIR", str(repo_root / "android"))
        ).resolve()
        playwright_browsers_path = Path(
            os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/ms-playwright")
        )
        android_home = Path(
            os.environ.get("ANDROID_HOME")
            or os.environ.get("ANDROID_SDK_ROOT")
            or "/opt/android-sdk"
        )
        aapt2_path = discover_aapt2()
        return cls(
            repo_root=repo_root,
            e2e_dir=e2e_dir,
            server_binary=server_binary,
            agent_binary=agent_binary,
            android_dir=android_dir,
            playwright_browsers_path=playwright_browsers_path,
            android_home=android_home,
            aapt2_path=aapt2_path,
        )
