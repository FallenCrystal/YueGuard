"""Subprocess lifecycle managers for `yueguard-server` and `yueguard-agent`.

Features isolated YUEGUARD_* environments, file-backed stdout/stderr logs (preventing
Linux 64 KiB pipe deadlocks), proxy-bypassed loopback readiness polling, early-exit
diagnostics, and Linux SIGSTOP-safe process-group teardown (SIGKILL + SIGCONT + wait).
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from harness.api_client import AgentControlClient
from harness.config import (
    AGENT_CLI_FLAGS,
    DEFAULT_ACCELERATED_SERVER_ENV,
    E2EConfig,
    SERVER_ENV_VARS,
)

__all__ = [
    "AGENT_CLI_FLAGS",
    "AgentProcess",
    "ProcessError",
    "ProcessExitedEarlyError",
    "ProcessStartTimeoutError",
    "SERVER_ENV_VARS",
    "ServerProcess",
    "allocate_free_port",
]

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_DIAG_TAIL_CHARS = 4000


class ProcessError(RuntimeError):
    """Base error raised by YueGuard subprocess managers."""


class ProcessExitedEarlyError(ProcessError):
    """Raised when a managed child process exits before becoming ready."""

    def __init__(
        self,
        name: str,
        cmd: Sequence[str],
        returncode: int,
        stdout: str,
        stderr: str,
    ) -> None:
        self.name = name
        self.cmd = tuple(cmd)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(
            f"Process '{name}' exited early with returncode={returncode}.\n"
            f"Command: {list(cmd)}\n"
            f"--- stdout (tail) ---\n{stdout[-_DIAG_TAIL_CHARS:]}\n"
            f"--- stderr (tail) ---\n{stderr[-_DIAG_TAIL_CHARS:]}"
        )


class ProcessStartTimeoutError(ProcessError):
    """Raised when a managed child process fails to pass readiness polling in time."""

    def __init__(
        self,
        name: str,
        cmd: Sequence[str],
        timeout: float,
        last_error: str,
        stdout: str,
        stderr: str,
    ) -> None:
        self.name = name
        self.cmd = tuple(cmd)
        self.timeout = timeout
        self.last_error = last_error
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(
            f"Process '{name}' did not become ready within {timeout:.1f}s "
            f"(last_error={last_error!r}).\n"
            f"Command: {list(cmd)}\n"
            f"--- stdout (tail) ---\n{stdout[-_DIAG_TAIL_CHARS:]}\n"
            f"--- stderr (tail) ---\n{stderr[-_DIAG_TAIL_CHARS:]}"
        )


def allocate_free_port(host: str = "127.0.0.1") -> int:
    """Allocate an available ephemeral TCP port on `host`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _http_probe_ok(url: str, timeout: float = 0.5) -> tuple[bool, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            if status == 200:
                return True, ""
            return False, f"HTTP {status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _read_text_file(path: Path | None) -> str:
    if path is None or not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _kill_pg(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        pass


def _wait_pg_gone(pgid: int, timeout: float = 0.15) -> None:
    """Poll `os.killpg(pgid, 0)` briefly until the kernel reaps all processes in `pgid`."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.killpg(pgid, 0)
        except (ProcessLookupError, PermissionError):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return
        time.sleep(min(0.005, remaining))


def _strip_ambient_yueguard_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("YUEGUARD_")}


def _parse_host_port(raw: str) -> tuple[str, int] | None:
    text = raw.strip()
    if not text:
        return None
    if text.startswith("http://"):
        text = text[len("http://") :]
    elif text.startswith("https://"):
        text = text[len("https://") :]
    text = text.rstrip("/")
    if ":" not in text:
        return None
    host, port_s = text.rsplit(":", 1)
    if not host or not port_s.isascii() or not port_s.isdigit():
        return None
    port = int(port_s, 10)
    if not (1 <= port <= 65535):
        return None
    return host, port


def _parse_server_addr(raw: str) -> tuple[str, int]:
    """Parse explicit YUEGUARD_ADDR override into loopback-pollable `(host, port)`."""
    text = raw.strip()
    if text.startswith("http://"):
        text = text[len("http://") :]
    elif text.startswith("https://"):
        text = text[len("https://") :]
    text = text.rstrip("/")
    if ":" not in text:
        raise ValueError(
            f"Invalid YUEGUARD_ADDR override (expected host:port or :port): {raw!r}"
        )
    host_part, port_s = text.rsplit(":", 1)
    if not port_s.isascii() or not port_s.isdigit():
        raise ValueError(f"Invalid port in YUEGUARD_ADDR override: {raw!r}")
    port = int(port_s, 10)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range in YUEGUARD_ADDR override: {raw!r}")
    host_clean = host_part.strip()
    if host_clean in ("", "0.0.0.0", "::", "[::]"):
        poll_host = "127.0.0.1"
    else:
        poll_host = host_clean
    return poll_host, port


class ServerProcess:
    """Managed `yueguard-server` subprocess with isolated DB, env, logs, and `/healthz` polling."""

    def __init__(
        self,
        *,
        work_dir: Path | str,
        executable: Path | str | None = None,
        command: Sequence[str] | None = None,
        extra_args: Sequence[str] = (),
        host: str = "127.0.0.1",
        port: int = 0,
        db_path: Path | str | None = None,
        env_overrides: Mapping[str, Any] | None = None,
        base_env: Mapping[str, Any] | None = None,
        webhook_url: str | None = None,
        name: str = "yueguard-server",
    ) -> None:
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.name = name
        self._env_overrides = (
            {str(k): str(v) for k, v in env_overrides.items()}
            if env_overrides is not None
            else {}
        )
        if "YUEGUARD_ADDR" in self._env_overrides:
            override_host, override_port = _parse_server_addr(
                self._env_overrides["YUEGUARD_ADDR"]
            )
            self.host = override_host
            self.port = override_port
            self._auto_port = False
        else:
            self.host = host
            self._auto_port = port == 0
            self.port = allocate_free_port(host) if port == 0 else int(port)
        self.db_path = (
            Path(db_path) if db_path is not None else self.work_dir / "yueguard.db"
        )
        self.extra_args = tuple(str(a) for a in extra_args)
        self._base_env_override = (
            {str(k): str(v) for k, v in base_env.items()} if base_env is not None else None
        )
        self._webhook_url = webhook_url

        if command is not None:
            self._base_cmd = [str(part) for part in command]
        else:
            binary = (
                Path(executable)
                if executable is not None
                else E2EConfig.from_env().server_binary
            )
            if not binary.is_file():
                raise FileNotFoundError(
                    f"yueguard-server binary not found at '{binary}'. "
                    "Build it with: cd backend && go build -o bin/yueguard-server ./cmd/yueguard-server"
                )
            self._base_cmd = [str(binary)]

        self._proc: subprocess.Popen[bytes] | None = None
        self._pg_swept = False
        self._run_idx = 0
        self._stdout_paths: list[Path] = []
        self._stderr_paths: list[Path] = []
        self._env: dict[str, str] = {}

    @property
    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://{self.host}:{self.port}"

    @property
    def env(self) -> dict[str, str]:
        return dict(self._env)

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def returncode(self) -> int | None:
        return self._proc.poll() if self._proc is not None else None

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def stdout(self) -> str:
        return _read_text_file(self._stdout_paths[-1] if self._stdout_paths else None)

    @property
    def stderr(self) -> str:
        return _read_text_file(self._stderr_paths[-1] if self._stderr_paths else None)

    @property
    def all_stdout(self) -> str:
        return "".join(_read_text_file(p) for p in self._stdout_paths)

    @property
    def all_stderr(self) -> str:
        return "".join(_read_text_file(p) for p in self._stderr_paths)

    def _build_env(self) -> dict[str, str]:
        env = _strip_ambient_yueguard_env()
        defaults = (
            dict(self._base_env_override)
            if self._base_env_override is not None
            else dict(DEFAULT_ACCELERATED_SERVER_ENV)
        )
        env.update(defaults)
        env["YUEGUARD_ADDR"] = f"{self.host}:{self.port}"
        env["YUEGUARD_DB_PATH"] = str(self.db_path)
        if self._webhook_url is not None:
            env["YUEGUARD_WEBHOOK_URL"] = self._webhook_url
        env.update(self._env_overrides)
        return env

    def start(self, timeout: float = 15.0) -> "ServerProcess":
        if self.is_running:
            return self

        attempts = 2 if self._auto_port else 1
        for attempt in range(attempts):
            try:
                self._start_once(timeout=timeout)
                return self
            except ProcessExitedEarlyError as exc:
                if (
                    attempt + 1 < attempts
                    and "address already in use" in (exc.stderr + exc.stdout).lower()
                ):
                    self.port = allocate_free_port(self.host)
                    continue
                raise
        return self

    def _start_once(self, *, timeout: float) -> None:
        self._run_idx += 1
        stdout_path = self.work_dir / f"{self.name}_run{self._run_idx}.stdout.log"
        stderr_path = self.work_dir / f"{self.name}_run{self._run_idx}.stderr.log"
        self._stdout_paths.append(stdout_path)
        self._stderr_paths.append(stderr_path)

        cmd = [*self._base_cmd, *self.extra_args]
        self._env = self._build_env()

        out_f = stdout_path.open("wb")
        err_f = stderr_path.open("wb")
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=out_f,
                stderr=err_f,
                env=self._env,
                cwd=str(self.work_dir),
                start_new_session=True,
            )
        finally:
            out_f.close()
            err_f.close()

        self._proc = proc
        self._pg_swept = False
        healthz_url = f"{self.base_url}/healthz"
        deadline = time.monotonic() + timeout
        last_err = "not polled"

        while True:
            rc = proc.poll()
            if rc is not None:
                self.stop(timeout=2.0)
                raise ProcessExitedEarlyError(
                    self.name, cmd, rc, self.stdout, self.stderr
                )
            ok, err = _http_probe_ok(healthz_url, timeout=0.5)
            if ok:
                return
            last_err = err
            if time.monotonic() >= deadline:
                self.stop(timeout=2.0)
                raise ProcessStartTimeoutError(
                    self.name, cmd, timeout, last_err, self.stdout, self.stderr
                )
            time.sleep(0.05)

    def wait(self, timeout: float | None = None) -> int:
        if self._proc is None:
            raise ProcessError(f"Process '{self.name}' has not been started")
        return self._proc.wait(timeout=timeout)

    def stop(self, timeout: float = 5.0) -> int | None:
        proc = self._proc
        if proc is None:
            return None
        pgid = proc.pid
        rc = proc.poll()
        if rc is not None:
            if not self._pg_swept:
                _kill_pg(pgid, signal.SIGKILL)
                _kill_pg(pgid, signal.SIGCONT)
                _wait_pg_gone(pgid)
                self._pg_swept = True
            return rc

        _kill_pg(pgid, signal.SIGTERM)
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_pg(pgid, signal.SIGKILL)
            _kill_pg(pgid, signal.SIGCONT)
            rc = proc.wait(timeout=5.0)
        finally:
            # Always perform a final process-group sweep so surviving or SIGTERM-ignoring
            # grandchildren in `pgid` can never leak past `stop()`.
            _kill_pg(pgid, signal.SIGKILL)
            _kill_pg(pgid, signal.SIGCONT)
            _wait_pg_gone(pgid)
            self._pg_swept = True
        return rc

    def __enter__(self) -> "ServerProcess":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()


class AgentProcess:
    """Managed `yueguard-agent` subprocess with signal control and auto-wired Control API."""

    def __init__(
        self,
        *,
        server_url: str,
        data_dir: Path | str,
        work_dir: Path | str | None = None,
        executable: Path | str | None = None,
        command: Sequence[str] | None = None,
        extra_args: Sequence[str] = (),
        control_addr: str = "127.0.0.1:0",
        control_addr_file: Path | str | None = None,
        pair_code: str | None = None,
        device_name: str = "yueguard-agent",
        platform: str = "linux",
        env_overrides: Mapping[str, Any] | None = None,
        http_timeout: float = 10.0,
        name: str = "yueguard-agent",
    ) -> None:
        self.server_url = server_url
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir = (
            Path(work_dir) if work_dir is not None else self.data_dir.parent
        )
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.control_addr_arg = control_addr
        self._explicit_control_addr_file = (
            Path(control_addr_file) if control_addr_file is not None else None
        )
        self._pair_code = pair_code
        self.device_name = device_name
        self.platform = platform
        self.extra_args = tuple(str(a) for a in extra_args)
        self._env_overrides = (
            {str(k): str(v) for k, v in env_overrides.items()}
            if env_overrides is not None
            else {}
        )
        self._http_timeout = float(http_timeout)

        if command is not None:
            self._base_cmd = [str(part) for part in command]
        else:
            binary = (
                Path(executable)
                if executable is not None
                else E2EConfig.from_env().agent_binary
            )
            if not binary.is_file():
                raise FileNotFoundError(
                    f"yueguard-agent binary not found at '{binary}'. "
                    "Build it with: cd backend && go build -o bin/yueguard-agent ./cmd/yueguard-agent"
                )
            self._base_cmd = [str(binary)]

        self._proc: subprocess.Popen[bytes] | None = None
        self._pg_swept = False
        self._stopped = False
        self._run_idx = 0
        self._stdout_paths: list[Path] = []
        self._stderr_paths: list[Path] = []
        self._control_addr: str | None = None
        self._control_url: str | None = None
        self._control: AgentControlClient | None = None
        self._last_cmd: list[str] = []

    @property
    def control_addr(self) -> str:
        if self._control_addr is None:
            raise ProcessError(f"Agent '{self.name}' has not started yet")
        return self._control_addr

    @property
    def control_url(self) -> str:
        if self._control_url is None:
            raise ProcessError(f"Agent '{self.name}' has not started yet")
        return self._control_url

    @property
    def control_base_url(self) -> str:
        """Alias for `.control_url`."""
        return self.control_url

    @property
    def control(self) -> AgentControlClient:
        if self._control is None:
            raise ProcessError(f"Agent '{self.name}' has not started yet")
        return self._control

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    @property
    def returncode(self) -> int | None:
        return self._proc.poll() if self._proc is not None else None

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def is_stopped(self) -> bool:
        return self._stopped and self.is_running

    @property
    def stdout(self) -> str:
        return _read_text_file(self._stdout_paths[-1] if self._stdout_paths else None)

    @property
    def stderr(self) -> str:
        return _read_text_file(self._stderr_paths[-1] if self._stderr_paths else None)

    @property
    def all_stdout(self) -> str:
        return "".join(_read_text_file(p) for p in self._stdout_paths)

    @property
    def all_stderr(self) -> str:
        return "".join(_read_text_file(p) for p in self._stderr_paths)

    def _build_argv(
        self,
        *,
        control_addr_file: Path,
        pair_code: str | None,
        extra_args: Sequence[str],
    ) -> list[str]:
        argv = [
            *self._base_cmd,
            "--server-url",
            self.server_url,
            "--data-dir",
            str(self.data_dir),
            "--control-addr",
            self.control_addr_arg,
            "--control-addr-file",
            str(control_addr_file),
            "--device-name",
            self.device_name,
            "--platform",
            self.platform,
        ]
        if pair_code:
            argv.extend(["--pair-code", pair_code])
        if extra_args:
            argv.extend(str(a) for a in extra_args)
        return argv

    def start(self, timeout: float = 15.0) -> "AgentProcess":
        if self.is_running:
            return self
        return self._spawn(
            timeout=timeout,
            pair_code=self._pair_code,
            extra_args=self.extra_args,
        )

    def _spawn(
        self,
        *,
        timeout: float,
        pair_code: str | None,
        extra_args: Sequence[str],
    ) -> "AgentProcess":
        self._run_idx += 1
        stdout_path = self.work_dir / f"{self.name}_run{self._run_idx}.stdout.log"
        stderr_path = self.work_dir / f"{self.name}_run{self._run_idx}.stderr.log"
        self._stdout_paths.append(stdout_path)
        self._stderr_paths.append(stderr_path)

        control_addr_file = (
            self._explicit_control_addr_file
            if self._explicit_control_addr_file is not None
            else self.work_dir / f"{self.name}_control_addr_{self._run_idx}.txt"
        )
        # Always delete any stale control-addr-file before spawning.
        try:
            control_addr_file.unlink()
        except FileNotFoundError:
            pass

        cmd = self._build_argv(
            control_addr_file=control_addr_file,
            pair_code=pair_code,
            extra_args=extra_args,
        )
        self._last_cmd = cmd
        env = _strip_ambient_yueguard_env()
        env.update(self._env_overrides)

        out_f = stdout_path.open("wb")
        err_f = stderr_path.open("wb")
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=out_f,
                stderr=err_f,
                env=env,
                cwd=str(self.work_dir),
                start_new_session=True,
            )
        finally:
            out_f.close()
            err_f.close()

        self._proc = proc
        self._pg_swept = False
        self._stopped = False
        self._control_addr = None
        self._control_url = None
        self._control = None

        deadline = time.monotonic() + timeout
        last_err = "waiting for control-addr-file"
        parsed_addr: tuple[str, int] | None = None

        # Phase 1: poll --control-addr-file for valid host:port.
        while parsed_addr is None:
            rc = proc.poll()
            if rc is not None:
                self.stop(timeout=2.0)
                raise ProcessExitedEarlyError(
                    self.name, cmd, rc, self.stdout, self.stderr
                )
            if control_addr_file.is_file():
                try:
                    raw = control_addr_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    raw = ""
                parsed_addr = _parse_host_port(raw)
                if parsed_addr is not None:
                    break
            if time.monotonic() >= deadline:
                self.stop(timeout=2.0)
                raise ProcessStartTimeoutError(
                    self.name, cmd, timeout, last_err, self.stdout, self.stderr
                )
            time.sleep(0.025)

        host, port = parsed_addr
        control_addr = f"{host}:{port}"
        control_url = f"http://{control_addr}"
        status_url = f"{control_url}/control/status"

        # Phase 2: poll GET /control/status until HTTP 200.
        while True:
            rc = proc.poll()
            if rc is not None:
                self.stop(timeout=2.0)
                raise ProcessExitedEarlyError(
                    self.name, cmd, rc, self.stdout, self.stderr
                )
            ok, err = _http_probe_ok(status_url, timeout=0.5)
            if ok:
                self._control_addr = control_addr
                self._control_url = control_url
                self._control = AgentControlClient(
                    control_url, timeout=self._http_timeout
                )
                return self
            last_err = err
            if time.monotonic() >= deadline:
                self.stop(timeout=2.0)
                raise ProcessStartTimeoutError(
                    self.name, cmd, timeout, last_err, self.stdout, self.stderr
                )
            time.sleep(0.05)

    def sigstop(self) -> None:
        if not self.is_running or self._proc is None:
            raise ProcessError(f"Cannot SIGSTOP '{self.name}': process is not running")
        _kill_pg(self._proc.pid, signal.SIGSTOP)
        self._stopped = True

    def sigcont(self) -> None:
        if self._proc is None:
            raise ProcessError(f"Cannot SIGCONT '{self.name}': process was never started")
        _kill_pg(self._proc.pid, signal.SIGCONT)
        self._stopped = False

    def sigkill(self, timeout: float = 5.0) -> int:
        if self._proc is None:
            raise ProcessError(f"Cannot SIGKILL '{self.name}': process was never started")
        pgid = self._proc.pid
        _kill_pg(pgid, signal.SIGKILL)
        _kill_pg(pgid, signal.SIGCONT)
        self._stopped = False
        return self._proc.wait(timeout=timeout)

    def terminate_graceful(self, timeout: float = 5.0) -> int:
        if self._proc is None:
            raise ProcessError(
                f"Cannot terminate '{self.name}': process was never started"
            )
        pgid = self._proc.pid
        if self._stopped:
            _kill_pg(pgid, signal.SIGCONT)
            self._stopped = False
        _kill_pg(pgid, signal.SIGTERM)
        return self._proc.wait(timeout=timeout)

    def restart(
        self,
        timeout: float = 15.0,
        *,
        pair_code: str | None = None,
        server_url: str | None = None,
        extra_args: Sequence[str] | None = None,
    ) -> "AgentProcess":
        """Stop current instance and relaunch preserving the exact same `--data-dir`."""
        self.stop(timeout=5.0)
        if server_url is not None:
            self.server_url = server_url
        resolved_extra = (
            self.extra_args if extra_args is None else tuple(str(a) for a in extra_args)
        )
        return self._spawn(
            timeout=timeout,
            pair_code=pair_code,
            extra_args=resolved_extra,
        )

    def wait(self, timeout: float | None = None) -> int:
        if self._proc is None:
            raise ProcessError(f"Process '{self.name}' has not been started")
        return self._proc.wait(timeout=timeout)

    def stop(self, timeout: float = 5.0) -> int | None:
        proc = self._proc
        if proc is None:
            return None
        pgid = proc.pid
        rc = proc.poll()
        if rc is not None:
            self._stopped = False
            if not self._pg_swept:
                _kill_pg(pgid, signal.SIGKILL)
                _kill_pg(pgid, signal.SIGCONT)
                _wait_pg_gone(pgid)
                self._pg_swept = True
            return rc

        if self._stopped:
            # Linux SIGSTOP-stopped processes ignore SIGTERM; SIGKILL + SIGCONT
            # reaps immediately without allowing userspace execution.
            _kill_pg(pgid, signal.SIGKILL)
            _kill_pg(pgid, signal.SIGCONT)
            self._stopped = False
            try:
                return proc.wait(timeout=5.0)
            finally:
                _kill_pg(pgid, signal.SIGKILL)
                _kill_pg(pgid, signal.SIGCONT)
                _wait_pg_gone(pgid)
                self._pg_swept = True

        _kill_pg(pgid, signal.SIGTERM)
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_pg(pgid, signal.SIGKILL)
            _kill_pg(pgid, signal.SIGCONT)
            self._stopped = False
            rc = proc.wait(timeout=5.0)
        finally:
            # Always perform a final process-group sweep so surviving or SIGTERM-ignoring
            # grandchildren in `pgid` can never leak past `stop()`.
            _kill_pg(pgid, signal.SIGKILL)
            _kill_pg(pgid, signal.SIGCONT)
            _wait_pg_gone(pgid)
            self._stopped = False
            self._pg_swept = True
        return rc

    def __enter__(self) -> "AgentProcess":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
