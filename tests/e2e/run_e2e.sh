#!/usr/bin/env bash
set -euo pipefail

E2E_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}"

VENV_DIR="${YUEGUARD_E2E_VENV:-${XDG_CACHE_HOME:-$HOME/.cache}/yueguard-e2e-venv}"
PIPX_PYTEST_SITE="/opt/pipx/venvs/pytest/lib/python3.12/site-packages"

select_base_python() {
    local candidates=()
    if [[ -n "${YUEGUARD_E2E_PYTHON:-}" ]]; then
        candidates+=("$YUEGUARD_E2E_PYTHON")
    fi
    if [[ -x "/opt/pyenv/shims/python3" ]]; then
        candidates+=("/opt/pyenv/shims/python3")
    fi
    local sys_py
    if sys_py="$(command -v python3 2>/dev/null)"; then
        candidates+=("$sys_py")
    fi

    local py
    for py in "${candidates[@]}"; do
        if [[ -x "$py" ]] && "$py" -c "import playwright.sync_api, websocket" >/dev/null 2>&1; then
            "$py" -c 'import sys; print(sys.executable)'
            return 0
        fi
    done

    for py in "${candidates[@]}"; do
        if [[ -x "$py" ]] && "$py" -c "import sys; assert sys.version_info >= (3, 10)" >/dev/null 2>&1; then
            "$py" -c 'import sys; print(sys.executable)'
            return 0
        fi
    done

    echo "[run_e2e] ERROR: Could not locate a suitable Python 3.10+ interpreter." >&2
    return 1
}

ensure_venv() {
    if [[ ! -x "$VENV_DIR/bin/python" ]] || ! "$VENV_DIR/bin/python" -c "import sys" >/dev/null 2>&1; then
        local base_py
        base_py="$(select_base_python)"
        mkdir -p "$(dirname -- "$VENV_DIR")"
        rm -rf "$VENV_DIR"
        "$base_py" -m venv --system-site-packages "$VENV_DIR" >&2
    fi

    if "$VENV_DIR/bin/python" -c "import pytest, playwright.sync_api, websocket" >/dev/null 2>&1; then
        return 0
    fi

    local missing_pkgs=()
    mapfile -t missing_pkgs < <("$VENV_DIR/bin/python" - <<'PY'
import importlib

specs = [
    ("pytest", "pytest>=8.0,<10.0"),
    ("playwright.sync_api", "playwright==1.65.2"),
    ("websocket", "websocket-client==1.9.2"),
]
for mod, spec in specs:
    try:
        importlib.import_module(mod)
    except Exception:
        print(spec)
PY
)

    if [[ "${#missing_pkgs[@]}" -gt 0 ]]; then
        local install_ok=0
        if command -v uv >/dev/null 2>&1; then
            if uv pip install --quiet --python "$VENV_DIR/bin/python" "${missing_pkgs[@]}" >/dev/null 2>&1; then
                install_ok=1
            fi
        fi

        if [[ "$install_ok" -eq 0 ]]; then
            if "$VENV_DIR/bin/python" -m pip install --quiet "${missing_pkgs[@]}" >/dev/null 2>&1; then
                install_ok=1
            fi
        fi

        if [[ "$install_ok" -eq 0 ]] \
            && [[ "${#missing_pkgs[@]}" -eq 1 ]] \
            && [[ "${missing_pkgs[0]}" == pytest* ]] \
            && [[ -d "$PIPX_PYTEST_SITE" ]]; then
            local site_dir
            site_dir="$("$VENV_DIR/bin/python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
            printf '%s\n' "$PIPX_PYTEST_SITE" > "$site_dir/yueguard_pipx_pytest.pth"
        fi
    fi

    if ! "$VENV_DIR/bin/python" -c "import pytest, playwright.sync_api, websocket" >/dev/null 2>&1; then
        echo "[run_e2e] ERROR: E2E Python venv at '$VENV_DIR' is missing required packages (pytest, playwright, websocket-client)." >&2
        return 1
    fi
}

ensure_venv

TARGETS=()
PYTEST_ARGS=()
HAS_CUSTOM_CONFIG=0
HAS_CUSTOM_ROOTDIR=0
IS_INFO_FLAG=0
EXPECT_FLAG_VALUE=0
AFTER_DOUBLE_DASH=0

for arg in "$@"; do
    if [[ "$EXPECT_FLAG_VALUE" -eq 1 ]]; then
        PYTEST_ARGS+=("$arg")
        EXPECT_FLAG_VALUE=0
        continue
    fi

    if [[ "$AFTER_DOUBLE_DASH" -eq 0 ]]; then
        if [[ "$arg" == "--" ]]; then
            AFTER_DOUBLE_DASH=1
            continue
        fi

        case "$arg" in
            -h|--help|--version|--markers|--fixtures|--fixtures-per-test)
                IS_INFO_FLAG=1
                PYTEST_ARGS+=("$arg")
                continue
                ;;
            -c)
                HAS_CUSTOM_CONFIG=1
                PYTEST_ARGS+=("$arg")
                EXPECT_FLAG_VALUE=1
                continue
                ;;
            -c=*|--config-file=*)
                HAS_CUSTOM_CONFIG=1
                PYTEST_ARGS+=("$arg")
                continue
                ;;
            --rootdir)
                HAS_CUSTOM_ROOTDIR=1
                PYTEST_ARGS+=("$arg")
                EXPECT_FLAG_VALUE=1
                continue
                ;;
            --rootdir=*)
                HAS_CUSTOM_ROOTDIR=1
                PYTEST_ARGS+=("$arg")
                continue
                ;;
            -k|-m|-o|-r|--report-chars|--junitxml|--junit-prefix|--maxfail|-n|--basetemp|\
            --log-cli-level|--log-level|--log-file|--log-format|--log-date-format|\
            --log-cli-format|--log-cli-date-format|--log-file-level|--log-file-format|\
            --log-file-date-format|--tb|--show-capture|--durations|--durations-min|\
            -W|--override-ini|--confcutdir|--ignore|--ignore-glob|--deselect|-p|\
            --color|--capture|--lfnf|--verbosity|--import-mode|--assert|--result-log)
                PYTEST_ARGS+=("$arg")
                EXPECT_FLAG_VALUE=1
                continue
                ;;
            -*)
                PYTEST_ARGS+=("$arg")
                continue
                ;;
        esac
    fi

    case "$arg" in
        self_test|tier1|tier2|tier3|tier4)
            if [[ ! -d "$E2E_DIR/$arg" ]]; then
                echo "[run_e2e] ERROR: Requested test suite directory does not exist: $E2E_DIR/$arg" >&2
                exit 2
            fi
            TARGETS+=("$E2E_DIR/$arg")
            ;;
        *)
            file_part="${arg%%::*}"
            if [[ -e "$file_part" ]]; then
                TARGETS+=("$arg")
            elif [[ -e "$E2E_DIR/$file_part" ]]; then
                TARGETS+=("$E2E_DIR/$arg")
            else
                TARGETS+=("$arg")
            fi
            ;;
    esac
done

if [[ "${#TARGETS[@]}" -eq 0 && "$IS_INFO_FLAG" -eq 0 ]]; then
    for tier in tier1 tier2 tier3 tier4; do
        if [[ -d "$E2E_DIR/$tier" ]]; then
            TARGETS+=("$E2E_DIR/$tier")
        fi
    done

    if [[ "${#TARGETS[@]}" -eq 0 ]]; then
        echo "[run_e2e] No tier1..tier4 directories exist yet under tests/e2e/ (0 tests collected). Run 'tests/e2e/run_e2e.sh self_test' for harness self-tests."
        exit 0
    fi
fi

CMD=("$VENV_DIR/bin/python" -m pytest)
if [[ "$HAS_CUSTOM_CONFIG" -eq 0 ]]; then
    CMD+=(-c "$E2E_DIR/pyproject.toml")
fi
if [[ "$HAS_CUSTOM_ROOTDIR" -eq 0 ]]; then
    CMD+=(--rootdir="$E2E_DIR")
fi
CMD+=("${PYTEST_ARGS[@]}" "${TARGETS[@]}")

exec "${CMD[@]}"
