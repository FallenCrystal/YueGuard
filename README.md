# YueGuard (月宝守护)

YueGuard is an extensible, low-power guardian platform for app usage duration control, real-time interruption/kill notification without forced keep-alive, strictly zero standby network traffic, and dual-surface Material Design 3 interfaces (Unified Guardian/Guarded App + Backend Management Console) embedded into a single static Go binary.

## Core Architecture

- **Go 1.24.3 Modular Monolith Backend (`backend/`)**:
  - **Core Platform Kernel**: Argon2id + HS256 JWT + rotating refresh-token auth, multi-tenant Guard Groups, Guardian Protection PIN with 3-strike exponential lockout (`tamper.auth_failed`), single-use device pairing (`YUE-XXXX-XX` + QR URI), 8-state Presence FSM with `connection_id` fencing and custom WebSocket close codes (`4001`–`4005`), canonical SHA-256 versioned Policy Engine (`ETag`/`304 Not Modified`, `If-Match`/`409 Conflict`, active-only WS push / silent standby queuing), idempotent `event_id` Telemetry pipeline with wall-clock skew detection, Guardian WS + SSE + Admin WS real-time hubs, pluggable `AlertDispatcher` (SQLite + WS/SSE + async webhook), dynamic runtime `GuardModule` registry with pure-Go JSON Schema validation, and Admin Console API.
  - **SQLite WAL Storage**: Pure-Go `modernc.org/sqlite` with `WAL`, `busy_timeout=5000`, `foreign_keys=ON`, and idempotent embedded SQL migrations.
  - **Pluggable `GuardModule` Seams**: Built-in `app_usage` module (`backend/internal/modules/appusage`), standalone `extproof` contract proof (`backend/internal/modules/extproof`), and runtime dynamic extensions plug into `ModuleRegistry` without modifying Core packages.
  - **Embedded Static Web UI (`backend/internal/webui/`)**: Stdlib-only `//go:embed all:dist/app` & `all:dist/admin` serving both Material Design 3 web surfaces directly from `yueguard-server` with Alpine-safe MIME types, strong SHA-256 `ETag`/`304`, immutable hashed asset caching, SPA fallback, and traversal/dotfile protection.
- **Cross-Platform Guarded Agent (`backend/cmd/yueguard-agent`)**: Standalone static binary implementing 3-state hard `NetworkGate` (`ACTIVE_ONLINE` → `PRE_STANDBY_FLUSH` → `STANDBY_SILENT`), local offline 9-tier `app_usage` evaluator, single-timer deadline scheduler, coalesced batching, offline 8-digit HMAC unlock verification, and local control HTTP API.
- **Dual-Surface Material Design 3 Web Monorepo (`web/`)**:
  - **`@yueguard/m3` (`web/packages/m3-ui`)**: Genuine Material Design 3 design system powered by `@material/material-color-utilities` HCT tonal palettes, Light/Dark/System theme + 4 seed presets, offline bundled Roboto fonts & Material Symbols SVGs, 37 M3 components, and dynamic JSON Schema `M3SchemaForm`.
  - **`@yueguard/api-client` (`web/packages/api-client`)**: Typed REST (53 endpoints) + WebSocket/SSE client with single-flight token refresh and `DeviceWsClient` standby quiesce (`4001`).
  - **Surface A — Unified Guardian + Guarded App (`/` & `/app/*`, `web/apps/app`)**: Mobile-first responsive M3 PWA (`M3NavigationBar` `<600px`, `M3NavigationRail` `≥600px`) with strict credential isolation between Guardian Mode (fleet presence, pairing QR SVG, live WS/SSE alerts & inline extra-time unlock approval, daily/weekly/monthly usage charts + CSV/JSON export, 5-type rules & overnight schedules, offline 8-digit HMAC code generator, dynamic `ClientModuleRegistry` extension forms, Guardian PIN) and Guarded Mode (pairing, zero-standby-network `NetworkGate`, foreground app simulator + 9-tier offline evaluator, Limit-Reached Block Shield with extra-time request / offline 8-digit HMAC unlock / soft-block bypass, PIN-protected mode switch & unbind with 3-strike lockout).
  - **Surface B — Backend M3 Management Console (`/admin` & `/admin/*`, `web/apps/admin`)**: Desktop-first M3 operator console (`M3NavigationDrawer`, first registered user receives `is_admin: true`) featuring System Dashboard KPIs, Global Fleet & Presence Inspector + device token revoke, Live Audit & Alert Stream, Dynamic Extension Module Registry Console, Health & Low-Power Metrics, and M3 Theme Studio.
- **Native Android App (`android/`)**: Pure Kotlin + Jetpack Compose Material 3 unified app with OS usage/accessibility/standby/exit-info bridges.

## Runtime Environment Variables (`yueguard-server`)

| Variable | Default | Description |
|---|---|---|
| `YUEGUARD_ADDR` | `:8080` | HTTP/WebSocket listen address |
| `YUEGUARD_DB_PATH` | `./yueguard.db` | SQLite database file path |
| `YUEGUARD_JWT_SECRET` | `yueguard-dev-secret-change-me` | HMAC-SHA256 JWT signing secret |
| `YUEGUARD_HEARTBEAT_INTERVAL_SEC` | `60` | Active-only ping interval pushed in `hello_ack` |
| `YUEGUARD_HEARTBEAT_TIMEOUT_SEC` | `135` | Active liveness deadline transitioning to `OFFLINE_TIMEOUT` |
| `YUEGUARD_GRACE_WINDOW_SEC` | `10` | Abrupt TCP disconnect grace window before `INTERRUPTED_KILLED` |
| `YUEGUARD_BATCH_FLUSH_INTERVAL_SEC` | `300` | Active coalesced telemetry flush interval pushed in `hello_ack` |
| `YUEGUARD_BATCH_MAX_EVENTS` | `20` | Max buffered events before active flush |
| `YUEGUARD_STANDBY_DEBOUNCE_MS` | `2000` | Screen-off debounce before `PRE_STANDBY_FLUSH` |
| `YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS` | `2000` | Hard cap on pre-standby flush before `STANDBY_SILENT` |
| `YUEGUARD_PAIRING_TTL_SEC` | `600` | Default single-use pairing code TTL (seconds) |
| `YUEGUARD_CLOCK_SKEW_THRESHOLD_SEC` | `60` | Wall-clock drift threshold triggering `tamper.clock_skew` |
| `YUEGUARD_WEBHOOK_URL` | `""` | Optional webhook URL for async alert delivery |
| `YUEGUARD_ALLOW_PUBLIC_REGISTRATION` | `false` | Allow public Guardian self-registration via `POST /api/v1/auth/register` |

## Quickstart (Single-Binary Embedded Build)

```bash
# Build web apps (/app & /admin), sync embedded assets, and compile static Go binaries
make build

# Run the single embedded server binary (serves API + /app + /admin)
./backend/bin/yueguard-server

# Open in browser:
#   Unified Guardian + Guarded App:  http://127.0.0.1:8080/  (or /app)
#   Backend M3 Management Console:   http://127.0.0.1:8080/admin
#   Health check:                    http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/healthz
```

## Build, Dev & Test Commands

```bash
# Build targets
make build           # Sequential full build: build-web -> build-server -> build-agent
make build-web       # Build all web packages/apps and sync into backend/internal/webui/dist/
make sync-webui      # Sync built web/apps/{app,admin}/dist into backend/internal/webui/dist/
make build-server    # Build static backend/bin/yueguard-server (CGO_ENABLED=0)
make build-agent     # Build static backend/bin/yueguard-agent (CGO_ENABLED=0)
make clean           # Remove binaries and synced webui dist files (preserves .gitkeep)

# Test targets
make test            # Run backend + web + android (when present) test suites
make test-backend    # Go vet + full race-detector Go test suite (go test -race -count=1 ./...)
make test-web        # TypeScript typecheck + Vitest across all web packages & apps

# Local hot-reload web development (proxies /api & /healthz to 127.0.0.1:8080)
cd web && pnpm dev:app     # Unified App at http://127.0.0.1:5173/app/
cd web && pnpm dev:admin   # Admin Console at http://127.0.0.1:5174/admin/

# Run standalone Guarded Agent binary
./backend/bin/yueguard-agent \
  --server-url http://127.0.0.1:8080 \
  --data-dir /tmp/yueguard-agent \
  --pair-code YUE-XXXX-XX \
  --device-name "Linux Desktop"

# Self-hosted single-container Docker Compose
docker compose up --build
```
