# YueGuard 开发指引

## 仓库结构
- `backend/`: Go 1.24.3 模块化单体（`yueguard-server`、`yueguard-agent`），SQLite WAL（`modernc.org/sqlite`）。
- `web/`: pnpm monorepo — `packages/{m3-ui,api-client}`，`apps/{app,admin}`。
- `android/`: Kotlin + Jetpack Compose Material 3 应用。
- `tests/e2e/`: Pytest + Playwright 黑盒 E2E 测试（入口 `tests/e2e/run_e2e.sh`）。

## 构建与测试
- `make build`：依次执行 `build-web` → `build-server` → `build-agent`（`build-web` 会将前端产物同步到 `backend/internal/webui/dist/`）。
- `make test`：运行 `test-backend`、`test-web`、`test-android`。
- `make test-backend`：使用 `GOTOOLCHAIN=local` 执行 `go vet` 和 `go test -race -count=1 ./...`（`-race` 需 `CGO_ENABLED=1`；静态二进制编译使用 `CGO_ENABLED=0`）。
- `make test-web`：`pnpm -r typecheck && pnpm -r test`。
- `make test-e2e`：运行 E2E 测试套件。

## 关键约束
- 保留 `backend/internal/webui/dist/{app,admin}/.gitkeep`；不要提交构建产物（`backend/bin/`、`dist/` 等）或 `.agents/` 下除 `.agents/environment.json` 外的文件。
- 后端扩展通过 `backend/internal/modules` 的 `ModuleRegistry` 接入，避免直接修改 Core 包。

## Git 签名提交
- 提交需带有效签名。若本机没有 GPG 密钥（如 `gpg --list-secret-keys` 为空或未配置 `user.signingkey`），改用 GitHub GraphQL `createCommitOnBranch`（例如 `gh api graphql`）创建签名提交，传入 `branch`（`repositoryNameWithOwner`、`branchName`）、`expectedHeadOid`、`message`（`headline`、`body`）和 `fileChanges`（`additions` 含 `path` 与 Base64 `contents`，`deletions` 含 `path`），完成后执行 `git fetch` / `git pull` 同步本地。
