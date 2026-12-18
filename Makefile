.PHONY: build build-server build-agent build-web sync-webui build-android test test-backend test-web test-android test-e2e run-server clean

build:
	$(MAKE) build-web
	$(MAKE) build-server
	$(MAKE) build-agent

sync-webui:
	@mkdir -p backend/internal/webui/dist/app backend/internal/webui/dist/admin
	@touch backend/internal/webui/dist/app/.gitkeep backend/internal/webui/dist/admin/.gitkeep
	@if [ -f web/apps/app/dist/index.html ]; then \
		find backend/internal/webui/dist/app -mindepth 1 ! -name '.gitkeep' -delete; \
		cp -R web/apps/app/dist/. backend/internal/webui/dist/app/; \
	fi
	@if [ -f web/apps/admin/dist/index.html ]; then \
		find backend/internal/webui/dist/admin -mindepth 1 ! -name '.gitkeep' -delete; \
		cp -R web/apps/admin/dist/. backend/internal/webui/dist/admin/; \
	fi

build-web:
	cd web && pnpm install --frozen-lockfile && pnpm -r build
	@test -f web/apps/app/dist/index.html || (echo "ERROR: web/apps/app/dist/index.html missing after build" >&2; exit 1)
	@test -f web/apps/admin/dist/index.html || (echo "ERROR: web/apps/admin/dist/index.html missing after build" >&2; exit 1)
	$(MAKE) sync-webui

build-server: sync-webui
	cd backend && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o bin/yueguard-server ./cmd/yueguard-server

build-agent:
	cd backend && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o bin/yueguard-agent ./cmd/yueguard-agent

build-android:
	@if [ -f android/build.gradle.kts ]; then \
		cd android && gradle assembleDebug; \
	else \
		echo "[M5 pending] android/ not yet present; skipping."; \
	fi

# Note: go test -race requires CGO_ENABLED=1 (default in Linux devbox with gcc).
test-backend:
	cd backend && GOTOOLCHAIN=local go vet ./... && GOTOOLCHAIN=local go test -race -count=1 ./...

test-web:
	cd web && pnpm -r typecheck && pnpm -r test

test-android:
	@if [ -f android/build.gradle.kts ]; then \
		cd android && gradle testDebugUnitTest; \
	else \
		echo "[M5 pending] android/ not yet present; skipping."; \
	fi

test-e2e:
	@if [ -x tests/e2e/run_e2e.sh ]; then \
		tests/e2e/run_e2e.sh; \
	else \
		echo "[E2E pending] tests/e2e/run_e2e.sh not yet present; skipping."; \
	fi

test: test-backend test-web test-android

run-server: build-server
	./backend/bin/yueguard-server

clean:
	rm -rf backend/bin
	@if [ -d backend/internal/webui/dist/app ]; then find backend/internal/webui/dist/app -mindepth 1 ! -name '.gitkeep' -delete; fi
	@if [ -d backend/internal/webui/dist/admin ]; then find backend/internal/webui/dist/admin -mindepth 1 ! -name '.gitkeep' -delete; fi
