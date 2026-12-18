# Stage 1: Build Material Design 3 Web Monorepo (@yueguard/m3, @yueguard/api-client, /admin, /app)
FROM node:22-alpine AS web-builder
WORKDIR /src/web
RUN npm install -g pnpm@12.21.0
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml web/tsconfig.base.json ./
COPY web/packages ./packages
COPY web/apps ./apps
RUN rm -rf packages/*/node_modules packages/*/dist apps/*/node_modules apps/*/dist \
    && pnpm install --frozen-lockfile \
    && pnpm -r build \
    && test -f apps/app/dist/index.html \
    && test -f apps/admin/dist/index.html

# Stage 2: Build static Go server binary with embedded /app and /admin assets
FROM golang:1.24.3-alpine AS go-builder
WORKDIR /src/backend
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
RUN rm -rf internal/webui/dist/app internal/webui/dist/admin \
    && mkdir -p internal/webui/dist/app internal/webui/dist/admin
COPY --from=web-builder /src/web/apps/app/dist/ ./internal/webui/dist/app/
COPY --from=web-builder /src/web/apps/admin/dist/ ./internal/webui/dist/admin/
RUN go build -trimpath -ldflags="-s -w" -o /out/yueguard-server ./cmd/yueguard-server

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata wget \
    && adduser -D -u 10001 yueguard \
    && mkdir -p /data \
    && chown -R yueguard:yueguard /data
USER yueguard
WORKDIR /app
COPY --from=go-builder /out/yueguard-server /usr/local/bin/yueguard-server
ENV YUEGUARD_ADDR=":8080" \
    YUEGUARD_DB_PATH="/data/yueguard.db"
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/yueguard-server"]
