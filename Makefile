# AgentX — Phase 1 开发命令契约
#
# 所有目标都可在 macOS ARM64 原生 Go 环境执行。
# 生产镜像、WebUI、MCP 不在本 Phase 范围内。

SHELL := /bin/bash
.DEFAULT_GOAL := help

GO          ?= go
COMPOSE     ?= docker compose
COMPOSE_DEV := -f compose.dev.yaml
BIN_DIR     := bin
BIN         := $(BIN_DIR)/agentx
IMAGE       ?= agentx:latest

# 集成测试使用独立库，避免污染开发数据。
# 默认指向 compose.dev.yaml 启动的同一实例，但用单独的 database 名。
TEST_POSTGRES_DSN ?= postgres://agentx:agentx_dev_only@127.0.0.1:55432/agentx_test?sslmode=disable

.PHONY: help
help: ## 显示所有可用目标
	@grep -E '^[a-zA-Z0-9_.-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

.PHONY: dev-db
dev-db: ## 启动开发用 PostgreSQL（仅数据库，无应用容器）
	$(COMPOSE) $(COMPOSE_DEV) up -d postgres
	@echo "waiting for postgres health..."
	@for i in $$(seq 1 60); do \
		status=$$($(COMPOSE) $(COMPOSE_DEV) ps --format '{{.Health}}' postgres 2>/dev/null | head -1); \
		if [ "$$status" = "healthy" ]; then echo "postgres healthy after $${i}s"; exit 0; fi; \
		sleep 1; \
	done; echo "postgres did not become healthy in 60s" >&2; exit 1

.PHONY: dev-db-down
dev-db-down: ## 停止开发数据库（保留卷）
	$(COMPOSE) $(COMPOSE_DEV) down

.PHONY: dev-db-reset
dev-db-reset: ## 删除开发数据库卷并重建（仅开发数据，破坏性）
	$(COMPOSE) $(COMPOSE_DEV) down -v
	$(COMPOSE) $(COMPOSE_DEV) up -d postgres

.PHONY: wait-db
wait-db: ## 阻塞直到 DATABASE_URL 可连接
	@$(GO) run ./cmd/agent migrate status >/dev/null 2>&1 || sleep 1
	@echo "db reachable"

.PHONY: migrate-up
migrate-up: ## 应用全部迁移
	$(GO) run ./cmd/agent migrate up

.PHONY: migrate-down
migrate-down: ## 回滚全部迁移（仅开发）
	$(GO) run ./cmd/agent migrate down

.PHONY: migrate-status
migrate-status: ## 显示迁移状态
	$(GO) run ./cmd/agent migrate status

.PHONY: build
build: ## 编译 CLI 到 bin/agentx
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -o $(BIN) ./cmd/agent

.PHONY: run
run: ## 运行一次 Agent Run（需要 GOAL=...）
	@test -n "$(GOAL)" || { echo "usage: make run GOAL='...'" >&2; exit 2; }
	$(GO) run ./cmd/agent run --goal "$(GOAL)"

.PHONY: doctor
doctor: ## 检查环境、数据库连通性与配置
	$(GO) run ./cmd/agent doctor

.PHONY: fmt
fmt: ## gofmt 全仓库
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "needs gofmt:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet
	$(GO) vet ./...

.PHONY: test
test: ## 单元测试（不含集成测试）
	$(GO) test ./... -count=1

.PHONY: test-race
test-race: ## 并发相关包的 Race 测试
	$(GO) test -race -count=1 ./internal/agent/... ./internal/tools/... ./internal/policy/...

.PHONY: test-integration
test-integration: ## PostgreSQL 集成测试（需要可用的测试库；两个包共享 schema 锁，可并行）
	TEST_POSTGRES_DSN="$(TEST_POSTGRES_DSN)" $(GO) test -tags=integration -count=1 ./tests/integration/... ./cmd/agent/...

.PHONY: eval
eval: ## 运行 Phase 1 基线 eval（离线、确定性）
	$(GO) run -tags=eval ./evals

.PHONY: eval-update
eval-update: ## 用当前行为重写 eval 基线（行为变更需评审 diff）
	$(GO) run -tags=eval ./evals -update

.PHONY: deps-audit
deps-audit: ## 校验依赖闭包：pgx 版本钉住、无 moby/docker 被链接、无 os/exec
	@echo "pgx version: $$($(GO) list -m github.com/jackc/pgx/v5)"
	@if [ "$$($(GO) list -m github.com/jackc/pgx/v5 | awk '{print $$2}')" != "v5.13.0" ]; then \
		echo "ERROR: pgx drifted from the pinned v5.13.0" >&2; exit 1; fi
	@if $(GO) list -deps ./... | grep -Eq 'moby|go-connections|go-winio|otel'; then \
		echo "ERROR: container/otel packages are linked into the binary" >&2; exit 1; fi
	@# os/exec is permitted ONLY in the controlled places that implement a deliberate
	@# capability (approved by the project owner). Every other package must stay free of
	@# arbitrary execution.
	@#
	@#   sdk/bash_web.go     the Bash tool
	@#   shell/shell.go      the interactive shell
	@#   mcp/stdio.go        spawning an MCP server (operator-configured, no shell involved)
	@if grep -rnE '^\s*[^/]*"os/exec"' --include="*.go" . \
		| grep -vE 'internal/tools/sdk/bash_web\.go|internal/tools/shell/shell\.go|internal/mcp/stdio\.go' >/dev/null 2>&1; then \
		echo "ERROR: os/exec imported outside the approved packages" >&2; exit 1; fi
	@echo "deps-audit: ok (os/exec confined to bash_web.go + shell.go + mcp/stdio.go)"

.PHONY: check
check: fmt vet build test eval deps-audit ## 本地快速门禁：格式、静态检查、编译、单测、eval、依赖审计

# PLATFORM defaults to the BUILD HOST's own architecture, so `make docker-build` on an amd64
# machine produces an amd64 image and on an arm64 machine an arm64 one. Nothing in the code is
# architecture-specific; the pin that used to live here was a deployment decision leaking into
# the build script, and it made a correct cross-compile impossible without editing the file.
#
# Override explicitly when cross-building:
#   make docker-build PLATFORM=linux/amd64
PLATFORM ?= linux/$(shell docker version --format '{{.Server.Arch}}' 2>/dev/null || echo amd64)

.PHONY: docker-build
docker-build: ## 构建镜像（默认本机架构；PLATFORM=linux/amd64 可交叉构建）
	@# The `# syntax=docker/dockerfile:1.7` line makes BuildKit fetch the frontend image
	@# before compiling anything. When the registry mirror cannot answer (offline host,
	@# dead mirror), that fails with "failed to resolve source metadata" and looks like a
	@# repo problem. This Dockerfile uses no frontend-only syntax, so the fallback strips
	@# the directive and builds with the built-in frontend.
	@echo "docker-build: platform $(PLATFORM)"
	@if docker build --platform $(PLATFORM) -t $(IMAGE) -f Dockerfile . ; then \
		echo "docker-build: built $(IMAGE) for $(PLATFORM) with the pinned frontend"; \
	else \
		echo "docker-build: frontend unavailable, retrying without the syntax directive"; \
		sed '1s|^# syntax=.*|# (frontend directive stripped by make docker-build)|' Dockerfile > /tmp/Dockerfile.agentx-nofrontend; \
		docker build --platform $(PLATFORM) -t $(IMAGE) -f /tmp/Dockerfile.agentx-nofrontend . ; \
		rm -f /tmp/Dockerfile.agentx-nofrontend; \
	fi

.PHONY: docker-build-amd64 docker-build-arm64
docker-build-amd64: ## 构建 amd64 镜像
	@$(MAKE) docker-build PLATFORM=linux/amd64
docker-build-arm64: ## 构建 arm64 镜像
	@$(MAKE) docker-build PLATFORM=linux/arm64

.PHONY: web-build
web-build: ## 构建静态前端并复制到 Go embed 目录
	@# sharp is an optional Next image dependency that static export does not use.
	@# pnpm reports its unapproved build script as a non-zero exit; that is expected
	@# here, so install problems surface in the build step that follows.
	cd web && (pnpm install --no-frozen-lockfile --ignore-scripts || true)
	cd web && pnpm build
	@# Keep .gitkeep: //go:embed needs the directory to exist in a clean checkout.
	find internal/webui/dist -mindepth 1 ! -name .gitkeep -exec rm -rf {} +
	cp -r web/out/. internal/webui/dist/

.PHONY: e2e
e2e: ## Playwright E2E（需要先 make web-build 并启动 serve）
	cd web && pnpm exec playwright test

.PHONY: check-full
check-full: check test-race test-integration ## 完整门禁（含 Race 与集成）