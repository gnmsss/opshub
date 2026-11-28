VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
CE_RELEASE_PUBKEY_HEX ?=
ALLOW_PLACEHOLDER_RELEASE_KEY ?= 0
PLACEHOLDER_CE_PUBKEY := 6f1c8a9b3d4e5f2019a7c8b4e3d2f1a09876543210fedcba0123456789abcdef

LDFLAGS = -s -w -X opshub/internal/common/version.Version=$(VERSION) -X opshub/internal/common/version.Commit=$(COMMIT) $(CE_RELEASE_KEY_LDFLAG)
ifneq ($(strip $(CE_RELEASE_PUBKEY_HEX)),)
CE_RELEASE_KEY_LDFLAG := -X opshub/internal/modules/sysupgrade/app.DefaultCEReleasePublicKeyHex=$(CE_RELEASE_PUBKEY_HEX)
endif
GOBUILD = CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

# Agent platforms served by opshub-server for `install.sh`.
AGENT_PLATFORMS ?= linux/amd64 linux/arm64

PNPM ?= pnpm

.PHONY: all build proto web server agents release verify-release-pubkeys dev dev-web dev-agent test

# Release gate preventing official release packages from shipping with
# placeholder Ed25519 release public keys unless explicitly overridden for dev/QA.
verify-release-pubkeys:
	@if [ "$(ALLOW_PLACEHOLDER_RELEASE_KEY)" = "1" ]; then \
		echo "warn: ALLOW_PLACEHOLDER_RELEASE_KEY=1 set; skipping release Ed25519 key check"; \
	else \
		key="$(CE_RELEASE_PUBKEY_HEX)"; placeholder="$(PLACEHOLDER_CE_PUBKEY)"; label="CE_RELEASE_PUBKEY_HEX"; \
		if [ -z "$$key" ] || [ "$$key" = "$$placeholder" ] || ! printf '%s' "$$key" | grep -Eq '^[0-9a-fA-F]{64}$$'; then \
			echo "ERROR: $$label must be a real 64-hex Ed25519 public key (not placeholder) for release builds; pass ALLOW_PLACEHOLDER_RELEASE_KEY=1 only for local dev/QA" >&2; \
			exit 1; \
		fi; \
	fi

all: build

build: web server agents

proto:
	buf lint
	buf generate

web:
	cd web && $(PNPM) install --frozen-lockfile && $(PNPM) build

server:
	$(GOBUILD) -o bin/opshub-server ./cmd/server

agents:
	@for p in $(AGENT_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "building agent $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -o bin/agents/opshub-agent-$$os-$$arch ./cmd/agent || exit 1; \
	done

# Freeze a clean CE commit and produce the offline archives and unsigned release manifest.
RELEASE_ARCHS ?= amd64 arm64
RELEASE_OUTPUT ?= bin/release
RELEASE_METADATA ?= deploy/ce-release.json
release: override COMMIT := $(shell git rev-parse --short=9 HEAD)
release: verify-release-pubkeys web
	@set -eu; \
		test -z "$$(git status --porcelain)" || { echo "release requires a clean Git worktree" >&2; exit 1; }; \
		test ! -e "$(RELEASE_OUTPUT)" || { echo "release output already exists: $(RELEASE_OUTPUT)" >&2; exit 1; }; \
		release_sha=$$(git rev-parse HEAD); \
		build_dir=$$(mktemp -d); \
		trap 'rm -rf "$$build_dir"' EXIT; \
		for arch in amd64 arm64; do \
			GOOS=linux GOARCH=$$arch $(GOBUILD) -buildvcs=false -o "$$build_dir/agent-$$arch" ./cmd/agent; \
		done; \
		for arch in $(RELEASE_ARCHS); do \
			GOOS=linux GOARCH=$$arch $(GOBUILD) -buildvcs=false -o "$$build_dir/server-$$arch" ./cmd/server; \
		done; \
		if [ "$$(git rev-parse HEAD)" != "$$release_sha" ] || [ -n "$$(git status --porcelain)" ]; then \
			echo "release checkout changed during the build" >&2; exit 1; \
		fi; \
		python3 deploy/package-ce.py --version "$(VERSION)" --commit "$(COMMIT)" \
			--metadata "$(RELEASE_METADATA)" --binaries "$$build_dir" --output "$(RELEASE_OUTPUT)" --arches $(RELEASE_ARCHS)

# Local development: run the server on :8080 (API + embedded UI if built).
dev:
	go run ./cmd/server --data ./data --agent-dir ./bin/agents --apps-dir $(CURDIR)/data/apps

# Frontend with hot reload on :5173 (proxies /api to :8080).
dev-web:
	cd web && pnpm dev

# Run a local agent against the dev server. Get TOKEN from 添加服务器 in the UI.
dev-agent:
	@test -f ./data/agent.json || go run ./cmd/agent register --server http://127.0.0.1:8080 --token $(TOKEN) --config ./data/agent.json
	go run ./cmd/agent run --config ./data/agent.json

test:
	go vet ./...
	go test ./...
	cd web && pnpm typecheck
