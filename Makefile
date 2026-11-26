VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
CE_RELEASE_PUBKEY_HEX ?=
ALLOW_PLACEHOLDER_RELEASE_KEY ?= 0
PLACEHOLDER_CE_PUBKEY := 6f1c8a9b3d4e5f2019a7c8b4e3d2f1a09876543210fedcba0123456789abcdef

LDFLAGS := -s -w -X opshub/internal/common/version.Version=$(VERSION) -X opshub/internal/common/version.Commit=$(COMMIT)
ifneq ($(strip $(CE_RELEASE_PUBKEY_HEX)),)
LDFLAGS += -X opshub/internal/modules/sysupgrade/app.DefaultCEReleasePublicKeyHex=$(CE_RELEASE_PUBKEY_HEX)
endif
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

# Agent platforms served by opshub-server for `install.sh`.
AGENT_PLATFORMS ?= linux/amd64 linux/arm64

# Portable tar flags to strip macOS BSD extended attributes (e.g. com.apple.provenance)
# so Linux GNU tar unpacks release archives with zero LIBARCHIVE.xattr warnings.
TAR_XATTR_FLAGS := $(strip $(shell \
	flags=""; \
	if tar --version 2>&1 | grep -qi bsdtar; then \
		for f in --no-xattrs --no-mac-metadata; do \
			tar $$f -cf /dev/null -T /dev/null >/dev/null 2>&1 && flags="$$flags $$f"; \
		done; \
	elif tar --help 2>&1 | grep -q -- '--no-xattrs'; then \
		flags="--no-xattrs"; \
	fi; \
	echo "$$flags"))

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
	cd web && pnpm install --frozen-lockfile && pnpm build

server:
	$(GOBUILD) -o bin/opshub-server ./cmd/server

agents:
	@for p in $(AGENT_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "building agent $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -o bin/agents/opshub-agent-$$os-$$arch ./cmd/agent || exit 1; \
	done

# Release packages for Linux servers: bin/release/opshub-<version>-linux-<arch>.tar.gz
# Each contains opshub-server for that arch, agents for all AGENT_PLATFORMS and
# install-server.sh.
RELEASE_ARCHS ?= amd64 arm64
release: verify-release-pubkeys web agents
	@for arch in $(RELEASE_ARCHS); do \
		name=opshub-$(VERSION)-linux-$$arch; d=bin/release/$$name; \
		echo "packaging $$name"; \
		mkdir -p $$d/agents; \
		GOOS=linux GOARCH=$$arch $(GOBUILD) -o $$d/opshub-server ./cmd/server || exit 1; \
		cp bin/agents/opshub-agent-* $$d/agents/; \
		cp deploy/install-server.sh $$d/; \
		COPYFILE_DISABLE=1 tar $(TAR_XATTR_FLAGS) -C bin/release -czf bin/release/$$name.tar.gz $$name || exit 1; \
	done
	@ls -lh bin/release/*.tar.gz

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
