VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X opshub/internal/common/version.Version=$(VERSION) -X opshub/internal/common/version.Commit=$(COMMIT)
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

.PHONY: all build proto web server agents release dev dev-web dev-agent test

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
release: web agents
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
