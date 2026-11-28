# OpsHub CE Server Bootstrap Installer Design & Usage

> **Status**: Implemented and verified via local automated TLS + PureEd25519 E2E test suites (`go test -race`). Pending CTO final sign-off, QA multi-distro Linux VM verification, and merge to public `gnmsss/opshub` `main` (not yet live).

## 1. Script Inventory

| Script | Role | Location | Notes |
|---|---|---|---|
| CE Server Bootstrap Installer | Community Edition (`ce`) control plane | [`install.sh`](../install.sh) | 100% pure CE; hardcoded production CE Ed25519 release public key; zero test-only trust-root override hooks. |
| Release Package Installer | Extracted release package setup | [`deploy/install-server.sh`](install-server.sh) | Invoked by `install.sh` after signature, integrity, and instance-safety checks pass; manages systemd unit, `/etc/opshub/opshub-server.env`, permissions, and Setup Mode reporting. |
| Managed Agent Installer | Agent onboarding only | [`deploy/install.sh`](install.sh) | Untouched; served by `opshub-server` for onboarding managed servers. |

## 2. Supported Platforms & Runtime Dependencies

- **Operating System**: Linux only (`uname -s == Linux`)
- **CPU Architectures**: `linux/amd64` (`x86_64`) and `linux/arm64` (`aarch64`)
- **Init System**: `systemd` (`/run/systemd/system` present or PID 1 is `systemd`, with `systemctl`)
- **Target Linux Distributions**:
  - Ubuntu 20.04 LTS / 22.04 LTS / 24.04 LTS
  - Debian 11 (Bullseye) / Debian 12 (Bookworm)
  - Rocky Linux 8 / Rocky Linux 9
- **Cryptographic Verification Dependency (No Go / `xxd` / `jq` required)**:
  - Primary: `openssl` with PureEd25519 `-rawin` support (OpenSSL 1.1.1+ / 3.x; verified via RFC 8032 Section 7.1 Test Vector 2 positive + negative capability probe rather than version-string guessing, reliably rejecting LibreSSL and legacy OpenSSL 1.0).
  - Fallback: `python3` with `cryptography` package (`load_pem_public_key` + `Ed25519PublicKey.verify`).
  - **Fail-closed**: If neither verifier passes the RFC 8032 self-test, the installer aborts immediately with actionable installation instructions (`apt-get install -y openssl` / `dnf install -y openssl`). It never silently skips signature verification.
- **JSON Parsing**: Uses `python3` stdlib `json` when available, with a built-in pure POSIX `LC_ALL=C awk` JSON tokenizer/parser fallback (supporting `\u00XX` ASCII escapes such as `\u0026` and strict POSIX `gawk --posix` / BusyBox compatibility, zero `jq` dependency).
- **Transfer**: `curl` (`--proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --speed-time 30 --speed-limit 1024 --max-time 600`) or `wget` (`--https-only --secure-protocol=TLSv1_2 --tries=3 --timeout=30`).

## 3. Cryptographic Trust Anchor & Seven Mandatory Security Gates

### 3.1 Hardcoded Production CE Ed25519 Release Public Key

- **64-Hex**: `70fd48be43c11d3938f30e66ba21abdad0ac72eeeaf76d5e514398255272bba8`
- **SHA-256 Fingerprint**: `56c8ab7a67382b2813f4ade428e2bfbfd9f95fb3f659eb0f59c91d8315c67310`
- **Embedded 44-byte Ed25519 SPKI PEM**: `302a300506032b6570032100` + 32-byte public key (asserted byte-for-byte in Go unit tests).
- Production `install.sh` contains **zero** environment-variable hooks to override the Ed25519 public key, TLS CA trust store, or release base URL.

### 3.2 End-to-End Verification & Safety Pipeline

1. **Truncation protection**: Entire script is wrapped inside `main() { ... }; main "$@"` so a truncated `curl | bash` stream executes nothing.
2. **HTTPS-only transport**: Rejects `http://` URLs, HTTP redirects (`--proto-redir '=https'`), whitespace/control characters, and multiline version strings.
3. **PureEd25519 manifest signature**: Downloads `manifest.json` and `manifest.json.sig`, decodes 128-hex / Base64 (standard or URL-safe, padded or unpadded) / 64-byte raw binary into strictly 64 raw bytes, and verifies PureEd25519 over the exact raw bytes of `manifest.json` **before** parsing any JSON fields.
4. **Edition & SemVer enforcement**: Strictly requires `edition == "ce"` and stable `vX.Y.Z` (rejects `-rc`/`-beta`/`-alpha` pre-release versions unless `--allow-prerelease` is explicitly supplied).
5. **Existing-instance protection (including non-root `EACCES` guard)**:
   - Checks `/usr/local/bin/opshub-server`, systemd unit, `/etc/opshub/opshub-server.env`, `$DATA/{config.yaml,opshub.db,secret.key,node.id}`, **and** detects protected `0700 root:root` `$DATA` / `$ENV_DIR` directories that are unreadable/unsearchable as non-root (failing closed and requiring `sudo` instead of misclassifying them as fresh installs).
   - Runs `opshub-server version --json` to identify installed `edition` and `version`.
   - **Cross-edition block**: Any installed edition other than `ce` aborts untouched.
   - **Different-version block**: Any version mismatch (upgrade or downgrade) or legacy binary without `version --json` (e.g. `v2.0.0`) aborts untouched and directs the operator to the protected Web UI upgrade flow (**设置 → 版本、更新与授权**), preserving maintenance-window quiescing, consistent DB backups, and 45s automatic rollback.
   - **Same-version idempotent reinstall**: Allowed only when both `edition` and `version` match, delegating to `install-server.sh` which preserves existing databases (including external PostgreSQL without local `opshub.db`), `config.yaml`, `secret.key`, `node.id`, and `/etc/opshub/opshub-server.env`.
6. **Archive & inner checksum integrity + anti-tar-slip**:
   - Verifies downloaded `.tar.gz` exact byte `size` and `sha256` against the verified `manifest.json`.
   - Uses `umask 077`, canonical absolute `0700` `mktemp -d`, and `trap cleanup EXIT INT TERM HUP`.
   - Before extraction, checks member types and paths using `tar -tvzf` and `tar -tzf`. Allows the Server, installers, Agent binaries and checksums, and the release notices described below. Rejects links, special files, unsafe paths, duplicate entries, and AppleDouble or `.DS_Store` metadata.
   - Verifies inner `SHA256SUMS` (must cover `opshub-server`, `install-server.sh`, and any release notices), `opshub-server.sha256`, and `agents/*.sha256` via `sha256sum -c` / `shasum -a 256 -c` when present. Archives with release notices require `SHA256SUMS`.
7. **Safe pipe `sudo` escalation & zero-arg UX**:
   - Runs directly if `uid == 0`; otherwise checks `sudo -n true`, falls back to `sudo ... </dev/tty` when a controlling terminal is available, and fails closed in non-interactive pipes without passwordless sudo with an explicit `curl ... | sudo bash` hint (never reads passwords from script pipe `stdin`).
   - Zero-argument invocation automatically passes `--listen :8080` to `install-server.sh`, lands cleanly in Web `/setup` first-time wizard, and prints the detected host URL (`http://<host-ip>:8080/setup`, bracketing IPv6 addresses as `http://[2001:db8::1]:8080/setup`) and one-time `Setup Token`.

### CE offline archive contents and build

Each new archive includes `LICENSE`, `NOTICE`, and the tracked files under `third_party/notices/`. The inventory at `third_party/notices/manifest.json` in Git is packaged as `third_party/notices/inventory.json` with the same bytes. The other notice paths are unchanged. This reserves the basename `manifest.json` for the external signed release manifest used by older upgrade clients.

From a clean release checkout, run `make release VERSION=v2.1.2 RELEASE_OUTPUT=bin/release-v2.1.2-ce` with the approved `CE_RELEASE_PUBKEY_HEX`, Go, pnpm and Python 3. Use `PNPM='corepack pnpm'` with Corepack. The Make target builds for Linux amd64 and arm64, embeds the checkout's abbreviated commit in the binaries, and generates both offline archives, their checksum files and the unsigned release manifest in a new directory. Package metadata and release notes come from `deploy/ce-release.json`. Retain the generated manifest bytes for detached signing.

## 4. Usage

*(Active once reviewed, QA-verified on Linux VMs, and merged to public `gnmsss/opshub` `main`)*

```bash
# Default installation: listens on :8080 and starts Web /setup wizard
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash

# Automatic HTTPS with Let's Encrypt (ports 80 + 443)
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --domain ops.example.com

# Pin a specific stable version and custom data directory
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --version v2.1.0 --listen :8080 --data /var/lib/opshub

# Use an HTTPS mirror replacing https://github.com/
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --mirror https://mirror.example.com --listen :8080
```

### Custom TLS & Advanced Path Overrides

- **Custom TLS certificate/key**: For manual TLS instead of `--domain` Let's Encrypt, set `OPSHUB_TLS_CERT` and `OPSHUB_TLS_KEY` in `/etc/opshub/opshub-server.env` (or pass `--tls-cert` / `--tls-key` in an existing unit's `ExecStart`, which `install-server.sh` automatically preserves across same-version reinstalls). When `OPSHUB_TLS_CERT` and `OPSHUB_TLS_KEY` are set in the caller environment, `install.sh` also forwards them across `sudo` so `install-server.sh` reports `https://` accurately.
- **Path overrides**: `OPSHUB_BIN`, `OPSHUB_UNIT`, `OPSHUB_ENV_DIR`, `OPSHUB_ENV_FILE`, and `OPSHUB_DISPLAY_HOST` are respected by both `install.sh` and `deploy/install-server.sh` and forwarded across `sudo`.

## 5. Automated Test Coverage

- CE E2E suite ([`deploy/install_bootstrap_test.go`](install_bootstrap_test.go)): `go test -race -count=1 ./deploy/...`
- Tests patch only a temporary copy of `install.sh` inside `t.TempDir()` to point at local `httptest.NewTLSServer` + ephemeral Ed25519 keys, while also asserting against the **untouched production `install.sh`** that it embeds the exact production CE key and contains zero test-override hooks.
