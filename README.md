<div align="center">

# OpsHub Community Edition

**One Console, All Servers**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20amd64%20%7C%20arm64-success)](https://github.com/gnmsss/opshub/releases)

**English** | [简体中文](./README.zh-CN.md)

[Key Features](#key-features) · [Quick Start](#quick-start) · [Architecture & Security](#architecture--security-design) · [Editions Comparison (CE vs EE)](#editions-comparison-ce-vs-ee) · [Licensing](#licensing)

</div>

---

**OpsHub** is a lightweight, unified operations panel for modern Linux servers. Built in Go and React, it combines single-host daily operations efficiency with a single-control-plane, multi-server architecture. A single static control-plane binary and lightweight outbound agents (using mutual-TLS reverse tunnels with zero inbound ports on managed hosts) let you manage monitoring, terminals, files, websites, multi-language runtimes, SSL certificates, Docker/Compose, databases, backups, firewalls, cron jobs, and automated alerting across all your servers from one modern dark/light Web console.

---

## Key Features

- **Single Control Plane, Multi-Server Management · Zero Inbound Ports**:
  - The control plane multiplexes HTTP/2 and gRPC on a single port. Managed hosts run a lightweight agent that dials outbound to establish **mTLS-authenticated** reverse tunnels—requiring **zero inbound management ports** on managed servers (ideal for private VPCs, NAT environments, and multi-cloud fleets).
  - Also supports **Agentless SSH** management with strict Ed25519 Host Key Pinning and seamless onboarding.
- **Single-Binary Delivery · Guided Web `/setup` Wizard (SQLite & PostgreSQL)**:
  - Pure Go (`CGO_ENABLED=0`) static binaries with the React frontend embedded via `go:embed`, natively built for `linux/amd64` and `linux/arm64`.
  - Runs out of the box with embedded **SQLite (WAL mode)** or an external **PostgreSQL** database—configured safely on first launch via a one-time setup-token protected **Web `/setup` wizard** (atomic `config.yaml` generation, live DB pre-flight test, and initial admin creation; also supports headless/automated installs).
- **Signed Control-Plane Online & Offline Upgrades with Automatic Rollback**:
  - Built-in control-plane upgrade engine supporting both **online release checks** and **air-gapped offline package uploads** (`manifest.json` + Ed25519 `manifest.json.sig` + SHA-256 + binary self-probe verification).
  - Coordinated maintenance write barrier, pre-upgrade DB & binary snapshots, detached `upgrade-supervisor` process, and **automatic rollback** if health probes fail after restart.
- **Websites, SSL Certificates & Compilation-Free Multi-Language Runtimes**:
  - Manages both Docker-based and native host Nginx deployments with an online configuration editor featuring automatic **`nginx -t` pre-flight validation and rollback** on syntax errors, built-in rewrite presets, and real-time `tail -f` log streaming.
  - Automated Let's Encrypt **HTTP-01** and **DNS-01 wildcard certificates** (Alibaba Cloud DNS, Tencent Cloud DNSPod, Cloudflare) with scheduled renewal and live TLS handshake inspection.
  - **Compilation-free hybrid multi-language runtimes**: multi-version PHP (pre-built multi-version FPM container images plus takeover of native distro-packaged FPM), Node.js LTS, Python (`uv`-managed isolated versions + `venv`), and Java (Eclipse Temurin JDK), all managed under `systemd` with host application directories directly visible to file management and backups.
- **Full-Stack Containers, Databases & App Store**:
  - Cross-host Docker container lifecycle management, visual single-container creation, online `docker-compose.yml` authoring/editing with stop-and-retain support, streaming image pulls, networks, volumes, and private registry management.
  - **30+ built-in App Store templates** with a dedicated Installed Apps inventory.
  - Manages **MySQL, MariaDB (including MariaDB 11+ CLI support), PostgreSQL, Redis, and MongoDB 7+**, complete with a paginated **Online SQL Console** (automatic `LIMIT 500` safeguard) and a non-blocking **Redis `SCAN` Browser** (never issues `KEYS *`).
- **Complete Daily Operations & Security Baseline**:
  - Multi-disk partition, inode, and I/O monitoring; `systemd` service control and `journalctl` log viewer; process and listening-port inspection; `apt` / `dnf` security patch updates.
  - CodeMirror syntax-highlighted file editor (with pre-save Diff), archive/extract, Recycle Bin, 3×3 `rwx` permission matrix, and server-to-server file push.
  - Multi-tab Web PTY terminal with reusable command snippets, integrated SFTP sidebar, and multi-host synchronized broadcast input.
  - Host firewall management (auto-detecting **UFW / firewalld / iptables** with built-in anti-lockout guards for SSH and panel ports), SSH hardening (`sshd -t` validation + no-authorized-key anti-lockout check), and Fail2ban intrusion protection.
  - 5-field Cron scheduler; local and S3 / MinIO / Alibaba OSS / Tencent COS backups (one-click full-site backups + **SHA-256 tamper-evident integrity verification** on restore).
  - Event-driven alerting engine with **7 notification channels** (SMTP, WeCom, Feishu, DingTalk, Telegram, Alibaba Cloud SMS, and Tencent Cloud SMS) and one-click UI connectivity tests.
  - **TOTP 2FA**, login IP allowlist, custom security entrance path, active session management, and multi-dimensional audit log filtering with UTF-8 BOM CSV and JSON export.
- **Modern Dark/Light Operations Console**:
  - Defaults to **Deep Slate Dark** with instant switching to **Glacier Cloud Light** or system theme; features a flat 8-tab single-host workbench and a **`⌘K` global command palette** free of noisy banner clutter.

---

## Quick Start

### Supported Environments

- **Control Plane & Managed Servers**: Ubuntu 22.04 / 24.04 LTS, Debian 12, Rocky Linux 9 / AlmaLinux 9 / RHEL 9 family (`linux/amd64`, `linux/arm64`)
- **Browsers**: Latest stable Chrome, Edge, Safari, or Firefox

### Option 1: One-Click Bootstrap Installer (Recommended)

Install OpsHub Community Edition with a single command on `linux/amd64` or `linux/arm64` (`systemd`; Ubuntu 20.04/22.04/24.04, Debian 11/12, Rocky Linux 8/9). No Go toolchain is required: `install.sh` verifies the exact raw bytes of `manifest.json` against the hardcoded production CE Ed25519 release public key (SHA-256 fingerprint `56c8ab7a67382b2813f4ade428e2bfbfd9f95fb3f659eb0f59c91d8315c67310`) before downloading and verifying the release archive. See [deploy/INSTALL_BOOTSTRAP_DESIGN.md](./deploy/INSTALL_BOOTSTRAP_DESIGN.md) for the full security model and options.

```bash
# Default install: listens on :8080 and prints the Web /setup URL & one-time Setup Token
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash

# Automatic HTTPS via Let's Encrypt (requires ports 80 and 443 and DNS pointing to this host)
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --domain ops.example.com

# Pin a specific stable release version or custom listen/data options
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --version v2.1.0 --listen :8080 --data /var/lib/opshub

# Optional HTTPS mirror replacing https://github.com/
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --mirror https://mirror.example.com
```

> **Existing-instance upgrade guard**: `install.sh` only permits fresh installs or same-version idempotent reinstalls. If a different version is already installed, it refuses to overwrite in place and directs you to **Settings → Version, Updates & License** in the Web console for protected upgrades with consistent backups and automatic rollback.

### Option 2: Official Release Package (Manual / Air-Gapped)

Download the release archive and `.sha256` checksum for your architecture from [GitHub Releases](https://github.com/gnmsss/opshub/releases):

```bash
# 1. Verify archive integrity (linux/amd64 example)
sha256sum -c opshub-v2.1.0-linux-amd64.tar.gz.sha256

# 2. Extract the release package
tar -xzf opshub-v2.1.0-linux-amd64.tar.gz
cd opshub-v2.1.0-linux-amd64

# 3. Install as a systemd service (requires root; choose HTTPS or HTTP mode)
# Automatic HTTPS via Let's Encrypt (opens ports 80 and 443):
sudo ./install-server.sh --domain ops.example.com

# Or plain HTTP (for evaluation or behind your own reverse proxy):
sudo ./install-server.sh --listen :8080 --data /var/lib/opshub
```

> **Bring-your-own TLS certificate**: When deploying with `--listen`, you can configure `OPSHUB_TLS_CERT` and `OPSHUB_TLS_KEY` via a systemd override (`systemctl edit opshub-server`), or pass `--tls-cert` and `--tls-key` directly when launching `opshub-server`.

Upon first installation, `install-server.sh` locks down directory permissions and prints the console URL together with a one-time setup token for the **Web `/setup` initialization wizard** (where you select SQLite WAL or external PostgreSQL, set your initial `admin` account, and generate `/var/lib/opshub/config.yaml`; headless installations can also pre-seed `config.yaml` or reset passwords anytime via `sudo /usr/local/bin/opshub-server reset-password --data /var/lib/opshub`). After signing in, open **Servers → Add Server** to generate a one-time mTLS agent install command and onboard target Linux hosts in seconds, or open **Settings → Version, Updates & License** to check for signed releases or upload offline upgrade bundles.

### Option 3: Build from Source

Prerequisites: Go `1.26+` (project targets `1.26.5`), Node.js `22+` with `pnpm` (`corepack enable`).

```bash
# 1. Build embedded frontend static assets
cd web
corepack pnpm install --frozen-lockfile
corepack pnpm build
cd ..

# 2. Compile static single binaries (opshub-server embeds web/dist)
CGO_ENABLED=0 go build -trimpath -o bin/opshub-server ./cmd/server
CGO_ENABLED=0 go build -trimpath -o bin/opshub-agent ./cmd/agent

# 3. Start the control plane locally (`serve` is the default subcommand)
./bin/opshub-server serve --listen :8080 --data ./data
```

Common server & agent CLI commands:

```bash
# Reset admin password
./bin/opshub-server reset-password --data ./data --username admin

# Register and run an agent manually
./bin/opshub-agent register --server https://ops.example.com --token <ONE_TIME_TOKEN>
./bin/opshub-agent run
```

---

## Architecture & Security Design

- **Private mTLS CA & Outbound Reverse Tunnels**: The control plane operates an embedded private CA that issues unique mutual-TLS client certificates to every agent with support for rotation and revocation. Agent installation and online upgrade verify binary **SHA-256** checksums, and `--disable-legacy-agent-auth` enforces mTLS-only authentication globally.
- **AES-256-GCM Encryption at Rest**: All sensitive secrets—SSL private keys, ACME account keys, DNS-01 API tokens, database/SSH/S3/notification credentials, and TOTP 2FA secrets—are encrypted at rest with context-bound **AES-256-GCM**.
- **Fail-Closed Audit Logging**: Critical write requests and authentication events persist audit intent before invoking business handlers (returning `503 Service Unavailable` if audit persistence fails), with multi-dimensional filtering and UTF-8 BOM CSV / JSON export.
- **Cross-Process Migration Lock & Hardened Storage Permissions**: SQLite schema migrations are serialized with an exclusive cross-process file lock (`<db>.migrate.lock`) acquired before opening the database. The control plane and installer enforce **`0700`** permissions on the data directory and **`0600`** permissions on local database files (`opshub.db`, `-wal`, `-shm`, `.migrate.lock`) and secret key material.

---

## Editions Comparison (CE vs EE)

This repository contains **OpsHub Community Edition (CE)** only. **OpsHub Enterprise Edition (EE)** is a separate commercial product with proprietary extensions and commercial support; EE source code is not included in this repository.

- **Official CE Release Defaults**: Official Community Edition distributions are configured for **3 managed hosts + 1 admin seat** (plus unlimited read-only observer accounts).
- **Non-Lockout Commitment for Existing Resources**: Soft limits **only gate incremental expansion** (such as enrolling a 4th managed host or creating a 2nd admin seat). Existing servers are **never locked out** of monitoring, Web terminal, file management, service control, backup & restore, data export, or node removal.

| Capability Area | Community Edition (CE · This Repository) | Enterprise Edition (EE · Separate Commercial Product) |
|---|---|---|
| **Host & Admin Quotas** | **3 managed hosts + 1 admin seat** (existing resources never locked out) | Unlimited managed hosts · multi-admin & team seats |
| **Multi-Host Fleet & Onboarding** | Agent mTLS onboarding & online upgrade/rollback, host groups/tags, Agentless SSH, batch commands, single-host file push | Phased rolling orchestration, failure circuit-breaking, maintenance windows, batch file distribution with checksum rollback |
| **Monitoring & System Maintenance** | Multi-disk partitions/IO/inodes, `systemd` services, processes & ports, `apt`/`dnf` security patches | Long-term metric archiving, Prometheus Exporter & Remote Write, multi-org SLA dashboards |
| **Websites & SSL Certificates** | Nginx config editor with `nginx -t` rollback, live logs, compilation-free PHP/Node/Python/Java runtimes, HTTP-01 & DNS-01 wildcards, rate limiting & TLS checks | Enterprise Web WAF (CC/SQLi/XSS mitigation & reports), directory anti-tamper lock, cross-host bulk certificate distribution |
| **Containers & App Store** | Cross-host containers & visual creation, online Compose editing, networks/volumes/private registries, 30+ built-in templates & installed inventory | Compose change approval tickets & health-probe auto-rollback, private Git enterprise app catalog |
| **Databases & Backups** | MySQL / MariaDB 11 / PostgreSQL / Redis / MongoDB 7, online SQL (`LIMIT 500`) & Redis `SCAN`, slow queries, full-site & 4 backup types with SHA-256 verified restore | Visual parameter tuning & replication monitoring, end-to-end backup encryption at rest, incremental snapshots & automated cross-cloud restore drills |
| **Security Center & Terminal** | Firewall (UFW / firewalld / iptables with anti-lockout), SSH hardening, Fail2ban, multi-tab Web PTY terminal (snippets, SFTP, broadcast) | **Full Web terminal session recording/replay & dangerous command blocking**, multi-host CIS / compliance security baselines |
| **Alerting & Notifications** | Automated alert rule engine + 7 notification channels (SMTP, WeCom, Feishu, DingTalk, Telegram, Alibaba/Tencent SMS) with one-click test | Cross-team alert routing, On-Call schedules, tiered escalation & MTTA/MTTR SLA analytics |
| **Access Control, Approvals & Compliance** | TOTP 2FA, IP allowlist, custom security entrance, active sessions, basic roles (admin / read-only), audit filtering & export | **Multi-org/project/resource-group isolation, fine-grained RBAC + Separation of Duties (SoD), high-risk change approvals & JIT elevation, Enterprise SSO (OIDC/SAML/LDAP/IM sync), tamper-evident audit hash chains & real-time SIEM streaming** |
| **Deployment Architecture & Upgrades** | Single binary + Web `/setup` wizard (SQLite WAL or PostgreSQL), signed online/offline control-plane upgrades with automatic rollback, modern dark/light console | **Stateless multi-replica control-plane HA (PostgreSQL 16 + peer mTLS forwarding, zero external queue), HA cluster-coordinated upgrades, white-label branding & air-gapped enterprise bundles** |

---

## Licensing

The OpsHub Community Edition source code in this repository is licensed under the **[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)**. See [`LICENSE`](./LICENSE) for the complete license text and [`NOTICE`](./NOTICE) for required legal and attribution notices.

Key terms under GNU AGPL v3.0 (including Additional Terms permitted by Section 7):

1. **No Closed-Source Derivative Works or Closed-Source Network Services (AGPL-3.0 §§ 5, 6, 13)**:
   - You are **strictly prohibited** from taking this open-source code, modifying or building upon it, and distributing or operating it as closed-source / proprietary software.
   - Any modified version, fork, or derivative work **must also be open-sourced under GNU AGPL v3.0** with its complete corresponding source code.
   - Even if you do not distribute binaries, running a modified version on a server and making it accessible to users over a network (e.g., SaaS, managed control panel, or hosted platform) legally requires you to provide the complete modified source code to all network users under AGPL-3.0 Section 13.
2. **Mandatory Source Attribution & Preservation of Legal Notices (AGPL-3.0 §§ 4, 5(a)/(c), 7(b))**:
   - If you fork or build an open-source derivative work based on OpsHub, you **must** preserve all original copyright notices, the [`LICENSE`](./LICENSE) file, and the [`NOTICE`](./NOTICE) file.
   - You **must** clearly state what changes were made and **prominently attribute the origin of the software to OpsHub Community Edition (`https://github.com/gnmsss/opshub`)** in your repository `README`, license/notice files, and product legal/about notices.
3. **No Trademark or Brand Rights Granted (AGPL-3.0 § 7(e))**:
   - This license grants rights strictly to the source code and **does not grant any rights to use the "OpsHub" name, official logos, or brand assets**. Modified redistributions or third-party hosted services must remove or replace official branding so they are not confused with official OpsHub releases.
4. **Commercial Licensing & Warranty Disclaimer (AGPL-3.0 §§ 15, 16)**:
   - This software is provided **"AS IS"** without warranty of any kind.
   - If your organization requires proprietary closed-source integration without AGPL-3.0 obligations, or wishes to use the separate proprietary **OpsHub Enterprise Edition (EE)**, a separate commercial license is required.
5. **Third-Party Licenses**:
   - Third-party open-source dependencies remain governed by their respective licenses. Complete third-party notices and license texts are provided in [`third_party/notices/`](./third_party/notices/).
