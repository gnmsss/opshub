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
  - **Managed runtimes** for PHP-FPM, Node.js, Python and Java. An instance can select a version from the runtime catalog below.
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

### What's new in v2.1.2

The server views show separate public and private IP addresses. A v2.1.2 Agent reports a verified public interface address or one from cloud instance metadata. The public column shows `-` when no public observation is available. Private NAT and loopback addresses are excluded from the public column. A trusted public connection source for an older Agent is labeled separately.

**Websites & SSL Certificates** lists existing host Nginx domains, HTTP reverse-proxy routes, layer-4 `stream` and SNI listeners, and public leaf certificates with their expiry dates. The discovered inventory and sanitized previews are read-only. Configuration editing applies to OpsHub-managed sites.

---

## Quick Start

### Install the CE Control Plane

Run the following on the Linux server that will host the Web console. The bootstrap requires `systemd` and Linux `amd64` or `arm64`. Its target distributions include Ubuntu 20.04/22.04/24.04, Debian 11/12, and Rocky Linux 8/9. Use `curl` or `wget`, standard archive and checksum tools, and OpenSSL with Ed25519 `-rawin` support or Python 3 with `cryptography`. The bootstrap verifies the signed release manifest and archive. [Installer verification and options](./deploy/INSTALL_BOOTSTRAP_DESIGN.md)

```bash
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash
```

The default installation uses the signed stable CE release marked Latest on GitHub and listens on HTTP port `8080`. Use `--domain` for Let's Encrypt HTTPS once DNS points at the host and ports 80 and 443 are open.

```bash
# Install with automatic HTTPS.
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --domain ops.example.com

# Pin a published release and choose a data directory.
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --version v2.1.2 --listen :8080 --data /srv/opshub

# Pass the version to the privileged installer through its environment.
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo env OPSHUB_VERSION=v2.1.2 bash
```

The installer also accepts `--mirror https://mirror.example.com` or `OPSHUB_GITHUB_MIRROR` to replace the GitHub download base with an HTTPS mirror. Pass environment values on the `sudo env … bash` side of the pipe. For your own TLS certificate with `--listen`, set `OPSHUB_TLS_CERT` and `OPSHUB_TLS_KEY` in the server's systemd environment.

### Initialize the Web Console

Open the `/setup` URL printed by the installer and enter the separately printed one-time Setup Token. Use a current Chrome, Edge, Safari, or Firefox browser. If a wildcard listener prints a host placeholder, substitute the server address your browser can reach. While setup is pending, a local administrator can read the token with `sudo cat /var/lib/opshub/setup.token`. The systemd install defaults to `/var/lib/opshub`. With `--data`, use `setup.token` in your chosen directory instead.

Choose local SQLite or external PostgreSQL, then create the initial administrator. Setup writes `config.yaml` in the same data directory and consumes the token. If you start `opshub-server` directly from the source build below, the command uses `./data`.

### Connect a Managed Server

The control plane hosts the console. Each managed server runs an Agent that connects outbound to the control plane and uses a mutual-TLS tunnel. In the console, open **Servers → Add Server**, generate the one-time enrollment command, and run that command on the managed server. The command uses the control plane's own `/install.sh` and verifies the matching Agent binary checksum. It uses a separate token from the Setup Token. The Agent installer saves its registration in `/etc/opshub/agent.json`.

For a server without Internet access, transfer the matching Agent binary and its checksum from the release package's `agents/` directory. The Agent still needs a route to the control plane for registration and ongoing operation. Use the enrollment token from the console with the manual registration commands below.

### Install Offline or Upgrade an Existing Installation

For a **fresh offline installation**, download the archive and its `.sha256` sidecar for your architecture. Transfer both files and verify the archive and the extracted files before running the service installer. The example uses `linux/amd64`. On `linux/arm64`, set `archive` to `opshub-offline-v2.1.2-linux-arm64.tar.gz`. [CE v2.1.2 release](https://github.com/gnmsss/opshub/releases/tag/v2.1.2)

```bash
archive=opshub-offline-v2.1.2-linux-amd64.tar.gz
sha256sum -c "$archive.sha256" &&
tar -xzf "$archive" &&
cd "${archive%.tar.gz}" &&
sha256sum -c SHA256SUMS &&
sudo ./install-server.sh --listen :8080 --data /var/lib/opshub
```

The bootstrap supports fresh installs and same-version CE reinstalls with the existing data preserved. For a version change, open **Settings → Version, Updates & License** and choose the online upgrade or upload the matching archive, `manifest.json`, and `manifest.json.sig`. Verify the release's minimum source version and migration notes before upgrading, and keep a consistent backup of the control-plane data directory and database. The upgrade flow takes its own pre-switch snapshot and can roll back when the new process fails its health check. [Release acceptance](./docs/RELEASE-ACCEPTANCE.md) · [Backup verification](./docs/LEGACY-BACKUP-VERIFY.md)

### Build from Source

Use Go 1.26.5 and Node.js 22.12 or newer with pnpm via Corepack.

```bash
cd web
corepack pnpm install --frozen-lockfile
corepack pnpm build
cd ..

CGO_ENABLED=0 go build -trimpath -o bin/opshub-server ./cmd/server
CGO_ENABLED=0 go build -trimpath -o bin/opshub-agent ./cmd/agent
./bin/opshub-server serve --listen :8080 --data ./data
```

To reset the administrator password for that data directory:

```bash
./bin/opshub-server reset-password --data ./data --username admin
```

To register a manually transferred or built Agent, run the following from a Bash shell on the managed host, using the binary's local path. Enter only the Agent enrollment token generated in the console.

```bash
read -rsp 'Agent enrollment token: ' OPSHUB_ENROLLMENT_TOKEN
printf '\n'
./bin/opshub-agent register --server https://ops.example.com --token "$OPSHUB_ENROLLMENT_TOKEN" --config ./agent.json
unset OPSHUB_ENROLLMENT_TOKEN
./bin/opshub-agent run --config ./agent.json
```

## Managed Runtime Catalog

| Runtime | Versions listed in the console | Installation modes |
|---|---|---|
| PHP-FPM | 7.4, 8.1, 8.2, 8.3, 8.4 | Docker FPM images and adoption of an existing host FPM service |
| Node.js | 18, 20, 22 | Docker images and prepared native binaries |
| Python | 3.10, 3.11, 3.12, 3.13 | Docker images and native Python via `uv`, with project virtual environments |
| Java | 8, 11, 17, 21 | Docker Eclipse Temurin images and prepared native Temurin binaries |

The catalog supports selecting runtime versions for managed instances. Availability and multi-version deployment depend on the host's packages or images, architecture, and instance ports. PHP management covers FPM and its `php.ini`. Configure command-line PHP and Composer separately for your application.

Upstream maintenance as of 2026-11-28. PHP 7.4 and 8.1 are end of life, 8.2 and 8.3 receive security fixes, and 8.4 is in active support. Node.js 18 and 20 are end of life, while 22 is in Maintenance LTS. Python 3.10 is end of life, and 3.11 through 3.13 receive security fixes. Temurin 8, 11, 17, and 21 are LTS branches. [PHP support](https://www.php.net/supported-versions.php) · [PHP end-of-life branches](https://www.php.net/eol.php) · [Node.js schedule](https://github.com/nodejs/Release) · [Python](https://devguide.python.org/versions/) · [Eclipse Temurin](https://adoptium.net/support/)

A tested matrix is pending for additional legacy versions, installation sources and architectures, side-by-side operation, and app-specific switching and rollback.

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
