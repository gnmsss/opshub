<div align="center">

# OpsHub Community Edition

**One Console, All Servers · 一个控制台，统一管理你的所有 Linux 服务器**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20amd64%20%7C%20arm64-success)](https://github.com/gnmsss/opshub/releases)

[English](./README.md) | **简体中文**

[核心特性](#核心特性) · [快速开始](#快速开始) · [架构与安全设计](#架构与安全设计) · [版本对比（CE vs EE）](#版本对比ce-vs-ee) · [开源协议](#开源协议)

</div>

---

**OpsHub** 是一款面向现代 Linux 服务器的轻量级统一运维管理面板。基于 Go 与 React 构建，它兼具**单机日常运维效率**与**单中心多机统一管控架构**——通过单一静态二进制控制面与轻量出站 Agent（mTLS 双向认证，被管机零入站端口），让你在一个现代化的深浅双色 Web 控制台中，统一完成多台服务器的监控、终端、文件、网站、多语言运行环境、SSL 证书、Docker/Compose、数据库、备份、防火墙、计划任务与自动告警运维。

---

## 核心特性

- **单中心多机管控 · 零入站端口**：
  - 控制面单端口复用 HTTP/2 与 gRPC，被管节点由轻量 Agent 主动出站建立 **mTLS 双向认证**反向隧道，无需在被管服务器开放任何额外入站管理端口（天然适配内网、NAT 与多云环境）。
  - 同时支持**免 Agent SSH**（严格 Ed25519 Host Key Pin）模式纳管与平滑接入。
- **单二进制极速交付 · Web `/setup` 初始化向导（SQLite & PostgreSQL）**：
  - 纯 Go（`CGO_ENABLED=0`）静态编译并通过 `go:embed` 内嵌前端产物，原生支持 `linux/amd64` 与 `linux/arm64`。
  - 首次启动进入一次性 Setup Token 保护的 **Web `/setup` 引导向导**，支持开箱即用的内置 **SQLite（WAL 模式）** 或外置 **PostgreSQL** 数据库连接预检、原子落盘 `config.yaml` 与创建初始管理员（亦支持无人值守自动化部署）。
- **控制面在线 / 离线签名升级与失败自动回滚**：
  - 内置控制面版本升级引擎，支持**在线检测新版**与**离线包上传升级**，全链路执行 `manifest.json` + Ed25519 `manifest.json.sig` 验签、SHA-256 完整性校验与新二进制自检探针。
  - 升级过程启用写操作维护静默屏障、升级前数据库与程序原子备份、独立 `upgrade-supervisor` 接管切换，并在新版本健康探针失败时**自动回滚恢复**。
- **网站管理、SSL 证书与免编译多语言运行环境**：
  - 支持 Docker Nginx 与宿主机原生 Nginx 托管，内置在线配置编辑（保存前自动执行 **`nginx -t` 预检，语法错误自动回滚**不破坏线上配置）、常用伪静态规则与实时 `tail -f` 日志流。
  - 支持 Let's Encrypt **HTTP-01** 与 **DNS-01 通配符证书**（阿里云 DNS / 腾讯云 DNSPod / Cloudflare）自动签发续期与线上 TLS 握手巡检。
  - **托管运行环境**包括 PHP-FPM、Node.js、Python 和 Java。每个实例可使用下方目录列出的版本。
- **全栈容器、数据库与应用商店**：
  - 跨主机容器全生命周期管理、可视化新建单容器、Compose 在线新建/编辑 `docker-compose.yml` 与停机留存、镜像流式拉取、网络/数据卷与私有 Registry 管理。
  - 内置 **30+ 常用应用商店模板**与独立「已安装应用」台账。
  - 支持 **MySQL / MariaDB（含 MariaDB 11+ CLI 兼容）/ PostgreSQL / Redis / MongoDB 7+** 纳管，内置安全分页**在线 SQL 工作台**（自动 `LIMIT 500` 保护）与非阻塞 **Redis `SCAN` 浏览器**（严禁 `KEYS *`）。
- **日常运维与安全底线全含**：
  - 主机多磁盘分区 / Inode / IO 监控、`systemd` 服务控制与 `journalctl` 日志、进程与监听端口、`apt` / `dnf` 软件源安全补丁更新。
  - CodeMirror 语法高亮文件编辑器（支持保存前 Diff）、压缩解压、回收站、3×3 `rwx` 权限矩阵、跨机文件推送。
  - 多标签 Web PTY 终端（快捷命令片段、SFTP 侧边栏、多机同步广播输入）。
  - 系统防火墙（自动适配 **UFW / firewalld / iptables**，内置 SSH 与面板端口防自锁保护）、SSH 加固（`sshd -t` 校验 + 无授权公钥防锁）、Fail2ban 防爆破。
  - 标准 5 段 Cron 计划任务；本地与 S3 / MinIO / 阿里云 OSS / 腾讯云 COS 备份（整站一键备份 + 恢复前 **SHA-256 防篡改校验**）。
  - 事件驱动自动告警引擎 + **7 大通知渠道**（SMTP / 企业微信 / 飞书 / 钉钉 / Telegram / 阿里云短信 / 腾讯云短信）UI 一键测通。
  - **TOTP 2FA 双因素认证**、登录 IP 白名单、自定义安全入口路径、在线会话管理、操作审计多维筛选与 UTF-8 BOM CSV / JSON 导出。
- **现代深浅双色运维台**：
  - 默认「深石板暗色」主题，支持「冰川云浅色」与跟随系统无缝切换；扁平 8-Tab 单机工作台与 **`⌘K` 全局命令面板**，界面简洁无冗余横幅干扰。

---

### v2.1.2 更新

主机页面分列展示公网与内网 IP。v2.1.2 Agent 从经过校验的网卡地址或云实例元数据获取公网地址，缺少公网观测时显示 `-`。NAT 内网地址和回环地址不进入公网列。旧版 Agent 的受信公网连接来源会单独标记。

**「网站与 SSL 证书」**会列出宿主机已有 Nginx 域名、HTTP 反代路由、四层 `stream` 和 SNI 监听，以及公开叶证书与到期时间。发现清单和脱敏配置预览均为只读，配置编辑适用于 OpsHub 托管站点。

---

## 快速开始

### 安装 CE 控制面

在运行 Web 控制台的 Linux 主机上执行下方命令。安装脚本要求 `systemd` 和 Linux `amd64` 或 `arm64`，目标发行版包括 Ubuntu 20.04/22.04/24.04、Debian 11/12、Rocky Linux 8/9。需要 `curl` 或 `wget`、常用解包和校验工具，以及支持 Ed25519 `-rawin` 的 OpenSSL 或带 `cryptography` 的 Python 3。脚本会验证发行清单签名及压缩包完整性。[安装脚本校验与参数](./deploy/INSTALL_BOOTSTRAP_DESIGN.md)

```bash
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash
```

默认安装 GitHub 标记为 Latest 的已签名 CE 稳定版，使用 HTTP 监听 `8080` 端口。域名已解析到该主机且开放 80 和 443 端口时，可以用 `--domain` 启用 Let's Encrypt HTTPS。

```bash
# 安装并启用自动 HTTPS。
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --domain ops.example.com

# 指定已发布版本与自定义数据目录。
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --version v2.1.2 --listen :8080 --data /srv/opshub

# 通过环境变量将版本传给提权后的安装脚本。
curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo env OPSHUB_VERSION=v2.1.2 bash
```

可用 `--mirror https://mirror.example.com` 或 `OPSHUB_GITHUB_MIRROR` 将 GitHub 下载入口替换为 HTTPS 镜像。在管道的 `sudo env … bash` 一侧传递环境变量。使用 `--listen` 并自备 TLS 证书时，在控制面的 systemd 环境中设置 `OPSHUB_TLS_CERT` 和 `OPSHUB_TLS_KEY`。

### 首次初始化 Web 控制台

在最新版 Chrome、Edge、Safari 或 Firefox 中打开安装脚本输出的 `/setup` 地址，并填写单独输出的一次性 Setup Token。若通配监听地址显示主机占位符，请替换成浏览器可访问的服务器地址。尚未完成初始化时，本机管理员可执行 `sudo cat /var/lib/opshub/setup.token` 获取 Token。systemd 安装默认数据目录为 `/var/lib/opshub`。如果传入了 `--data`，请读取所选目录中的 `setup.token`。

选择本地 SQLite 或外置 PostgreSQL，然后创建初始管理员。初始化会在同一数据目录生成 `config.yaml` 并使 Token 失效。按下文从源码启动控制面时，示例使用 `./data`。

### 接入受管服务器

控制面提供 Web 控制台。受管服务器上的 Agent 主动连接控制面，通过 mTLS 隧道通信。在控制台打开 **「服务器 → 添加服务器」**，生成一次性接入命令，并在目标服务器运行。该命令使用控制面自己的 `/install.sh`，并校验对应架构的 Agent 二进制。Agent 接入 Token 与首次初始化的 Setup Token 独立。Agent 安装脚本会将注册配置保存到 `/etc/opshub/agent.json`。

目标主机无法访问互联网时，可从发行包中转移 `agents/` 下对应架构的二进制与校验文件。Agent 注册和持续运行仍需连通控制面。使用控制台生成的接入 Token，按下方命令手动注册。

### 离线安装或升级现有实例

**全新离线安装**时，下载对应架构的压缩包和 `.sha256` 文件。转移后先核验压缩包及解包文件，再执行服务安装脚本。以下以 `linux/amd64` 为例。在 `linux/arm64` 上，将 `archive` 设为 `opshub-offline-v2.1.2-linux-arm64.tar.gz`。[CE v2.1.2 发行页](https://github.com/gnmsss/opshub/releases/tag/v2.1.2)

```bash
archive=opshub-offline-v2.1.2-linux-amd64.tar.gz
sha256sum -c "$archive.sha256" &&
tar -xzf "$archive" &&
cd "${archive%.tar.gz}" &&
sha256sum -c SHA256SUMS &&
sudo ./install-server.sh --listen :8080 --data /var/lib/opshub
```

一键脚本支持全新安装和保留原数据的同版本 CE 重装。变更版本时，进入 **「设置 → 版本、更新与授权」** 执行在线升级，或上传同一发行版的压缩包、`manifest.json` 和 `manifest.json.sig`。升级前核对最低起始版本和迁移说明，并保留控制面数据目录及数据库的一致性备份。升级流程会在切换前生成快照，并可在新进程健康检查失败时回滚。[版本验收](./docs/RELEASE-ACCEPTANCE.md) · [备份核验](./docs/LEGACY-BACKUP-VERIFY.md)

### 从源码构建

使用 Go 1.26.5、Node.js 22.12 或更新版本，并通过 Corepack 运行 pnpm。

```bash
cd web
corepack pnpm install --frozen-lockfile
corepack pnpm build
cd ..

CGO_ENABLED=0 go build -trimpath -o bin/opshub-server ./cmd/server
CGO_ENABLED=0 go build -trimpath -o bin/opshub-agent ./cmd/agent
./bin/opshub-server serve --listen :8080 --data ./data
```

重置该数据目录的管理员密码时，使用以下命令。

```bash
./bin/opshub-server reset-password --data ./data --username admin
```

注册手动转移或编译的 Agent 时，在受管服务器的 Bash 终端执行以下命令，并按实际位置替换二进制路径。输入控制台生成的 Agent 接入 Token。

```bash
read -rsp 'Agent enrollment token: ' OPSHUB_ENROLLMENT_TOKEN
printf '\n'
./bin/opshub-agent register --server https://ops.example.com --token "$OPSHUB_ENROLLMENT_TOKEN" --config ./agent.json
unset OPSHUB_ENROLLMENT_TOKEN
./bin/opshub-agent run --config ./agent.json
```

## 运行环境目录

| 运行环境 | 控制台列出的版本 | 安装方式 |
|---|---|---|
| PHP-FPM | 7.4、8.1、8.2、8.3、8.4 | Docker FPM 镜像，或纳入宿主机已有 FPM 服务 |
| Node.js | 18、20、22 | Docker 镜像，或已准备好的本机二进制 |
| Python | 3.10、3.11、3.12、3.13 | Docker 镜像，或由 `uv` 安装本机 Python 并使用项目虚拟环境 |
| Java | 8、11、17、21 | Docker Eclipse Temurin 镜像，或已准备好的本机 Temurin 二进制 |

可为托管实例选择目录内版本。供应情况和多版本部署取决于目标主机的软件包或镜像、架构以及实例端口。PHP 面板功能覆盖 FPM 与 `php.ini`，命令行 PHP 和 Composer 由应用单独配置。

上游维护状态截至 2026-11-28。PHP 7.4、8.1 已停止维护，8.2、8.3 仅接收安全修复，8.4 仍处于活跃支持阶段。Node.js 18、20 已停止维护，22 处于维护期 LTS。Python 3.10 已停止维护，3.11 至 3.13 仅接收安全修复。Temurin 8、11、17、21 属于 LTS 分支。[PHP 支持状态](https://www.php.net/supported-versions.php) · [PHP 停止维护分支](https://www.php.net/eol.php) · [Node.js 发布计划](https://github.com/nodejs/Release) · [Python](https://devguide.python.org/versions/) · [Eclipse Temurin](https://adoptium.net/support/)

更多旧版的兼容范围、可信安装源与架构、多版本共存，以及按应用切换和回滚，仍待实测矩阵确认。

---

## 架构与安全设计

- **内置 mTLS 私有 CA 与出站反向隧道**：控制面内置私有 CA，为每台 Agent 签发独立双向认证客户端证书并支持轮换与吊销；Agent 安装与在线升级强制校验制品 **SHA-256** 摘要，并可通过 `--disable-legacy-agent-auth` 全局强制仅允许 mTLS 接入。
- **全量凭据 AES-256-GCM 密文落库**：所有敏感机密（SSL 私钥、ACME 账户密钥、DNS-01 API Token、数据库/SSH/S3/通知凭据、TOTP 2FA 密钥）统一采用绑定上下文的 **AES-256-GCM** 加密存储。
- **Fail-Closed 操作审计**：关键写请求与登录事件先持久落审计盘再执行业务处理器（审计存储不可用时直接返回 `503` 拒绝写入），支持按操作人、模块、目标、状态与时间范围多维筛选，并导出带 UTF-8 BOM 的 CSV / JSON。
- **跨进程迁移锁与严格本地权限**：SQLite Schema 迁移在打开数据库前获取排他性跨进程文件锁（`<db>.migrate.lock`）；控制面与安装脚本强制将数据目录权限收敛为 **`0700`**，并将本地数据库及相关文件（`opshub.db`、`-wal`、`-shm`、`.migrate.lock`）与主密钥文件严格限制为 **`0600`**。

---

## 版本对比（CE vs EE）

本仓库仅包含 **OpsHub Community Edition（CE，社区开源版）** 源代码。**OpsHub Enterprise Edition（EE）** 为独立商业产品，提供企业级扩展能力与商业技术支持，其专有源码不在本仓库中。

- **官方 CE 发行版默认配置**：官方社区版发行包默认支持纳管 **3 台服务器 + 1 个管理员席位**（支持额外创建不限数量的只读观察员账号）。
- **存量永不锁死承诺**：软件软上限**仅拦截新增扩容操作**（如接入第 4 台受管主机或新增第 2 个管理员席位）；**绝不锁死任何存量主机的监控、Web 终端、文件管理、服务启停、备份恢复、数据导出与删除节点操作**。

| 产品领域 | 社区版 CE（本仓库） | 企业版 EE（独立商业产品） |
|---|---|---|
| **主机与管理员配额** | **3 台主机 + 1 管理席位**（存量永不锁死） | 无主机数限制 · 多管理员与团队席位 |
| **多机资产与接入** | Agent mTLS 接入与在线升级回滚、分组标签、免 Agent SSH、批量命令与单机文件推送 | 分批滚动编排、失败自动熔断、维护窗口约束、批量文件分发校验回滚 |
| **监控与系统维护** | 多磁盘分区 / IO / Inode、`systemd` 服务、进程与端口、`apt` / `dnf` 安全补丁 | 长周期监控归档、Prometheus Exporter & Remote Write、多组织 SLA 驾驶舱 |
| **网站与 SSL 证书** | Nginx 在线配置与 `nginx -t` 自动回滚、实时日志、PHP/Node/Python/Java 免编译托管、HTTP-01 & DNS-01 通配符、基础限流与 TLS 巡检 | 企业级网站 WAF（CC / SQLi / XSS 拦截报表）、目录防篡改锁、跨机证书自动批量分发 |
| **容器与应用商店** | 跨机容器与可视化创建、Compose 在线编排、网络/数据卷/私有仓库、30+ 内置模板与已装台账 | Compose 变更审批票据与健康探针自动回滚、企业私有 Git 应用模板库 |
| **数据库与备份** | MySQL / MariaDB 11 / PostgreSQL / Redis / MongoDB 7、在线 SQL（`LIMIT 500`）与 Redis `SCAN`、慢查询、整站与 4 类备份恢复（SHA-256 校验） | 可视化参数调优建议与主从监控、备份端到端静态加密、增量快照与跨云自动恢复演练 |
| **安全中心与终端** | 防火墙（UFW / firewalld / iptables 防自锁）、SSH 加固、Fail2ban、多标签 Web PTY 终端（片段 / SFTP / 广播） | **Web 终端全量录像回放与高危命令拦截**、CIS / 等保 2.0 多机安全基线体检 |
| **告警与通知** | 自动告警规则引擎 + 7 大渠道（SMTP / 企微 / 飞书 / 钉钉 / Telegram / 阿里云与腾讯云短信）UI 一键测通 | 跨团队告警路由、On-Call 值班排班表、分级超时升级与 MTTA / MTTR SLA 统计 |
| **权限、审批与合规** | TOTP 2FA、IP 白名单、自定义安全入口、在线会话、基础多用户（管理员 / 只读）、审计筛选与导出 | **多组织/项目/资源组隔离、细粒度 RBAC + 职责分离（SoD）、高危变更在线审批流与 JIT 临时提权、企业 SSO（OIDC / SAML / LDAP / IM 目录同步）、防篡改审计哈希链与 SIEM 实时推送** |
| **部署架构与在线升级** | 单二进制 + Web `/setup` 向导（SQLite WAL 或外置 PostgreSQL）、控制面在线/离线签名升级与自动回滚、深浅双色现代运维台 | **控制面多副本无状态 HA（外置 PostgreSQL 16 + Peer mTLS 转发，零外部队列依赖）、HA 集群协调升级、品牌白标定制与全离线政企交付包** |

---

## 开源协议

本仓库中的 OpsHub Community Edition 源代码依据 **[GNU Affero General Public License v3.0（AGPL-3.0）](./LICENSE)** 许可开源。完整法律条款见 [`LICENSE`](./LICENSE)，法定署名与出处声明见 [`NOTICE`](./NOTICE)。

依据 GNU AGPL v3.0（含第 7 条允许的附加声明），使用或基于本项目二次开发时**必须严格遵守以下核心条款**：

1. **严禁基于本开源代码二次开发闭源软件或闭源网络服务（AGPL-3.0 第 5、6、13 条）**：
   - **绝对不允许**任何个人或机构拿本开源代码进行修改、集成或二次开发后做成闭源/专有软件进行分发或运营。
   - 任何基于本项目的修改版本、分支或衍生作品，**必须同样以 GNU AGPL v3.0 协议完整开源**并提供对应的全部源代码。
   - 即使不对外分发安装包或二进制文件，只要将修改后的版本部署在服务器上并通过网络向用户提供交互式服务（如 SaaS、托管运维平台等），也必须依法向所有网络用户公开修改后的完整源代码（AGPL-3.0 第 13 条）。
2. **二次开发开源必须保留版权并明确标明出处来源（AGPL-3.0 第 4、5(a)/(c)、7(b) 条）**：
   - 如果您基于 OpsHub 进行二次开发并开源发布，**必须完整保留**原始版权声明、[`LICENSE`](./LICENSE) 文件与 [`NOTICE`](./NOTICE) 文件，不得删除或篡改。
   - 必须显著标明您的修改内容与日期，并在派生项目的 `README`、开源协议/声明文件及界面「关于」/版权声明处**明确写明本软件源自 OpsHub Community Edition（`https://github.com/gnmsss/opshub`）**。
3. **不授予商标与品牌使用权（AGPL-3.0 第 7(e) 条）**：
   - 本开源协议仅授予源代码的使用许可，**不授予「OpsHub」名称、官方 Logo 及相关品牌标识的商标使用权**。修改后的二次分发版本或第三方托管服务必须移除或替换官方品牌标识，不得冒充官方发行版或暗示获得官方背书。
4. **免责声明与商业授权说明（AGPL-3.0 第 15、16 条）**：
   - 本开源软件按「现状（AS IS）」提供，不附带任何明示或默示担保。
   - 如确需进行不遵守 AGPL-3.0 开源义务的闭源商业集成，或使用独立闭源的 **OpsHub Enterprise Edition（EE）**，须另行获取正式商业书面授权。
5. **第三方开源依赖声明**：
   - 本项目包含或引用的第三方开源组件均遵守其各自原有许可证，完整许可清单详见 [`third_party/notices/`](./third_party/notices/)。
