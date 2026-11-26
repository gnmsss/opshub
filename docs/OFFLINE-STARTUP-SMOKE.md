# 离线隔离启动与登录 Smoke 验证

记录日期：2026-11-19。

## 结论与范围

本轮使用提交 `2b7eafa61daf1e72ff29ed9e3e8aa5f021e4908a` 的已跟踪构建输入，在本机独立 Docker 容器内完成一次合成账号的首页 HTML 与 HTTP API smoke。第二次编排执行退出码为 0；不是生产部署、真实通知发送、浏览器完整产品验收或全项目安全审计。

此前 macOS sandbox-exec 探针失败的记录仍见 `LOCAL-SMOKE-PREFLIGHT.md`。本次采用不同的、已实际验证的容器隔离路线，不把此前失败追认成成功。

## 构建输入与证据

- Go 1.26.5 darwin-arm64 官方归档 SHA256：`efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a`。重新逐文件核对解包工具链的 15,026 个普通文件。
- 只导出构建所需的已跟踪源码、manifest 与必要嵌入文件；使用已核模块缓存，`go mod verify` 通过。`GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、`-mod=readonly`，未安装依赖或执行安装脚本。
- `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` 编译 Server 和两个独立标准库 helper。三者均静态检查为 ELF64 AArch64，无 `PT_INTERP`。
- 复用已验证的 26 个前端产物，逐文件摘要一致；其 manifest SHA256 为 `183d1bc0b1053998eff70237b6b4482b52a5556c0623578ee544387ca4b2b74f`。

最终执行产物 SHA256：

| 产物 | SHA256 |
| --- | --- |
| Server | `397fa8b3e34c10e1edcc6e4e42a6df4dbf9c897fabfe5e7c6aa12de952fd97e8` |
| 合成 probe | `14140eb90dd76f2b10a5ffbd6d698e5edcef83bcbb55a1ff67b426df18f60bd0` |
| HTTP client | `0e85ea16c421da7f72753b9ee66a4a6fa0f65efeb0963c25256a581bb9e5eb24` |
| Dockerfile | `2851048a848f83f95fbee30f62f8f88b9bb1ca3865312a379150edd1ce4b8fa7` |
| 最终编排脚本 | `ebb53d2f7ab551a50b7765d81c4e6f4cb9198ac2b2e859b53729863ad704f00c` |

本机临时证据目录：`$TMPDIR/opshub-linux-smoke-l5kbzo8n`。保留 `manifest.json`、helper 源码、构建日志、路由合成测试日志、`execution.log` 与 `execution-2.log`。manifest 内脚本的 “AST only / NOT EXECUTED” 字段是准备阶段说明，不代表后续执行状态；实际运行结果以两份执行日志及本节记录为准。证据目录不是发布包，也不包含需部署的账号或会话。

## 隔离与先验门槛

镜像仅 `FROM scratch` 加三个本地静态产物；无外部基础镜像、无 Dockerfile syntax frontend、无 RUN、无 pull/push。通过固定本机 Unix socket 访问 Engine，不读取用户 Docker 配置或凭据。

容器使用：

- `network=none`，无宿主端口、bind mount、SSH 目录或 Docker socket；非 root UID/GID `65532:65532`。
- 只读根文件系统、全部 capabilities 移除、`no-new-privileges`、独立 PID/UTS 和 private IPC。
- `/work` 为 64 MiB、0700、指定 UID/GID 的 tmpfs，带 `nosuid,nodev,noexec`。
- 256 MiB 内存/相同 memory-swap 上限、1 CPU、64 PID、nofile 1024、core 0、restart=no、日志驱动 none。
- 仅显式合成环境变量；账号密码只用于临时环境和内存请求，不输出到日志。Docker 自动提供的 hosts、hostname、resolv.conf 文件仍存在，因此不宣称“零挂载”。

先启动只等待的 probe 主进程，父编排精确 inspect 隔离参数，再单独执行 probe；全部规定标记通过后才启动 Server。probe 实际验证：

1. UID/GID、五类 capabilities 均为零及 NoNewPrivs。
2. 仅 loopback 接口、无 IPv4 路由；IPv6 仅允许 lo，默认路由仅接受 `RTF_REJECT` 且零 nexthop 的不可达占位项。该解析器另有 7 个合成正反例测试。
3. mountinfo 中 `/work` 确为带上述限制的 tmpfs；根目录写入返回 EROFS，tmpfs 合成文件可写、可读并删除。
4. 固定字节在 `127.0.0.1:18080` 上带 deadline 真实往返。
5. 路由门槛通过后，针对文档保留地址的 IPv4/IPv6 TCP 与 UDP connect 均要求 ENETUNREACH；超时不算通过。没有向真实公网服务发起验证。

## 实际项目检查

Server 使用新空临时数据库、合成 admin 密码、显式 IPv4 loopback 监听；域名与 TLS 文件为空，ACME 地址指向本容器 loopback 的未服务端口，通知测试保持默认关闭。

HTTP client 限定本地地址、禁代理/重定向、设时限，响应读取采用 limit+1 拒绝超限。实际检查：

- `/api/version` 返回 200，作为有限就绪观察；源码没有独立 `/health` 路由。
- `/` 返回 200 且有 HTML doctype，仅验证首页 HTML，不执行 JS/CSS 或浏览器交互。
- 未登录 `/api/auth/me` 返回 401；错误合成密码登录返回 401；正确合成密码登录成功，身份为新建 admin。
- `/api/audit-logs` 返回的 health 无 degraded，start/finish failure 与 last_failure_at 均为零。这不是审计故障注入或所有业务审计完整性验证。
- 通知 capability 的 enabled、authorized、available 均为 false。这不是发送 POST 拒绝测试，更不是实际发送验证。
- servers 与 notification-channels 均为空列表。
- 登出后 me 返回 401；另用无 Cookie Jar 的请求显式重放登出前的旧 cookie，仍返回 401，验证服务端会话撤销，而不只是客户端删 cookie。

## 首次失败与第二次成功

首次执行已成功构建、创建容器，但在严格 `config_Env` 检查失败；probe 检查与 Server 均未运行（`/probe --wait` 已作为容器 PID 1 启动，仅等待，未执行检查）。初版 Env 直接比对与实际返回不一致，未保存原始值，不能确定具体差项；依据 Docker 官方自动环境项说明，随后只显式固定合成 `PATH=/`、`HOSTNAME=opshub-smoke`，同步容器 Hostname，并将 Env 比较改为严格唯一键 map：忽略顺序，仍拒绝重复、未知键及值不符；诊断仅输出键名，不输出值。未放宽网络、文件或权限限制。

首次 `execution.log` 保留失败和两次容器/标签不存在确认，也保留保守的待核身份标记。第二次 `execution-2.log` 依次包含构建、精确隔离、合成 probe、首页/API smoke 成功，以及子/父清理两次不存在确认；本轮报告退出码为 0。

## 超时、清理与未验证事项

工作子进程有 70 秒工作时限，finally 独立重设 20 秒清理预算；独立父 watchdog 在 90 秒终止未结束 worker，总预算 110 秒，并再次清理。stop 失败不阻止对本批精确容器的删除；删除后核验容器 ID/name 不存在。只移除本批唯一镜像 tag，不按 IID 删除可能共用的镜像，不 prune。任何 worker 失败仍保留唯一 name/tag/label 待核，当前 404 不被解释为丢回执请求永远不会迟到完成，也不会重发。

容器删除后，本次合成数据库、密钥与会话所在 tmpfs 随之移除；没有挂载或操作真实用户数据。镜像 tag 已删除，但 Docker 缓存或自建静态镜像层可能保留，本轮没有清理全局缓存。

Server 仍有原有备份、证书续期、过期数据清理等后台循环；空数据库与本次短时隔离运行不验证真实任务、外部通知、Agent、SSH、数据库管理、ACME 或备份。Server 随容器 stop/删除终止，本次不验证其优雅关闭。无浏览器启动，不替代跨平台、生产 TLS、长期稳定性、完整功能或全项目安全验收。

## 官方设计依据

以下文档用于解释隔离与解析设计，不代替本机实测，也不是所用 Engine 或内核版本的安全证明：

- [Docker run：环境变量](https://docs.docker.com/engine/containers/run/#environment-variables)：自动环境项及显式环境设置。
- [Docker none 网络驱动](https://docs.docker.com/engine/network/drivers/none/)：网络隔离模式。
- [Docker base images / scratch](https://docs.docker.com/build/building/base-images/)：空基础镜像的构建方式。
- [Linux IPv6 route.c](https://github.com/torvalds/linux/blob/master/net/ipv6/route.c)：`fib6_null_entry_template` 的不可达占位路由语义。
- [Linux UAPI route.h](https://github.com/torvalds/linux/blob/master/include/uapi/linux/route.h)：`RTF_REJECT` 标记定义。上述 master 链接是设计依据，不表示已逐项匹配运行时内核源码版本。
