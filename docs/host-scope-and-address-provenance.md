# 主机作用域与地址来源

主机名称、IP 展示和操作目标分别有明确来源：操作始终使用服务器 ID，不能用连接 IP 作为身份或路由键。

## 地址

- Agent 从启用的接口采集地址，按真实接口名称排除已知的 loopback、容器网桥和隧道接口；保留 eth0、ens*、enp* 上的 VPC 地址，不按 172.16/12 等私网网段删除地址
- `transport_peer` 是真实连接对端，仅用于诊断；`remote_addr` 是可用连接来源，回环、未指定、链路本地、多播和无效地址不输出到这个字段
- 统一显示顺序：公网连接来源、主机公网网卡、主机内网 IPv4、其他可用主机地址；来源公网地址只是观察结果，不证明该主机独占某个 EIP
- 历史 `host_json.ip_addrs` 没有接口名，不能可靠反推哪个 172.x 地址属于 Docker；升级 Agent 后重连的 Hello 会更新该记录，无需重新注册主机

`--trusted-proxies` 同时供 HTTP 和 Hub 使用：只有真实 socket peer 命中白名单时，才从右向左剥离可信代理的 XFF 链；缺少 XFF 时可采用单个 X-Real-IP，畸形链不会回退信任另一个客户端头。

该配置仅适用于代理终止 TLS、清洗/追加来源头后通过明文内部连接访问服务的独立入口；严禁在同一监听端口混用 loopback L4 TLS 透传与 `--trusted-proxies=127.0.0.1`。**所有原生 TLS 会话（包括未提供客户端证书的 HTTP 和 Legacy Agent）均不采用客户端转发头，即使 socket peer 是白名单中的 loopback**：L4 TLS 透传无法清洗加密内的任意客户端元数据。本次没有改变 TLS/mTLS 校验、监听地址、端口暴露方式或 Agent ID 路由。

对于 `<ingress-port> ssl_preread → <proxy-port> 解 PROXY 头 → <server-port> 原生 mTLS`，原始公网来源已经在应用前被丢弃，因此显示 VPC 地址，公网来源留空。未来如需恢复公网来源，必须另行实现可信入口上的连接绑定 PROXY 信息传递与 TLS 握手前解析，不能通过打开 `<server-port>` 或信任客户端 XFF 来解决。

## 主机切换

- 单机工作台以 `/servers/:id` 为权威来源；顶栏切换由显式导航事件更新 URL，仅保留通用 `tab` 参数；选 `all` 返回 `/servers`
- 深链和浏览器前进/后退直接决定当前作用域，没有两个互相竞争的同步 effect
- 固定主机时，页面内部选择器使用当前作用域；仅 `all` 模式保留局部主机选择器和明确的跨主机功能
- 网站环境条和新建站点只使用作用域内的主机；没有环境记录时展示该主机的未配置入口
- 切换作用域会撤销未提交表单、旧确认框和请求代际，关闭旧日志/终端等目标视图；已提交的流式任务保留原目标，不会改为新主机
- 组织级设置、审计、规则/凭据和显式 Fleet Cron 保持其组织/多机含义；主机拥有的数据和操作随作用域变化

网站检测沿用 `GET /api/servers/{id}/web/env`（响应含 `detect`），没有另建 `/detect` 路由。重新检测同时读取环境和 native-setup 状态；读取记录仅 GET native-setup；开始配置 POST 当前目标的 web/env，native 模式保持现有准备/确认 token 绑定机制。

## 回归验证

先在 `web/` 执行 `corepack pnpm install --frozen-lockfile` 安装锁文件依赖，再运行 `corepack pnpm test`；TSX harness 使用本地 Vite 转换器，需要 `web/node_modules`，不支持未安装依赖时直接从仓库根裸跑整套 Node 测试。

`web/tests/v211IpAndHostScope.test.mjs` 执行实际 TSX 事件处理器和 API 客户端，UI 控件使用本地 hook/element harness，拦截 fetch 核对 URL、body、撤销与乱序结果；它不代替浏览器视觉/布局测试。Go 测试覆盖接口过滤、VPC 保留、去重排序、可信/非可信代理、畸形来源及 mTLS L4 元数据伪造隔离。
