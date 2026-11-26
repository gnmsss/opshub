# 托管站点证书变更：隔离 Nginx 验收

`TestManagedApplyWithNativeNginx` 是默认跳过的测试。只在**独立、一次性、非 root 的 Linux 执行器**内手工启用，禁止在实际站点、宿主服务命名空间或生产机上运行。执行器须预先禁用外网、只提供回环与已验证的 Go 依赖缓存。需要预先批准的 Nginx 普通 ELF 文件（支持 TLS 和 HTTP/2，版本 >= 1.25.1；依赖库为执行器已验证的本地配套库）和可执行的私有临时目录。必须独立取得已批准二进制的绝对、非符号链接路径和可信渠道提供的**准确版本与小写 SHA-256**；不要现场从任意候选程序计算摘要作为批准依据。不安装、不拉取、不启动或探测现有 Nginx。

在符合条件的执行器内，从已授权的工作树运行：

```bash
OPSHUB_NGINX_NATIVE_ACCEPTANCE=1 \
OPSHUB_NGINX_NATIVE_BIN="$approved_path" \
OPSHUB_NGINX_NATIVE_VERSION="$approved_version" \
OPSHUB_NGINX_NATIVE_SHA256="$approved_sha256" \
GOPROXY=off GOPRIVATE= GONOPROXY= GOSUMDB=off GOVCS='*:off' GOENV=off GOWORK=off GOTOOLCHAIN=local \
go test -mod=readonly ./internal/server/web -run '^TestManagedApplyWithNativeNginx$' -count=1 -v -timeout=60s
```

- 调用真实 `Manager.applyLocked`（它是 `Manager.Apply` 加锁及解析环境后的核心），测试专用 Control 实施受限临时文件操作。没有真实 Agent、Hub、生产授权或外部服务。源站点配置是产品原始输出；执行副本只在已逐行允许的语法上把两个 IPv4 监听限制到随机高端口 `127.0.0.1`，并移除相应的 IPv6 通配监听。不接受额外配置文件、路径、命令或任意命令内容。
- 使用独立前缀、主配置、PID、日志和临时目录。没有调用系统服务管理器或 `nginx -s`；在验证私有 PID 文件后，只把 HUP 发送给本测试启动并持有的前台进程。校验以真实 `nginx -t` 退出状态为准；负例还要求观察到其报告的明确夹具语法错误。没有真实命令退出便不能模拟为 Nginx 拒绝。参见 [Nginx 参数](https://nginx.org/en/docs/switches.html) 和 [重载语义](https://nginx.org/en/docs/control.html)。
- 两个独立 SNI 的合成静态站均使用夹具根信任，对同一次新鲜 TLS 1.3/HTTP 响应核对验证链、叶证书 SHA-256 和预期正文。先验 A1 与 B1，再仅切换 A2 且 B1 保持，最后确认 Nginx 拒绝第三次 A 候选且没有发送新的重载，旧 PEM、原配置字节与正在服务的两站均保持。退出并重启自有 Nginx 后，再从恢复的产品配置确认 A2/B1。正常退出需确认自有进程组中的工作进程也已退出。异常退出或无法确认清理时，销毁本次一次性执行器，不复用。超时、跳过和适配器报错都不算通过。
- 常规 `go test` 执行适配器/投影/真实核心方法与合成命令回执的回归，不启动 Nginx；macOS 测试通过和 Linux 交叉编译不是本原生用例实测。本测试不证明公网站点、任意实时 Agent 环境、已有站点状态或实际签发/续期。非夹具站点的独立本机 TLS 观测见 [本机 TLS 证书核验](MANAGED-SITE-TLS-CHECK.md)。

### 可选：实际产品重载后观察

默认不开启观察，命令成功不代表网站提供了登记的证书。操作者若确需开启，独立选择
一个精确注册 Agent、该站主域名和已配置的 HTTPS 端口，在控制端启动配置设置
`OPSHUB_MANAGED_TLS_OBSERVE=<Agent ID>@example.test:443`。仅支持 native Nginx，不接受 Web 表单
输入额外目标、DNS/公网探测或 Docker 命名空间猜测。只在直接受认证 TLS 的同一控制通道
世代尝试；更换、断开或结果不明确时不承认成功。

事先由受信主机管理员部署审过的 OpsHub `site-tls-check` 到该 Agent 的
`/usr/local/libexec/opshub/site-tls-check`，二进制及父目录都应由管理员所有并禁止其他人或组写入。
从独立可信渠道在同一 Agent 准备根证书公开 PEM
`/etc/opshub/site-tls-check-ca.pem`（安全父目录和文件须 root 所有且不可组/其他写、无符号链接）。
没有独立信任根或路径未预配时不要开启；本功能不自动安装工具、复制密钥、回退系统根或改变系统信任。
远端主机及管理员本身仍是信任边界，不是远端测量或二进制签注。

证书登记先保存，之后才做可选观察；请求在观察时取消不会撤销已保存登记。
本次观测只识别一次 Agent 本机全新回环 TLS 握手在指定 SNI 返回的确切候选叶证书。
它不是公网/负载均衡器核验，也不证明该次重载造成了变化。无法核对时会保留候选文件和正常
登记结果，不再重载、不自动回滚。证书上传/签发响应仅呈现当次观察，库存不保存持续“在线”状态。
