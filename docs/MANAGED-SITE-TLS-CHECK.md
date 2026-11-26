# 管理的网站：在本机验证服务端证书

面板的应用、手工换证或续期，以及 `nginx -t` / reload 返回成功，都不能证明 Nginx 已在客户端的新连接中使用新证书。独立的 `site-tls-check` 在**实际提供该站点 TLS 的主机或网络命名空间**，只连接指定端口的 `127.0.0.1`，用指定 SNI、独立信任的 CA 和预先已知的叶证书指纹验证一次全新握手。若该位置不能通过 IPv4 loopback 访问目标监听，此工具不适用；不要在控制面板所在主机误查另一个监听，也不要为运行工具而改变监听配置。

从同版本仓库构建、按正常渠道安装：`go build -o site-tls-check ./cmd/site-tls-check`。工具不需要 root 或 Agent 凭据，不读取默认 OpsHub 配置、不写文件、不加载系统 CA、不解析 DNS、不使用代理、无会话复用，不提交 HTTP 请求、reload 或其他操作。

1. 操作者从可信渠道准备一份**公开的自签 CA 根证书** PEM 文件（最多 8 张、64 KiB；不含私钥、叶证书、中间证书或注释）。不要从待测监听下载根证书作为其自身的信任依据。
2. 从**待应用的可信公开签发材料**取得预期叶证书（fullchain 的第一张），而不是从待测监听或旧落盘目录取指纹。示例在 Bash 中使用 `pipefail` 检查各步骤并仅处理公开资料；工具要求小写的 64 位 DER SHA-256：
   ```bash
   set -o pipefail
   expected=$(openssl x509 -in new-leaf.pem -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1) || exit 1
   ./site-tls-check --name site.example.test --port 443 --expected-leaf-sha256 "$expected" < trusted-ca.pem
   ```
3. 正常应用或提交 reload 后，分别用新证书预期对目标 A、以及未变的原证书预期对另一站 B 执行。两次使用各自真实、具体的 SNI 名称（不传通配符）、端口及独立核对的指纹。验证工具不使用当前磁盘配置或面板字段推测证书，也不等待或重试；缺少可信输入则不要把结果当作验收。

输出只含固定范围 `ipv4_loopback_tls`、状态和（仅当 CA 链、SNI 主机名、时效与 TLS 认证均通过时）观察到的叶证书 SHA-256。退出码 0 为 `expected_leaf_verified`；退出码 1 区分可信 TLS 但叶证书不符 `verified_tls_leaf_mismatch`、TLS 握手未证实 `tls_handshake_unverified`、本地连接未证实 `local_connection_unverified`；退出码 2 为无效输入。端口必须写成无前导零的十进制数。连接与握手共用 4 秒上限。失败不能证明旧证书仍有效、配置已回滚或流量未受影响。

这是独立的 **本机 TLS 观测**，不是对面板应用事务、站点 HTTP 内容、所有工作进程、外部 HTTPS/DNS/CDN、证书吊销或重启状态的证明。需要上线证据时，使用授权环境分别核对目标 A、对照 B 和外部入口；不能把本机结果覆盖成面板的“外部启用”状态。
