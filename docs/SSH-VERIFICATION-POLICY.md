# SSH 目的地与公钥验证纯策略基础

日期：2026-11-19。输入基线：`4c22eb1`。本片仅新增 `internal/server/sshconfig/policy.go` 与纯测试；不新增产品入口、不改变已有 `ClientConfig`、配置保存、Hub 或权限体系。

## 能做什么

- 可信部署代码构造策略，默认空名单拒绝。每条完整绑定保存的 server ID、连接 revision、canonical host、port、Ed25519 公钥及精确候选 IPv4 列表，另有策略版本。配置草稿不能自行授予网络权限。
- 准备过程要求带有效截止时间的 context。冻结目标及复制地址数组，最长一分钟且不超过原 context 截止。原 context 取消不能通过传入新 context 绕过。
- 验证传入的实际 peer `AddrPort`，重新核调用方给出的当前策略与完整目标快照，再比较完整公钥 blob。版本、目标或同版本策略候选授权变化均可使结果失效。
- `pin_matched` 只表示这些输入符合规则且公钥匹配，**不表示已拨号、握手、登录、会话授权或在线**。
- `ClassifyTransport` 只分类有限的调用方模拟事实 `not_attempted` / `network_unavailable`，不进行网络调用，不接受或返回原始错误文本。context 超时、取消、缺少 deadline 分别保守报告。

## 目的地边界

本片只处理 IPv4；IPv6（含 IPv4-mapped）未获批准。代码枚举拒绝私网、loopback、link-local、共享地址、文档/基准测试/保留/组播等范围，以及 `168.63.129.16`。即使部署条目列入也不能豁免。该枚举**不是所有全球特殊用途地址的穷尽识别，也不是完整 SSRF 防护**。

其他 IPv4 也必须逐个在精确 host/port 对应白名单中。DNS 名需要调用方提供非空、全部合规的候选集合；组件不解析 DNS、不验证调用方是否完整提供 DNS 结果。IP literal 必须与候选地址一致。没有 `net.Dial`、Resolver、扫描、TOFU 或自动信任更新。

现有配置仍可保存内网或 IPv6 地址，这不等于此纯策略批准连接；本片限制不是产品永久不支持 LAN/NAS。未来私有服务器需要独立设计、审核的可信 connector/部署网络策略。

## 未接入的安全责任

当前 Store SSH 写操作会在事务中重验真实用户会话，API 修改前要求审计 Start 成功，但本组件不读取 Store 或审计，不接受 `authorized=true` 冒充授权。传入过时的目标/策略快照不能证明真实数据库当前状态。

未来真实连接必须另外完成会话、配置 revision 和审计校验、完整可信 DNS 解析、固定实际拨号地址与端口、socket/握手截止时间及撤销边界设计。现有 `ssh.ClientConfig.Timeout` 不能单独保证所有 `NewClientConn` 调用的截止时间。本片不读取凭据、私钥文件、known_hosts 或 ssh-agent。

## 隔离验证方法与限制

`/tmp/opshub-ssh-policy-test.py` 从已提交源码导出临时构建树，只覆盖本片两个文件。再次核对官方 Go 1.26.5 darwin-arm64 归档 SHA256 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a` 及全部 15026 个解包文件；使用已有模块缓存，`GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、`-mod=readonly`，临时 HOME/cache。

明确仅运行：

```
go mod verify
go test -count=1 -run '^(TestDestinationPolicy.*|TestValidationAndExactPin|TestRejectUnsafeConfiguration)$' -v ./internal/server/sshconfig
go vet ./internal/server/sshconfig
```

四个新增顶层测试覆盖默认拒绝、精确目标/版本/pin/peer 端口、当前策略变化、输入数组不共享、原 context 撤销、缺失/错误 pin、特殊地址与 IPv6拒绝、候选集合混入/重复、有限 transport 分类。两个既有纯验证测试一同回归。公钥为进程内合成数据；所有 IP 都只是字符串和地址值，不向它们发送数据。

**未运行旧 handshake/loopback 测试、整个包的全部测试、真实 SSH、DNS、主机命令或部署；未运行 race。** vet 只静态检查。没有真实连接或产品可用性验收。

本轮最终执行结果：上述六个顶层纯测试全部通过（0.472s）；模块校验与 vet 均 exit 0。最终导出与编号日志位于 `$TMPDIR/opshub-ssh-policy-_b0s4zx5`，`0.log` 为模块校验，`1.log` 为测试，`2.log` 为 vet。前期纯测试亦通过，但补充 IP literal、Prepare/CheckPeer 过期、冻结截止不可延长、非 Ed25519 和证书 key 拒绝后，以这一轮为最终证据。没有 sleep 或真实握手。

## 后续内部资格记录

[独立终态资格回执](SSH-VERIFICATION-ADMISSION.md)将真实会话、保存目标版本及部署 scope 关联到无派发记录。它仍无产品入口或传输能力，回执不替代后续执行前重新授权。
