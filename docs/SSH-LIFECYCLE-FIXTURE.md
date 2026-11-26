# SSH 生命周期全内存测试夹具

日期：2026-11-19。输入基线 `389b848`，开始时工作区干净。本片仅新增 `internal/server/sshconfig/lifecycle_fixture_test.go` 和本文，所有 helper 均在 `_test.go`，没有生产 transport、dial seam、产品路由或连接能力变化。

## 依据与模型

静读当前 `config.go`、旧 `handshake_test.go`，以及已锁定的本地 `golang.org/x/crypto v0.58.0`：`ssh/client.go` 的 `NewClientConn`/`Dial`/`ClientConfig.Timeout`，`transport.go` 的 `exchangeVersions`，`client_auth.go` 的认证流程。官方版本文档：[ClientConfig](https://pkg.go.dev/golang.org/x/crypto@v0.58.0/ssh#ClientConfig)。Timeout 字段只针对 TCP 建连，不能当作 NewClientConn 的 banner、握手或认证全程截止。

测试完全使用 `net.Pipe`，不创建 socket、不解析 DNS，也不连接 `synthetic.invalid`。因双方版本交换先写后读，零缓冲 pipe 会发生双写等待，fixture 在每端加最多 16 个、每个最多 64 KiB 的复制写队列与单 pump。队列满直接失败，不无限缓存。此简化缓冲是测试模型，不是生产 net.Conn 实现或完整网络行为仿真。

测试内生命周期 wrapper 明确设置 pipe deadline，并由自有 watcher 在 context 取消时关闭连接。它**不代表生产已有该保护**。

## 九个场景

- banner 停滞：peer 已收到客户端版本行，但不回复版本。分别验证 deadline 与 cancel。
- 握手停滞：peer 回复版本，并实际读取客户端随后的二进制握手首字节，但不完成密钥交换。分别验证 deadline 与 cancel；未完整解析 KEXINIT，不宣称覆盖 KEX 的所有中间阶段；前两个阶段同时断言 pin 匹配次数和认证回调次数均为零。
- auth 停滞：真实 `NewServerConn` 进入 PasswordCallback，客户端已精确匹配 host pin，但服务端不接受认证。分别验证 deadline 与 cancel；不得返回成功连接。
- 合成 pin 与密码匹配的认证成功，不打开 channel/session/command。
- pin 匹配但认证明确拒绝，不返回成功连接。
- pin 错配，认证回调调用次数必须为零。

deadline 用例在确认阶段后设置 80ms pipe 截止，并检查 `net.Error.Timeout()`；等待终止的测试容忍上限为 1 秒，不宣称生产实时性保证。所有连接另有 2 秒总安全截止，自有 worker 等待上限 3 秒。

成功路径关闭 SSH Conn 并 Wait；失败路径确认客户端关闭。defer 清理关闭两端、释放阻塞回调，并等待 client/server worker 与两端 pump。watcher 在 wrapper 返回前等待结束。这里检查明确拥有的 worker 完成信号，不根据全局 NumGoroutine 宣称所有库 goroutine 都已证明无泄漏。

服务端认证 callback 是任意应用代码，关闭客户端无法强制中断它；fixture 用独立 release 显式解阻并等待服务端退出。不得将此测试说成“取消能自动终止任意认证回调”。

## 离线验证

脚本 `/tmp/opshub-ssh-lifecycle-test.py` 验证官方 Go 1.26.5 darwin-arm64 归档 SHA256 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a` 及 15026 个文件，导出临时源码，仅覆盖新增测试文件。使用既有模块缓存、临时 HOME/cache，`GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、readonly modules。

```
go mod verify
go test -count=5 -run '^TestMemorySSHLifecycle$' -v ./internal/server/sshconfig
go test -count=1 -run '^(TestMemorySSHLifecycle|TestDestinationPolicy.*|TestValidationAndExactPin|TestRejectUnsafeConfiguration)$' ./internal/server/sshconfig
go vet ./internal/server/sshconfig
```

明确排除旧 `TestLoopback*` socket 测试，没有运行整个包无筛选测试。无真实 SSH、主机、DNS、流量、命令、部署或新下载；没有 race 验收。合成 Ed25519 key 由固定测试 seed 在内存中产生，不是随机生成或用户私钥；成功路径测试的是 password authentication，不是公钥用户认证。


最终验证导出：`$TMPDIR/opshub-ssh-lifecycle-lb3t8dla`。`0.log` 模块校验 exit 0；`1.log` 九个场景重复五轮共 45 次全部通过（1.755s）；`2.log` 同一九场景再一轮及六个既有纯策略/配置顶层测试通过（0.531s）；`3.log` vet exit 0。最终源码共验证 54 次生命周期场景。早期两轮也通过，但补充 timeout 类型证据、成功 Wait 有界及 cleanup 全 worker 观察后，以这一轮为最终记录。

后续说明：以上是 `389b848` 上的历史 test-only 验收记录。后续从 `85fad28` 增加了无生产调用者的内部 `VerifyConnected`，本 fixture 已改为直接测试该 helper；最新范围和结果见 [已连接流验证](SSH-CONNECTED-VERIFICATION.md)，不可把历史九场景或测试 wrapper 描述当作当前实现。
