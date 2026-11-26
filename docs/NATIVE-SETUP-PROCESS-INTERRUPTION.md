# Native Setup：实际子进程中断的隔离验证

日期：2026-11-19。基线：`29c205e`。本片仅新增 `internal/server/web/native_setup_process_test.go` 与本文，没有生产故障开关、协议或数据库 schema 修改。

## 验证过程

父测试通过 `os.Executable()` 启动当前测试二进制，精确指定 `-test.run=^TestNativeSetupDisposableChild$`，只开启专用子模式。每轮使用父 `t.TempDir` 下新建的 `native-crash-*` 目录；子进程仅使用固定测试文件名、临时 SQLite 和合成账户/会话/token，没有读取真实凭据。

子测试使用真实 Store 方法完成 prepare、准备审计完成、claim，并通过生产 `setupEnvWithAdmission` 调用真实 `MarkNativeSetupDispatch`。远端交互全部由内存 fake Agent 代替，没有运行 `nginx`、SSH、Agent 服务或 Server。

fake common WriteFile 收齐并验证固定 CommonConf 后：

1. 读取数据库，确认该操作已持久为 dispatching、started_at 正数、finished_at 为零。
2. 仅在测试目录写合成 common 内容，写 `write-count` 文件为 `1`，两个文件均调用 Sync。
3. 写入包含子 PID、随机 nonce、准确 attempt ID 的 ready 文件。
4. 阻塞在 WriteFile 回执返回前，不调用 FinishNativeSetup。

父检查 ready 与自己启动的 `cmd.Process.Pid`、nonce、attempt 一致；独立打开同一数据库再次核对 dispatching，并读取合成写标记。随后仅对自己持有的 `cmd.Process` 调用 Kill，通过独立 Wait goroutine 回收，严格要求 `WaitStatus` 为 **SIGKILL**。不是根据 stdout 自称完成，也不是杀任意 PID。

父重开原数据库，确认：

- 原记录仍 dispatching、非成功，finished_at 为零，完整记录与终止前 DeepEqual。
- 原执行审计仍 pending、结束时间为零。
- 相同 attempt/token 通过真实 Store Claim 重放被拒绝。
- fresh Prepare 同样被拒绝，不能通过新准备绕过未决目标。
- 合成内容和 `write-count=1` 仍存在，原记录未被上述拒绝请求改变。

`write-count` 使用 O_EXCL，是**第一次合成写已发生的独占标记**，不是通用累计远端写计数。重启后的重放/新操作测试直接调用 Store，不是完整 HTTP/Agent 端到端重放验收。

## 隔离与清理

每轮父上下文最长 20 秒，子上下文与子测试时限 30 秒。成功路径在握手后主动终止；失败/超时路径也仅终止本测试持有的子进程，并有界等待回收。子进程使用最小合成环境。父测试结束后 `t.TempDir` 删除合成 DB、WAL、会话 token、内容和握手文件。所有成功轮次均已验证 Wait 完成；没有常驻服务或网络监听。

此验证不覆盖机器断电、文件系统崩溃、真实远端进程继续执行、真实 Nginx、数据库已 commit 但客户端回执丢失，也不证明完整 Server 启动或 HTTP 重放行为。证明范围是：**实际 owned 子进程 SIGKILL + 已提交 dispatch 意图 + 合成写证据 + 重开后真实 Store 拒绝旧/新请求**。

## 实跑结果

独立静态审查后执行。官方 Go 1.26.5 归档 SHA256 与解包 15026 文件逐字节核验，离线 `go mod verify` 成功。已跟踪基线加唯一新增测试导出至独立目录，HOME/GOCACHE/GOTMPDIR 隔离；GOPROXY/GOSUMDB off、GOTOOLCHAIN local、GOFLAGS -mod=readonly、CGO_ENABLED=0。未运行旧依赖脚本、真实项目进程或安装操作。

证据目录：`$TMPDIR/opshub-native-process-izy70no2`。

- `0.log`：离线模块校验通过。
- `1.log`：`go test -count=1 -run '^TestNativeSetupProcessInterruption$' -v ./internal/server/web`，内部 3 轮全部通过，包耗时 0.953s。
- `2.log`：同专项 `-count=5`，合计 15 轮全部通过，包耗时 1.380s。
- `3.log`：相关普通测试 web 3.327s、api 2.656s、store 2.441s，均通过；web 完整测试再次包含 3 轮。因此本轮共验证 21 个自己创建并回收的子进程。
- `4.log`：web 包 `go vet`，退出 0。

没有运行 race；生产未改，因此没有额外 Server 构建或启动。复验可在同样经审核的离线导出环境执行上述两个专项命令，不能把此夹具用于真实主机或真实配置。
