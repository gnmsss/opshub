# 已连接 SSH 流的验证与关闭

日期：2026-11-19，基线 `85fad28`。新增内部 `sshconfig.VerifyConnected`，目前**没有生产调用者或产品接线**。它不拨号、不解析 DNS，不提供 session、命令、文件或转发接口。

## API 与所有权

`VerifyConnected(ctx, connected net.Conn, saved Validated, credential string) VerificationStatus` 接管一条已连接流。每个非 nil 流（包括无效配置、无效 context、SetDeadline 失败）都执行关闭；nil 与 typed-nil 没有可关闭对象，返回 invalid_input。调用方不得再同时使用该流。

仅通过既有 `ClientConfig` 重验完整保存配置/pin/凭据，不接受调用方自定义 SSH callback。凭据是调用方显式提供的内存字符串，不读取文件、ssh-agent 或 known_hosts。

必须有有效 context deadline；流 deadline 与内部取消计时取原 deadline 和 10 秒上限中的较早者。取消 watcher 关闭流，并在返回前等待 watcher 退出。SSH 认证返回后及最终收尾再次检查 context，避免明显取消竞态被当成功。返回后的取消不能追溯改变历史结果。

底层必须是遵循 `net.Conn` deadline/Close 解阻契约的实现。不能承诺任意恶意或阻塞 Close 的自定义实现都可被强制终止。socket/SSH 全生命周期的生产集成仍需单独验收。

## 结果

- `authenticated_then_closed`：SSH 认证成功且底层 Close 返回成功。不是仅 pin 匹配，也不是目标授权证明。
- `invalid_input`、`canceled`、`deadline_exceeded`、`pin_mismatch`、`verification_failed`：有限安全分类。
- `closure_unknown`：底层首次实际 Close 返回错误，不能宣称关闭成功；优先于其他结果。

关闭通过 once 包装追踪实际首次结果，避免 SSH 库先关闭后重复 Close 掩盖错误。没有返回 ssh.Conn、channels 或 requests；成功也立即关闭。仅用 typed context/net.Error 和 `errors.Is(ErrHostKey)` 分类，不解析英文错误或返回原始错误、配置、凭据。普通认证拒绝与其他握手失败保守合并为 verification_failed。

此 helper 不读取真实用户会话、Store、资格回执或部署目的地策略，不授予网络权限。旧资格回执不是 lease，不能单独用于开启连接。下一里程碑应是一次完整、有审计和重新授权的受控集成，而不是将本 helper 宣称为已可操作的 SSH 产品。

## 全内存验证

现有 `lifecycle_fixture_test.go` 已改为调用真实 helper，不再用测试内的替代生命周期 wrapper。仍使用有界复制队列和 `net.Pipe`，不使用 socket/DNS。

11 场景：banner、版本后二进制首字节阶段、认证 callback 各自 deadline/cancel；密码认证成功；认证拒绝；错 pin 零认证；认证成功但 Close 报错；Close 时触发取消。首字节阶段未完整解析 KEXINIT。成功密码认证通过真实 SSH 协议；主机 key 使用固定 seed 合成，不是用户密钥或公钥用户认证。

8 个早退子例：nil context、无 deadline、预先取消、已过期、无效配置、无效凭据、SetDeadline 错误、Close 错误；另检查 nil 与 typed-nil。早退验证关闭一次与 peer 已关闭。

自有 client/server worker、双 pump 与 helper watcher 均有明确收尾观察。阻塞的服务端认证 callback 仍由 fixture 显式 release，不能声称客户端 Close 会中断任意服务端应用代码。未根据全局 goroutine 数量宣称所有库内部 goroutine 已获绝对无泄漏证明。

## 最终离线执行

`/tmp/opshub-ssh-connected-test.py` 再核官方 Go 1.26.5 darwin-arm64 归档 SHA256 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a` 及 15026 文件，用原模块缓存、临时源码/HOME/cache、readonly modules、GOPROXY/GOSUMDB off。

导出：`$TMPDIR/opshub-ssh-connected-0pjdqlh4`。

- 模块校验 exit 0。
- 两个专项顶层测试重复 5 轮，11+8 个子场景每轮均通过，1.915s。
- 专项再一轮及既有六个纯策略/配置顶层测试通过，0.600s。
- sshconfig vet exit 0。

明确排除旧 `TestLoopback*`；没有无筛选运行整包测试。未运行真实 SSH、DNS、网络、命令、部署或 race，未下载依赖。以上不是生产连接、系统 socket 行为或完整集成验收。
