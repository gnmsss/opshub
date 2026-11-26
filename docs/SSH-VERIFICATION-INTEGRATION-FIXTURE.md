# SSH 验证组件组合实验（仅测试）

2026-11-19，输入基线 `80ba687`。开始时工作区干净。本片仅新增 Store 包 `_test.go` 与本文，**没有生产执行接口、ledger migration、路由、拨号或部署**。

## 实际串联

1. 临时 SQLite 中创建合成操作者与真实会话；固定测试 seed 生成 Ed25519 主机 key。用真实 `secret.Box.EncryptBound`，AAD 为现有 `opshub.ssh-connection.v1` + 目标 ID + revision；经真实 `CreateSSHServer` 保存密文配置。不是伪密文字符串，也不是 HTTP 保存接口验收。
2. 调用真实 `AdmitSSHVerification` 得到历史资格回执。
3. 实验执行前检查真实 `UserBySession`，再读取合成保存配置、`DecryptBound`、`Validate`，并重新调用真实 Admit。`GetSSHConnection` 本身**不提供授权**，不能因读到了凭据就认为可执行。
4. 测试专用事务取得 writer lock，复用 `sshAuthorize`，比较当前完整目标行与冻结行，并比较 scope 摘要、执行纯策略检查，然后写 `fixture_ssh_execution` 的 `fixture_intent`。
5. 只有 fixture intent 提交后增加 fake 派发计数，建立全内存 `net.Pipe` 与有界复制队列，调用现有真实 `VerifyConnected`。不 dial、不解析 DNS，不开 channel/session/command。
6. 更新独立 fixture receipt。写回失败返回 `fixture_unknown`，原 intent 保留，第二次尝试由测试表目标唯一键拒绝，fake 调用次数仍为 1。

`fixture_ssh_execution` 是临时测试数据库中的普通独立表，不是 SQLite TEMP 表，也不是生产 schema；本轮只验证事务读写，未做 Close/Open、进程重启或 crash 持久性实验。通用 `audit_entries` 全程数量为零；历史 eligibility 回执始终保持 `eligibility_checked_no_dispatch`。

## 必须保留的生产缺口

执行事务和 fixture receipt 都只存在于测试。生产目前没有对应 dispatch claim/ledger。这里的资格回执不是 lease，不能用旧回执直接执行。

测试明确验证：首次资格之后撤销会话/改变目标会被 fresh 检查拒绝；fresh 检查与 fixture intent 之间撤销或改变目标，也由 fixture 事务拒绝。但 **fixture intent commit 到实际调用之间仍存在变化窗口**。本实验没有证明可把事务和真实网络副作用原子化，也没有消除生产撤销竞态，不得称为已经上线的安全 SSH 执行器。

scope 仍来自测试显式提供的可信部署对象，不是任意请求的授权布尔；摘要只是输入绑定，不是签名或身份匿名化。接下来应设计并审查真实受控集成与执行授权边界，而非将测试代码导出为生产 mock seam。

## 安全中文结果示例（文档，不是新 UI）

| 实验结果 | 可显示的中文含义 |
|---|---|
| fixture_authenticated_then_closed | 合成 SSH 认证通过并已关闭；不是生产连接权限 |
| fixture_pin_mismatch | 主机公钥不匹配，未确认认证成功 |
| fixture_deadline_exceeded | 验证超时，不能当作成功 |
| fixture_invalid | 合成保存凭据不能验证，未派发 |
| fixture_blocked | 当前资格或实验持久意图条件不满足，未新增派发 |
| fixture_unknown | 实验结果未确认；不自动重试 |

这些有限结果不包含手机号、密码、私钥、原始错误或服务器配置。本实验不会把原始 SSH/SQLite 错误展示为结果。`fixture_unknown` 在本轮特定 receipt failure 中已有一次 fake 调用，不能说“未执行”。

## 13 个场景与实际证据

- auth_closed、wrong_pin、deadline：各一次全内存 helper 调用。
- invalid_cipher：坏合成密文无法解密，零调用。
- revoked_old_receipt、target_changed、scope_changed（合法新版本 scope）、missing_scope：旧回执不构成许可，零调用。
- window_revoked、window_target_changed：两次检查之间变化，fixture 事务拒绝，零调用。
- intent_failure：合成 INSERT trigger 报错，零调用。
- receipt_failure：合成 BEFORE UPDATE trigger 报错，返回 unknown，intent 保留，再次尝试仍只有一次调用；这不是提交后回执丢失实验。
- receipt_zero_rows：合成 UPDATE trigger 忽略更新，RowsAffected=0，同样 unknown 且不重派发。
- 每个场景额外读取 fixture 表，确认拒绝项零 intent、已派发项恰一行，成功/失败终态与实际安全结果一致，两个 unknown 保留 fixture_intent。

无真实网络；包含公开样式 IP 只是配置/纯策略数据，不向该 IP 发包。认证 key 与 AES key 都是固定测试数据，凭据仅合成内存值，不读取真实密钥文件。服务端认证仅合成密码，不测试真实身份系统。

脚本 `/tmp/opshub-ssh-integration-test.py` 再核官方 Go 1.26.5 darwin-arm64 归档 SHA256 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a` 及全部 15026 文件，临时导出源码/HOME/cache、已有模块缓存、GOPROXY/GOSUMDB off、readonly modules。

最终导出 `$TMPDIR/opshub-ssh-integration-tgyfauk0`：

- `0.log` 模块校验 exit 0。
- `1.log` 13 子例重复 3 轮共 39 次通过，1.329s。
- `2.log` Store 全包普通测试通过，2.829s，包含上述场景再一轮。
- `3.log` Store vet exit 0。

未运行旧 SSH socket 测试、任何真实服务/主机/DNS/网络；未做 race、HTTP 保存链、生产授权接线、重启或 commit 回执丢失验收。自有 pipe pump/server worker 有界等待收尾，不声称库全部 goroutine 的绝对零泄漏保证。
