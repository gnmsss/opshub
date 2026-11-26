# SSH 验证资格检查：独立终态回执

日期：2026-11-19。输入基线：`206f151`。本片仅是内部、无传输的 Store helper，不开放产品接口、DNS、拨号、命令、文件或终端能力。

## 权限来源与事务

`NewSSHVerificationScope` 仅供可信部署代码创建：精确指定一个操作者 ID、一个已保存目标的 ID/revision/host/port/完整 pin、策略版本、批准地址及候选地址。没有 HTTP 配置入口或 `authorized` 布尔，不从用户名推导管理员，不改变 SSH 配置保存的现有权限。

`AdmitSSHVerification` 请求只携会话 token、目标 ID、预期 revision。要求有效截止 context；在同一 SQLite 写事务中取得 writer lock，复用 `sshAuthorize` 核实数据库会话的操作者、有效期，再读取真实保存目标的非凭据列，与 scope 完整比较，执行上一片纯目的地策略，最后插入终态回执并提交。`checked_at` 在取得 writer 锁后、会话核验前固定，是检查开始时点，不表示 commit 时或返回后权限仍有效。

scope 缺失、错误用户、会话撤销/过期、目标或版本/pin 不符均拒绝。实际数据库故障返回有限的 unavailable，不输出 SQL/原始错误。INSERT 或 commit 出错不返回回执，也不自动重试；commit 报错仍可能结果不确定，本片没有注入测试这种回执丢失窗口。

## 独立记录，不污染 HTTP 审计

单一新增表 `ssh_verification_eligibility_records`：actor ID、target ID/revision、scope SHA256、target SHA256、checked_at、固定结果 `eligibility_checked_no_dispatch`。无 HTTP 状态、无 pending。通用 `audit_entries` 完全不写、不改语义。

原先曾形成 pending 审计草稿，已彻底替换；该被否决草稿没有被测试或部署。此处终态只指**资格检查完成且没有派发**，不表示网络验证成功。

摘要绑定固定格式输入，不是匿名化、签名、防数据库篡改或授权凭证。ID 仍可关联身份；回执不存原始 host/pin、会话 token 或凭据。helper 不读取 encrypted_credential 列。记录禁止 UPDATE；本片没有删除/查询产品入口，不增设永久禁止删除 trigger，未来保留/清理策略另行设计。

## 回执不是 lease

返回对象只是历史时点事实，不提供 Prepared 对象或可派发凭证。稍后撤销会话或修改部署 scope/目标时，旧回执不能证明当前授权。未来实际网络操作必须重新核验，并设计自己的持久意图及终态流程，不可仅凭回执 ID 直接连接。

沿用纯策略的 IPv4 精确白名单及特殊地址拒绝，候选来自可信调用者但本片未解析 DNS。内网配置仍可保存，不等于此策略批准内网连接。无真实主机、凭据读取或网络活动。

后续真实 transport 另需隔离实验验证 TCP 已连接但 banner/handshake/auth 卡住时的截止、取消及关闭；`ClientConfig.Timeout` 或 `DialContext` 不能独自涵盖整个 SSH 生命周期。本片未实现或测试该部分。

## 合成验证范围

临时 SQLite 测试使用合成用户、会话、SSH 配置与公钥；成功检查真实持久终态、通用审计不增加及安全回执字段；拒绝矩阵检查零回执；INSERT trigger 故障检查事务回滚、原目标和会话不变，撤去合成故障后合法请求可成功。旧 schema 升级测试保留原通用审计行且不补造资格记录。

运行脚本 `/tmp/opshub-ssh-admission-test.py` 逐文件复核官方 Go 1.26.5 darwin-arm64（归档 SHA256 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a`，15026 个文件），导出临时源码，用离线缓存、临时 HOME/cache、readonly modules。

```
go mod verify
go test -count=1 -run '^TestSSHAdmission' -v ./internal/server/store
go test -count=1 ./internal/server/store
go vet ./internal/server/store
```

不运行旧 sshconfig 握手测试，不运行服务或真实网络。没有 commit 回执丢失、真实双进程、真实网络授权撤销或 race 验收。


## 最终实跑结果

最后生产修订（checked_at 时点）之后重新导出：`$TMPDIR/opshub-ssh-admission-astk45ts`。

- `0.log`：离线模块校验 exit 0。
- `1.log`：4 个新增顶层测试，拒绝矩阵含 13 个子例，全部通过，0.809s。使用非 admin 用户名的正例；另含真实保存的合法 pin+revision 变化，与私有 scope 篡改分开测试；取消与过期 context 分开。
- `2.log`：Store 全包普通测试通过，2.462s。
- `3.log`：Store vet exit 0。

INSERT trigger 负例证明该次零记录及回滚，不外推为所有 commit 错误都没有记录。commit 错误仅返回 nil 回执与 unavailable，实际落库可能未知，不自动重试；即使落库未知，本组件也没有任何 transport。
