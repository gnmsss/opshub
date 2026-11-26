# Native Nginx 设置：持久准备与单次确认

日期：2026-11-19。基线：`229d60c`。本片只保护 Agent native 显式 SetupEnv，不改变 Docker 或其它网站修改接口，不新增管理员角色或 RBAC。

## 两阶段

1. `GET /api/servers/{id}/web/native-setup` 只读 SQLite，返回安全 latest、can_prepare 与 reason，不读取 Agent。不包含 token、token hash、session hash、原始错误或文件内容。
2. `POST .../web/native-setup/prepare` 是有审计的数据库写入，**不是只读 API**，但不调用远端。冻结准确服务器、规范化 mode/base_dir/HTTP/HTTPS 端口摘要、当前操作者与会话、前次终态 ID/状态。返回五分钟单用 token，数据库只存 token hash。
3. 原 `POST .../web/env` 的 native 请求必须带准备时相同配置、attempt_id、token、`confirmation=confirm-native-setup-v1`。旧式直接 native 请求拒绝。界面须重新展示目标与覆盖风险并显式确认，不能把刷新或随机 ID 当新授权。

准备和执行分别要求真实有效会话、Agent mode、精确 actor/route/target 的 pending 审计（HTTP 状态及结束时间为零）。执行还要求准备请求审计已 response_recorded、HTTP 200 且结束时间大于零。每次开始修改前再次核验会话与执行审计。没有从用户名猜管理员权限。

SQLite writer 事务比较前次终态证据并认领 prepared→reserved；同 token/attempt 只允许一次认领。并发准备不能越过前次证据 CAS。Manager 原公开 SetupEnv 的 native 无预约路径拒绝，新的预约入口在首次 mkdir 前必须成功持久化 reserved→dispatching。进程内服务器锁只是便利，跨 Store handle 的唯一性依赖数据库事务及索引。

## 状态与新操作

- prepared：尚未认领；过期只使该准备 token 不可执行。
- reserved：已认领，尚未确认派发修改。
- dispatching：已持久记录修改派发意图，不证明远端命令已完成。
- not_started：本次已确认未越过修改派发门槛。
- completed：本次流程取得成功回执并保存完成记录，不是远端永久健康证明。
- needs_review：已派发后失败或结果不确定。
- unknown：为保守未知状态保留；当前正常路径不会自动制造或解除它。

只有没有前次认领，或前次 not_started/completed **且其执行审计完整确认**，才允许重新 prepare。新操作仍需新的明确确认；旧请求重放不会派发。needs_review/unknown/active 永不因 TTL、刷新、重连或新 token 自动释放。前次审计 pending/interrupted/非 200 同样阻挡新准备。

启动不扫描改写其它实例的活跃记录，也不续跑。重启后 reserved/dispatching 原样保留并持续阻挡，界面应显示“进行中或已中断，结果未确认”，不能用该状态证明仍有活进程。没有人工 override、清理、自动 rollback 或解锁入口。本片不宣称支持多实例主控部署。

有效未过期 prepared 最多 1000 条，每个操作者/目标最多一条；全部历史最多 10000 条。容量耗尽拒绝新准备，不删除防重证据，也不放行在途记录。此为明确容量限制，不是成功目标永久封禁。等待准备过期也不保证其它冲突已解除。

## 回执与范围

完成保存使用独立有界上下文。保存或读取完成记录失败时返回不成功/未确认，不能因为远端可能已成功就自动重试。SQLite 写入可能实际提交后调用方未得到结果，因此持久记录的只读状态与 HTTP 是否成功必须分别看待。审计 response_recorded 仅证明该请求响应被记录，业务仍须自身 not_started/completed。

既有 native 前置/后段安全诊断保留，done 新增 setup_attempt；成功的 error 字段仍为空字符串。缺失、冲突或不完整回执只能保守显示未知。初始配置检查只保证当前接口范围的前置证据，并非 Nginx parser、原子快照或防外部管理员修改。前一片共享 applyLocked 的旧恢复/reload 风险仍存在；本片不承诺 CAS 回滚，不隔离其它网站修改或 Docker 动作。

## 隔离测试边界

新增测试使用临时 SQLite、内存 fake Agent 和 httptest，不联系真实主机。覆盖实际旧 native POST 拒绝、准备/执行审计故障、离线前置失败持久 not_started、旧 token 重放拒绝与显式 fresh；共享生产 admission helper 的成功路径及首次 mutation 前拒绝；Store 两 handle 同 token 并发、两目标独立记录、真实 Close/Open 后保留 active、会话/摘要/目标/前次证据、容量与真实旧 schema 迁移。

完成记录故障通过 SQLite BEFORE UPDATE trigger 拒绝写入，证明保持 dispatching，不是“已经 commit 后回执丢失”的真实数据库故障实验。API 前置失败使用真实空 Hub 的 offline 状态，不是在线 Agent 协议验收。没有运行真实 Nginx、Server、SSH、安装或部署。独立测试日志将在最终验收段记录。

## 前端最终验收

使用已核验的官方 Node 运行全部纯测试，55/55 通过。新增状态、准备和持久回执校验覆盖目标、尝试 ID、配置摘要、前次记录、期限及状态时间组合；持久诊断是唯一展示来源，顶层诊断与持久证据矛盾时拒绝成功解释。未确认的完成记录不会解除界面的未知结果。

以逐包官方 SRI 核验的 98 包完整工具链，在新临时副本按完整项目原 tsconfig 执行 noEmit 类型检查，退出 0。保留原 skipLibCheck 设置，不声称上游依赖声明严格检查全部通过；未执行旧依赖、安装脚本或原 Vite 开发代理。最终七份生产源码哈希与仓库一致。

实际组件的全拦截合成模拟覆盖：尝试状态独立读取失败时禁止 native 准备；reserved、dispatching、needs_review、unknown 阻挡；已确认 completed / not_started 允许重新准备而不是永久封禁；准备不执行、确认框默认未勾选、显式确认仅派发一次模拟执行；编辑、刷新、关闭清除冻结准备；过期禁止执行；准备回执未知必须显式重新读取；错误尝试回执及持久诊断与顶层诊断冲突均回退未知。确认 token 未进入 DOM。所有 API 均为内存 fixture，外部网络请求为 0，无真实主机操作。

最终证据目录：`/tmp/opshub-reservation-qa.ICn8dC`，包含类型检查、模拟结果、源码哈希和清理记录。截图 `prepared-1440.png`、`prepared-390.png`、`prepared-390-scrolled.png` 明确标注合成 mock、非真实机器；手机无横向溢出，正文单独滚动，底部冻结证据、确认框和按钮可达。

临时 Chrome 与静态服务已关闭，并额外通过只读进程及监听端口检查确认。截图未上传，未部署或运行真实后台。该验收不证明实际 Agent、Nginx 或网络副作用；准备到期仅使本次确认失效，不会因时间经过解除已派发或未知状态。独立静态审查已通过，源码冻结后未为文档修改生产逻辑。

最终文案复核发现 native 实际配置路径固定，不能将请求中的 base_dir 展示为实际写入目录。确认区现明确显示“本机配置目录：/etc/nginx/conf.d（固定）”，请求参数与摘要绑定未改变。此单项文案修正后再次完整运行隔离类型检查与原模拟矩阵，七份源码哈希一致；上述三张截图已全部重新生成替换旧版本，手机滚动图已人工复核。该轮临时浏览器及服务也已独立检查关闭。最终 EnvSetupModal 源码 SHA256 为 `b701d0820dd6d860ceec7a4ac7c0d49ab68e42a2bfe83b73bbaf75a6d824930e`。

### 本轮后端实际结果

最终测试导出：`$TMPDIR/opshub-native-reservation-enk08rdd`。由已跟踪基线加本片明确 Go 文件构建独立副本；官方 Go 1.26.5 归档 SHA256 与解包 15026 文件逐字节复核。`go mod verify` 离线通过，独立 HOME/GOCACHE/GOTMPDIR，GOPROXY/GOSUMDB off、GOTOOLCHAIN local、GOFLAGS -mod=readonly、CGO_ENABLED=0。

- `1.log`：`go test -count=1 -run 'TestNative|TestSetup' -v`，web 3.140s、api 1.235s、store 2.282s，通过。
- `2.log`：五包完整普通测试 web 2.913s、api 3.212s、store 2.802s、notifications 3.044s、secret 1.419s，通过。
- `3.log`：web/api/store 三包 `go vet`，退出 0。
- 相同最终生产源码在 `opshub-native-reservation-tflzaodf/build.log` 离线编译 `./cmd/server` 到临时目录，退出 0。之后仅强化了旧 POST 缺确认或 token 时以 nil Manager 证明不会进入 Manager 的测试；生产未变。没有运行该二进制。

另外实测 claim 后撤销会话，再调用真实 Manager 预约入口，在 nil Hub 下安全返回，证明在访问 Control/读取前已经拒绝；首次修改前仍另做 dispatch 事务复核。不能据此承诺撤销已派发远端命令。

两 handle 是同进程两个 SQLite 连接池，不是真实双进程或机器崩溃实验。重启证据为真实 Close/Open 后在途记录保留、token 不可重放。没有运行 race 或全项目安全审计。前端验收由独立工作项记录，不能从上述 Go 日志推断浏览器通过。
