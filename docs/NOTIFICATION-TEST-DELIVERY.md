# 部署授权的单渠道手动通知测试

本功能是独立的企业微信、飞书、钉钉自定义群机器人、Telegram Bot、SMTP、阿里云或腾讯云模板短信手动测试（一次部署只指定其中一个渠道），不是七渠道通知事件系统，不改变草稿 enabled=0 或通用 Dispatcher 的关闭状态。没有自动测试、事件订阅、队列重试或定时发送。

## 身份与部署授权

当前用户表没有全局 admin/operator/RBAC。这里的“通知测试操作者”仅是部署方明确指定的精确用户 ID，不按用户名 admin、首个用户或当前登录者推断。没有角色编辑入口，也未恢复旧权限体系。

部署启动 flags（全部默认不授权，不在本次实际设置）：

- `--notification-test-enabled`：默认 false。
- `--notification-test-provider`：仅 `wecom`、`feishu`、`dingtalk`、`telegram`、`smtp`、`aliyun_sms` 或 `tencent_sms`，省略/空值兼容既有 WeCom 部署。不能由请求指定或自动按草稿推断。
- `--notification-test-user-id`：精确现有用户 ID。
- `--notification-test-channel-id`、`--notification-test-channel-revision`：精确已保存且 provider 相符的草稿及版本。
- `--notification-test-target-label`、`--notification-test-target-hint`：部署方核实的非秘密描述及脱敏标识，各最多 120 UTF-8 字节，不得填写 webhook/key。
- `--public-url`：必须提供可用于精确同源确认的 HTTPS 地址。

上述描述是部署方的声明，不是向提供方查询验证出的群身份。用户应通过独立渠道核实配置与群目标。草稿无权自授发送；改名或更换配置都会推进 revision，使旧部署授权及预览失效，必须由部署方重新明确授权。绝不能把页面提交的 ID/revision 自动写入部署 policy。

## 操作闭环

页面读取能力 → 预览单个精确渠道 → 显示部署描述、渠道 ID/版本和固定正文 → 用户单次明确确认 → 持久记录 → 一次发送 → 查询结果历史。

机器人及 SMTP 的固定正文（短信使用部署批准模板及固定参数，见后续专节）：

> OpsHub 通知通道测试（手动确认）。这是一条测试消息，不包含服务器或业务数据。

请求不接受自定义目标、消息正文、URL 或凭据。确认 token 五分钟有效，绑定操作者、原 session、部署 policy、渠道 revision；数据库只保存 token/session 摘要，不回显凭据。历史不会保存 webhook/key/提供方原始回执或错误。HTTP 请求严格同源，Cookie/session 和审计前置仍必须通过。 浏览器对能力、历史、预览、执行及回执查询一律不跟随 HTTP 重定向；例如 307/308 不会把预览参数或执行确认令牌转发到另一个路径。遇重定向按请求未确认处理，只读核查，不自动重试或改用其它通道。

## 持久性、限流与未知

状态为 prepared、sending、accepted、rejected、unknown、not_attempted。HTTP 审计只说明请求接收/完成，不作为提供方送达证明；发送记录独立表达调用阶段。

writer 事务再次核 session、操作者、配置版本、预览和成功写入的当前审计记录，再认领唯一发送。全局串行、持久 60 秒冷却，最多 1000 条历史、每人最多 5 条未结束预览。不静默清理历史释放容量。

sending 仅证明已持久记录派发意图，不证明网络请求已离开主控；实际可能因派发前撤权转 not_attempted。在调用 adapter 之前必须已有 sending 意图；重复同 token 请求只能读取已有结果，不能重新发送。全部请求完成不代表收件人已收到或阅读：accepted 只是提供方受理。外调超时、取消、回执不明或异常均不得自动重试。

重启把 sending 标为 unknown、旧 prepared 标为 not_attempted，不恢复执行。unknown 保持全局阻挡，本片没有自动/人工解除或重试入口。持久回执失败使进程停止派发，历史保留未决；重新启动也不能绕过。关闭部署授权停止后续调用，但不能召回已经派发的网络请求。

历史只允许部署指定用户的有效会话读取本人记录。部署关闭 enabled 后如仍保留同一 user ID，可读历史；不存在授权身份时不借用户名或其他登录账户回收所有权。

## API

- GET `/api/notification-tests/capability`
- POST `/api/notification-tests/preview`：channel_id、expected_revision、`preview-wecom-test-v1` ack。
- POST `/api/notification-tests/{id}/execute`：confirmation_token、`send-wecom-test-v1` ack。
- GET `/api/notification-tests`，可选 before 正序号游标。
- GET `/api/notification-tests/{id}`。

状态时间为 Unix 秒。列表/detail 不自动发起预览或执行；客户端失去响应后只能读取原记录，不能以“未显示成功”为理由新建并重发。能力 available 需要解密配置并成功构造所选适配器，但不进行网络验证，不证明真实凭据有效。构造失败时能力不可用且不能建立预览；派发前仍重新构造和核验。

## 只读查看投递证据

在“测试记录”中找到原记录，点“查看测试证据”。证据对应该次本地记录 ID、原提供方、原渠道和修订号、部署声明的目标，以及适用时记录里的脱敏收件提示。不使用当前渠道配置推断历史。原记录仍可能因授权、作用域或读取失败而不可见；这种情况不是“没有派发”。

读接口由部署指定的通知测试操作者用当前有效会话访问，只能看该账户自己的历史。这里没有组织角色或跨账号查询；同一操作者可以核对自己的旧提供方及旧渠道修订。部署关闭发送时，若仍保留同一读取授权，历史可以独立核查。列表和详情仍使用原 GET，响应不缓存，不需要提供凭据、号码或平台 ID。

- **本地主控登记派发**：只证明有本地持久派发占位，不证明对外请求发出。
- **提供方受理、拒绝或结果未知**：来自本地已持久化的结果；无法证实的阶段不会补造证据。即使显示受理，也不等于送达或已读。
- **暂无送达回执**：七个提供方的原手动记录都未存储可核实的送达回执。本次不会猜测送达、不向提供方查询，也不把离线短信演练结果写进手动通知历史。打开证据不会发消息、重试或解除未知阻挡。

在 API 中，原 GET 的 `record` 或 `records` 每条增加 `attempt_evidence`，含 `dispatch`（`not_recorded` / `local_claim_recorded`）、`provider_outcome`（`not_recorded` / `accepted` / `rejected` / `unknown`）及 `delivery`（当前为 `not_recorded`）。不新增外部标识、编号或响应正文。预览、发送、审计和未知保护不受影响。

本次隔离验收在原 Mac 禁网运行编译测试：API 21 项、存储 33 项、合成适配器 10 项。七个提供方覆盖仅有本地记录、无可核实送达回执，另验证账号/会话隔离、同一操作者旧修订、错误结果时未知保护不变、读取不调用发送器。前端通过原应用 TypeScript 检查及 73 个 Node 合成测试（通知测试 16 个）；没有启动真实浏览器、连接提供方或发出通知。

## Provider 兼容与隔离

记录新增明确 `provider` 字段；追加迁移将旧记录标为 `wecom`，不重写原 policy/token/session 摘要和结果。空或显式 WeCom policy 保留旧摘要字节语义，新增字段本身不改变旧确认的摘要；这仅是迁移层兼容，不表示启动后继续执行旧确认。实际启动 Recover 仍将 prepared 转为 not_attempted，sending 转为 unknown，绝不恢复派发。Feishu 使用独立版本摘要，DingTalk 使用 `dingtalk-manual-test-v1` 独立版本摘要。Claim 必须同时匹配部署 policy、持久记录和当前渠道 provider。历史可以包含七种 provider，但不能用当前部署 provider 重新解释旧记录。

WeCom 保留原 `preview-wecom-test-v1` / `send-wecom-test-v1` ACK；Feishu 使用 `preview-feishu-test-v1` / `send-feishu-test-v1`。确认 token、回执和页面必须绑定原 provider。DingTalk 使用 `preview-dingtalk-test-v1` / `send-dingtalk-test-v1`。生产构造仅显式选择 NewWeComBot、NewFeishuBot、NewDingTalkBot、NewTelegramBot、受部署白名单约束的 NewSMTP、NewAliyunSMS 或 NewTencentSMS，不接通通用注册表或其他 adapter。固定正文不变。全局冷却、sending/unknown 屏障和容量跨七种 provider 共享，切换部署不能绕开未知记录。

## 验证范围

本轮只使用临时 SQLite、合成 session/凭据和实际 API Handler 配合 fake sender，不联系企业微信或飞书，不更改实际启动配置、不发送真实通知。独立 adapter 的网络规则仍见 [WeCom adapter](WECOM-BOT-ADAPTER.md)。通用 Dispatcher 仍关闭；当前仅开放本页明确列出的七 provider 独立部署授权测试路径，普通消息使用固定正文，短信使用固定批准模板参数。

原 WeCom 首片已完成可信官方 Go 1.26.5 归档及解包 15026 个文件逐字节核验、Apple clang/ld 签名校验、离线 mod verify。使用临时 HOME/cache、GOPROXY=off 与只读模块配置：

- 普通测试：notifications 2.574s、api 0.877s、store 1.432s、secret 0.221s。
- race：notifications 3.843s、api 4.977s、store 4.388s、secret 2.148s。
- 四包 vet、git diff --check 通过；cmd/server 仅编译检查通过，没有启动服务。
- 实际 Handler + 合成 sender 验证默认关闭、审计失败、错误来源/操作者、单次并发与重复请求、配置/会话撤销、持久回执失败暂停、恢复 unknown 不重发；另验证不同两个预览 ID 并发仅一赢家、冷却拒绝后同合法渠道解除冷却可成功、无冷却干扰的独立渠道版本变更拒绝。恢复 API 测试重建 Handler 而非真实进程崩溃；Store 为真实临时 SQLite。
- 前端可信 Node 24.22.3 纯函数及 mock fetch 测试 28/28。
- 新建隔离工具目录，72 个官方精确版本包逐项核验 registry SRI 和归档路径，未复用旧 node_modules、运行安装脚本或 lifecycle。使用可信 TypeScript 7.0.2 对通知页面及独立测试组件执行 noEmit 检查：`skipLibCheck: true` 的应用源码检查通过；`skipLibCheck: false` 仍有两处上游 TS2430（`@rc-component/image` 的 imageRender/current 可选性、`@rc-component/picker` 的 defaultValue/null）。未修改上游声明或用 any 桩掩盖，不代表全依赖严格检查或全量构建通过。
- 另核验官方 esbuild 及 Darwin arm64 包后，使用独立入口和静态服务进行全模拟 React 浏览器验收，不加载项目 main/Vite 或原 API 代理。fetch 默认拒绝，仅允许合成 fixture；CSP 禁止连接。覆盖默认关闭/未授权、预览取消不派发、完整渠道 ID 加勾选确认、重复点击只执行一次、accepted 非送达、rejected/not_attempted、预览失败不执行、历史失败不阻挡独立授权读取、网络未知后读取其他 accepted 记录不解锁、身份不符回执拒绝、忽略 abort 的迟到执行回执跨卸载重挂不污染状态。
- 桌面 1440×1000 与手机 390×740 模拟通过，页面 scrollWidth 分别为 1440/390，确认框底部按钮可达。页面网络观测外部请求为 0，没有真实 API 或通知外发。最终模拟 Chrome 正常退出，进程不存在，静态服务端口已关闭并复核。
- 供应链清单、类型检查日志保存在 `/tmp/opshub-notification-types.CwIMbEtI`；模拟结果、清理记录和 `notification-confirm-1440.png`、`notification-confirm-390.png` 截图位于其 `mock` 子目录。以上是隔离组件模拟，不是实际部署或真实消息送达验收。

仅上述隔离范围通过，不是全项目安全审计。未设置部署授权 flags、未连接或发送真实通知。

## Feishu 受控测试扩展验收

本次扩展只新增已实现飞书 adapter 的专用受控测试接线，不改变其他渠道权限。可信 Go 归档 SHA256 与全部 15026 个解包文件再次核验，Apple clang/ld 签名通过，离线 `go mod verify` 通过。临时 HOME/cache/SQLite，未运行 cmd/server：

- 四包普通测试：notifications 2.762s、api 1.534s、store 0.806s、secret 1.546s。
- 四包 race：notifications 4.042s、api 6.976s、store 4.817s、secret 1.952s。
- 四包 vet、cmd/server 编译检查及 diff-check 通过。
- 真实旧 schema 数据库关闭/重开迁移后，旧 WeCom policy 摘要及 token 不变且仍可认领；显式 wecom 与省略值产生同一旧摘要。新增 Feishu 摘要、持久 provider 与渠道 provider 交叉绑定拒绝及合法正例，unknown 在 started_at 已越过 60 秒冷却后跨 provider 仍精确拒绝；独立 accepted 跨 provider 在冷却期拒绝，同合法预览过期后成功，避免被冷却掩盖未知屏障。
- 实际 API Handler + fake sender 覆盖 Feishu 固定正文/provider、独立 ACK、accepted/unknown 单次及重复请求，错 provider、不可构造配置或错密钥封装时 available=false、预览拒绝且无记录/派发。配置预检调用真实离线构造器，不发送或查询 DNS。
- 最终补强后日志：`/tmp/opshub-feishu-test-check.vivQPF/final-test.log`、`final-race.log`、`final-vet.log`、`final-cmd-compile.log`。全部测试会话已结束。此处真实关闭/重开仅指 Store 迁移测试，不是实际进程崩溃或提供方网络验收。

本次 Feishu 前端另行验证，未将上节原 WeCom 首片结果直接沿用为本批验收：

- 重新核验可信 Node 24.22.3 归档 SHA256，纯函数与 mock fetch 测试 30/30 通过。新增两种 provider 的独立 ACK、混合历史保留原 provider、预览/执行/detail 错配回执拒绝及不可用能力不发请求等用例。
- 复用已逐项核验 SRI 的 72 包隔离工具链，核对本批五个源码/声明文件与隔离副本逐字节一致。通知应用源码 noEmit、`skipLibCheck: true` 检查通过；严格依赖声明检查仍是上节两处上游 TS2430，未修改或掩盖，不代表全量构建通过。
- 独立 React mock 对 WeCom、Feishu 分别验证默认关闭、取消、精确 ID 与勾选确认、重复点击、接受/拒绝/未尝试、请求未知和迟到回执隔离；另验证 provider 错配的预览/执行/detail、混合历史及读取旧成功记录不解除未知屏障。所有 API 默认拒绝，仅合成 fixture 放行，没有加载 main/Vite 或原代理。
- 两种 provider 均完成 1440×1000 桌面及 390×740 手机模拟，页面无横向溢出，手机确认框底部按钮可达。观测 69 次网络请求，外部请求 0、非预期 API 请求 0。模拟 Chrome 已正常退出，并复核进程不存在；静态服务端口 58317 已关闭。
- 本批结果、清理记录及类型检查日志位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-feishu`，截图为 `notification-confirm-wecom-1440.png`、`notification-confirm-wecom-390.png`、`notification-confirm-feishu-1440.png`、`notification-confirm-feishu-390.png`。飞书截图中的合成目标提示仍含“不连接企业微信”，仅为任意部署描述 fixture，不是生产提供方判断或实际网络目标。

没有设置任何真实部署授权，没有发送企业微信或飞书消息，也没有真实凭据验证。以上前端结果仅覆盖隔离组件与合成响应，不是全量构建、真实部署或消息送达验收。

本次 Feishu 前端另完成可信 Node 纯测试 30/30、隔离应用源码 TypeScript 检查；全依赖严格检查仍保留前述两处上游 TS2430，不声称全量构建通过。双 provider 浏览器全 mock 覆盖精确 ACK、预览/执行回执 provider 错配、混合历史及迟到结果隔离，观测外部请求 0。四张截图及 QA/清理证据在 `/tmp/opshub-notification-types.CwIMbEtI/mock-feishu`。前端已确认 Chrome 65487 退出、静态端口 58317 无监听；没有真实发送。

## DingTalk 受控测试扩展

钉钉仅支持部署方已拥有的有效自定义机器人 Webhook，必须有相应签名密钥。不是企业应用机器人，不承诺当前租户能新建，也不创建/安装/迁移机器人。原官方生命周期资料存在新旧冲突，来源与限制见 [DingTalk adapter](DINGTALK-BOT-ADAPTER.md)；本次没有进行租户或真实服务验证。

部署 `provider=dingtalk` 必须匹配已保存渠道及精确 revision。草稿无权自授。固定正文、单用确认、会话/审计、全局 sending/unknown/冷却边界不变，不能切换 provider 绕过。构造仅验证本地结构与加密材料，不证明 webhook 当前有效或实际送达。新增迁移保留原行、序号、约束、索引与容量限制；原 WeCom/Feishu policy 摘要不变，启动仍恢复旧 prepared 为 not_attempted，不继续发送。

本次 DingTalk 后端隔离验收：官方 Go 归档 SHA256、15026 个解包文件与 Apple clang/ld 签名重新核验；离线 mod verify 通过。临时 HOME/cache/SQLite、fake sender，无真实网络调用：

- 四包普通：notifications 3.001s、api 1.961s、store 1.280s、secret 0.435s。
- 四包 race：notifications 4.120s、api 9.024s、store 6.595s、secret 1.986s。
- 四包 vet、cmd/server 仅编译检查及 diff-check 通过，没有启动服务。
- 旧双 provider 非空历史迁移逐字段保持，旧摘要/token 保留；真实插入再删除最高 sequence=77 后迁移，新行序号为 78。保留 provider/status 约束及索引、容量 trigger。
- DingTalk 精确 provider/policy/row 绑定、错 ACK 拒绝、配置/加密不匹配时零 prepared/发送；Handler fake 固定正文 accepted/unknown 重复请求仅调用一次。unknown 已过 60 秒后对另两 provider 仍精确拒绝；跨 provider accepted 冷却期拒绝、过期后合法认领成功。
- 日志 `/tmp/opshub-dingtalk-test-check.NJ8Wt0`；测试会话全部结束。没有修改真实启动授权，没有查询或发送钉钉消息。

上述旧 token 可认领属于迁移层测试，不是实际启动后继续发送：启动 Recover 语义保持不变。本批没有扩大到 Telegram、短信或邮件测试。

本次 DingTalk 前端另行完成以下隔离验证，保留前述 WeCom、Feishu 批次各自的原始记录：

- 重新核验可信 Node 24.22.3 官方归档 SHA256 后，纯函数与 mock fetch 测试 31/31 通过；新增钉钉独立 ACK、三 provider 原历史归属、错误 provider 回执拒绝，以及不可构造配置不发起预览的覆盖。
- 复用已核验官方 SRI 的 72 包隔离工具链，五个源码/声明文件与测试副本逐字节一致。应用源码 noEmit、`skipLibCheck: true` 检查通过；全依赖严格检查仍保留前述两处上游 TS2430，没有修改声明或以桩掩盖，不声称全量构建通过。
- WeCom、Feishu、DingTalk 分别通过独立 React 全 mock：默认关闭/未授权/配置不可用、取消不发送、精确 ID 与勾选确认、重复点击只派发一次、accepted/rejected/not_attempted、预览失败、历史失败独立读取能力、未知后读取旧成功记录不解锁、忽略 abort 的跨卸载迟到结果隔离。另核验三种独立 ACK、预览/执行/detail 的 provider 错配拒绝及混合历史。所有 API 默认拒绝，仅合成 fixture 放行；未加载项目 main/Vite 或原代理，外部请求 0、非预期 API 请求 0。
- 三 provider 均保存 1440×1000 桌面与 390×740 手机截图，合成目标提示统一为“不连接真实平台”。钉钉手机页面 scrollWidth 为 390，新增已有有效自定义 Webhook 范围说明后，确认框底部按钮仍可达（底边 635px）。
- 本批日志、`qa-results.json`、`cleanup.json` 和六张截图位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-dingtalk`：`notification-confirm-wecom-1440.png`、`notification-confirm-wecom-390.png`、`notification-confirm-feishu-1440.png`、`notification-confirm-feishu-390.png`、`notification-confirm-dingtalk-1440.png`、`notification-confirm-dingtalk-390.png`。
- 模拟 Chrome 67480 正常退出，静态服务端口 59069 关闭，并另行只读复核进程不存在、端口无监听。未运行旧依赖、未设置真实部署授权、未发送真实通知；本批为隔离组件模拟，不是实际提供方可用性或消息送达验收。

## Telegram 受控测试扩展

仅增加第四个显式部署 provider `telegram`，使用 `telegram-manual-test-v1` 摘要与 `preview-telegram-test-v1` / `send-telegram-test-v1` 独立 ACK。原三种 provider 的摘要、记录、token 与启动恢复语义不变；追加迁移保全原历史、自增高水位、约束、索引和容量屏障。

仍只使用已保存的 bot_token 与数字 chat_id，不允许请求覆盖目的地或正文。构造能力预检要求非零数字 chat ID，绝对值不超过 4503599627370495（2^52−1）；旧草稿较宽范围不改变，能保存不等于可用于测试。超界、用户名目标、无效密文等应显示不可用并拒绝预览，不建立待派发记录。没有用户名、话题/thread、业务消息、parse_mode 或 entities 接口；固定纯文本，link preview 固定关闭。UI只展示部署声明的可信目标描述/脱敏标识，不回显 bot token 或 chat 配置。accepted 只代表接口受理，不证明送达或阅读。

复用 [Telegram adapter](TELEGRAM-BOT-ADAPTER.md) 的固定官方 HTTPS、无代理/重定向/重试与严格返回 chat ID 核对，不增加真实网络验证。默认关闭、精确用户/渠道版本授权、审计前置、一次确认、持久幂等及跨四 provider 的 unknown/冷却规则保持。SMTP 和短信测试不在本批。

Telegram 本次后端隔离验证完成：官方 Go 归档与全部 15026 个文件逐字节复核、Apple clang/ld 签名和离线 mod verify 通过。临时 HOME/cache/SQLite，四包普通 notifications 2.977s、api 1.828s、store 1.991s、secret 0.495s；race 分别 4.087s、13.283s、9.035s、1.473s。四包 vet、cmd/server 仅编译及 diff-check 通过。日志 `/tmp/opshub-telegram-test-check.wjCkLF`，全部测试会话退出，没有启动服务。

测试覆盖真实旧三 provider 非空历史迁移完整字段、旧摘要/token 与已删除序号高水位保留；Telegram 错渠道/policy/record 拒绝，unknown 越过冷却仍对旧三 provider 精确冲突，accepted 跨 provider 冷却过期后合法正例。实际 Handler 配合 fake sender 在正负 52 位边界执行固定正文且 accepted/unknown 均只调用一次；0、越界、用户名目标及坏密文预检不可用/零预览/零发送。没有联系 Telegram 或真实目标，旧 token 的迁移层兼容不改变启动恢复不续派发规则。

本次 Telegram 前端另行完成隔离验收，以下结果不替代前面各批次的原始验证事实：

- 可信 Node 24.22.3 官方归档 SHA256 再次核验一致，纯函数与 mock fetch 测试 32/32 通过；新增 Telegram 独立 ACK、四 provider 历史归属、跨 provider 预览/执行/detail 回执拒绝，以及不可用能力不发预览请求的覆盖。
- 复用已核验官方 SRI 的 72 包隔离工具链，五个源码/声明文件与隔离副本逐字节一致。应用源码 noEmit、`skipLibCheck: true` 检查通过；全依赖严格检查仍保留前述两处上游 TS2430，不声称全量构建通过。
- WeCom、Feishu、DingTalk、Telegram 四 provider 全 mock 覆盖正确标签与独立 ACK、默认关闭/未授权/配置不可用、取消、精确 ID 与勾选确认、双击只执行一次、accepted/rejected/not_attempted、预览失败、历史失败不阻挡独立能力读取、未知后读旧成功不解锁、忽略 abort 的跨卸载迟到结果隔离，以及预览/执行/detail provider 错配和混合历史。所有 API 默认拒绝、仅合成 fixture 放行，不加载 main/Vite 或原代理；主矩阵 137 次本地请求，外部请求 0、非预期 API 请求 0。
- 四 provider 均保存 1440×1000 桌面和 390×740 手机截图，fixture 统一“不连接真实平台”。Telegram 手机长确认正文另做滚动验收：正文可视高度 560px、内容高度 573px，可滚动 13px；完整确认文字底边 644px，底部按钮底边 688px，在 740px 视高内可达，无横向溢出。补充滚动场景 3 次本地请求，外部请求 0。
- 本批证据位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-telegram`，包括 `typecheck.log`、`qa-results.json`、`scroll-results.json`、`cleanup.json`，以及八张 `notification-confirm-{wecom|feishu|dingtalk|telegram}-{1440|390}.png` 和补图 `notification-confirm-telegram-390-scrolled.png`。
- 两轮模拟 Chrome 71504、72957 均正常退出，静态端口 59519、59567 关闭，另行只读复核进程不存在、端口无监听。未运行旧依赖、未设置真实授权、未调用真实服务或发送消息；仅为隔离组件模拟，不是实际平台可用性或消息送达验收。

## SMTP 单收件人受控测试

新增 `smtp` 仅用于一个已保存渠道的一个收件人，默认关闭。固定主题为“OpsHub 通知通道测试”，固定正文保持本页所列内容，不接受 HTTP 请求覆盖主题、正文、地址、主机或白名单。`preview-smtp-test-v1` / `send-smtp-test-v1` 为独立 ACK，`smtp-manual-test-v1` 摘要绑定精确策略、固定主题/正文、派生脱敏目标及可信部署主机。

部署新增 `--notification-test-smtp-host`：单项精确 DNS 主机白名单，默认空拒绝 SMTP。它只能由受信部署配置提供，绝不能用 HTTP 请求或草稿内容自动填写；其他 provider 不接受此参数。仅 implicit TLS 465、正常系统证书链及主机名验证、AUTH PLAIN；不支持 STARTTLS/明文降级。已有草稿仍允许其原范围保存，但多收件人、非 465/implicit、主机不在部署白名单等不能用于测试。

capability/preview 只解密、校验并构造 adapter，不 DNS 查询或建立连接。capability 新增 `fixed_subject`（SMTP 为固定主题，其他为空）；capability/record 新增 `smtp_recipient_hint`（其他 provider 为空；SMTP capability 不可用时也为空，历史记录仍保留原提示）。SMTP 从通过构造校验的冻结单个 To 地址派生 `<localFirst>***@<domainFirst>***`，首字符不为 ASCII 字母数字时掩为 `*`，域名首字符小写。例如 `a***@e***`，只保留两个字符，不保存完整地址。该提示不是唯一地址标识，确认时仍须结合渠道 ID/revision 和部署核实的目标描述；不可将脱敏显示当收件身份验证。预览/执行重新读取精确版本并派生同一提示，摘要绑定，记录保存提示而非明文邮箱。

用户确认将允许服务商接收固定测试内容、发件/收件地址以及邮件路由相关信息，可能产生服务商费用。accepted 仅 SMTP DATA 最终 250 受理，不证明最终投递或阅读。发送时仍使用既有 [SMTP adapter](SMTP-ADAPTER.md) 的公网 DNS 全量检查、固定已验 IP、TLS、有限对话和硬 deadline，不重试。未知/崩溃/回执失败沿五 provider 全局屏障保留，不因更换白名单或 provider 重发。

本批不设置任何实际部署授权，不联系 SMTP 服务，不发送真实邮件；模板/草稿保存不自授白名单。旧四 provider 的摘要字段以 omitempty 保持兼容，启动恢复仍不续发旧 prepared。

SMTP 本次后端最终隔离验证：官方 Go 归档/15026 个解包文件、Apple clang/ld 签名及离线 mod verify 已复核。临时 HOME/cache/SQLite、实际 Handler 配合 fake sender，四包普通 notifications 2.694s、api 2.013s、store 1.188s、secret 0.276s；race 分别 3.909s、17.085s、11.715s、1.339s。四包 vet、cmd/server 仅编译及 diff-check 通过；日志 `/tmp/opshub-smtp-test-check.KjgpTQ/final-*.log`，全部会话已结束，没有启动服务。

覆盖旧四 provider 非空历史逐字段迁移与旧 hash/token、高水位 77 删除后新序号 78；SMTP host/派生 hint 漂移拒绝，unknown 越过冷却后对旧四者仍阻挡，accepted 跨 provider 冷却过期合法正例。API 单收件固定主题/正文与 mask 正例、重复只派发一次、多收件/错误端口/TLS/白名单/配置拒绝，真实渠道 PUT 更改 To 后原 token 拒绝且历史 mask 不变；unknown 后 capability 不可用并隐藏 mask。

完整 SMTP 对话仍由既有合成连接测试，TLS 证据仍是 net.Pipe 上临时 CA 的真实握手，不是实际 SMTP TCP 服务或真实邮件验收。本次未改系统信任、未 DNS 查询真实 SMTP、未使用或读取真实凭据。

本次 SMTP 前端另行完成以下隔离验收，保留前述批次各自的原始验证事实：

- 重新核验可信 Node 24.22.3 官方归档 SHA256 后，纯函数与 mock fetch 测试 33/33 通过。新增 SMTP 独立 ACK、固定主题、派生收件标识、五 provider 历史归属与原记录绑定；错误主题、缺失/格式错误标识及其他 provider 非空邮件字段均被拒绝，不可用能力不发起预览。
- 复用已核验官方 SRI 的 72 包隔离工具链，五个源码/声明文件与隔离副本逐字节一致。应用源码 noEmit、`skipLibCheck: true` 检查通过；全依赖严格检查仍保留前述两处上游 TS2430，不修改声明或掩盖错误，不代表全量构建通过。
- WeCom、Feishu、DingTalk、Telegram、SMTP 五 provider 全 mock 覆盖正确标签及独立 ACK、默认关闭/未授权/不可构造、取消、精确 ID 与勾选确认、双击只执行一次、accepted/rejected/not_attempted、预览失败、历史失败独立能力读取、未知后读旧成功不解锁和跨卸载迟到隔离；另覆盖 provider 错配、混合历史、错误 fixed_subject/格式错误 mask 的能力拒绝，以及预览/执行/detail 中格式合法但不同 mask 的回执拒绝。
- 所有 API 默认拒绝，仅合成 fixture 放行，不加载项目 main/Vite 或原代理。183 次本地请求，外部请求 0、非预期 API 请求 0；fixture 不含真实或明文收件地址。五 provider 均保存 1440×1000 桌面和 390×740 手机确认截图。SMTP 手机页面 scrollWidth 为 390，长正文可视高度 560px、可滚动 125px，底部按钮底边 688px 可达；滚到底后单收件人、地址与固定内容交给邮件服务及潜在费用说明完整可读。
- 结果、`typecheck.log`、`qa-results.json`、`cleanup.json` 和十张 `notification-confirm-{wecom|feishu|dingtalk|telegram|smtp}-{1440|390}.png`、补图 `notification-confirm-smtp-390-scrolled.png` 位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-smtp`。
- 模拟 Chrome 75907 正常退出，静态服务端口 60091 关闭，另行只读复核进程不存在、端口无监听。未运行旧依赖、未设置真实部署授权、未调用真实 API 或发送邮件。本批仅为隔离组件模拟，不是实际邮件地址有效性、SMTP 服务或投递验收。

## 阿里云单手机号模板测试

本批仅增加 `aliyun_sms`，不开放腾讯云短信测试。仅已保存的单个国内手机号，单一明确部署操作者/渠道 revision，默认关闭。请求不接受号码、签名、模板、参数或任意正文。新增可信部署参数 `--notification-test-sms-sign-name`、`--notification-test-sms-template-code`、`--notification-test-sms-template-params-json` 必须与冻结草稿逐值完全相同，参数 JSON 规范化后进入策略摘要，不能由网页或草稿自动授予。

参数对象最多 10 个合法变量名，值只允许精确固定字面量 `OpsHub`、`test`、`测试`，或空对象 `{}`。其他值的原草稿仍可保存，但本测试不可用，不自动替换。签名与模板编号来自部署批准值，不证明平台已审核。适配器不读取平台实际模板正文，所以界面不能把通用测试文本当成真实短信内容；Aliyun capability 的 fixed_text/fixed_subject 均为空。

独立 `preview-aliyun_sms-test-v1` / `send-aliyun_sms-test-v1` ACK，`aliyun_sms-manual-test-v1` 摘要绑定批准值、精确渠道版本、单手机号派生掩码及原授权。capability 和历史新增 sms_recipient_hint、sms_sign_name、sms_template_code、sms_params_json 四个字符串；capability 仅本 provider 可用时返回安全投影，其他/不可用时全空。历史保留原安全投影，其他 provider 的历史四项为空。掩码由真实单手机号前三位和后四位生成（如 138****1234），不保存完整号码；不是唯一身份凭证，仍须结合部署目标描述与渠道版本核实。

确认展示单目标掩码、批准签名/模板/固定参数，明确可能产生服务商计费，不提供价格推断。服务商将收到目的手机号和配置的短信内容；accepted 仅接口受理，不证明手机送达或已读。离线构造预检不 DNS/连接；实际派发仅显式 NewAliyunSMS，Message payload 为空，适配器使用冻结配置，不开放任意模板消息。沿已有 [阿里云 adapter](ALIYUN-SMS-ADAPTER.md) 固定 HTTPS/签名/无重试边界。

追加迁移保全旧五 provider 历史、摘要/token、序号高水位与约束。所有 provider 共享 sending/unknown/冷却，切换不能重试未知；实际启动恢复仍不续发旧 prepared。本次只合成临时数据与 fake sender，不读真实密钥，不配置部署，不发送短信。

阿里云本次后端最终隔离验证：官方 Go 归档/15026 个文件与 Apple clang/ld 签名重新核验，离线 mod verify 通过。临时 HOME/cache/SQLite、真实 API Handler + fake sender。四包普通 notifications 3.102s、api 2.029s、store 1.164s、secret 1.514s；race 分别 4.061s、19.920s、14.609s、2.273s。四包 vet、cmd/server 仅编译和 diff-check 通过。日志 `/tmp/opshub-aliyun-test-check.VL0mA9`，全部测试会话结束。

覆盖旧五 provider 的非空历史逐字段迁移、旧 policy/token 兼容及序号高水位，SMTP 原 hint 保留；批准签名/模板/固定参数/目标 mask 漂移拒绝；unknown 超过冷却后跨旧五者仍阻挡、accepted 冷却期拒绝后合法认领。实际 Handler fake 验证 accepted/unknown/重复仅一次、空 payload、错误 ACK/provider、多个手机号、模板错配与合成秘密参数拒绝，安全回执不含完整号码或凭据。参数解析测试拒重复键/null/非字符串/非法变量/任意值/非法 Unicode，只允许产品固定字面量。

没有执行真实 SendSms、验证真实模板或产生短信费用。既有 adapter 的签名向量/假传输测试仍不等于真实平台或手机送达验收。本节不自动引用前几批浏览器截图作为阿里云 UI 验收。

本次阿里云短信前端另行完成以下隔离验收，保留前述批次各自的验证事实：

- 可信 Node 24.22.3 官方归档 SHA256 再次核验一致，最终纯函数与 mock fetch 测试 34/34 通过。独立审阅提出签名须拒绝 U+FFFD 后，已补校验及负例，并重跑全套纯测试。
- 复用已核验官方 SRI 的 72 包隔离工具链，五个源码/声明文件与最终隔离副本逐字节一致。应用源码 noEmit、`skipLibCheck: true` 检查通过；全依赖严格检查仍保留前述两处上游 TS2430，不代表全量构建通过。
- U+FFFD 修复后重新打包并重跑六 provider 全 mock，不沿用旧 bundle 的验收。覆盖既有默认关闭/未授权/不可构造、取消、精确 ID 与勾选确认、双击只执行一次、accepted/rejected/not_attempted、预览失败、历史读取独立性、未知后读旧成功不解锁、跨卸载迟到隔离、独立 ACK、provider 错配及混合历史。
- 短信四字段（号码脱敏标识、签名、模板、固定参数）分别覆盖非法 capability 拒绝，以及格式合法但不同的 preview/execute/detail 回执拒绝；包含 U+FFFD 签名、参数 canonical JSON 与固定字面量边界。阿里云确认框不展示通用测试正文，而展示冻结模板及参数、未查核真实模板内容和潜在计费说明。所有 API 默认拒绝，仅合成 fixture 放行，不加载 main/Vite 或原代理；255 次本地请求，外部请求 0、非预期 API 请求 0。
- 六 provider 均保存 1440×1000 桌面和 390×740 手机截图。阿里云手机长正文可视高度 560px、内容高度 625px，可滚动 65px；确认内容完整可读、底部按钮底边 688px 可达，无横向溢出。十二张 `notification-confirm-{wecom|feishu|dingtalk|telegram|smtp|aliyun_sms}-{1440|390}.png`、补图 `notification-confirm-aliyun_sms-390-scrolled.png`，以及 `qa-results.json`、`final-run.log`、`typecheck.log` 和清理记录位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-aliyun-sms`。
- 最终模拟 Chrome 80656 正常退出，静态端口 60746 已关闭，另行只读复核进程不存在、端口无监听。未运行旧依赖、未配置真实部署或发送短信；仅为隔离组件模拟，不是实际模板审核、服务商可用性或手机送达验收。

## 腾讯云单手机号模板测试

仅新增第七 provider `tencent_sms`，不改变任何 provider 的默认关闭和精确部署授权。共用批准签名/模板/参数 flags，但 Tencent 的模板编号来自 `template_id`，必须数字字符串（1–32 位，不转浮点），参数必须有序数组，最多 10 个值，只接受 `OpsHub`、`test`、`测试` 或空数组 `[]`。不能将阿里云对象转换为数组，不能排序或补值，更不能任意参数回显。

部署还必须明确 `--notification-test-sms-sdk-app-id` 和 `--notification-test-sms-region`，分别为 1–32 位数字字符串及 ap-guangzhou/ap-beijing/ap-nanjing 之一。两项仅 Tencent 可设，必须与冻结配置完全相同并进入 policy 摘要，防止同模板跨应用/地域混用。模板签名参数审批仍是部署方声明，不证明平台审核、真实模板内容或短信价格。

`preview-tencent_sms-test-v1` / `send-tencent_sms-test-v1` 和 `tencent_sms-manual-test-v1` 独立绑定。复用 sms_template_code 展示 Tencent 的 template_id、sms_params_json 展示规范有序数组；capability/record 新增 sms_sdk_app_id/sms_region 字符串。Tencent 可用 capability 显示单手机号派生掩码、批准签名、模板、参数、应用与地域，不能覆盖配置；不可用 capability 的六项安全投影全部为空，其他 provider 的新增两项为空。记录保留原审批快照，不把历史行重新解释成当前配置。

单已保存国内手机号，适配器按既有协议加 +86；请求不接受任意号码或正文，fixed_text/fixed_subject 为空，Message payload 为空。确认说明可能计费、手机号码和短信内容会传给服务商；accepted 仅接口受理，不证明送达/阅读。沿 [Tencent adapter](TENCENT-SMS-ADAPTER.md) 的固定 HTTPS、严格逐号回执匹配和无重试约束，能力/预览不 DNS 查询或连接。

新增迁移保留旧六 provider 的全部历史、token/hash、约束、索引、容量及自增高水位。七 provider 共享 sending/unknown 屏障和冷却，启动仍不续发旧 prepared，不提供未知解除或补发。测试仅临时 SQLite 和 fake sender，不设置部署、不实际 SendSms。

腾讯云本次隔离验证：官方 Go 归档及全部 15026 个解包文件重新逐字节核验，Apple clang/ld 签名、离线 mod verify 通过。临时 HOME/cache/SQLite，实际 Handler + fake sender，覆盖现有七 provider 的固定内容/模板路径，不实际调用服务商。

- 最终四包普通 notifications 2.719s、api 2.137s、store 2.323s、secret 0.420s；race 3.842s、25.433s、19.178s、1.960s。四包 vet、cmd/server 仅编译与 diff-check 通过。
- 此后仅测试断言补为实际 Tencent fixture 的 FakeTencentID/FakeTencentSecret 及密钥字段名，不改生产；精确 `TestNotificationTestTencent` 普通 0.988s、race 4.765s，API vet 通过。不是用 Aliyun fixture 的错误 canary 冒充防泄漏覆盖。
- 真实旧六 provider 非空历史迁移为一条旧 accepted 和五条合法 prepared，未放宽五条预览限制。完整字段、独立旧摘要、终态 token 不重派/待确认 token 可认领、自增高水位保留均验证。迁移兼容不表示启动后继续旧预览。
- 有序数组拒对象/null/任意值/超量、顺序变化拒确认；批准应用/地域/模板/签名/参数/目标证据均冻结，API 不接受自由号码/正文。unknown 超过冷却后跨旧六 provider 的拒绝分别独立 fixture 验证，accepted 跨 provider 冷却后有合法成功正例。
- 日志 `/tmp/opshub-tencent-test-check.ymkyum/final-*.log` 与 `canary-*.log`。全部测试会话已结束，未启动生产服务、配置部署、发送短信或读取真实凭据。本节不把之前浏览器图作为本次 Tencent 页面验收。

本次腾讯短信前端另行验收：可信 Node 24.22.3 官方归档 SHA256 再次核验一致，纯函数与 mock fetch 测试 35/35 通过。复用已核验官方 SRI 的 72 包隔离工具链，五个源码/声明文件与最终隔离副本逐字节一致；应用源码 noEmit、`skipLibCheck: true` 检查通过。全依赖严格检查仍有 `@rc-component/image`、`@rc-component/picker` 的两处既有上游 TS2430，未改声明或以桩掩盖，不代表全量构建通过。

### 七提供方最终隔离模拟检查清单

以下是本次最终源码的独立 React 全 mock 检查，不替代前面各批次的原始记录，也不是生产部署验收：

- [x] WeCom、Feishu、DingTalk、Telegram、SMTP、AliyunSMS、TencentSMS 均验证默认关闭、未授权、配置不可构造时禁止预览，以及各自独立 ACK 和提供方标签；无页面自行选择发送目标或正文的入口。
- [x] 七者均覆盖取消不派发、完整渠道 ID 与当次勾选、重复点击只执行一次、accepted/rejected/not_attempted、预览失败、历史读取失败与能力读取独立、未知后读旧成功不解锁、忽略 abort 的跨卸载迟到回执隔离。
- [x] 七者的 preview/execute/detail 提供方错配被拒，混合历史按原记录提供方显示，不随当前部署改写。SMTP 固定主题及派生收件标识边界、阿里云对象参数边界继续覆盖。
- [x] 腾讯短信六个冻结字段逐项覆盖非法 capability 和格式合法但不同的 preview/execute/detail 回执；包含参数数组顺序反转、对象/数组隔离、空数组合法、非 canonical 数组拒绝。32 位模板 ID/SDKAppID 保持字符串并完整显示，Number 类型被拒，批准区域严格白名单。短信确认不显示通用正文，显示模板、固定顺序参数、SDKAppID、区域及未查真实模板/可能计费说明。
- [x] 所有 API 默认拒绝、仅合成 fixture 放行；不加载项目 main/Vite 或原代理，不运行旧依赖。最终页面 345 次本地请求，外部请求 0、非预期 API 请求 0，无真实短信、邮件或机器人外发。
- [x] 七者分别保存 1440×1000 桌面与 390×740 手机确认截图，共十四张。腾讯手机长正文可视高度 560px、内容高度 735px，可滚动 175px；底部按钮底边 688px 可达，无横向溢出，并补充滚动后截图。
- [x] 最终模拟 Chrome 83197 正常退出，静态端口 61335 关闭，另行只读复核进程不存在、端口无监听。

本批 `qa-results.json`（187 条结果/指标）、`final-run.log`、`typecheck.log`、清理记录及十四张 `notification-confirm-{wecom|feishu|dingtalk|telegram|smtp|aliyun_sms|tencent_sms}-{1440|390}.png`、补图 `notification-confirm-tencent_sms-390-scrolled.png` 位于 `/tmp/opshub-notification-types.CwIMbEtI/mock-tencent-sms`。这些截图及检查不证明真实凭据、模板审批、平台可用性或收件送达；未设置真实部署授权或产生真实发送费用。

### 腾讯云回执关联与查询适配器

腾讯云手测原先只存“腾讯云已受理”，不能事后从旧成功记录猜出原短信回执。
默认不保留原回执身份，须显式授权（见下方）。它只在
既有单一收件人、已授权配置修订和手动确认都成立，且同次腾讯云发送响应明确
确认了该号码和原 `SerialNo` 时保存证据。响应时钟不可信、未受理、回执不明、
旧记录及通用测试发送器均不能产生证据。

经绑定加密后，只保存原应用 ID、`SerialNo`、请求时间区间和原 E.164 的
承诺值；完整号码、正文、签名凭据和响应原文不写入新表。密文绑定原尝试、渠道
和修订；同一 SQLite 事务一起写“已受理”和证据，失败不补录、不重发。编辑
后改回也会产生新的渠道修订，不能继承旧授权。应用受理不是短信送达。

内部非消费式查询适配器仅签名调用腾讯云
[DescribeSendRecordList](https://cloud.tencent.com/document/api/382/137245)。
它核对原应用、E.164 承诺、受理时间窗及唯一原流水号；只接受不足 50 条且总数
和返回行数完全一致的一页，最多一次只读请求，不翻页、不消费回执队列。
当前原会话及渠道修订在查询前后都须有效。72 小时外或结果空、矛盾、截断时
均为未确认；只返回处理/供应商报告送达/报告失败/未确认的有限状态，不保留或
输出手机号、正文或者供应商原回执。没有现网验证、回调或后台重试。

### 阿里云回执关联与查询适配器

普通国内短信发送不变。仅内部开启同次受理记录时，为这一次合成或授权手测发送
生成随机且非幂等的 `OutId`。原 `BizId`（允许供应商的字面量 `^`）不是
`RequestId`。已核对的同次受理信息仅以尝试、渠道与修订绑定的密文保存，不增存
完整号码、正文、密钥。旧记录不补录，已受理也不代表送达。

[QuerySendDetails](https://help.aliyun.com/zh/sms/developer-reference/api-dysmsapi-2017-05-25-querysenddetails)
独立于发送：只用该账号、原国内号码、原 `BizId` 和发送日查询一次完整单页，并
且只选择唯一匹配原 `OutId` 的记录。接口说明未给出日期时区；原发送区间在 UTC
与 UTC+8 下无法确定同一天时不查询、不猜测。返回的发送时间也须在其中一种解读
下唯一落入原尝试区间；矛盾、过窗或未来的接收时间不确认。只有供应商匹配报告
才标记处理、报告送达、报告失败；其余都未确认。未启用回调、后台轮询，未发起任何真实供应商请求。实际送测需要由配置者授予正确的发送或独立查询权限。

### 在一次手测记录里明确查询短信送达（默认关闭）

部署已显式授权单一短信测试操作者、提供方、渠道及修订后，另加启动参数
`--notification-test-sms-receipts` 才会记录新受理的查询证据并开放查询。
部署需要正常的同源 HTTPS。原发送会话仍有效时，可在该条已受理的短信手测证据
中点“查询短信送达状态”并确认；打开详情本身不联系平台。配置改后再改回、
切换会话或查询另一渠道都不能查原尝试。只查询原提供方，无补发、改配置、
拉取队列、后台轮询或请求失败自动重试。同一服务进程只允许一个并行查询，同一 SQLite 库的查询
全局至少间隔 30 秒（不因切换记录或服务重启而重置）；读取请求后，查询与核验最多 20 秒。API 仅接受原本地记录 ID 和固定
`{"ack":"lookup-sms-receipt-v1"}`，需要原会话及同源审计，不收号码或原流水号。

腾讯证据保留 72 小时，阿里证据保留 30 天（自原尝试开始计算）。到期即拒查；
启动及每小时清理密文证据，不删除原测试/审计历史，也不承诺擦除数据库页或已有
备份。旧记录不补录。缺证据、超窗、歧义、服务受限与平台报告失败均分别处理；
只在唯一原记录明确确认时显示“平台报告已送达”，不是已读；实时查询结果不
回填原发送记录。已安装配置和真实平台账号、查询授权、发送及回执均须由配置者
在自己的测试中验证，本实现只用隔离的合成请求/回执验收。
