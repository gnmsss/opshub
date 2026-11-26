> 部署可选择默认关闭的固定正文手动测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。下方 adapter-only 发布描述属于原批次；通用 Dispatcher 仍未注册。

# 飞书自定义群机器人 adapter-only

本片为中国飞书自定义群机器人 v2 webhook，不是应用机器人或 Lark。没有新增发送/测试/启用 API，没有注册生产 Dispatcher。七个 provider 仍 planned、implemented=false、can_enable=false，数据库关闭约束不变；adapter_implemented 仅阿里云、腾讯云、企业微信和飞书为 true。代码存在不代表凭据有效或产品可发送。

## 官方协议与消息合同

本轮直接读取[飞书官方自定义机器人](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot)完整页面，核对 v2 webhook、签名 Go/Python 示例、text 的 at 标签与成功回执。固定 POST https://open.feishu.cn/open-apis/bot/v2/hook/{token}；token 只来自已校验并冻结的配置，不接受调用者 URL、域名或路径。

现有 schema 的 webhook_token、signing_secret 都必须填写。本 adapter 总是签名：Unix 秒十进制字符串加 LF 再加 secret 作为 HMAC-SHA256 的 key，消息为空，结果标准 Base64。请求含 timestamp 字符串和 sign。官方签名功能可选，本产品主动收窄为必需，不支持无签名 fallback；时钟需准确，官方说明超过一小时会失效。该签名遵循官方协议，不是绑定消息正文的自定义签名。

内部 Message.Payload 仅允许 {"text":"..."}，raw JSON 至多16 KiB，decoded text 非空且不超过2048 UTF-8字节。本地2048是产品保守限制，官方限制为总请求20 KB，二者不得混称；签名和转义后的实际 JSON 还须不超过 20,000 字节。拒未知/重复字段、null、尾随 JSON、非法 UTF-8/孤立 surrogate、替换字符 U+FFFD、纯空白、除 LF 外的控制字符。为明确不支持 at 标签，拒全部小于号/大于号，而非尝试解析或转义用户 at 标签。不得覆盖 msg_type、content、timestamp、sign 或 token。

只生成 msg_type=text 和 content.text，不支持 markdown/post/cards、图片、文件、交互和 mentions。普通文本在客户端的链接识别由飞书决定，代码不保证客户端不自动识别链接。

## 回执分类

仅 HTTP200 且 code 为整数0、msg 为 success、data 为空对象时 accepted。官方示例同时包含兼容字段 StatusCode/StatusMessage；它们可省略，但出现时必须分别0/success，任何矛盾不得认定成功。拒其他字段、重复键、null、格式错误或超量。accepted 仅提供方受理，不代表用户收到、已读或持久送达。

HTTP 200 且精确匹配文档的前置校验错误码、短消息和响应结构（19021 签名/时间，19022 IP，19024 关键词，9499 请求格式）为 rejected。其余非零业务码仍为 unknown，不把自由文本暴露给用户，也不自动重试。网络前本地校验失败为 not_attempted；超时、断线、非200与不明确回执均 unknown，无自动重试。返回固定安全错误，不透传 URL、token、signing secret、消息内容、响应 msg 或原始网络错误。

## 网络和敏感信息边界

独立 transport 固定官方 HTTPS443，系统根及固定 SNI/主机名校验，最低 TLS1.2。无代理环境继承、redirect、任意 endpoint、HTTP fallback 或 skipverify。DNS 所有结果必须符合公网规则，只拨首个已验证 IP，不回退重解析；仍信任主机 DNS/根及路由管理，不抵抗有权修改主机网络者。

禁连接复用与 HTTP/2、无 GetBody/幂等头/应用 retry，避免复用连接上的隐式重复发送。10秒 deadline 覆盖 bodyread，响应头16 KiB、body64 KiB，禁自动解压。OneAttempt 对任意 Sender 仍只是协作超时，不是强制抢占。webhook URL 为秘密，未来不得开启记录完整请求 URL 的 tracing/accesslog；内存字符串不能保证全部擦除。

## 隔离验收范围

仅合成 token/secret/text、固定签名向量和 fake HTTP transport，不联系真实飞书、不读取真凭据。签名向量依据官方算法用独立标准库生成，不是官方服务签发回执。未实测 DNS/TLS、客户端展示、真实机器人安全配置或投递。最终 notifications/api/store/secret 四包普通测试通过（0.894s/0.875s/1.674s/1.068s），race 通过（1.721s/4.900s/3.139s/2.689s），vet 通过。Go 官方归档及15026个解包文件逐字节复核、Apple clang/ld签名及离线mod verify均通过；独立临时HOME/cache，无依赖下载、服务启动或真实发送。前端仅四项adapter状态映射，可信Node纯函数22/22通过；未运行旧React依赖、typecheck、浏览器或截图。此验证不代表全项目安全审计或真实服务验收。无 Store migration 或新增路由。
