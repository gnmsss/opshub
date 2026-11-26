> 本文的关闭状态指通用草稿/Dispatcher。新增的默认关闭、部署单独授权的企业微信/飞书/钉钉/Telegram/SMTP/阿里云短信/腾讯云短信七选一手动测试是受限例外，见 [通知测试投递](NOTIFICATION-TEST-DELIVERY.md)。它不能由草稿自授，也不启用其他渠道。
# 通知配置草稿基础

这是通知接入的配置基础，不是可投递通知功能。六类、七个 provider 均为 `planned`、`implemented=false`、`can_enable=false`：邮件 SMTP、短信阿里云/腾讯云、企业微信、飞书、钉钉、Telegram。

## 可用与不可用

可创建、查看元数据、改名、完整替换配置或删除草稿。保存仅证明本地结构校验和加密写入成功，不证明凭据有效、收件人授权、签名/模板已审批或服务商已接通。

没有注册的生产发送器、通用发送/草稿启用 API、事件订阅、队列或自动任务。数据库约束强制 `enabled=0`。生产 Dispatcher 总是返回 `not_attempted`，测试 fake 不会注册进生产。未来接入真实发送必须独立实现和审核，不允许根据草稿存在自动启用。

## schema v1

所有配置内容（包括收件人、SMTP 主机、账号、机器人 key、chat ID 和凭据）整体加密，不提供回读。列表仅返回名称、provider、版本、关闭状态、配置存在标记与时间。

| provider | 完整替换所需字段 |
| --- | --- |
| smtp | host, port, tls_mode, username, password, from, to[] |
| aliyun_sms | access_key_id, access_key_secret, sign_name, template_code, phone_numbers[], template_params 对象 |
| tencent_sms | secret_id, secret_key, sdk_app_id, sign_name, template_id, region, phone_numbers[], template_params 数组 |
| wecom | webhook_key |
| feishu | webhook_token, signing_secret |
| dingtalk | access_token, signing_secret |
| telegram | bot_token, chat_id 字符串 |

provider 配置的必需字段必须明确提供；空模板参数使用 `{}` 或 `[]`，不能省略/null。内层 provider 配置拒绝未知字段、递归重复键、null、尾随 JSON 和超量配置。外层 CRUD 请求拒绝未知字段和尾随 JSON，但重复键仍采用标准 JSON 解码的后值覆盖语义，不宣称所有请求层都拒绝重复键。配置 JSON 最多 16 KiB（包括主控规范化后的 JSON），最多 100 份草稿；浏览器在提交前也计入 HTML 与 Unicode 分隔字符的 JSON 转义，不把可在本地判定的超限送去主控。姓名/配置名称不是凭据入口。

以下都是本产品草稿的保守限制，不是服务商能力或实际上限：SMTP 仅 implicit/starttls，地址只裸邮箱、最多 10 位收件人；两种短信仅国内 11 位手机号、最多 10 位、最多 10 个模板参数；腾讯地域限定三个预设值；飞书/钉钉要求签名密钥；机器人接收 token/key 而非任意 URL；Telegram chat ID 只支持数字字符串，不支持频道用户名或话题参数。

这些字段不授权任何未来发送场景。模板参数是草稿值，不是已批准的资源告警或备份事件映射。

## 安全与版本

每次写入均受管理审计 fail-closed 保护，并在写事务中复核当前 session。 浏览器草稿客户端的所有请求都拒绝 HTTP 重定向，尤其是携带完整配置的创建与替换；不接受跟随后的回执。异常按请求未确认处理，不自动重试。修改/删除需 expected_revision CAS，provider/schema 不可改。保留配置会按新 revision 重新封装，完整替换必须重新填写所有字段。

密文 AAD 绑定独立 notification purpose、provider、schema v1、channel ID 与 revision。不能复制 SSH 密文或另一 channel/provider/revision 的密文来通过认证。整个主控数据库和密钥文件仍属受信边界；不宣称所有内存秘密副本可可靠擦除。

草稿处理不会访问网络，也不会 DNS 查询。未来 HTTP 发送需要固定官方端点、拒绝重定向及完整网络策略；SMTP adapter 仅支持独立部署白名单、完整公网 DNS/IP 校验与 implicit TLS 465；草稿本身不执行这些网络验证。仅验证 host/token 结构不等于已解决 SSRF。

## 统一结果接口

`Sender.Send` 的一次调用返回 not_attempted、accepted、delivered、rejected 或 unknown。新 adapter 使用 accepted 表示提供方受理而非送达；delivered 仅为旧接口兼容保留，不由阿里云短信 adapter 返回。OneAttempt 同步调用一次，不重试，调用前已取消则不派发；调用后截止或不明确结果为 unknown。Sender 必须配合 context，框架不使用遗留 goroutine 冒充强制终止，不保证可抢占不合作实现。

没有恢复重发、重试次数或回执查询机制。未来未知外发不能自动重发，以避免重复投递。
OneAttempt 把提供方原始错误转换为固定安全错误，不将可能含 URL/token 的错误文本传给调用者。未来真实 Sender 自身也不得记录原始秘密。阿里云、腾讯云、企业微信、飞书、钉钉自定义群机器人、Telegram Bot 及 SMTP adapter 已独立实现但未注册到 Dispatcher；通用发送未开放，独立 WeCom/Feishu/DingTalk/Telegram/SMTP 测试的授权与风险另见上方说明。

## 格式参考及验证范围

字段设计参考官方 [阿里云 SendSms](https://help.aliyun.com/en/sms/developer-reference/api-dysmsapi-2017-05-25-sendsms)、[腾讯云 SendSms](https://cloud.tencent.com/document/api/382/55981)、[Telegram Bot API](https://core.telegram.org/bots/api)。阿里云协议 adapter 的隔离验证见 [阿里云短信适配器](ALIYUN-SMS-ADAPTER.md)；腾讯云协议见 [腾讯云短信适配器](TENCENT-SMS-ADAPTER.md)；企业微信群机器人见 [WeCom bot adapter](WECOM-BOT-ADAPTER.md)；飞书见 [Feishu bot adapter](FEISHU-BOT-ADAPTER.md)；钉钉见 [DingTalk bot adapter](DINGTALK-BOT-ADAPTER.md)；Telegram见 [Telegram bot adapter](TELEGRAM-BOT-ADAPTER.md)；SMTP见 [SMTP adapter](SMTP-ADAPTER.md)，仅部署级独立白名单授权的 implicit TLS 465，草稿不能自授。
飞书官方自定义机器人文档已读取并用于独立 text-only 签名 adapter；钉钉本片仅已有有效Webhook适配，不承诺新建可用，当前主站和旧百科生命周期信息冲突详见独立文档。所有产品状态保持 planned。无服务商 SDK 或真实凭据测试。

隔离测试使用临时 SQLite、合成凭据、httptest 及配合 context 的 fake Sender，不进行网络发送。测试覆盖关闭约束、会话/CAS、容量、迁移、故障回滚、AAD 重封、不回显收件人或凭据、严格配置结构和单次 unknown 处理。具体通过结果以本次交付记录为准，不声称全项目安全审计或生产投递验收。

本次后端 `store`、`api`、`notifications`、`secret` 四包全部普通测试、race、vet 通过，包含最后追加的提供方错误文本含合成秘密时不得透传的负例。工具链与官方已核验归档逐文件比对、依赖缓存离线验证，测试使用独立临时 HOME/cache；没有运行生产服务或加载真实通知凭据。

前端使用已核验官方 Node 的纯函数测试通过 22/22，独立 UI 静态审查已定点确认 registry 白名单、名称处理与 HTTPS 提示。未执行旧前端依赖，未做 React typecheck、浏览器页面验收或截图。上述验证不代表真实投递能力：生产七个 provider 仍全部 planned、不可发送。

## 独立适配器状态

Registry 的 `adapter_implemented` 在七个 provider 上均为 true，包括独立 SMTP adapter。它仅表示协议代码存在，不改变上述 planned、implemented=false、can_enable=false、数据库强制关闭或任何授权范围。保存配置仍不验证凭据。

## 在通知页检查草稿

通知页按 SMTP、阿里云短信、腾讯云短信、企业微信、飞书、钉钉和 Telegram 分别展示草稿层状态。成功读取本次草稿列表后，显示「未保存草稿」或「已保存 · 未启用 · 未检查内容」；获取失败、列表未确认或数据形态异常时显示「列表未确认」，不把未知当成未配置。适配器代码是否存在单列，与草稿状态或手动测试授权无关。

新建或完整替换时，点「仅检查当前表单」即可在浏览器内检查未保存的输入。结果只给「本地格式检查通过，不代表可用」或固定的修正说明，不回显输入值。改字段、切换操作、关闭表单或重新读取列表会清掉旧结果。该操作不提交表单、不读取已保存的加密内容，也不发出请求；原先保存草稿的校验、默认关闭及受限手动投递授权都不变。

检查对照本项目当前适配器的已知输入限制，例如 SMTP 仅隐式 TLS 465、不以 IP 作为主机名，短信访问凭据 ID 只允许规定长度的 ASCII 字母及数字，Telegram 数字 chat ID 须在适配器范围内。它不核验 SMTP 部署白名单、公网 DNS、证书、凭据真伪，或短信签名、模板、参数是否获供应商批准；也不代表可连通、可发送、已受理或已送达。钉钉存量 Webhook 的限制仍适用。

前端与 Go 构造器使用同一份合成配置测试，对照七个适配器的接受与拒绝；构造器测试不调用投递。改动只进入现有主控通知页，不变更独立 CE 的功能或试用包。
