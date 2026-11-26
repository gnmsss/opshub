> 后续新增默认关闭、部署精确批准的单手机号固定模板测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。通用 Dispatcher/草稿 enabled 仍关闭，以下为原 adapter-only 验收记录。

# 阿里云短信适配器：代码已实现，产品未开放发送

本片只实现独立 `NewAliyunSMS` / `Sender` 协议适配器。七个 provider 在产品中仍全部 planned、implemented=false、can_enable=false；仅阿里云的 adapter_implemented 为 true。Dispatcher 不注册该适配器，没有发送、测试发送、启用、自动任务或通知事件入口。数据库仍强制 enabled=0。不会因保存草稿、适配器存在或模拟成功授权实际发送。

## 官方协议与受限配置

核对官方 [SendSms 2017-05-25](https://help.aliyun.com/en/sms/developer-reference/api-dysmsapi-2017-05-25-sendsms)、[V3 请求与签名](https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature)、[国内短信 API 错误码](https://help.aliyun.com/en/sms/developer-reference/api-error-codes)。V3 文档的 SendSms 示例将四个业务参数放在 query，POST body 为空；实现使用该形状，ACS3-HMAC-SHA256 签署排序的 RFC3986 query 和固定请求头，API action 为 SendSms。

构造时重新验证并冻结完整草稿：国内号码、签名、模板及模板变量。Send 只接受 aliyun_sms 且 payload 为空，不能临时覆盖收件范围或消息。AccessKey ID 进一步限制为 1–128 位字母数字，避免 Authorization 语法注入；这是本实现的保守限制，不宣称服务商允许字符的完整集合。不会检查真实凭据、签名/模板审批状态或收件人许可。内存不保证秘密可擦除。

## 单次网络边界

固定 `https://dysmsapi.aliyuncs.com/`，没有 endpoint/代理/transport 的公开配置入口。生产 transport 不继承环境代理、不跟重定向、不使用连接复用；专属自定义 TLS/Dial transport 不启用 HTTP/2，避免其透明 stream 重试；POST 不设 GetBody 或幂等重试头，没有应用层重试。禁止连接复用与未启 H2 是无隐藏重试边界，不能单凭 GetBody=nil 作保证。每次独立请求最多 10 秒，覆盖读取响应，较早的调用方取消仍有效。最大响应头 16 KiB，响应 body 64 KiB，禁止自动压缩。

DNS 返回的所有地址必须通过公网地址规则，拒绝私有、回环、链路本地、CGNAT、文档、基准及受限转换段，再只拨该次解析的第一个已验证地址，不重新按名称拨号或失败换地址。TLS 最低 1.2，ServerName 固定官方域名，使用系统可信根及正常证书校验，不 skip verify。此策略仍信任系统解析器、系统根、Go TLS 和主机网络，不声称能识别恶意特权路由或所有未来特殊地址分配。

## 结果与隐私

只有 HTTP 200 且完整、无重复字段的有限回执 Code=OK、RequestId/BizId 合法才返回 accepted。它是 API 受理，不是短信送达、手机收到或用户阅读。没有回执查询。

补充兼容：[阿里云 SDK 的 SendSms 成功示例](https://help.aliyun.com/zh/sms/developer-reference/how-to-use-api-quickly) 使用包含 `^` 的 BizId。仅阿里云 BizId 新增“ASCII 数字 + 一个 `^` + ASCII 数字”这一识别形状，总长不超过 128，保留旧普通形状；RequestId 规则不变。原值不改写、不返回、不落库，仍只标识受理。旧版曾将这一有效形状误判为 unknown；已存在的未知记录不会补判、解锁或重发。 禁网编译版用单次假响应复现旧版误判；修后阿里云专项 8 项、其中新增 11 个回执形状子例均通过。

仅有限已核官方业务拒绝码返回 rejected；未知码、重定向、5xx、断线、超时、超量/畸形回执均 unknown，不自动重试。即使请求可能未到服务商，也保守 unknown，不能据此再次派发。预先取消、错误 provider 或 payload 覆盖在网络前拒绝为 not_attempted。

不返回原始 response Message、请求 URL、手机号、AccessKey、模板参数或底层错误；错误仅固定安全常量。官方协议 query 中包含号码和模板值，因此将来接入不得加入 URL/请求/代理 tracing 日志。当前实现没有日志与生产路由。

OneAttempt 只提供协作超时，不声称能强行终止任意测试 Sender。真实 adapter 使用 context 和标准 HTTP timeout。保留旧 delivered 枚举兼容，但该 adapter 绝不把受理写成 delivered。

## 验证范围

测试仅合成配置、fake RoundTripper、固定时钟/nonce、离线签名与地址规则。合成向量按官方公式独立构造，不声称是服务商返回的验证签名。未使用真实凭据、未访问短信端点，未做真实 DNS/TLS 握手或手机投递验收。Fake transport 验证不等于生产网络可用性。

最终隔离验证：notifications、api、store、secret 四包普通测试、race、vet 全部通过。独立静态审查通过后，仅追加 HTTP/2 未启用的回归断言，notifications 再次普通 0.517s、race 1.582s、vet 通过；生产代码未变。官方 Go 1.26.5 归档与全部 15026 个解包文件逐字节核验，依赖缓存离线 mod verify 通过，Apple clang/ld 签名验证通过。测试使用临时 HOME/cache/SQLite，不启动生产服务。

前端官方已核验 Node 的纯函数测试 22/22 通过，包括 adapter 状态精确映射与生产不可启用约束。未执行旧 React 依赖，未做 React typecheck、浏览器或截图。本轮不是整项目安全审计或实际短信投递验收。
