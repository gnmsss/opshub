> 后续新增默认关闭、部署精确授权的固定正文手动测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。通用 Dispatcher/草稿 enabled 仍关闭，以下 adapter-only 验收是原独立批次。

# Telegram Bot API adapter-only

仅独立sendMessage纯文本协议。registry的adapter_implemented新增telegram，除SMTP外六项为true；七项产品仍planned、implemented=false、can_enable=false。没有注册生产Dispatcher或新增send/test/enable API，没有bot创建、取token、getUpdates、webhook设置、群迁移或真实发信。

## 官方依据与目标

本轮Firecrawl明确不支持此站，随后通过web直接阅读[官方Bot API](https://core.telegram.org/bots/api#sendmessage)的sendMessage、Making requests、Chat章节。使用固定https://api.telegram.org/bot{token}/sendMessage，token是路径中的认证秘密，无另加签名算法；绝不把SMS/飞书签名算法套入。

原草稿schema仍为bot_token/chat_id，chat_id是非零规范十进制字符串，不支持@username，保留旧草稿格式。adapter构造时额外以int64解析并要求绝对值不超过4503599627370495（52有效位），超范围不派发；不经float64转换。草稿能保存不代表适配器支持其值或真实目标可用。

返回的Message.chat.id必须为JSON整数并与冻结目标完全相等，不解析username、不拿别名匹配、不自动使用migrate_to_chat_id换目标。群迁移/机器人权限变化后需用户未来明确修改配置，不能凭错误提示扩大收件授权。

## 消息范围

内部Payload只允许 {"text":"..."}，raw最多16KiB、decoded非空白1–2048UTF8字节（产品保守限制；官方文本范围为解析entities后1–4096字符）。拒无效UTF8/孤立surrogate/U+FFFD、重复/null/未知字段/尾随JSON、除LF外控制字符；保守拒@<>，不支持文本提醒扩展或HTML。普通邮箱中的@也不支持。

固定出站chat_id、text与link_preview_options.is_disabled=true。不提供parse_mode/entities、message_thread_id、direct_messages_topic_id、business_connection_id、ephemeral参数、reply、按钮/键盘、付费广播或调用者覆盖目标。它不是话题/业务连接/频道私信/临时消息适配器。关闭链接预览不等于禁止客户端识别或用户点击普通URL。

## 回执与未知

仅HTTP200且顶层严格ok=true/result对象，并有正整数message_id/date、chat.id精确匹配、合法chat类型和与请求完全相同的text才accepted。MessageID为0不当完成证据。Message/chat正常附加元数据可接受但不外返；本片不支持的业务/话题/临时目标标记不接受。递归重复/null、错类型、漂移、文本不一致、不完整、超量与错误回执均unknown。

accepted表示服务端成功回执，不代表用户已读或设备送达。网络前本地拒绝not_attempted；非200、ok=false、429/retry_after、迁移提示、超时或断线都不自动重试/换目标，亦不透传description、返回text、URL/token或原始错误。

## 网络安全

固定api.telegram.org HTTPS443和系统根/主机名验证，最低TLS1.2，无代理/重定向/任意endpoint/本地Bot API server/skipverify。全部DNS结果须通过公网规则，只拨首个已检查IP、不fallback。专属transport禁keepalive及HTTP2，无GetBody/幂等头/应用重试，不能仅凭无GetBody认为无隐藏重试。

10秒deadline覆盖响应body，响应头16KiB/body64KiB，禁自动解压。仍信任主机DNS/根/路由，秘密在URL路径中，未来禁止完整URL tracing/accesslog；内存字符串不保证擦除。OneAttempt对任意实现仍是协作超时。

## 隔离验证边界

仅合成token/chat/text与fake HTTP transport，协议无签名，不编造签名向量。未真实DNS/TLS/访问Telegram、未读取真凭据或发信，未验证bot权限/客户端显示。最终notifications/api/store/secret四包普通测试通过（0.967s/1.892s/0.646s/0.967s），race通过（1.863s/5.360s/3.611s/1.484s），vet通过。官方Go归档及15026成员逐字节复核、Apple clang/ld签名和离线mod verify均通过；独立临时HOME/cache，无依赖下载。前端仅六adapter状态及目标范围提示，可信Node纯函数22/22通过；未执行旧React依赖、typecheck、浏览器或截图。不代表全项目安全审计或真实投递验收。无Store迁移或新API路由。
