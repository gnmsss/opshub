# 企业微信群机器人 adapter-only

本片仅群消息推送机器人协议，不是企业应用消息 API，不接企业 access_token/corp ID。配置仍只有原 schema 的 webhook_key，不增加任意 URL 或消息 JSON 字段。Registry 的 aliyun_sms、tencent_sms、wecom 标记 adapter_implemented=true；七项产品状态仍 planned、implemented=false、can_enable=false，Dispatcher 未注册，数据库关闭约束及无 enable/send/test API 保持不变。

## 官方依据及最小消息合同

已读企业微信官方 [消息推送配置说明（原群机器人）](https://developer.work.weixin.qq.com/document/path/91770) 与 [全局错误码](https://developer.work.weixin.qq.com/document/path/90313)。前者规定 text UTF-8 内容不超过 2048 字节，固定 POST webhook；并明确 text content 内的 <@userid> 可触发提醒。因此本实现不仅不生成 mentioned_list/mentioned_mobile_list，还拒绝内容中的 <@ 扩展语法，避免隐式 @。

构造函数冻结经过草稿校验的 webhook_key，仅由该 token 构造 https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...。token 不来自 Message，不能通过 payload 改群、改 URL 或增加 query 参数。

内部 Message.Provider 必须 wecom，Payload 严格为 {"text":"..."}：raw JSON 至多 16 KiB，decoded text 1–2048 UTF-8 字节；拒绝未知字段、重复键、null、尾随 JSON、空白-only、无效 UTF-8 和除 LF 换行以外的 Unicode 控制字符。保守拒绝 U+FFFD（包括合法写出的替换字符），避免 JSON 解码把孤立 surrogate 替换后掩盖非法输入。限制按字节而非字数，不能截断文本后悄悄发送。

adapter 只生成固定 {msgtype:text,text:{content:...}}。不支持 markdown、图片、文件、语音、卡片、链接预览配置或任何 mentions。普通文本如何在客户端显示/自动识别仍由企业微信决定，不承诺客户端不识别普通链接。此内部消息合同不是外部发送授权，也没有 UI 任意发送入口。

## 受理与未知

官方机器人页面未列出完整 send 回执样例；全局错误码文档定义 0 为接口调用成功。基于这一通用约定，本 adapter 仅将 HTTP 200 且严格两字段 {errcode:0,errmsg:"ok"} 解释为 accepted（请求受理）。不是用户已读、终端已收到或送达证明，亦未获得真实服务商回执验证。

所有非零码保守 unknown，不混用应用消息或其他产品错误码推断 rejected。缺字段、字符串/非整数码、重复键、额外字段、null、未知结构、HTTP 非200、超量、超时和断线均 unknown，不重试。网络前本地校验失败为 not_attempted。仅返回有限状态及安全错误，不返回 errmsg、URL、token 或消息内容；不记录请求/响应原文。

## 固定网络边界

固定官方 HTTPS 443，DNS 全部结果需通过公网规则，再只拨首个已校验 IP。TLS 固定 qyapi.weixin.qq.com 并验证系统根/主机名，最低 TLS1.2。无任意端点、代理、重定向、降级或 skip verify。独立 transport 禁用连接复用和 HTTP/2；无 GetBody/幂等头/应用重试，不能仅凭 GetBody=nil 推断无隐藏重试。

10 秒 deadline 覆盖响应 body，响应头16 KiB、body64 KiB，禁自动解压。仍信任系统 DNS/根与主机网络，不宣称抵御特权路由修改。webhook token 是可发送到群的秘密，未来禁止 URL tracing/access log 泄露。内存字符串不能保证擦除；OneAttempt 对任意实现仍仅协作超时。

## 隔离验证

仅合成 key/text、fake transport 和离线工具。未联系真实企业微信端点、未读取真凭据、未发送群消息；未实测 DNS/TLS/客户端展示。最终 notifications/api/store/secret 四包普通测试全部通过（0.706s/0.834s/1.183s/1.428s）；race 全部通过（1.662s/5.255s/3.098s/2.017s）；vet 通过。Go 官方归档与 15026 个解包文件逐字节重核、Apple clang/ld 签名验证、依赖缓存离线 mod verify 均通过；独立临时 HOME/cache，无下载或服务启动。

前端仅 registry 三项 adapter 精确映射与纯函数测试，可信 Node 测试22/22通过；未执行旧 React 依赖、typecheck、浏览器或截图。没有 Store migration 或新增发送路由。验证不代表全项目安全审计、真实 webhook 有效或实际投递通过，产品发送仍关闭。
