> 后续新增默认关闭、部署精确批准应用/地域/模板的单手机号固定参数测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。通用 Dispatcher/草稿 enabled 仍关闭，以下为原 adapter-only 验收。

# 腾讯云短信：adapter-only

本片新增独立 Tencent SendSms adapter，不开放产品发送。Registry 仅 aliyun_sms/tencent_sms 的 adapter_implemented=true；七项均仍 planned、implemented=false、can_enable=false。Dispatcher 不注册两者，数据库 enabled=0、无 enable/send/test 路由，也无自动任务或重试。草稿保存不证明凭据有效、模板已获批或收件人许可。

## 官方协议

已读腾讯云官方 [SendSms](https://cloud.tencent.com/document/api/382/55981)、[TC3 签名 V3](https://cloud.tencent.com/document/api/382/52072)、[公共参数及地域](https://cloud.tencent.com/document/api/382/52071)。采用 SendSms / 2021-01-11，固定 https://sms.tencentcloudapi.com/，POST JSON 空 query；TC3-HMAC-SHA256 签署实际 JSON bytes，UTC 日期与 timestamp 同源，服务名 sms，固定 content-type/host/action。

只采用已保存且再次严格校验的国内手机号、签名、模板、AppID、模板数组和三种地域。将国内 11 位号码明确转成 +86 E.164 形状。构造时冻结数据，Send 不接受 payload 覆盖；SecretID 额外限字母数字 1–128 位以保护 Authorization 语法。限制是本实现保守范围，不等于官方全部能力。没有临时凭证/STS、国际短信、扩展码或任意 session context。

## 逐号码与安全结果

腾讯云返回 SendStatusSet，不能只凭 HTTP 200 判整批成功。要求完整唯一地匹配请求号码集合，允许返回顺序不同。每项 Code=Ok 且有限非空 SerialNo 才能作为该号码受理证据；只有全项受理才返回 accepted，绝不返回 delivered。受理不代表手机收到或用户阅读。

仅明确官方业务拒绝白名单可判 rejected，且须全项如此。当前仅纳入官方 FailedOperation.TemplateParamSetNotMatchApprovedTemplate，SerialNo 必须空、Fee 必须为零；矛盾拒绝回执归 unknown。部分受理与部分拒绝、未知业务码、顶层错误、缺漏/额外/重复号码、损坏/不完整响应一律整体 unknown，不能把已受理的号码当成可重发。没有逐号自动补发、整批重试或送达查询。本片统一 Result 仅返回安全状态，不返回手机号、SerialNo、RequestId、服务商 Message 或原始错误。

## 网络与秘密边界

沿独立短信 adapter 安全策略：固定官方 HTTPS 443，无公开 endpoint/transport 注入，不继承代理、不跟重定向。所有 DNS 结果均需通过公网地址规则，然后只拨一个已验证 IP，TLS 固定官方域名并校验证书，系统可信根不改。没有自选 URL、降级 HTTP、skip verify 或下载 SDK。

独立 transport 禁 keepalive，不启 HTTP/2，POST GetBody=nil，无幂等重试头，无应用重试。无隐藏重试不能仅由 GetBody=nil 推断，而依赖不复用连接及禁 H2 的组合。10 秒 deadline 覆盖请求和响应 body，响应头 16 KiB、body 64 KiB 上限；取消/超时结果保守 unknown。仍信任主机 DNS/TLS/根与网络，不宣称能防恶意特权路由。

不会记录请求头、body、响应原文、凭据或收件范围。未来不得给本 adapter 加泄露这些数据的 tracing。配置字符串的所有内存副本不保证可擦除。OneAttempt 对任意 Sender 仍仅协作超时，不能抢占不合作代码。

## 隔离验证

只使用合成配置、固定时间、fake transport 与离线签名向量。签名向量为按官方公式独立计算的合成值，非腾讯云验证回执。未使用真实密钥、未发送短信、未做真实 DNS/TLS 握手或手机验收。最终 notifications / api / store / secret 四包普通测试全部通过（0.527s / 0.971s / 1.749s / 1.143s），race 全部通过（1.627s / 4.384s / 4.264s / 2.201s），vet 通过。独立静态审查已对照官方协议定点通过。Go 官方归档及全部 15026 个解包文件重新逐字节验证、Apple clang/ld 签名核验、离线 mod verify 均通过；测试独立临时 HOME/cache，无依赖下载。

前端仅调整两项 adapter_implemented 精确映射与对应纯函数回归，已核验 Node 的 22/22 纯测试通过。未执行旧 React 依赖、React typecheck、浏览器验收或截图。没有 Store migration、发送 API 或生产服务启动，不是全项目安全审计，也不表示凭据/实际送达已验证。
