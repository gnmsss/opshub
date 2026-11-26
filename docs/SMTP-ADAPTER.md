> 后续新增默认关闭、部署单项主机白名单和精确渠道授权的单收件人固定测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。通用 Dispatcher/草稿 enabled 仍关闭，以下为原 adapter-only 验证记录。

# SMTP 协议适配器（产品发送仍关闭）

本片实现独立 adapter，不注册 Dispatcher，不增加 send/test/enable API，不配置任何真实 SMTP 服务。Registry 的 adapter_implemented 只表示代码存在，全部 provider 仍 planned、implemented=false、can_enable=false。

## 部署授权与支持范围

`NewSMTP(rawConfig, SMTPPolicy{AllowedHosts: ...})` 的 policy 是可信部署初始化代码参数，不是草稿、消息或 HTTP 用户输入。默认空列表拒绝全部端点。未来接线不得直接把草稿 host 填入 allowlist 来自授权限；本片没有环境变量/配置文件/HTTP 白名单管理入口。

仅精确 DNS 名、implicit TLS 465、AUTH PLAIN。白名单不接受通配符、URL 或 IP；不查询 MX、不重定向、不回退 STARTTLS/明文、不尝试第二个地址。TLS 至少 1.2，系统根与原主机名强验证。DNS 返回全部地址均须公网且有界，然后只拨已验证的首个 IP，避免验证后重新解析。部署方仍需信任 DNS、操作系统根、获授权邮件服务器与运行主机；允许端点不代表凭据或收件人授权已验证。

草稿原 schema 仍允许 implicit/starttls 和更宽端口/邮箱结构，不因此自动取得本适配器支持。本适配器进一步要求普通 ASCII 裸邮箱，无显示名、SMTPUTF8 或自定义 envelope/header。用户名、密码、发件人和全部收件人来自冻结配置，消息不能覆盖。

## 消息与 SMTP 语义

内部消息仅严格 JSON `{ "subject": "...", "text": "..." }`，拒绝未知、重复、null 与尾随 JSON。subject 最多 200 UTF-8 字节，不允许控制字符；text 最多 16 KiB，只允许换行这一控制字符。拒绝无效 Unicode 和空内容。只生成 text/plain UTF-8 MIME，无 HTML、附件、CC/BCC、Reply-To、调用者头字段。编码和折行必须保持 CRLF、行长度和点结束符安全，整体消息有界。

一次连接、一次事务。所有收件人的 RCPT 必须通过，才允许发送 DATA；部分拒绝时关闭连接，不向剩余收件人提交正文。只有完整写入并得到 DATA 结束后的完整 250 回执（允许标准省略回复文本和空格，含多行回执终行），才返回 accepted，它不证明最终投递、已读或反垃圾通过。已知最终 250 后连接关闭失败不把受理变成未受理。任何不确定结果均 unknown，不自动重试、换账号或改收件人；不回显 SMTP 原始错误、服务端文本、邮箱或凭据。

TLS 握手、读写与最终回执受总截止时间和取消关闭连接约束；回复行、多行回复数量/总字节均有界。不是仅用外层 context 假定阻塞读会结束。不使用机会式 `smtp.SendMail`；本片采用最小固定有界协议对话，无命令透传。

## 官方依据与验证边界

- [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html)：推荐 implicit TLS，submissions 默认 465，TLS 证书验证及 TLS 1.2 或更高。本片没有实现其全部客户端功能。
- [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html)：SMTP 顺序、RCPT/DATA、最终 250 是服务器接受责任而非已投递。
- [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html)：生成内部 Date 与冻结 From，拒绝调用者头注入。
- [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html)、[RFC 2047](https://www.rfc-editor.org/rfc/rfc2047.html)：MIME 传输编码与非 ASCII 标题。
- [Go net/smtp](https://pkg.go.dev/net/smtp)：低层接口，SendMail 使用机会式 TLS。本轮另读本地已验证 Go 1.26.5 源码，不把网页所示其他 Go 版本当本地版本。

测试仅合成配置、内存对话与 net.Pipe 上临时 CA 的真实 TLS 握手，不读取真实凭据、不联系邮件提供方或投递邮件。测试根证书/连接替身不经公开生产构造参数暴露。完整 SMTP 对话使用合成内存连接；TLS 使用临时 CA/叶证书与 net.Pipe 实际握手及一行加密数据，覆盖可信、错 hostname、不可信链，不把两者合称真实提供方端到端验证。未实际查询公网 DNS；纯函数覆盖混合公网/私网整份拒绝。

## 本轮验证结果

Go 1.26.5 官方已核验归档 SHA256 与解包 15026 个文件逐字节复核，Apple clang/ld 签名复核；只读 module 离线验证通过，独立临时 HOME/cache，无下载。

- 普通测试：notifications 3.018s、api 1.771s、store 0.643s、secret 0.929s。
- race：notifications 4.167s、api 5.390s、store 3.524s、secret 1.467s。
- 四包 vet 与 git diff --check 通过。
- 覆盖 MIME 中文/emoji/长标题与行限额、正文 CRLF/Base64、Date、partial RCPT 零 DATA、DATA 短写、最终回执丢失/超时、取消关闭、回复大小/多行界限、默认空 policy/坏项整份拒绝、EHLO 首行不冒充 AUTH、已受理后 close 错误不假称未受理。
- 前端可信 Node 纯函数测试 22/22；未运行旧前端依赖，未做 React typecheck、浏览器或截图。

这些结果只覆盖本次四包与隔离协议，不是全项目安全审计、真实 SMTP 服务支持/送达验收或部署授权。生产仍关闭，未创建真实邮箱配置、未读真凭据、未发送邮件。
