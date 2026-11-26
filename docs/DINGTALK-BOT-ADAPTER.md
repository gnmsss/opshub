> 后续新增默认关闭、部署精确授权的固定正文手动测试，见 [受控测试投递](NOTIFICATION-TEST-DELIVERY.md)。通用 Dispatcher/草稿 enabled 仍关闭；以下 adapter-only 验证记录是原独立适配器批次。

# 钉钉自定义群机器人 adapter-only

仅支持用户已有的有效自定义机器人 Webhook。不是企业应用机器人，不创建/安装机器人，不申请权限/接受条款，不承诺任意租户当前可以新建，也不自动迁移。七个 provider 仍 planned、implemented=false、can_enable=false，数据库强制关闭，生产 Dispatcher 不注册。adapter_implemented 仅新增 dingtalk，连同 aliyun_sms/tencent_sms/wecom/feishu 共五项；没有新增 send/test/enable API。

## 生命周期核证与边界

本轮直接读取较新钉钉官方主站：

- [创建自定义机器人](https://open.dingtalk.com/document/orgapp/custom-bot-creation-and-installation)，页面更新2025-05-12，仍说明普通/外部群创建流程。
- [发送群聊消息教程](https://open.dingtalk.com/document/orgapp/custom-bot-to-send-group-chat-messages)，更新2025-05-30，仍演示Webhook加签。
- [自定义机器人发送API](https://open.dingtalk.com/document/orgapp/custom-robots-send-group-messages)，更新2025-06-24，说明内部群和普通群支持。
- [官方开发者百科](https://open-dingtalk.github.io/developerpedia/docs/learn/bot/webhook/overview/)仍写即将下线、已有机器人不受影响。其链接的[旧下线公告](https://open.dingtalk.com/document/orgapp/webhook-bot-offline-notice)本轮仅返回导航壳，未取得公告正文。

因此存在官方新旧资料冲突。本轮不能核实旧公告具体生效日期，也没有可核实的新下线期限，不采用第三方互相矛盾的日期推断当前政策。较新主站文档存在不等于真实租户新建操作已验证；本片只按已有有效Webhook契约实现，不联系真实服务验证可用性。

企业应用机器人是[独立接口](https://open.dingtalk.com/document/orgapp/the-robot-sends-a-group-message)，需要应用访问凭据、robotCode、会话及模板参数。现Webhook token/signing_secret不能转换为这些身份和授权；未来如支持必须另建明确schema和授权流程，不能静默把旧草稿当企业应用配置。

## 固定配置与消息

配置沿既有 access_token/signing_secret，均必填。token指Webhook地址中的token，不是应用client_id/client_secret兑换的accessToken。固定HTTPS端点 oapi.dingtalk.com/robot/send，token/timestamp/sign由adapter构造，Message不能覆盖URL/query/凭据。

依据[官方安全设置](https://open.dingtalk.com/document/orgapp/customize-robot-security-settings)，使用Unix毫秒十进制 timestamp，HMAC-SHA256 key为secret，message为timestamp加LF再加secret；Base64后按query编码一次。不要混用飞书空消息算法。官方签名配置可选，本产品收窄为必需，用户必须已在机器人选择加签且使用相应密钥。官方要求时间误差不超过一小时，本机时钟需正确，不提供无签名降级。

内部Payload严格唯一 {"text":"..."}，raw最多16KiB、文本1–2048 UTF8字节（本产品保守限制，不冒称官方文本上限），非空白。拒重复/null/未知字段/尾随JSON、无效UTF8/孤立surrogate/U+FFFD、除LF外控制字符。为限定无提醒文本，保守拒全部@、小于号和大于号；普通邮箱等带@文本也不支持。生成msgtype:text及text.content，不生成at对象，不支持atAll/atMobiles/atUserIds、markdown、卡片、链接消息或任意机器人JSON。普通文本客户端自动识别链接行为不受本代码控制。

## 受理不是送达

官方API参数表errcode类型Number，但当前返回示例使用字符串0。本实现只接受HTTP200且严格两字段errcode/errmsg，errcode为整数0或精确字符串0、errmsg为ok时accepted；不接受浮点、指数、00、额外字段、重复键、缺失/null或其他类型。accepted仅接口受理，非已读或实际送达证明。

其他所有业务码/格式/HTTP错误均保守unknown，不自动重试，不按原始errmsg决定行为。网络前本地校验失败为not_attempted。仅返回固定安全错误与有限状态，绝不返回URL/token/sign/secret/正文/服务商原始回执或网络错误。

## 网络与验证

独立固定HTTPS443、系统根/SNI/主机名验证和TLS1.2以上。DNS所有结果检查公网范围后只拨首个已验证IP，无fallback；无任意endpoint、proxy、redirect、skipverify。禁keepalive复用和HTTP2，无GetBody/幂等头/应用重试，避免隐式重复。10秒deadline含body读取，响应头16KiB/body64KiB，禁自动解压。仍信任主机DNS/根与路由，不抵抗特权网络更改；敏感URL不得记录到accesslog/tracing。内存字符串不保证可靠擦除，OneAttempt对任意Sender仍为协作超时。

仅合成凭据、独立字面签名向量、fake HTTP transport和离线四包测试，不真实外发、不读真密钥、不启动服务。未实测DNS/TLS、客户端显示、租户创建或真实回执。最终 notifications/api/store/secret 四包普通测试通过（0.906s/0.851s/1.231s/1.530s），race通过（1.782s/4.366s/3.800s/2.700s），vet通过。官方Go归档及15026解包文件逐字节复核、Apple clang/ld签名与离线mod verify通过；临时HOME/cache，无依赖下载。前端仅五adapter状态与已有Webhook限制提示，可信Node纯函数22/22通过；未执行旧React依赖、typecheck、浏览器或截图。此结果不是全项目安全审计或真实投递验收。
