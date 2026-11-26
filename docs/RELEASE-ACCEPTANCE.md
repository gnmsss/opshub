# OpsHub 版本验收入口

适用于 OpsHub Community Edition（CE）开源发布树。**代码通过、试用包通过、发布批准是不同状态**。宝塔是网站、证书、备份与 Docker 工作流的参照，不是功能对等或兼容承诺。版本边界见根目录 [README.md](../README.md)，逐项实现与隔离验证边界见 [支持证据矩阵](SUPPORT-MATRIX.md)。

## 1. 每次交付先复验当前提交

从单独、干净检出的仓库根目录开始。Mac 或受控验证机需使用普通用户和已核验的 Go、Node、非下载式依赖缓存。把 `QA_PATH` 指向已有 Go/Node 和基础系统工具，`QA_MODCACHE` 指向只读可用的已核验 Go 模块缓存；`web/node_modules` 必须是与锁文件匹配的已核验本机依赖。不装工具、不启用额外测试门槛、不使用生产配置。Go 会嵌入已有的 `web/dist`；干净检出只含占位文件，也可使用已核验的旧产物但须另记来源。下方 Vite 构建写入临时目录，**不会**嵌入上述 Go 测试，也不证明前后端成套运行。隔离环境必须禁止连接生产与外部网络；下面的变量不是网络沙箱。

```sh
(
  set -eu
  umask 077
  : "${QA_PATH:?set trusted tool PATH}" "${QA_MODCACHE:?set verified module cache}"
  if [ -n "$(git rev-parse --show-prefix)" ] ||
     [ -n "$(git status --porcelain --untracked-files=all)" ]; then
    printf '%s\n' 'Use a clean checkout at its root.' >&2
    exit 1
  fi
  qa=$(mktemp -d)
  trap 'rm -rf -- "$qa"' EXIT
  mkdir -m 0700 "$qa/home" "$qa/tmp" "$qa/cache"
  git rev-parse HEAD
  env -i PATH="$QA_PATH" HOME="$qa/home" TMPDIR="$qa/tmp" QA_BUILD="$qa/dist" \
    GOCACHE="$qa/cache" GOMODCACHE="$QA_MODCACHE" GOENV=off GOWORK=off \
    GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOVCS='*:off' CGO_ENABLED=0 \
    DOCKER_HOST="unix://$qa/no-engine.sock" LC_ALL=C TZ=UTC /bin/sh -eu -c '
      go test -json -mod=readonly -count=1 -p=3 -timeout=75s ./...
      go vet -mod=readonly -p=3 ./...
      cd web
      node --test tests/*.test.mjs
      ./node_modules/.bin/tsc --project tsconfig.json --noEmit
      ./node_modules/.bin/vite build --outDir "$QA_BUILD"
      test -s "$QA_BUILD/index.html"
    '
)
```

记录 SHA、系统/架构、工具版本、通过项和 Go JSON 中的跳过项。脏工作树结果不能当作该提交的验收。Go 测试会在合成用例中使用临时 SQLite、假服务及自有回环；若隔离环境拒绝该能力，记为未验收，不改用生产。前端沿用仓内 TS 配置；[旧干净构建记录](CLEAN-BUILD-VERIFICATION.md)的额外依赖声明检查不是日常构建结果。没有真实浏览器时，只报告组件/状态测试和静态产物，不报告 UI 实机通过。

## 2. 发布前要分别取得哪些回执

| 验收线 | 已有证据和实际入口 | 要宣称可用，还须拿到 |
| --- | --- | --- |
| 网站、证书和 Nginx | 面板已实现配置检查/提交重载与受控证书登记，提供离线判据。已有隔离 Nginx 命令或独立夹具的证据不自动覆盖全量线上场景。 | 用 [隔离 Nginx 验收](MANAGED-NGINX-NATIVE-ACCEPTANCE.md) 的两个合成站点验证真实 Linux 上**产品调用路径**：有效变更后，每个站在全新连接里完成正常 CA/Host/SNI 验证，并在同一响应取正确站点正文标记和实际叶证书 SHA。拒绝配置/重载时区分活动工作进程与磁盘/重启状态。不能只看数据库、`nginx -t`、reload 退出码，或把旧连接 200 当证明。[本机 TLS 证书核验](MANAGED-SITE-TLS-CHECK.md)可独立检查指定 SNI 的实际叶证书；它不验 HTTP 正文或外部入口。真实 CA 签发另验。 |
| 业务目录、SQL 与备份 | [旧备份核验](LEGACY-BACKUP-VERIFY.md)列目录发布、PG 受信回执链和默认跳过的 Linux/GNU/固定路径原生工具检查；MariaDB 固定客户端选项检查不是生成或恢复。 | 在自有隔离 Linux Agent 与有边界的合成数据上验证实际归档命令、发布回执、精确字节/摘要、损坏拒绝、空白目标恢复和源数据不变。原生数据库工具单独跑通，不等于应用链路；MySQL/MariaDB 备份需以独立摘要与恢复演练为准，不把恢复失败说成事务回滚。 |
| Agent、SSH 与 Docker | Agent 操作与 SSH 配置不是同一模式；Agent 准入/控制通道存在不等于所有操作可用。SSH 保存与身份验证分开；真实 TLS 的合成用例为 `TestSSHLoopbackPreviewHTTPSWire`（默认跳过）。[Compose 回执](LEGACY-COMPOSE-OPERATION-RECEIPTS.md)有合成 SQLite/浏览器夹具。 | Linux 记录准确发行版、架构、Agent 权限/控制通道及获准的真实隔离 Engine。分开验只读状态、一次写操作和完成回执；响应丢失时不重复执行。没有专用 Engine 或独立浏览器资料就保留对应未验收项。 |
| 通知：六类、七提供方 | [手动通知与回执](NOTIFICATION-TEST-DELIVERY.md)：SMTP、阿里云短信、腾讯云短信、企业微信、飞书、钉钉存量 webhook、Telegram。存在合成验证和明确部署授权门槛。 | 真实配置、签名/模板、平台权限、目标、Webhook 有效性、费用及真实接收/回执由操作者用自己的账号与获准测试目标验证；不委托本清单发送。平台受理不等于送达，收到短信回执也不证明已读。对未知请求不自动重试；本地邮件或短信演练不能算实发，也不能承诺钉钉新建旧 webhook。 |

### 可选：本机 ACME HTTP-01 专项

在同样隔离的已核验依赖环境中，显式允许本机自有回环端口后运行：

```sh
OPSHUB_ACME_LOOPBACK_FIXTURE=1 go test -mod=readonly -count=1 -timeout=30s \
  ./internal/server/web -run '^TestManagedACMEHTTP01IssueAndRenewFixture$' -v
```

默认不运行。真实 OpsHub ACME 客户端通过合成 HTTPS 协议端首发；续期选择器再调同一客户端。仅信任专用测试根，CA 夹具对真实回环 HTTP-01 请求核对正确内容才签发，且两次签发的叶证书及公钥不同。错误挑战不得签发并清理。此专项不覆盖实际 Agent/Nginx 下发、线上握手、主控 `--domain` 或真实 CA，也不是对完整 ACME 标准或 Pebble 的验收。

## 3. 发布判定

- **本机回归过**：只表示记录的提交和命令通过；未跑、跳过、合成与原生要逐项标记。兼容结论只适用于实测的版本、架构和路径，不推及整家族发行版。
- **CE 公开版本门槛**：核对源码许可（见根目录 [LICENSE](../LICENSE)）、[第三方声明](../third_party/notices/)、实际公开文件与构建闭包，排除凭据和业务数据；涉及安装、升级和迁移还需有具体失败/回滚验证。

建议顺序：先锁定将交付的 CE 包摘要，在可丢弃 Linux 跑成品与回环用例，再做已授权的界面/真实 Agent、Nginx 和数据库专项。

### 托管站点 TLS 配置代次

上传／续签先校验证书和私钥匹配，再在受信的托管证书根下以独立新代次写入完整配对；
旧路径、旧代次和旧 PEM 不就地覆盖。网站配置预览标明代次路径是占位符，不读活动
Nginx。此规则也适用于配置引入 HTTPS；删除证书或站点不直接清理旧 PEM，不能把
重载命令成功当作旧证书已退役的依据。可选站点根删除额外检查不与证书根重叠或经符号
链接改向；受信管理主机的并发外部写入和挂载别名不由控制端防护。

原配置不明确或只收到部分证书写入回执时不切换配置。配置写入失联时只在能读到确切
候选的情况下尝试恢复原磁盘文件，仍报告回执未确认。对测试命令明确非零且完整结束，
只在能核对当前确切候选时恢复旧配置，再读回核对；域名变更时用同目录非 `*.conf`
保留旧文件并移回，不以重建文件代替其原权限。检查失联、被信号中断、重载失败或
重载回执失联时不凭猜测删除 PEM；留存文件可能需要管理员核对，不自动重发或清理。
这是控制端单机锁下的守护读写，不是 Agent 原子比较交换、重启保证或线上 TLS 证据。
原生与 Docker 都不因这项测试被宣称已真实部署；原生 Nginx 双站点和完整证书链的现场
握手仍需与实际产品调用分别验收。
