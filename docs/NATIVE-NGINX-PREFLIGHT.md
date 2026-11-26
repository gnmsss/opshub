# Native Nginx 环境初始化前置检查

记录日期：2026-11-19。修复基线：`93a27b55e34b0fd40d74abb2186f3ce113e2862c`。

## 修复内容

旧 `SetupEnv` 在确认本机 Nginx 和配置 include 之前，已经创建目录并写入公共配置。本次将 native 模式的只读检查移到所有写入前：

1. 保留原每服务器锁及 `Hub.Control` 的 Agent-only / 在线连接门槛。
2. 在 15 秒上下文内执行 `nginx -v`（命令超时参数 10 秒），完整读取固定 `/etc/nginx/nginx.conf`，要求读取成功且匹配原有 `include /etc/nginx/conf.d/*.conf;` 模式。
3. 命令失败、读取失败、文件缺失、include 不匹配、取消或超时均立即返回，不执行 mkdir、WriteFile、保存环境或 reload。错误不冒称已可靠区分“未安装”与通信异常。
4. 预检成功后保留原 mkdir → 公共配置写入 → 版本读取 → `nginx -t` → 环境保存 → 网站重应用 → reload 顺序。Docker 模式原流程不变。

新增专用 `nativePreflight`，不复用会探测 Docker、忽略读取错误的展示型 `Detect`。`setupEnvWithControl` 是生产 `SetupEnv` 实际调用的内部方法，测试复用该方法而非另造模拟业务实现。

## 实际隔离验证

官方 Go 1.26.5 darwin-arm64 归档摘要及解包的 15,026 个普通文件重新核对。使用基线已跟踪源码加本次两个源码文件的纯净临时导出；模块缓存离线校验通过。没有运行真实 Agent、SSH、Nginx、Docker、Server 或安装脚本。

证据目录：

`$TMPDIR/opshub-native-preflight-kdez55t3`

| 日志 | 结果 |
| --- | --- |
| `0.log` | `go mod verify` 通过 |
| `1.log` | focused 测试 4 个顶层测试、8 个失败路径子例全部通过，4.456 秒 |
| `ordinary-final.log` | web 2.514 秒、api 1.959 秒、store 2.151 秒、notifications 3.188 秒、secret 1.579 秒，五包普通测试全部通过 |
| `vet-final.log` | web / api 的 `go vet` 通过 |
| `build-final.log` | `cmd/server` 离线编译通过，仅构建未执行 |

首次普通测试命令误写了不存在的 `./internal/secret`，产生 package setup 错误；这是命令路径错误，不是测试断言失败，也不能算该次整体通过。`2.log` 保留原始失败证据；纠正为 `./internal/server/secret` 后完整重跑五包，最终结果见 `ordinary-final.log`。本轮未运行 race 或未审 E2E。

本次新增专项测试使用内存 fake Agent 和 `t.TempDir()` 下 SQLite。覆盖：命令非零退出、命令超时、缺 include、仅注释 include、文件缺失、权限拒绝、部分内容后读取超时、读取后取消；均断言零远端修改调用且既有 WebEnv 不变。另外验证 native 成功完整顺序及保存先于 reload、Docker 原顺序、真实 `SetupEnv` 对离线 Agent 和 SSH mode 的拒绝。

## 离线重跑方法

先核验可信 Go 工具链和模块缓存。在上述纯净 `source` 导出内，为 HOME、GOCACHE、GOTMPDIR 分配独立临时目录，GOMODCACHE 指向已验证缓存，设置：

```text
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
GOENV=off GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0
```

使用已验证工具链的绝对 `go` 路径，依次执行：

```sh
go mod verify
go test -count=1 -run TestSetup -v ./internal/server/web
go test -count=1 ./internal/server/web ./internal/server/api ./internal/server/store ./internal/server/notifications ./internal/server/secret
go vet ./internal/server/web ./internal/server/api
go build -o /已批准临时目录/server ./cmd/server
```

重跑不应启动生成的 Server，也不需要网络、真实主机、真实凭据或生产数据库。

## 明确边界

- include 检查仍是原有正则模式，不是完整 Nginx 配置解析器或 include 作用域证明。
- 预检不提供远端原子快照，不消除检查后配置、文件或二进制变化的 TOCTOU 风险。
- 不新增远端事务、自动回滚或后续写入失败恢复保证。
- 超时测试为合成协议错误和上下文取消，不是真实远端进程终止实验。
- 本轮无 live SSH / Nginx / Docker 验收；测试报告截图如另行生成，只能表示测试证据，不是产品界面或真实服务器成功部署。
