# Agent Nginx 只读检测状态

记录日期：2026-11-19。基线：`39752887c629b2974e4145da2111247b4ede4767`。

## 契约

`GET /api/servers/{id}/web/env` 保留 `env`、`detect` 和原检测布尔字段，增加明确状态。旧布尔值 false 不表示软件未安装。

- 顶层 `control_status`：取得 Agent 控制通道为 `ready`；实际 Store mode 为 SSH 时为 `ssh_pending`；离线、缺失或无法确认时为 `not_ready`。`ready` 不表示每项检测成功。
- `docker_status`：`verified` / `unknown` / `not_checked`。查询失败不推断 Docker 未安装。
- `native_status`：`verified` / `path_missing` / `unknown` / `not_checked`。
- `config_status`：`include_verified` / `include_missing` / `file_missing` / `unknown` / `not_checked`。

`native_status=verified` 要求 `nginx -v` 收到成功退出状态且上下文仍有效。仅无输出的 gRPC NotFound 映射 `path_missing`：当前 Agent 仅将 `exec.ErrNotFound` 映射为该状态，因此它只说明该 Agent 执行环境的 PATH 命令查找失败，不证明整台主机未安装 Nginx。退出 127、其他非零退出、缺失退出帧、权限、超时、通信错误、有输出后 NotFound 均为 unknown，不解析英文错误文本。

配置单独读取固定 `/etc/nginx/nginx.conf`。未收到任何内容帧前的明确 NotFound 可表示该路径 missing；收到部分内容后任何错误均 unknown。完整 EOF、未取消且不超过 16 MiB 才评估原有 include 正则；不匹配为 include_missing，不是完整 Nginx 语法或作用域判断。配置状态不反推二进制存在，二进制状态也不代替配置证据。

无控制通道或检测开始前已取消时为 not_checked。检测期间外层上下文已结束，尚未开展的后续检查保持 not_checked。GET 的检测上下文为 20 秒；Docker、命令、配置读取分别有 5、10、5 秒子预算。这不是所有数据库查询及整个 HTTP 请求的硬时限保证。

## 安全边界

检测仅使用原 Docker GET info/version、`nginx -v` 和固定文件读取，不使用 `nginx -t` / `-T`，不调用 mkdir、WriteFile、保存环境或 reload。SSH 配置入口仍不提供此 Agent 工作流。

合成测试的零修改 RPC 不等于已证明真实远端二进制绝无文件系统副作用。此检测依赖受信 Agent 及其现有协议，不是敌对主机证明；多次观察不是原子快照，不保证之后设置操作不会发生变化。native 设置仍独立执行上一批前置检查，不把展示状态当持久执行授权。

## 本轮实际测试

官方 Go 归档和 15,026 个工具链文件重新核验；模块离线 verify 通过。基线源码加本批修改导出到独立临时目录，使用临时 HOME/cache 与 `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0`。

证据目录：`$TMPDIR/opshub-detection-zfz411lx`。

- `focused-reviewed.log`：web 两个顶层测试（含 16 个状态子例及取消检查）0.705 秒，api 一个真实 Handler 测试 1.142 秒，均通过。
- `ordinary-reviewed.log`：web 2.511 秒、api 1.925 秒、store 1.878 秒、notifications 3.388 秒、secret 1.295 秒，五包普通回归通过。
- `vet-reviewed.log`：web/api vet 通过。
- `build-reviewed.log`：Server 离线编译通过，未运行产物。

新增测试使用内存 fake Agent，真实 API 路由测试使用临时 SQLite，验证 SSH / 离线 / 缺失服务器均无检测派发且不创建 WebEnv。任何未实现的修改 RPC 在 fake 中不可调用；Exec 只接受精确 `nginx -v`，Docker 只接受指定 GET。

首轮 API 测试复用的审计 fixture 没有 Hub，导致 nil Hub panic，原始 `1.log` 保留。修正为真实空 Hub 后重新运行 focused 和普通五包；生产实现未为测试绕过控制通道保护。本轮未运行 race、真实 Agent / Nginx / SSH 或未审 E2E。

独立审查发现共用 `remote.Output` 会 TrimSpace，不能据其空字符串判断“从未输出”。本轮已改为 Detect 局部记录原始非空输出块，空格、换行、制表符后 NotFound 也判 unknown；新增对应负例并重跑上述 reviewed 日志。共用 Output 语义未变。

## 前端实测与合成截图

已重新核验官方 Node 24.22.3 归档 SHA256（`ff6e17d4874b76d272212b908cc020d6e815fba5a6c7eaaa06add725840307fd`），使用隔离 Node 运行全部五个纯测试文件，40/40 通过。新增检测测试覆盖肯定状态与布尔值一致性、旧布尔响应保守处理、缺失与未知区别、目标绑定、HTTP 错误、JSON 超时、忽略取消的迟到响应，以及非法 control / detect / env 字段。

使用此前逐包官方 SRI 核验的 98 包完整工具链，在新临时副本按完整项目原 `tsconfig` 执行 `noEmit` 类型检查，通过；保留原 `skipLibCheck: true`，不表示上游依赖声明严格检查全部通过。未运行旧 `node_modules`、安装脚本或原 Vite 开发代理。本轮没有重新构建或部署生产静态产物。

隔离浏览器加载实际 `EnvSetupModal` 组件，所有 API 默认拒绝，仅允许合成读取 fixture。验证本机肯定状态、配置未知、PATH 查找缺失、include 不匹配、SSH 待接通、旧布尔响应、读取错误和坏 DTO 后重新检测；验证旧目标忽略 abort 的迟到结果与关闭后的迟到结果不恢复；延迟表单验证时重新检测不可触发，取消后释放验证 Promise 不调用 `onStart`。未执行 `job.run` 或任何写 API，外部请求计数为 0。该模拟不代表真实主机检测或安装验收。

证据目录：`/tmp/opshub-env-detect.lFI8Zn`，包含 `typecheck.log`、`source-hashes.json`、`results.json` 和 `cleanup.json`。截图均显著标注合成 mock、非真实机器、不连接真实 API：

- `verified-1440.png`、`verified-390.png`
- `config_unknown-1440.png`、`config_unknown-390.png`

390 px 页面无横向溢出，底部按钮在视口内可达。最终源码与测试副本哈希一致。Chrome 临时进程已退出，静态服务端口已关闭，并额外通过进程及监听端口只读检查确认；未上传截图。
