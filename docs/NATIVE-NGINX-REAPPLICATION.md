# Native Nginx 环境设置：网站重应用失败即停止

日期：2026-11-19。基线：`148ed10`。仅 Agent native 显式环境设置，不涉及真实主机、安装或部署。

## 行为变化

环境保存成功后，按 Store 的 `ORDER BY name` 顺序重应用网站。native 模式遇到首次错误立即返回失败，不再处理后续网站，也不再执行末尾额外 reload。全部成功时仍保留每个网站自身的 reload，再执行原末尾 reload。Docker 分支保留原继续循环行为。本片不改变共享 `applyLocked` 或 `NginxError`。

这不是事务或安全回滚：`applyLocked` 的检查失败仍可能尝试恢复旧配置或删除新配置，并忽略恢复操作的错误；它也可能已经写文件或派发 reload 后才返回错误。先前网站成功只说明取得了调用成功回执，不证明当前远端状态。环境保存成功不会被描述为未保存。不会解析旧错误文案来认定“已恢复”。

## 失败诊断

继续使用 `setup_diagnostic.schema_version=1`，旧阶段不变。新增阶段 `list_sites`、`reapply_site`、`reapply_interrupted`、`final_reload`，均为 `needs_review`；directories/common_config/environment_save 为 acknowledged，validation 为 passed。这些是此前步骤的证据，不是当前状态证明。

新阶段附带 `reapplication`：

- `total`：网站总数；仅列表读取失败为 null。
- `attempted`：实际调用 applyLocked 的次数，不等同远端派发数。
- `acknowledged`：上述调用返回 nil 的次数。
- `failed_site_id`：失败站点的十进制 ID 字符串，不包含名称、域名或配置；其它阶段为空。
- `final_reload`：not_attempted 或 unknown。

列表失败：null/0/0/空/not_attempted。站点失败：attempted=acknowledged+1，停止余项，末尾 not_attempted。下一站调用前已取消：reapply_interrupted，attempted=acknowledged<total，失败 ID 空。末尾阶段：attempted=acknowledged=total，调用前取消为 not_attempted，调用未取得成功回执为 unknown。所有成功仍返回原成功事件，无失败诊断。

native 后段错误使用固定安全文案，不输出原配置、原错误 payload 或“已恢复”断言。未知不能据此自动重试。旧客户端不认识新增字段时应保守展示未知。

## 隔离验证

本次新增专项使用内存 fake Agent 与 t.TempDir SQLite，没有启动 Nginx、真实 Agent/SSH 或项目 Server。覆盖七个主流程子例：多站全部成功、首站验证失败、恢复写已生效但回执失败、后站验证失败、后站超时、后站嵌套 reload 失败、末尾 reload 失败。另有列表读取失败、Docker 原继续循环逻辑、下一站前取消、末尾 reload 前取消。

验证依据是真实共享生产 helper、真实 Store 排序和 fake RPC 流；列表失败测试直接关闭临时 Store 并调用生产后段 helper，不模拟“保存已提交后数据库回执丢失”。Docker 循环测试以 nil diagnostic 走同分支并使用 native 命令 fixture，仅证明继续循环语义，另保留既有 Docker setup 顺序测试，不代表真实 Docker 运行。

最初取消测试在 EOF 时触发取消，但 `docker.Run` 收到 exit 帧即返回，因此该 fixture 未触发取消，普通测试真实失败。已改为成功 exit 帧触发取消，没有改变生产协议或放宽断言；原失败日志保留于 `opshub-native-reapply-djxig3jo/2.log` 和 `opshub-native-reapply-xjlq7jnp/2.log`。

最终干净导出目录：`$TMPDIR/opshub-native-reapply-8dixrmye`。官方 Go 1.26.5 归档 SHA256 与解包 15026 文件逐字节重新核验；离线 `go mod verify` 成功。独立 HOME/cache/tmp，GOPROXY/GOSUMDB off、GOTOOLCHAIN local、GOFLAGS -mod=readonly、CGO_ENABLED=0。

- `1.log`：`go test -count=1 -run 'TestNative|TestSetup' -v ./internal/server/web ./internal/server/api`，web 3.095s、api 1.169s，通过。
- `2.log`：五包普通测试，web 2.866s、api 2.467s、store 2.654s、notifications 3.083s、secret 2.379s，通过。
- `3.log`：web/api `go vet`，退出 0。

未运行 race、真实主机测试或全项目安全审计；没有提交或部署。此前 `NATIVE-NGINX-SETUP-DIAGNOSTIC.md` 描述的是前一阶段范围，本片扩展了保存后的失败诊断，但未修复共享网站应用的旧恢复风险。取消检查也不能撤回已经派发的远端操作，无法消除检查后的并发变化。

相同最终生产源码（随后仅新增恢复回执失败测试）还在 `opshub-native-reapply-9jbmhpv_/build.log` 完成离线 `go build -o <临时目录>/server ./cmd/server`，退出 0；只编译，未运行。

## 前端最终验收

已重新核验官方 Node 归档，运行全部纯测试，49/49 通过。新增覆盖后段阶段组合、严格计数、旧新诊断字段隔离、正 int64 网站 ID 字符串边界、重应用前中断以及最终 reload 未尝试与结果未知的区别。仍要求完整 done/end/EOF，不把缺失回执或非法诊断解释为成功，不自动重试。

最终隔离副本使用逐包官方 SRI 核验的 98 包工具链，按完整项目原 tsconfig 执行 noEmit 类型检查，退出 0；保留原 skipLibCheck 设置，不表示依赖声明严格检查全绿。未运行旧依赖、安装脚本或原 Vite 代理。最终五份生产源码与仓库哈希一致。

实际组件的全拦截合成模拟包含 10 个场景：旧 common_config 与 preflight、缺 done、缺 end、list_sites、reapply_site、final_reload 未知、非法计数回退未知、reapply_interrupted，以及最终 reload 调用前取消。每个场景验证 StrictMode 和重复订阅不重复 POST，另验证旧回调隔离、原始日志不进入 UI、断流显示未知而非继续等待。所有请求均为内存 fixture，外部网络请求为 0；没有真实 API、Agent、Nginx 操作或部署。

最终证据目录：`/tmp/opshub-native-final.JxUuUN`。其中 `list_sites`、`reapply_site`、`final_reload`、`reapply_interrupted`、`reload_cancel` 各有 `-1440.png` 和 `-390.png`，共 10 张截图，均明确标注合成 mock、非真实机器。手机无横向溢出，最长文案页面的关闭按钮仍可达。结果、类型检查、源码哈希和清理记录保存在同目录。

取消语义修订前的 `/tmp/opshub-native-later.u0NWdq` 结果不计为最终验收；最终合同落盘后已重新完整执行。临时 Chrome 与静态服务均已关闭，并额外通过只读进程及监听端口检查核实。截图未上传。日志隐藏仅为 UI 展示边界，不是网络净化或全流程隐私审计；回执计数不证明当前远端配置或服务健康，也不构成原子回滚保证。独立静态终审通过。
