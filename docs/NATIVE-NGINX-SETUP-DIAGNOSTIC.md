# Native Nginx 首轮设置失败诊断

日期：2026-11-19。基线：`c2dc2cb`。本片只修明确的失败诊断，不新增远端事务、恢复、重试或真实主机操作。

## 为什么不自动恢复

现有 Agent WriteFile 使用临时文件与 rename 覆盖，没有 expected hash/inode/revision 的原子 CAS。rename 后的 Lstat 或发送回执仍可能失败，所以 RPC 报错不能证明目标未修改。先读旧内容再写回也存在并发窗口，可能覆盖外部修改。本片不额外读取旧 common 配置、不恢复、不删除、不重发。

此前 native 初次 `nginx -t` 失败返回共享 `NginxError`，其文字声称“已恢复原配置”，而此路径实际没有恢复。现改为 native 专用 `NativeSetupDiagnostic`；不修改其它网站 Apply 使用的共享错误类型。

## 状态与兼容

native 首轮失败的 NDJSON `done` 仍有 `server_id`、`ok:false` 和固定安全中文 `error`，额外提供 `setup_diagnostic`：

- `schema_version:1`。
- `stage`：`control`、`preflight`、`mkdir`、`common_config`、`version`、`validation`、`save_environment`。
- `outcome`：前置失败为 `not_started`，派发目录修改后为 `needs_review`。
- `directories`、`common_config`、`environment_save`：`not_attempted`、`acknowledged`、`unknown`。
- `validation`：`not_attempted`、`passed`、`unknown`。

`acknowledged` 仅表示该步骤曾返回成功，不证明文件目前仍相同。mkdir 失败可能已创建部分目录；WriteFile 失败可能已覆盖目标；保存返回错误也不能一概证明未提交，因此分别标 unknown。`nginx -t` 的错误不细分确定拒绝与通信不确定性，一律 unknown。本片没有原 common 是否存在的证据字段。

成功事件不附失败诊断，Docker 设置事件保持原行为。native 后续错误的 done 使用安全兜底文案，不返回原始错误 payload。新的诊断不包含配置正文、命令输出或原始错误文本。

## 范围截止与未解决风险

诊断覆盖控制通道、只读前置检查，以及首轮 mkdir/common/version/validation/环境保存失败。环境保存成功后，旧网站重应用流程仍可能逐站写配置、恢复配置或 reload；本片没有改造该流程，也没有修复其整体事务性、回滚安全性或错误汇总。不能把本片描述为整个 SetupEnv“绝无回滚/reload”。

旧协议仍没有持久的 setup operation journal 或未知状态屏障。诊断是当次回执，不是崩溃恢复记录；丢流或取消后不能据此断言未写。没有自动恢复或重发，也不以展示诊断代替操作者后续人工核查。只读前置检查仍不是完整 Nginx parser，不消除 TOCTOU。

## 本轮后端验证

官方 Go 工具链归档与 15,026 个解包文件重新核对，离线模块 verify 通过。基线已跟踪源码加本片改动导出到纯净临时目录，禁自动工具链与依赖下载，`CGO_ENABLED=0`。

日志目录：`$TMPDIR/opshub-native-diagnostic-0zwgdcp_`。

- `0.log`：模块 verify 通过。
- `focused-final.log`：focused web 3.109 秒、api 1.166 秒通过。新增 web 四个顶层测试，其中阶段矩阵 10 个子例（5 阶段各含已有/缺失 common），另有写入后回执丢失及外部内容变化保持不碰、前置 not_started；同时重跑原设置前置/成功顺序/Agent guard/Docker 顺序测试。另外新增实际 stdout/stderr 后非零 exit 和缺失 exit 的四个子例（各含已有/缺失 common），完整比较所有诊断字段，确认 unknown、原始输出不外返、不恢复、不 reload。API 专项验证结构化 done、安全错误与成功兼容。
- `ordinary-final.log`：普通 web 2.714 秒、api 2.037 秒、store 2.675 秒、notifications 3.147 秒、secret 1.067 秒全部通过。
- `vet-final.log`：web/api vet 通过。
- `build.log`：Server 编译退出 0，未运行产物。

新增专项使用内存 fake Agent 和临时 SQLite。fake 先更新模拟 common，再报告回执失败，证明控制器不恢复或重写；另模拟外部内容已变化，断言不覆盖。保存失败采用关闭临时数据库注入，只验证保守 unknown 分类，不是 SQLite 已提交后回执丢失的实测。未运行 race、真实 Agent / Nginx / SSH / Docker、安装或部署。模拟无修改 RPC 不等于证明真实远端子进程绝无其它副作用。

## 本轮前端最终验收

可信隔离 Node 运行全部纯测试，45/45 通过。新增测试核对诊断字段白名单及阶段组合、重复订阅只派发一次、完整 done/end/EOF、矛盾成功回执拒绝、超时后迟到结果不转成功，以及原始日志不进入展示事件。native 使用独立读取器，未改其它操作的通用流读取行为；等待上限仅限制界面等待，不能撤回服务端操作。

使用逐包官方 SRI 核验的 98 包完整工具链，在新的临时副本按原项目 tsconfig 执行全项目 noEmit 类型检查，退出 0。保留原 skipLibCheck 设置，不声称上游依赖声明严格检查全部通过。未运行旧依赖、安装脚本或原 Vite 开发代理，也未部署产物。

最终实际组件模拟覆盖公共配置写入未知、前置未开始、缺 done 或 end 的不完整流、StrictMode 和同一 job 重复订阅只产生一次模拟 POST、旧 job 回调隔离、原始合成日志隐藏，以及断流后明确显示“结果未知”而非继续旋转等待。所有 API 仅内存 fixture，外部网络请求计数为 0，无真实后台、Agent 或 Nginx 操作。

最终证据目录为 `/tmp/opshub-native-stream.OfOGCH`，包含类型检查日志、源码哈希、模拟结果及清理记录。截图 `common-1440.png`、`common-390.png`、`preflight-1440.png`、`preflight-390.png` 均显著标注合成 mock、非真实机器、POST 仅内存模拟。390 px 无横向溢出，底部关闭按钮可达。初轮完成后发现两份源码哈希发生变化，初轮不计最终验收；重新复制冻结源码并完整重跑类型检查和模拟后，最终五份源码哈希全部一致。

浏览器临时进程已退出、静态服务端口已关闭，另以只读进程和监听端口检查确认。截图未上传。native 视图只展示固定进度和白名单诊断，不展示原始远端日志；这是 UI 展示边界，不是网络净化，也不证明服务器日志或其它流程已经完成隐私审计。独立静态终审已通过。
