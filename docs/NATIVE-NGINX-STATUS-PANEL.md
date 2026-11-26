# Native Nginx 持久记录只读面板

日期：2026-11-19。基线：`4354077`。本片仅展示既有持久记录并增加独立读取入口，不增加执行、解除、重试、覆盖或历史分页功能。

## 读取范围与权限

“读取记录”只请求 `GET /api/servers/{id}/web/native-setup`。后端读取主控 SQLite，不调用 Hub、Agent 或网站环境探测，不修改尝试记录或审计。首次打开整个弹窗仍沿用原有环境检测请求；原“重新检测”也保持原行为，不能将整个弹窗描述成不访问 Agent。

接口沿用已有登录会话模型，并非新建管理员、owner 或按目标 RBAC 权限。无效或撤销会话不能读取。返回状态是读取时点的历史证据，不是持续授权或锁租约。`can_prepare` 仅代表当时资格，后续准备仍可能因 CAS、容量、会话或审计检查被拒绝。

## 显示与失败边界

- 记录区始终可见，不依赖 Agent 检测成功或当前选择 native 模式。
- reserved / dispatching 表示已登记但后续结果未确认，不证明工作进程仍存活。
- completed 表示历史成功回执，不证明当前配置、服务健康或仍在运行。
- not_started / needs_review 的安全阶段诊断直接复用严格校验后的持久证据。计数与阶段含义保持原合同，不能将成功回执计数解释成当前远端状态。
- 时间标为登记、派发登记及结果记录时间，零值显示无记录；不推断远端真实完成时刻。
- 面板不展示原始日志、目录、配置参数、配置摘要、token 或凭据。原有准备确认区保持既有功能，不属于本次只读记录投影。

独立读取立即清除本地准备信息及确认勾选，读取中禁止准备；读取失败清空旧记录，不保留旧成功提示。目标 key、独立请求代次和 AbortController 隔离关闭、换目标及忽略取消的迟到回执。未知状态不因刷新解除，也没有手工解锁或自动重试入口。

## 后端实际验证

生产接口及 DTO 未改，仅新增 `internal/server/api/native_setup_status_test.go`。官方 Go 1.26.5 归档与 15,026 个文件重新核验，离线模块 verify 通过；在基线加新测试的干净临时导出中运行。

证据目录：`$TMPDIR/opshub-native-status-57d2j485`。

- `1.log`：`TestNativeSetupStatusReadOnlyTargetIsolation` 通过，api 0.892 秒。
- `2.log`：普通 api 1.924 秒、store 2.688 秒、web 4.014 秒，全部通过。
- `3.log`：上述三包 vet 退出 0。

真实 Handler 测试使用临时 SQLite、nil Hub 与 nil Web，验证两个目标的 reserved / dispatching 隔离、缺失目标及 SSH 的 unsupported、撤销会话 401，以及 GET 前后尝试记录和审计不变；敏感 token、会话摘要和原始目录不外返。未运行 race、新 Server 构建或真实 Agent / Nginx / SSH。

## 前端验证

可信隔离 Node 运行全部纯测试，57/57 通过。新增独立 GET 与取消后迟到数据拒绝、持久安全诊断独立拷贝及额外私有字段拒绝用例。没有执行旧依赖、真实 API 或部署。

使用逐包官方 SRI 核验的 98 包完整工具链，在新临时副本按完整项目原 tsconfig 执行 noEmit 类型检查，退出 0；保留原 skipLibCheck 设置，不声称依赖声明严格检查全绿。最终七份相关生产源码哈希与仓库一致。

实际组件全拦截模拟验证环境检测失败时仍展示持久记录；点击“读取记录”只新增 native 状态 GET，不新增环境检测 GET 或 POST；重读立即清除准备和勾选，失败清除旧记录与准备资格；忽略 abort 的旧状态在关闭、重开后不能污染当前记录。原两阶段、各状态、到期、错误回执及矛盾诊断模拟矩阵同时回归通过。外部网络请求为 0，所有 API 仅内存 fixture，不代表真实 Agent 验收。

最终证据目录：`/tmp/opshub-native-record.tZdBBV`，包含类型检查、模拟结果、源码哈希及清理记录。记录截图为 `record-1440.png`、`record-390.png`；另保留 `prepared-1440.png`、`prepared-390.png`、`prepared-390-scrolled.png` 作为原确认流程回归。图片显著标注合成 mock，手机无横向溢出、正文单独滚动、底部按钮可达。手机记录图已人工复核，未上传。

临时 Chrome 及静态服务均已关闭，另经只读进程与端口检查确认。独立静态审查通过。最终 EnvSetupModal SHA256：`1000d23cea701297a22a04b317a7fc0a7d63dbed72aaa20536706a4d08f9fdbc`。本片没有提交、部署或新增远端操作。

另补充非空持久诊断场景：重新读取 `latest.diagnostic` 后展示 reapply_site 的总数 3、处理次数 2、成功回执数 1、失败网站 ID 42，内容断言通过；不是当前 Stream 的回执。新增 `record-diagnostic-1440.png`、`record-diagnostic-390.png` 与 `diagnostic-results.json`，保留原矩阵结果。该补充场景没有准备或执行 POST，没有额外环境读取，外部请求仍为 0；补充浏览器和服务亦已独立核实关闭，源码未修改。
