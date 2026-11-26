# Agent CPU / 内存 / 根分区指标有效性

日期：2026-11-19。实现基线：`50135c3`。本片只改变指标证据、聚合和展示，不增加远程操作权限，不连接真实受管主机。

## 状态契约

实时 `metrics` 与历史 `points` 新增 `cpu_status`、`memory_status`、`disk_status`：

- `valid`：该项收到有效采样及新版 Agent 的有效证据；零使用量可以是有效值。
- `unavailable`：采集失败、CPU 尚未建立差值基线，或声称有效但数值非法。
- `unknown`：旧 Agent 未带字段、未来未识别字符串或旧数据库历史没有有效性证据。

只有 `valid` 的数值可用于新版 UI 的数值、百分比与健康色。CPU 必须有限且位于 0–100；内存/磁盘总量必须大于零，使用量不得超总量，并必须在 SQLite 有符号整数范围内。Hub 先对原始 uint64 检查，再转换聚合所需浮点数，防止超过 2^53 后的精度丢失掩盖 used > total。

保留旧数字字段：合法的 `unknown` 数字尽量保留兼容；非法数字及 `unavailable` 使用零占位。占位零绝不证明健康。旧 UI 不认识新状态，仍可能误读失败零；应协调升级 Agent、Server 和 UI，不能宣传旧消费者自动获得保护。新 Agent 向旧 Server 发送时，旧 Server 不使用 status；旧 Server/UI 仍有原零值误读风险，必须配套升级 Server/UI 才获得保护。原有 load、网络及 uptime 不在本片有效性范围内。

## CPU 基线与聚合

Collector 构造不主动 prime；首次实际 Collect 只建立 CPU 基线并返回 unavailable。一次错误、空结果、异常数值或取消后，下一次可用 CPU 采样仍只重新建立基线，再下一次才可 valid。内存和磁盘不需要差值基线。

分钟聚合与历史查询两层采用相同优先级：任一样本 unavailable 则整个该项桶 unavailable；否则任意 unknown 则 unknown；仅全部 valid 才 valid。unavailable 桶最终数字为占位零，不以混合平均数表示健康；unknown 桶可保留兼容数字，但新 UI 不展示为有效。

首次 CPU unavailable 会使所在整个分钟桶保守留空，这是预期证据语义，不是丢数 bug。这里的“全部”仅指实际收到的样本，不证明整个分钟持续在线。心跳缺失不自动插入 unavailable/零行；空时间桶不生成数据。进程中断可能丢失尚未落库的分钟，本片没有增加持久化调度或可靠采样日志。

## 协议与迁移

`proto/opshub/agent/v1/agent.proto` 的 Metrics 仅追加 string 字段 12/13/14，旧字段号与类型不变。缺省空字符串在 Server 映射为 unknown，不接受任意字符串作为有效证据。

SQLite 仅追加三个带状态 CHECK 的 NOT NULL 列，默认 unknown，不回填猜测旧数据有效。测试从完整前一版迁移序列创建真实旧表及历史行，随后 Open 升级并验证旧数字保留、状态 unknown，以及新有效零、混合时间桶、非法值与空结果。

### 离线生成依据

本机没有可用且已核的 protoc/buf。经本轮批准，使用已锁定并经 `go mod verify` 的官方 `google.golang.org/protobuf v1.36.12/cmd/protoc-gen-go`，离线构建生成器，不手改 raw descriptor。

生成流程保存在本轮临时脚本 `/tmp/opshub-metric-generate.py`：

1. 逐字节核官方 Go 1.26.5 darwin-arm64 归档及解包 15,026 个文件。归档 SHA256：`efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a`。
2. 在临时源码树导出旧已提交 agent.pb.go，从其运行时描述符建立 FileDescriptorProto。
3. 新 `.proto` 去掉明确新增块后必须逐字节等于旧 `.proto`；提取 Metrics 声明，比较全部 14 个字段的类型、名称、字段号。
4. 仅向旧 Metrics 描述追加三个 optional string，并显式设置 JsonName 为 cpuStatus/memoryStatus/diskStatus。去掉这三字段后，整个文件描述符必须与旧描述 `proto.Equal`，包括其它消息与服务。
5. 将标准 CodeGeneratorRequest 传给上述官方生成器，只接受预期单文件输出，再替换 agent.pb.go。

精确离线 Go 命令为 `go mod verify`、`go build -o <临时目录>/protoc-gen-go google.golang.org/protobuf/cmd/protoc-gen-go`、`go run main.go <临时目录>/protoc-gen-go`。设置 `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0`，HOME/GOCACHE/GOTMPDIR 为新临时目录。证据目录：`$TMPDIR/opshub-metric-generator-231burz0`。

这是经过核对的本次窄增量生成方法，不是通用 .proto 编译器。旧运行时描述符没有 SourceCodeInfo，因此再生成丢失原生成文件若干注释；权威 `.proto` 注释保留。没有改变 grpc 服务签名或重新生成 grpc 文件。测试另用移除新增字段后的旧动态描述符验证新 wire 的旧字段读取、未知字段保留及旧 wire 被新类型读取，不只新 codec 自身 roundtrip。

## 验证范围

专项包括注入 CPU/内存/磁盘源的有效零、首次/失败后基线、错误/空结果/非有限/越界/取消；Hub 原始整数边界和未识别状态；两层混合聚合；真实临时 SQLite 旧表迁移；实际认证 GET metrics 的 JSON 状态及注销后 401。无真实 Agent、Nginx、Docker 或 SSH。

Collector 测试回调为纯合成，未调用真实 Host/Collect 的系统采集函数。但 gopsutil 依赖包 init 本身会读取本机 CPU 计数，不能把本次 Go 测试进程描述为“完全没有本机系统读取”。

最终源码导出与日志位于 `$TMPDIR/opshub-metric-validity-tsheag5r`，驱动 `/tmp/opshub-metric-test.py`。仅导出跟踪构建输入及本片明确新增/修改文件，临时 HOME/缓存与只读离线模块模式，不运行编译产物。

- `0.log`：离线 go mod verify，退出 0。
- `1.log`：9 个专项顶层测试全部通过；sysinfo 0.533s、hub 0.633s、store 1.142s、api 1.763s。
- `2.log`：五包完整普通测试通过：sysinfo 0.404s、hub 0.984s、store 2.671s、api 2.972s、web 4.757s。
- `3.log`：sysinfo/hub/store/api 四包 vet 退出 0。
- `4.log`、`5.log`：cmd/agent 与 cmd/server 本机编译均退出 0，未运行二进制。

未执行 race、全项目测试或真实平台采集验收。原有 web 包中的进程中断 fixture 会创建并终止其自有临时测试子进程，不触真实服务。

## 前端最终验收

本片前端仅修复主机 CPU、内存和根盘的有效性呈现：显式有效零仍显示零，旧响应缺少状态为未知，不可用、过期及读取失败不冒充健康零。历史无效点和缺失时间桶断线，最后一个历史值注明采样时间，不冒充实时读数。负载和网络没有新增有效性定义，仅增加有限数值渲染保护，避免缺字段导致整个面板崩溃。

- 使用重新核验的官方 Node 24.22.3 运行 `node --test web/tests/*.test.mjs`，最终 **63/63** 通过，其中本片新增 6 个纯测试，覆盖状态和有效零、数值范围、时间新鲜度、历史顺序与缺桶、包含 JSON 读取的超时及取消、Agent 列表过滤和失败。
- Node 官方归档 SHA256 为 `ff6e17d4874b76d272212b908cc020d6e815fba5a6c7eaaa06add725840307fd`。未运行原工作区依赖、安装脚本或开发代理。
- 使用已逐包官方 SRI 核验的 98 包隔离依赖进行完整项目原 `tsconfig` 类型检查，退出 0。沿用原 `skipLibCheck` 设置，不代表所有上游依赖声明的严格检查均通过。最终 6 个生产源码文件与隔离验证副本的摘要一致，包含 ServerDetail 最后加入的目标身份渲染保护。

隔离浏览器挂载真实 React 组件，所有 API 使用合成 fixture，非 fixture 外部请求拒绝。最终 `MetricsPanel` 记录 9 项结果：有效零、旧响应未知、陈旧、非法值、读取失败、混合无效与缺桶、仅含时间戳的缺字段响应、失败清除旧图、旧目标迟到结果不覆盖新目标。真实 ECharts 配置同时核对空点和 `connectNulls: false`。

真实 `Servers` 组件记录 4 项结果：1440px 五种状态、390px 五种状态、读取失败不保留旧的当前指标、慢 JSON 有界等待。慢 JSON 使用实际 15 秒上限及 5 秒轮询，5.5 秒时只有一个列表请求，15.5 秒后显示失败而非永久加载，未为验收缩短生产时限。两组结果均为外部请求 0，无真实 API、Agent 或服务器采集。

早期验证曾在源文件仍修改时取到不一致副本，出现缺少 `pct` 和未使用符号等类型错误，该轮不计最终通过；同步冻结源码后已重新完整检查。早期截图还发现亚字节速率显示 `undefined/s`，已仅在图表本地格式化中修复，之后重新运行最终模拟并重拍全部四图。上述最终结果不是沿用早期半成品截图或日志。

最终证据目录：`/tmp/opshub-metric-qa.nUSf6J`。

- 图表截图：`metrics-1440.png`、`metrics-390.png`。
- 服务器列表截图：`servers/servers-1440.png`、`servers/servers-390.png`。
- 两组 `results.json`、`cleanup.json` 以及 `source-hashes.json` 保留最终结果；截图明确标注合成模拟，不是实机监控验收。
- 两个隔离 Chrome 进程均退出 0，两个静态服务已关闭；另行检查端口 49518、49542 无监听。未上传截图、部署或连接真实服务。

覆盖限制：ServerDetail 的跨目标首帧保护仅经源码审阅及最终完整类型检查，没有单独浏览器跨目标场景，不应与 MetricsPanel 的迟到响应模拟混称。专用读取遇到 401 时显示失败并清除指标，不自动跳转登录；本片没有改变认证模型，也不提供持续会话撤销保证。以上前端模拟不等于真实发行版、架构、Agent 或生产网络验收。
