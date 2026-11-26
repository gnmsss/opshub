# Agent 网络吞吐指标有效性

日期：2026-11-19；基线：`6d757fa`。仅新增 Agent 网络吞吐的有效性证据，不部署 Agent，不生成测试流量，不连接真实受管主机。

## API 与兼容

实时 metrics 与历史 points 均新增 `network_status`，同时约束已有 `net_rx_rate` / `net_tx_rate`，单位 bytes/s：

- `valid`：两份合法、同接口集合且计数未回退的采样，满足本片时间窗口。
- `unavailable`：初次基线、读取失败、重置、接口变更、计数溢出、时间歧义或新证据非法；两个速率都为零占位，不能当健康零。
- `unknown`：旧 Agent 缺新字段、未来未识别状态，或旧历史缺证据。

只有 valid 速率才可显示或绘制；两个合法样本之间没有增量时，零速率确为 valid。保持原累计 bytes 字段，但它们没有独立有效性保证。新 Hub 不再从旧 Agent 的累计总量及收包时间推导有效速率；旧 Agent 在新版服务端的网络速率为 unknown，通常数值占位为零。旧历史合法数值可保留兼容，但新 UI 不据此判断有效。

新 Agent 向旧 Server 发送时，新 status/rate 字段不能让旧聚合自动变安全；旧服务端/旧界面仍可能使用原累计差分逻辑。必须配套升级 Server/UI。新增数据证据不认证 Agent 测量真实性，受控 Agent 自己仍可谎报。

## 采样与时间边界

- Agent 使用 `IOCountersWithContext(ctx, true)`，逐接口读原始 uint64；接口名称只保留在 Collector 内存，不新增接口列表 API。
- 合法集合为 1–128 个唯一名称；每名不超过 128 字节、合法 UTF-8、无 ASCII 控制字符。快照复制进 map，不保留可被后续修改的源 slice。
- 每个接口的 RX/TX 都必须单调不降，然后才求差和。即使汇总计数增加，任一接口重置仍使本次两个速率不可用。增删、换名产生空档，单纯返回顺序改变不影响有效性。累计和及增量和检查 uint64 溢出。
- 使用注入的 `time.Now` 与 `time.Time.Sub`；生产值含单调时钟分量，不用 UnixNano 相减计算速率。相邻采样完成点间隔必须在 **1–15 秒（含边界）**，本次读取耗时必须在 **0–1 秒（含边界）**。
- 这些是保守产品阈值，不是 OS 保证。读取耗时是在调用返回后判定的质量检查，不是硬超时；底层调用可能延迟。逐接口数据并非原子快照，所得速率只是采样区间估计，不是精确链路带宽。
- 第一次合法快照只建立基线。读取失败、取消、非法集合、溢出、读取过慢/时钟倒退清空旧基线；下一合法快照仍只建立基线。合法的重置/接口变化/间隔异常快照可成为新基线，但当前速率仍不可用。
- 保留统计中出现的 loopback 和虚拟接口，不宣称只计算物理网卡、不重复经过多层接口的流量，也不据此计算网络费用。

网络读取在 load/uptime extras 后执行，让既有 Heartbeat.Timestamp 尽量紧随网络采样。Hub 还对新 valid 网络指标执行保守墙钟检查：timestamp 缺失、比接收时刻旧超过 15 秒、未来超过 5 秒均降 unavailable，比较边界而不是作可能溢出的 int64 差值。该检查只识别明显陈旧/时钟歧义，不保证可信时钟、任意排队延迟或即时采样；metrics.at 仍是主控收到心跳的时间。

## Hub 与历史

Hub 独立验证状态和两个速率均有限、非负，不按收到消息间隔重新计算。旧 `counterRate` 死代码及其 reset→零测试已删除，由新有效性测试替代。

SQLite 只新增一列 network_status，默认 unknown，保留旧行和序号/数值，不推测旧历史有效。分钟聚合与历史时间桶均采取 unavailable 优先、其次 unknown、仅全部 valid 才 valid；不可用桶为零占位，新 UI 使用断点。

这里的“全部”仅指收到的样本，不证明整个桶持续在线。历史值为收到的速率样本**算术均值**，不是按真实间隔加权的整分钟吞吐或流量积分；不能据此推算精确累计流量。缺失分钟不补零，进程中断仍可能丢失尚未保存的分钟。本轮没有变更其余三项有效性、load/uptime、持久化调度或认证模型。

## 离线协议生成

在原 Metrics 后仅追加：15 string network_status、16 double net_rx_rate、17 double net_tx_rate。使用与 `METRIC-VALIDITY.md` 相同的已核官方 Go 和锁定 protobuf v1.36.12 生成器，不下载、不手改 raw descriptor。

本轮脚本 `/tmp/opshub-network-generate.py` 从基线已生成描述符建立标准请求；新 .proto 去掉明确新增块后必须逐字节等于旧 .proto；全部 17 字段 type/name/tag 与声明投影相等；去掉新增三字段后整个 FileDescriptorProto 必须与旧描述 proto.Equal。JsonName 显式为 networkStatus/netRxRate/netTxRate。只生成 agent.pb.go，不改服务或 grpc 文件。

证据目录：`$TMPDIR/opshub-network-generator-fz12qkv5`。逐文件核对 Go 官方归档和 15,026 文件后，在临时 HOME/GOCACHE/GOTMPDIR 下执行离线 `go mod verify`、`go build google.golang.org/protobuf/cmd/protoc-gen-go`、描述符投影与生成程序；全部退出 0。GOPROXY/GOSUMDB 关闭，GOTOOLCHAIN=local、只读 module。方法仍是本次窄增量描述符生成，不是通用 .proto 编译器。新 wire→旧动态描述符→新类型与旧 wire→新类型均有测试。

## 测试边界

注入网络源与时钟覆盖：正常增量和真正零值、首次/故障恢复、单接口重置但总和增长、增删/更名/重排、重复名/空集合/超量/非法名称/溢出、取消/慢读/读时倒退、过长/过短/同刻、精确时间阈值、snapshot 不引用可变 slice、真实 Collect 中 network 最后调用。伪时钟用 time.Unix 构造，仅验证判断逻辑，不是假称实际调整墙钟或验证 OS 单调时钟。

Hub 有状态/非有限/负率/旧协议及 timestamp 精确边界测试；两级聚合、前一版真实临时 SQLite 升级、原三项旧表迁移回归及实际认证 GET metrics JSON 测试均使用合成输入。gopsutil 包初始化可能读取本机 CPU 计数；测试未调用真实网卡计数源、真实 Host 或实际流量生成。

测试驱动第一次因临时脚本引号语法错误而未运行任何测试，已修正；初轮通过后发现网络调用顺序仍未移到 extras 后，已修正并加入真实 Collector 顺序断言，再执行最终全套。最终结果另列如下，不用初轮绿灯替代修正后的验证。

### 最终后端结果

最终纯净源码导出：`$TMPDIR/opshub-network-validity-im69fash`；驱动 `/tmp/opshub-network-test.py`。官方 Go 归档与解包文件重新核对，原模块缓存离线 verify，构建/测试输入仅基线跟踪源码及本片明确修改/新增文件。

- `0.log`：go mod verify 退出 0。
- `1.log`：10 个网络专项顶层测试通过；sysinfo 0.520s、hub 0.589s、store 1.122s、api 1.683s。
- `2.log`：五包完整普通测试通过：sysinfo 0.311s、hub 0.608s、store 3.173s、api 3.010s、web 4.751s。
- `3.log`：sysinfo/hub/store/api 四包 vet 退出 0。
- `4.log`、`5.log`：cmd/agent 与 cmd/server 本机编译退出 0，未运行产物。

本轮未做 race、全项目测试、真实 Agent/网卡吞吐或部署验收。web 历史测试包含自身临时子进程中断 fixture，不触真实服务。旧计数 reset→零的无生产调用 helper 及其测试已由新的有效性矩阵取代，不是删除失败场景求通过。

### 最终前端结果

本片前端保留原三项资源有效性和请求隔离逻辑，仅新增网络速率判定与图表呈现。只有精确 `network_status: valid` 且接收、发送两项速率同时为有限非负数时才显示数值；合法双零和小数仍可显示。旧响应缺状态为未知，任一方向非法时两条曲线均留空，缺失时间桶断线而不补零。最新值仍明确为历史采样，过期显示陈旧，不称实时精确带宽；系统负载未纳入本片有效性定义。

- 官方 Node 24.22.3 归档重新核验，SHA256 为 `ff6e17d4874b76d272212b908cc020d6e815fba5a6c7eaaa06add725840307fd`。使用该隔离 Node 执行 `node --test web/tests/*.test.mjs`，最终 **66/66** 通过；本片新增 3 例，分别覆盖双零/小数与状态白名单、任一方向坏值使双向无效、毫秒/秒时间和过期边界。
- 使用已逐包官方 SRI 核验的 98 包隔离依赖，完整项目原 `tsconfig` 类型检查退出 0。沿用原 `skipLibCheck` 设置，不声称所有上游依赖声明严格检查全绿；未运行原工作区依赖、安装脚本或 Vite 开发代理。
- 最终隔离副本的 6 个生产源码摘要与工作区一致。`MetricsPanel.tsx` 最终 SHA256 为 `1b17bf1ad0981f4b2b1995ab41f11865dbc81a72f3c9c670104b4a3e1a24e011`。

真实 `MetricsPanel` 组件的合成浏览器验证记录 **14 项**：`zero`、`legacy`、`stale`、`invalid`、`error`、`mixed`、`ts_only`、`fractional`、`badstatus`、`badrx`、`badtx`、失败清旧图、旧目标迟到响应、旧时间范围迟到响应。混合场景包含缺桶断线，实际 ECharts 双序列的空点与 `connectNulls: false` 已断言；迟到测试包括传输忽略取消的情况。仅 fixture API 可返回数据，外部请求计数为 0，没有真实 API、Agent 或网卡操作。

最终证据目录为 `/tmp/opshub-network-qa.qoiXLW`，保留 `results.json`、`source-hashes.json`、`typecheck.log`、`process.json`、`cleanup.json`。桌面和手机截图分别为 `metrics-1440.png`、`metrics-390.png`，显著标注合成模拟、非真实机器；手机宽度无横向溢出。Chrome 进程 43191 正常退出 0，隔离静态服务已关闭，另行检查端口 50123 无监听。截图仅保留本机，未上传或部署。

范围限制：本轮未重新运行 Servers 或 ServerDetail 的浏览器场景，不将上批列表轮询或详情跨目标覆盖计入本轮；两文件仅随最终源码副本做摘要与完整类型检查。专用读取的既有 401 失败显示行为和认证模型未改。本片不扩展负载、运行时长、告警或持续会话撤销能力，合成图表通过也不是实机吞吐准确性或平台兼容验收。
