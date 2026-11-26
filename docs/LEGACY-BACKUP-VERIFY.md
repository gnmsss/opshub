# 在本机核验一份业务备份副本

`backup-verify` 是独立的本地只读工具，适用于旧运维面板 **带独立记录编号的目录备份**（单段 gzip 封装的 tar），以及 **MySQL/MariaDB 的本地 `sql.gz` 副本**（压缩完整性及可选的独立摘要核对）。不属于 CE 试用包。不连接 OpsHub/Agent/S3，不查询现网，不申请下载、修改或恢复权限，也不扫描目录。

1. 用原有授权从同一条已完成的记录取 **记录 ID、开始/完成 Unix 秒、登记位置的完整文件名（末段）及字节数**。必须已经能独立确定手中的本机副本就是这条记录对应的那份：不要再按现行 Profile、同名文件或同秒目录猜来源。旧记录只存 StorageID，不保存当时的 Profile 修订；修订改变、来源不清楚或无记录独立编号时，一律不要使用确认参数。
2. 将已获得的副本留在自己控制的本地私有目录，不改原文件名；工具要求文件属当前有效用户、权限 `0600` 或 `0400`、仅一个硬链接，且不是末段符号链接。请别使用不信任的父目录、网络挂载或仍在写入的副本；文件模式检查不判断 ACL。下例变量均由操作者按同一条记录填写，路径与登记名可能见于本地命令参数；不要录入共享脚本或日志。
3. 从源码构建 `go build -o backup-verify ./cmd/backup-verify`；然后执行：

```sh
./backup-verify --record-id "$record_id" --status success --kind dir \
  --started-at "$started_at" --finished-at "$finished_at" --bytes "$size_in_bytes" \
  --registered-name "$exact_basename" --file "$private_local_copy" \
  --origin confirmed-local-copy
```

### 如果目录备份登记记录已经有校验摘要

在可信控制端打开「备份记录」，对该条记录点「核对信息」。面板显示记录 ID、登记字节数和本记录有无 SHA-256 与存储配置修订；只有证据齐全的完成记录可显式复制核对资料。复制不含归档路径和内容。打开详情或复制都不会开始下载，也不会额外查询当前存储配置。现有授权备份记录接口提供同一条的 `artifact_sha256` 和 `storage_revision`。

运行 CLI 时，在上述命令末尾加上 `--sha256 "$recorded_sha256" --storage-revision "$recorded_revision"`。只有结构、大小和期望 SHA-256 都匹配，才得到 `local_structure_size_and_record_digest_checked`；结构相同、大小相同但内容不同，得到 `archive_sha256_mismatch`。只给其中一个参数或给出不合法值不会退回无摘要模式。不要从副本自己算一个摘要填成“登记摘要”。该工具不会向数据库查询手工输入，也不能确认读取它时使用了正确 Profile 或记录；操作者仍须独立核对来源、存储及修订。CLI 的校验结果不会回显传入的摘要或修订值。

新证据仅为 **1 GiB 以内的目录备份，且保存到备份服务器本机目录** 记录。原来的无覆盖发布必须正常完成，并校核准备发布、暂存文件（若跨盘）及最终位置的字节证据。控制端一条 SQLite 语句在原运行中记录上保存完成状态、位置、大小、SHA-256 和实际选用的存储配置修订。修订仅是这套控制器备份存储配置行的递增数字，不含密钥，也不是主机身份签名。配置后来编辑不改旧行修订；历史记录不会因为升级获得摘要。对象存储、数据库转储、其他归档或大于上限的备份仍无此证据。

该模式要求服务器上受信的 GNU `sha256sum`、`stat -c` 和原有发布工具。1 GiB 是对已完成文件长度的准入检查，不是对仍在竞争写入的内核读取上限；发布 RPC 仍受原有时限约束。缺少工具、校核不符或回执丢失不能写完成和摘要。回执或持久状态不确定时，可能已经存在无人认领的归档，不自动覆盖、删除或重用其地址。哈希是当次受信 Agent 实测的压缩字节证据，不防备份主机或控制器被攻破、恶意同 UID 竞态及事后篡改；哈希匹配只相对于预先从可信记录取出的值。没有自动核验现行 Profile、远端对象或恢复路径。不要在未验证可恢复性的前提下用它替代恢复演练。

### 结果含义

通过表示**此本机副本**的字节数匹配操作者提供的登记值，且工具读完了一个可解析的 tar 与单段 gzip（包括 tar 结束块、gzip CRC/ISIZE 及文件 EOF）。退出码 0 仅代表这些检查通过；其余结果用固定 JSON 和非零退出码区分：`archive_size_mismatch`、`archive_sha256_mismatch`、`archive_structure_invalid`、`unsupported_format`、`verification_limit_reached`、`unverified_record_or_copy`、`unverified_local_file` 或 `unverified_copy_changed`。输出不含路径、归档内容、成员名或凭据。

检查上限：压缩数据 1 GiB、解压流和 tar 声明的成员逻辑大小分别不超过 4 GiB、至多 10 万个 tar 解析器返回的成员、普通本机读边界检查 120 秒（不是对失响应挂载/内核系统调用的硬截止）。不会创建、解包或访问成员指定的路径。成员只是被解析，允许包含不适合安全解包的路径/链接。纯 SQL、其他压缩格式、除下述压缩边界检查之外的数据库转储/RDB，以及旧版同秒命名不在范围内。

没有预录摘要或独立来源证明时，即使通过也不证明它是备份当时的原件、未经篡改、备份范围完整、业务一致或可恢复。即使文件名中含记录号，也不是内容签名。本工具不会验证 Profile，也不能从当前 Profile 读取并把读到的文件当作原件。所有响应的 `original_identity` 与 `restorability` 都是 `not_verified`。

### MySQL / MariaDB：本地副本校验，不执行恢复

对已完成且有独立记录编号的 MySQL-family `sql.gz` 副本，沿用上述所有来源与
文件约束，把 `--kind dir` 改为 `--kind mysql`。仅检查压缩字节数及一个非空且完整的 gzip
成员，包括 CRC、ISIZE 和 EOF，复用 1 GiB / 4 GiB / 120 秒上限。**不检查 SQL 语法、
表或数据，也不区分实际引擎或改单库／全库范围**。没有独立预存摘要时，即使结构通过，
也只返回 `local_gzip_and_size_checked_without_expected_digest`，无法识别等长的另一份有效归档。

如果**已从独立可信来源取得和这一确切副本绑定、事先记录的压缩字节 SHA-256**，
可加 `--expected-copy-sha256 "$independent_sha256"`。结构、大小和摘要都匹配时返回
`local_gzip_size_and_expected_digest_checked`，不匹配则非零退出并返回
`archive_sha256_mismatch`。不得从待验文件现算摘要再填入本参数，也不得用
目录记录的 `--sha256`／`--storage-revision` 填给数据库备份；混用或空值均拒绝。
独立摘要比对不是控制端证据，工具不读取备份记录或判断来源，原始身份和可恢复性仍
都是 `not_verified`。该检查只读，流式解压时不解析或输出正文，不连接或执行数据库客户端；
检查后其他程序重开同一路径，不受本次检查保护。

### PostgreSQL / MySQL / MariaDB 的边界

现有 `backup_records` 表只允许 `kind=dir` 的成功记录同时保存摘要和存储修订。
PostgreSQL、MySQL，以及当前归入 `mysql` 的 MariaDB，不因 `success`、
文件名或当前存储配置而获得可信归档证据。不对旧记录补录，也不允许以
本机副本计算的摘要、手填存储修订或未经认证的清单代替发布当时的记录。
本节不改变旧备份成功条件、恢复流程和权限。

要开放 PostgreSQL 离线预检，先提供独立、版本化的 SQL 证据。首版宜只覆盖
明确启用的服务器本地单库备份：实际使用的引擎、源主机、数据库实例及库名、
备份记录 ID、存储 ID 及当时修订、格式、压缩长度和原始压缩字节 SHA-256
应与同一次受信发布绑定。发布确认后，证据和成功记录在控制端数据库同一事务落地；
远端发布与数据库之间不保证跨系统原子性，失败或未知不能登记为已验证。
这些条件不是操作员输入的授权。读取方应独立验证控制端身份及目标权限，
对缺失、未知版本、冲突和与预期对象不一致的记录拒绝，不改旧表约束。

只有在该证据生产、读取授权和独立核验均落地之后，才可能检查自有本机副本的
大小、摘要、单段 gzip 到 EOF 的完整性及单库 `pg_dump` 的文本格式标记。
这些检查不执行或判断 SQL，不证明 SQL 可安全导入或业务可恢复，也不适用于
`pg_dumpall`、PostgreSQL 自定义归档、MySQL 或 MariaDB。现无此预检入口，
也没有真实数据库及 SSH 恢复验收。

当前 PostgreSQL 单次和计划备份在受理时选定数据库实例设置和存储配置。执行
前读取时发现连接设置或存储修订已变更，或工作进程无法使用所选配置，该次
标为失败，不转向新地址或目录，也不触发保留期清理。校验通过后只使用已选定
配置，不锁住之后的编辑，也不能撤销已发出的操作。这个保护不记录 SQL 摘要，
不改变其他引擎和旧记录；
本次仅用隔离 SQLite 与合成配置验证，不代表真实 PostgreSQL/Agent 验收。

PostgreSQL 的备份源现在另有内部配置修订：影响连接的已保存变更会递增修订，
改回相同配置也不会让旧的后台计划重新合格。旧实例从修订 1 起算，不回补
以前的配置或备份证据。这个修订不对外作为凭据或归档签名，也不记录连接参数。

### MySQL / MariaDB 备份防止运行前静默换目标

旧面板将这两类实例都存为 `mysql`，此版本不从显示版本、二进制命名或备份文件
推测真实引擎。一次手动备份和计划任务每一次运行在受理时读取同一 SQLite 快照：
精确登记源主机、实例、库选择和存储配置，并仅在进程内保留该次冻结配置，不把该份快照写入备份记录或日志。控制端在工作进程开始以及发出备份命令前复查源和存储。
连接设置的内部修订和既有存储修订能检测先改后改回；实例显示名和已展示版本不属
连接证据。已经观测到漂移时只记录失败，不执行 dump、准备文件清理或保留期删除。
核对完成后只使用已冻结值，但不锁住之后的配置、DNS、主机或容器，不能撤销已发
命令。留存清理前如果重新核对发现配置已变，也保留旧记录，这不是跨清理操作的锁。
源、库范围及存储的既有支持边界不变，未运行 MySQL/MariaDB 客户端、Docker、
真实 Agent 或 S3。旧记录不增加摘要和引擎证据；本项不允许或验证恢复和导入。

### PostgreSQL 同次发布的内部实现（默认不启用）

恢复分支有一个尚未接入任何 API、界面或计划任务的内部能力。首版仅接受单库、
数字回环 PostgreSQL、由既有注册密钥认证且直接 TLS 到控制端的 Agent，以及
该 Agent 用户已拥有的 0700 服务器目录（非对象存储）。目录校验不证明底层没有
共享挂载。传输验证不是 mTLS 或第三方签名；它也不证明归档可恢复。旧备份和
历史记录不会补获证据。

转储、压缩、无覆盖落名、文件字节计数及摘要在同一次固定 Agent 调用内完成；
只有严格回执、成功退出及干净的 RPC 结束都收到，才会在一个 SQLite 事务中将
本次记录标成功并保存与其绑定的修订和证据。结果不明时不重发、不删可能已发布的
最终文件；断线不证明命令已停止。证据反映受信 Agent 在成功回执时观察到的
字节，不保证断电持久性、SQL 安全或确实可导入。隔离测试覆盖控制端和 SQLite；
尚未运行 Linux Agent 发布流程，也不能从面板启用。另在 macOS PostgreSQL
17.11 用临时主机私有 Unix socket（关闭 TCP）验证了自造单库明文导出、gzip 和
导入另一空白测试库，比较了行、列、非空约束和主键。这是数据库工具烟测，
不是 OpsHub 或 Linux Agent 的备份/恢复验收。测试过程不接触已有实例。


内部只读预检现在可核对该条 v1 已确认记录及其同一、当前未变的源与存储修订。
它不搜索或打开路径，也不联系 Agent：调用方须提供自己已合法打开、可控且可
结束的私有字节流。压缩字节最多 1 GiB，解压核验最多 4 GiB；只接受一个完整
gzip 成员，核对尾部校验、精确压缩长度与已登记 SHA-256，读完再查询一次证据。
压缩完整但等长换内容、拼接、旧记录和未确认的尝试均不能通过。此检查不分发
归档、不把文件交给导入、不解析 SQL，不证明文件路径/恢复目标安全，也不是
授权或连续锁。还没有面板入口。

### 复现真实临时恢复验收（默认跳过）

用普通用户、有现成 PostgreSQL 工具的开发机运行：

```sh
OPSHUB_POSTGRES_RESTORE_ACCEPTANCE=1 go test ./internal/server/backup \
  -run '^TestPostgresRestoreAcceptanceFromConfirmedV1$' -count=1 -v
```

只在临时目录创建两个新集群，分别作为合成源和空白目标；两者仅监听各自私有
Unix socket，停用 TCP。用原生 `pg_dump` 生成自造数据的归档，经合成 Agent
协议回执走控制端真实的 SQLite v1 预留、确认和只读预检，再将同一份已检查字节
解压给目标集群中的非超级用户 `psql -X --single-transaction`。等长修改在导入前
就被拒绝；最终比较两行数据、列类型、非空约束、主键。测试不接受输入文件、
SQL、目标或执行参数，结束时停止并清理两个测试集群。已在 macOS arm64 /
Homebrew PostgreSQL 17.11 实测。

生产 Agent 的固定发布步骤仍未由这项测试运行：其连接到数字回环 TCP，依赖
Linux GNU 工具；本项使用 Unix-only 隔离，并通过合成传输送回证据。这不验证真实
Agent 发布、不开放用户导入入口、不承诺任意备份可安全交给 `psql`。

### 实际 TLS Agent 发布的 Linux 试验（默认跳过）

纯传输回归 `go test ./internal/server/backup -run '^TestPostgresPublicationAuthenticatedTransportOnly$'`
在内存上运行真实 TLS gRPC、注册、Connect 和反向 Tunnel。TLS 根不匹配及
注册凭据错误会拒绝；已注册的明文连接可使用原通道，但不能派发发布。TLS
达到固定发布请求守卫后，纯传输测试故意拒绝，不运行命令、不产生成功证据。

原生试验只在**已授权、完全可丢弃的专用 Linux 用户及环境**运行：
凭据及 TCP 只允许留在自有隔离网络命名空间或独占一次性虚拟机内。
预先具有可信的实际 `/usr/bin/pg_dump`、匹配发行版本的 PostgreSQL 17/18
服务工具和系统 GNU coreutils，允许单个数字回环 TCP 高位端口。试验不安装或
替换工具、不覆盖 PATH，不将其它目录解包出来冒充固定路径。仅安装/解包到私有
临时位置的客户端不满足这项验收。Debian 的正常 `/usr/bin/pg_dump` 可能是
[pg_wrapper](https://manpages.debian.org/trixie/postgresql-client-common/pg_wrapper.1.en.html)
链接；不替换链接。试验以同 UID、同自有目录、清理后的环境及完全相同的数字
回环坐标（`--version` 放首位，不连接或传凭据）比较包装器和发行版原生
客户端的报告版本。这只是试验预检、不是发布时的二进制或版本证明。
不要使用生产机、现有集群或有真实凭据的用户。

在已有离线工具链与依赖的受信源码树，将试验编译到一个新私有目录（`FIXTURE`
是该目录绝对路径），再以同一个普通用户按最小环境启动：

```sh
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 \
  go test -c -mod=readonly -o "$FIXTURE/publisher.test" ./internal/server/backup
env -i PATH=/usr/bin:/bin LC_ALL=C OPSHUB_POSTGRES_LINUX_PUBLICATION=1 \
  "$FIXTURE/publisher.test" -test.run '^TestPostgresPublicationLinuxAgent$' -test.count=1 -test.v
```

测试自己启动临时 SCRAM PostgreSQL（固定回环、不开放 Unix socket），并通过
真实 Hub-TLS、反向通道和生产 Agent Exec，只允许一条固定发布脚本进入子进程。
连接前须核对自有子进程的 [PostgreSQL 数据目录锁文件](https://www.postgresql.org/docs/17/server-start.html)及监听身份；这不替环境提供隔离。
核对归档大小、SHA-256、源与存储修订和 SQLite v1 证据，预检拒绝同长度改动
和错库，不导入或执行转储。它不启动带其它命令能力的守护进程，不接入面板/
调度、不接受自定义 SQL 或目标；未确认其自有数据库进程停止时保留临时目录，
供操作者隔离处置。RPC 被取消不证明脚本及子进程全已停止，试验环境仍须可整体丢弃。
本地已跑通纯传输回归并交叉编译静态 Linux amd64 试验程序；
条件不足时 **不能** 宣称固定 GNU 发布、真实 Agent 守护进程或产品恢复已验收。

### 旧面板 MySQL / MariaDB 的恢复状态

现有旧面板的 MySQL / MariaDB 记录恢复不再用“恢复完成”表示外层命令退出 0。
旧脚本的解压/读取和导入客户端通过管道衔接，只能观察到外层命令的最终退出状态：
该命令退出 0 不证明完整读入、目标数据正确或原备份版本匹配。非零返回也可能
留下 DDL 或其它部分写入；一次请求发出后断线或缺少明确退出回执时，结果不明，
先独立检查目标，不要直接重试。只有在数据库客户端前明确拒绝的请求才显示未派发。
此项不改旧命令、连接、归档核验或恢复授权；PostgreSQL、目录及 SQL 上传不变。

为兼容原 API，命令退出 0 仍使用 HTTP 200 和旧 `ok: true` 字段；必须同时
使用新前端或解释 `restore_outcome`，旧页面不会自动获得上述判据。新版页面若
读到旧主控仅返回的 `ok: true`，只显示未确认，不自动重试。

### MariaDB 固定客户端选项验收（不是备份或恢复）

首个拟议范围仅为受信 Linux Agent 上的单库、本机数字回环 MariaDB 与服务器本地存储。不能用当前 mysql 类型区分实际数据库引擎，也不能给旧备份补摘要。

准备已授权的一次性 Linux 环境、普通用户、正常安装且管理员独立确认来源的 /usr/bin/mariadb-dump 11.8.6、可用的 /proc/self/fd 和 sealed memfd。不安装工具、不替换文件、不跟随客户端符号链接、不在真实业务环境运行。使用独立禁外联的环境、离线工具链及其依赖（Go 参数不等于网络隔离）：

```sh
OPSHUB_MARIADB_LINUX_OPTIONS=1 GOPROXY=off GOPRIVATE= GONOPROXY= GOSUMDB=off \
  GOVCS="*:off" GOENV=off GOTOOLCHAIN=local CGO_ENABLED=0 \
  go test -mod=readonly ./internal/server/backup -run '^TestMariaDBNativeOptionsLinux$' -count=1 -v
```

只从临时 SQLite 冻结合成配置，通过匿名 mode 0600、已封印的 FD 传给固定客户端。使用 [MariaDB 选项文件文档](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump#option-files)中的 --defaults-file 和 --print-defaults；校验受控合成默认文件不会覆盖预期输入，缺 FD 必须失败，不输出子进程内容。此输出只供人读，禁止给它真实密码，也不用于认证或确认运行期配置。复杂口令转义、真实握手/转储、受信 Agent 的落盘与摘要原子结算均未由此试验验证。测试默认关闭且仅编译于 Linux；仅交叉编译或在 Mac 跑合成模型不代表 Linux 已执行。

### 受控 MariaDB 备份：管理主机本地预检

在实际运行工具的 Linux 管理节点上，普通用户可显式运行
`opshub-agent check-mariadb-backup --profile /absolute/local/profile`。不使用 Agent
注册配置、后台服务、Web/RPC、面板给出的工具路径或远端传入的摘要。无默认配置，
命令不会创建或修改文件、执行 mariadb-dump 或连接数据库。不是备份、恢复或发布授权。

管理员从独立可信的安装资料核实指定发行包中的 `mariadb-dump`，先核对来源，再取得
实际安装 ELF 文件的预期 SHA-256。摘要写入本机 root 所有、非组/其他用户可写的
单链接普通文件，保证运行用户可读（例如 0644）；不要只计算未知安装件的摘要再当成
信任来源。文件顺序固定，UTF-8 ASCII 子集、LF 结尾，不接受额外字段或注释：

```text
opshub-mariadb-manual-v3
binary=/usr/bin/mariadb-dump
sha256=REPLACE_WITH_VERIFIED_64_LOWERCASE_HEX
port=3306
database=one_database
archive_dir=/var/lib/opshub-mariadb-manual
username=single_database_backup
tls_ca=/etc/opshub/local-mariadb-ca.pem
tls_server_leaf=/etc/opshub/local-mariadb-server.pem
tls_server_der_sha256=REPLACE_WITH_INDEPENDENTLY_VERIFIED_LEAF_DER_SHA256
```

数据库只允许一个由字母、数字、下划线组成的名称；端口 1024–65535，仅用于固定
`127.0.0.1`，配置没有 host 字段或口令。各路径均为规范绝对路径；路径的所有父目录
须 root 所有、非组/其他用户可写，无符号链接；归档根须已存在、属于运行用户、权限
恰为 0700。检查通过读取已固定的文件描述符校验同一文件的 ELF 魔数和确切 SHA-256，拒绝
提权位及文件 capability，检查本用户执行权限及目录写入/进入权限。当前运行门槛只接受 Linux amd64、经独立合成试验
确认行为的 Debian 13 `mariadb-client` 包 `1:11.8.6-0+deb13u1` 中指定 ELF 的精确字节
（当前硬编码 SHA-256 `d58590dc92566a137a5d3f889a3b4214319d4997190215511e54a672d7dce504`）。
此范围记录验证过的客户端，不建议安装旧包；其他架构、构建或同版本不同字节拒绝，不会自动安装或回退。
归档仅接受
明确支持的 Linux 本地文件系统类型和内核原语（包括 Linux 5.8 引入的 `faccessat2`，不作降级）；这种检查不证明底层
物理磁盘或整个挂载拓扑的可信度。

`local_preflight_ok` 仅说明本次本机静态预检通过；固定 JSON 同时声明
`database_connected=false`、`archive_published=false`。它不会启动客户端验证实际版本或行为，不验证动态依赖、在线服务身份、
DB 权限、密码、剩余空间、真实发布或导入，不能作为以后操作的凭证。
备份实际执行时必须重新从同一次准入持有的二进制和归档根描述符进行，不重开检查后的路径、
不信任打印结果。此预检不产生归档或发布证据；历史及旧备份均不变。

### 手动生成一份本机 MariaDB 单库归档（独立入口）

此命令默认不运行，不读取旧面板配置、记录或保存的凭据，也不接 API、Agent RPC、
计划任务、S3 或 SQL 恢复。仅适用于获准的 Linux 管理节点及其自己的 MariaDB，
先满足上一节的预检权限，只接受 v3 配置；未绑定叶证书的历史 v1/v2 不允许产生新备份。
不要填 root、系统库、密码或 URL。使用只授权该数据库读取及所需元数据的独立账号。
管理员通过独立受信渠道准备当前根 CA、服务端的确切公开叶证书和其 DER SHA-256；
两份 PEM 文件分别仅含一张公开证书，不放私钥、证书包或中间 CA。不要以不可信服务
当场提供的证书或摘要作为初始依据。同一个证书和私钥不得复用于不同端点。叶指纹
仅标识证书，不证明同证书背后就是指定进程、实例或库。

程序在读口令前，以固定本机根 CA 独立核验当前有效期、服务端用途、IP SAN
`127.0.0.1` 及预设叶 DER SHA-256；不使用系统根或 DNS。经准入的客户端在实际
转储连接中使用该确切 SHA-256 叶指纹，执行还受这对证书的有效期约束。
不能把 vendor CA 与指纹选项视为双重在线验证：独立试验中，受同根签发的错误数字
地址可通过单独 CA 选项，错误 CA 与匹配指纹组合也可成功；而正确 CA 下换叶与旧
指纹不符会拒绝。Go 的离线信任核验与客户端同连接指纹核验是不同步骤。
运行用户及主机仍由管理员控制；工具不能替代本机访问隔离、动态库及依赖信任和 DB 授权。

```sh
opshub-agent backup-mariadb --profile /absolute/local/profile --password-fd 3
```

父程序须提供已授权、本次专用的匿名管道读端作为 FD 3；只写 16–128 字节字母数字、
下划线、连字符构成的口令并关闭写端，不加换行，不记入参数、环境变量、磁盘、日志或
Shell tracing。不接受普通文件、FIFO、TTY 或密码参数。该命令有读口令时限，
由封印的匿名文件提供固定客户端选项；从已核验的同一个二进制描述符启动客户端，
没有 shell、环境配置回退或通用命令入口，本命令不发起重试或重新执行。客户端选项见
[MariaDB mariadb-dump 官方说明](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump)。

固定本机地址、端口、库和根目录，不允许输出文件名覆盖指定。只生成单库
`mariadb-dump --single-transaction --quick --skip-lock-tables --databases <库名>` 明文的 gzip，
不保证例程或事件被包含、非事务表一致或并发 DDL 安全。原始输出 256 MiB、压缩后
64 MiB，客户端最长 10 分钟；底层文件系统调用可能另行阻塞，不当作全局硬截止。
成功要求无诊断、正常完成和 gzip 完整收尾；摘要覆盖实际写入的完整压缩字节。
匿名暂存由已固定的归档目录描述符创建，只排他发布这一个 inode；不支持的内核或
文件系统无路径回退。发布前同步文件，发布后同步目录并检查最终名称仍指向同一
inode。最终新文件模式 0400；文件内容可能敏感，须由操作者保持私有，不能公开传输。

`local_archive_published` 输出 `version:2`、绑定范围摘要、生成的归档文件名（非路径）、压缩字节数和 SHA-256，
表示本地程序观察到上述完成事实，不是控制端账本、断电承诺或恢复验收。失败无成功摘要；
`local_archive_publication_unknown` 或进程/回执中断可能已留下候选文件，切勿自动
重试、删改或把它当成功。遇冲突不会覆盖旧归档。可在独立私有渠道保存成功回执，后续
核验必须以预期摘要和有权副本为准，不能据此自动批准恢复。独立归档没有旧面板记录 ID，
不适用本篇开头针对旧面板登记副本的 `backup-verify` 参数。

本次验收通过合成压缩流和边界测试，Linux amd64／arm64 已交叉编译。专用 Linux
文件系统测试 `OPSHUB_MARIADB_LOCAL_FS_TEST=1 go test ./internal/agent/mariadbbackup -run '^TestManualMariaDBExactInodeLinuxPublication$'`
只在获准的一次性普通用户环境运行，不使用数据库。新命令尚未在已安装受信客户端的
Linux 做真实 MariaDB TLS 单库导出验收，不能视作已部署或已验证可恢复。

### 恢复前只读验证：保护备份当时的回执

此步骤不连接 MariaDB，不执行或准备上线恢复，不导出解压正文。它要求保有同一台
Linux 管理节点上 `backup-mariadb` 实际输出的规范成功回执，以及那次使用的确切配置字节
与归档目录身份：新 v3 运行仅输出回执 v2，历史 v2 配置仅接受当时的回执 v1。旧配置
留在独立受保护位置供核验，不要改写回执或把较新配置当作旧回执的来源。旧版无版本／无范围的输出、旧面板记录、
只有归档文件或手算摘要均不能代替。

1. 由管理员在受控终端或其已审查的进程管理器启动**确切的受信二进制**，以获准
   的普通备份用户运行、从另一个匿名管道供给口令。管理员直接持有该进程的 stdout
   管道读端，或当场通过受控终端记录完整单行；不要启用 shell tracing，不录制
   密码、DB 正文或进程环境。等待命令正常退出 0，确认直接输出
   `status=local_archive_published`、匹配原配置的版本（v3 配置为 `version=2`），才保留原始 JSON（包括末尾 LF）。
   非成功、异常退出、日志转贴、未知脚本转发的 stdout 或无法确认真实来源时，不生成信任凭证。
2. 管理员把原始行复制到新建、独立于归档根的本地受保护收据目录，先核对目标是
   root 控制的真实目录，再以排他方式创建 root 所有的普通单链接文件（例如模式
   0640、给指定操作员读权限）。所有父目录由 root 拥有、不可被组/其他用户改写；不接受
   普通备份用户写入后事后提权照抄的同目录 sidecar、符号链接、已有同名或用户提供的摘要。
   保持该管理员保管的原始行不重排、重写或重新生成。管理员保管是信任前提，不是回执签名。
3. 以原备份普通用户运行（已配置的绝对路径替换下例），不提供密码：

```sh
opshub-agent verify-mariadb-backup --profile /absolute/local/profile --receipt /absolute/protected/receipt.json
```

回执只适用于其绑定的确切管理员配置字节与归档目录设备/inode。更改配置、迁移或
重建目录导致范围不匹配时拒绝，不自动改写收据或跨主机使用。校验查的是历史回执及
归档，不执行数据库客户端，也不证明当前数据库的身份、权限或配置。

工具基于已打开的归档目录读取回执中的固定名称，拒绝符号链接、跨挂载、硬链接、
不符的所有者/权限和大小，不接受任意归档路径。通常需要 Linux 5.6 起的
`openat2` 及 sealable memfd，无兼容降级。最多把 64 MiB 压缩数据读入一个匿名快照，
比对回执的预期 SHA-256，再封印该描述符；从同一个已封印的快照重新核对 SHA-256 和完整单段 gzip、
CRC、EOF 和 256 MiB 解压上限；不解析 SQL。成功只返回
`local_archive_snapshot_verified` 、归档文件名（非路径）、压缩字节数以及 `restore_executed=false`，随即关闭快照。
**不能**把这条输出拿给另一个程序重开原路径后当作恢复授权。将来真正导入必须
在同一受权流程直接使用保持封印的已验证描述符，并另行限制目标和 SQL 行为。

没有自动面板账本、回执认证服务或恢复入口，仍不证明可安全导入、业务一致或可回滚。
本地持有归档、管理员维护回执或底层 Linux 格式被破坏均不得自动绕过。独立摘要
相同只证明与先前受信回执匹配，不替代离线恢复演练。

### 可选：专用 systemd 单次监督运行（不随 Agent 安装）

[可选单元](../deploy/optional/opshub-mariadb-backup.service) 不含 `[Install]`、定时器、
自动重试、监听或网络管理接口，不改旧 Agent 的账户和权限。管理员可以在另外批准的
Linux systemd **系统级** 副本上单独准备；不支持登录用户的 user manager，不给现有
Agent 降权/提权，不由面板远程开始，也不接原备份记录或恢复。

1. 为此作业单独由管理员配置静态非 root 用户及同名专用组
   `opshub-mariadb-backup`，禁止登录，不共用其它服务用户或授权其它人启动。明确
   安装经审阅的 `go build -trimpath ./cmd/opshub-mariadb-job` 产物到
   `/usr/local/libexec/opshub-mariadb-job`，二进制和父目录由 root 控制、非组/其他人
   可写。程序无参数，不读取旧 Agent 配置。
2. 延续上面的 v3 配置和可信 MariaDB 端要求，把受保护配置放在
   `/etc/opshub-mariadb-backup/profile.conf`，并把归档目录精确设为
   `/var/lib/opshub-mariadb-backup`。目录由该专用非 root 用户独占、模式 0700；
   其父目录 root 控制。不要把数据库密码放入该配置。
3. 由受信本地管理员用 [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)
   加密专用数据库口令，凭据名必须是 `mariadb_password`，输出到
   `/etc/opshub-mariadb-backup/mariadb_password.cred`。从已批准的秘密输入通道提供
   原始字节，不加换行，不将明文写入命令行、环境变量、Shell tracing、文件或日志。
   使用 system manager 凭据（不是 `--user`），凭据目录和加密文件由 root 控制。
   [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
   解密后提供临时只读凭据；本程序仅接受固定凭据路径、独立只读 tmpfs/ramfs 挂载、
   严格的用户所有权或专用 UID ACL 的普通单链接文件。不接受普通文件夹式降级、
   用户指定路径、任意环境值或 shell 包装器。口令只读到内存并转入封印的匿名
   选项描述符，不进入 argv、环境、回执或诊断。
4. 在专用一次性环境先用 `systemd-analyze verify` 核对单元版本及依赖，再确认系统
   实际支持并启用 cgroup IP 限制，端口/证书只通预期回环实例，禁止外联、其它 UID
   读凭据及监听。应用另验 `NoNewPrivileges`、无现行能力、核心转储软硬上限为 0，
   并拒绝会把转储转交外部 pipe/socket 的内核模式；子客户端依赖继承的零上限和
   内核转储模式，并不假定继承 Go 作业的 dumpable 位。不要为了本命令
   改全局转储策略或取消隔离。组/用户与挂载由受信管理员负责，权限检查不是系统管理器签名。
5. 上面实测都满足后，由与归档用户分离的管理员自行安装这一个单元、重新加载
   systemd 单元配置并对 `opshub-mariadb-backup.service` 执行**一次**
   `systemctl start`（不是 enable）。确认本次调用正常退出后，只从同一 systemd
   InvocationID 的可信日志取得单行成功 JSON；不要采集或转发整份日志。
   要长期复验仍按上一节由管理员写入受保护回执文件，日志不是新的持久账本。
   失败或结果未知先核对实际归档，不自动发起新任务。

该单元和小程序未在现有机器上安装或启动。没有默认服务、真实凭据、数据库导入或
跨主机行为。本机只覆盖参数／ACL／转储限制、单元文件限制和构建，不代表 systemd
凭据挂载、实际防火墙或真实 MariaDB 的端到端通过。

### MariaDB 恢复准入检查（离线，不导入）

单独的 Linux 普通用户命令 `opshub-agent check-mariadb-restore-admission` 比只读归档校验多核对**管理员为这份来源批准的独立候选目标资料**。受支持回执 v1/v2 对应的归档格式均使用 `mariadb-dump --databases`，[MariaDB 文档](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump#-b-databases) 说明它会生成源库的 `CREATE DATABASE` / `USE`。指定不同库名或靠客户端默认库，不会把这份归档安全改成新库。准入只接受相同的库名、独立声明的另一个回环端口、不同普通账号与不同 CA 公钥；将来仍须在真正独立的一次性实例上验证，不能把不同端口当作不同实例。

从已经独立批准的原始受信回执取 `scope`。新 v3 来源及其 v2 回执必须使用下列 v2 目标配置，
不能退回旧检查。由独立可信渠道取得目标公开根 CA 与叶证书，分别保存在 root 控制的普通文件；
按同样的保护规则写配置（父目录和文件不允许组/其它用户写入、不跟随链接）。独立取得两份 DER
证书摘要，不接受从准备连接的服务即时获取的证书作为初始信任。字段严格按以下顺序：

```text
opshub-mariadb-restore-admission-v2
source_scope=<原回执的精确小写 SHA-256 范围>
binary=/usr/bin/mariadb
binary_sha256=4d503f10a39787291f70e6704d9ded7fbdcfd757c8e70c0ea530e63e1d4161b4
port=3327
database=<与原备份完全相同的库名>
username=<独立目标的专用普通账号名>
tls_ca=/etc/example/mariadb-restore-ca.pem
tls_ca_der_sha256=<独立核对的目标根 CA 公开证书 DER 小写 SHA-256>
tls_server_leaf=/etc/example/mariadb-restore-server.pem
tls_server_der_sha256=<独立核对的目标服务端叶证书 DER 小写 SHA-256>
```

v2 只接受上述 Linux amd64 MariaDB 11.8.6 指定客户端 ELF 摘要。该客户端的厂商指纹选项曾在独立
合成实验核实，此处只做离线字节核对，不会运行它，不建议安装旧包，不代表生产部署已经验证。
各 PEM 严格使用一张公开证书。来源叶的 DER 指纹来自与原回执匹配的确切 v3 来源配置，
不是从当前文件重新生成；双方叶证书均用各自单一自签根验证当前有效期、明确的服务端 EKU 和
`127.0.0.1` IP SAN。源和目标的两个根、两张叶的公钥都必须不同；换发证书但重用
原公钥并不算隔离。v3 回执没有独立记录备份当时的根 CA DER，当前只核验受保存来源配置固定的叶和现存原根。历史 v2 来源和 v1 回执仍可以通过 v1 目标配置检查（沿用旧首行，
省略最后两个叶证书字段，摘要由管理员独立选定）；它只核验旧版材料，不核对目标叶身份。

```bash
opshub-agent check-mariadb-restore-admission --source-profile /etc/example/backup.conf \
  --receipt /etc/example/records/owned-receipt.json --target-profile /etc/example/restore-admission.conf
```

命令检查来源配置和归档目录身份、受保护回执、独立客户端、目标 CA 指纹和当前来源 CA 公钥差异，随后把匹配归档封印并在同一描述符验证 gzip 和 SHA-256。v2 目标检查通过时输出 `local_restore_pinned_inputs_verified_offline`，旧版只输出 `local_restore_inputs_verified_offline`；另有无路径的归档名、长度、`source_format:mariadb_source_named_v1`、`target_connected:false` 和 `restore_executed:false`；退出前关闭描述符。不会请求密码、读出解压内容、启动客户端、拨号、执行 SQL 或创建数据库。失败只输出受限状态，不输出配置文件、证书内容或诊断原文。

通过不是可复用的授权、目标身份、该端口属于独立实例、空库或无并发的证明，也不能证明来源在备份当初使用的是当前 CA。未来的导入应同一次持有并消费已核验的归档描述符，并在执行的实际会话中验证目标身份、独立实例、空状态和仅限目标的权限；不能重开原路径，不能从同名、改端口、一次提前查询或客户端默认库推断安全。SQL 可能包含跨库引用或客户端命令，不能靠字符串检查保证安全。另在独立的 MariaDB 11.8.6 合成 Linux 实验中，现有通用 CA/TLS 开关不足以证明数字主机名匹配；不能把本命令的离线 CA 校验当作运行时服务器身份校验。

常规测试覆盖文本格式、版本/范围和等长不同 gzip；Linux 已有受控文件系统门另可用 `OPSHUB_MARIADB_LOCAL_FS_TEST=1` 运行 `TestMariaDBRestoreAdmissionSealedFixtureFeedsOnlyOriginalBytes`，它只用临时惰性字节与测试消费者，不执行 MariaDB。不满足受控 Linux 环境时不把交叉编译当成该封印运行验收。

强 v2 恢复检查的封印归档另要求 Linux 6.3 引入的 [`MFD_NOEXEC_SEAL`](https://docs.kernel.org/6.14/userspace-api/mfd_noexec.html)（或支持该能力的发行版回移植）。
在离线准入和内部派发时都必须是权限 0600、禁止继承的普通、无链接持有描述符，包含不可执行封印
`F_SEAL_EXEC` 和全部字节封印；不能靠再改文件模式开启执行。内核不支持、拒绝创建或缺少封印
即停止，不修改系统设置、不降级。历史 v1 离线检查与仅校验归档的命令仍使用原兼容模式；它们不能派发。

恢复尝试边界目前仅供内部合成测试，不是一个命令或导入入口。它只消费通过强校验的原始封印快照，
不会重开归档路径。派发前必须在预先配给且设备/inode 与独立期望值相符的本机目录内成功落盘独占占位；
若已占用或无法证明落盘结果，一律不调用执行器。使用同一未迁移目录时，进程重启也不会重置占位；
调用前能确定没有交给执行器，调用后中断、读不全、无唯一开始/结束证据或结果冲突一律按可能部分
写入或结果未知处理。即使读取到 EOF、记录结束且返回正常，也不证明同一 TLS 会话写入了数据库，
不会生成恢复成功回执，不自动重试、回滚或清理数据库。

当前只允许每个安装一个固定占位，改归档、目标端口、证书、账号或配置不会换槽。无公共命令、
自动清除或接管机制；保守地阻止其它目标再次派发。目录须由监督者事先持久创建在受信 ext4/XFS/Btrfs，
固定可信设备/inode，不接收来自业务流程的参数，不自动创建或替换；仅受信专用普通用户有写入能力，
无 tmpfs、overlay 或其它路径回退。文件同步、排他链接、目录同步、同一 inode 字节读回都成功才允许
内部试验调用。不能防有写权限的同 UID 或管理员删除标记、磁盘回滚/重建，也不证明跨安装或数据库级隔离。
实际导入仍需独立的目的实例互斥和同会话验收；未增加执行或恢复入口。

`check-mariadb-restore-admission` 最后一项可额外加 `--stage-sql`。仅强 v2 准入可以从同一封印归档
解出完整单段 gzip，独立核对原始压缩摘要、CRC、EOF 和 256 MiB 上限，写入新的匿名非执行封印
描述符。只报告 `local_restore_sql_staged_offline` 和字节数，随即关掉描述符；不输出 SQL，不拨号、
不读取密码、不占用派发槽。退出不代表已预订目标或执行恢复。

内部传输原型先发送有限的只读查询，收到同一候选连接的完整语句结果帧且只有确切随机挑战行之前不给它 SQL 正文；
未匹配、异常或取消停止，传输中断按结果未知。模拟测试不是已启用导入入口。仍需用合格的原生
客户端实际确认流式响应在输入 EOF 前可见并能独立证明完整语句结果边界（不是只读一行）、TLS 固定指纹及禁止重连生效、隔离实例唯一写入和
账号元数据可见性，以及同会话写入结果；查询未见对象不等于独立证明空库。不会发出成功回执。

原生客户端候选只构造受约束的命令（已核验的持有 ELF、匿名密封的选项 FD、固定本机端口和指纹），
未启用启动。独立只读握手先完整验证与语句、随机数匹配的单行 XML 结果，再发送第二条独立随机
挑战并比较正整数连接 ID；结果格式依据 [MariaDB 11.8.6 源码](https://github.com/MariaDB/server/blob/mariadb-11.8.6/client/mysql.cc#L4043-L4081)。
分片、错误边界、额外行、换连接及取消仅用合成管道验收。该候选没有归档输入接口，不会凭配置
宣称已观测到对端指纹；真实可执行文件的选项、XML 断帧、同会话指纹和禁止重连行为必须在独立
一次性实例上验证，之后还要证明唯一写入和真实恢复结果，才能考虑启用。
