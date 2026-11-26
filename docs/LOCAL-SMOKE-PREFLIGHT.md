# 本地启动与登录 smoke 前置检查（未执行 smoke）

本轮静审基线为 `f4883d0`。仅审查已提交源码并运行独立的合成标准库探针；没有启动 OpsHub Server、Agent、浏览器或安装脚本，没有执行登录 smoke，也没有使用真实账号、凭据或数据库。本记录不是产品运行验收，不表示产品存在已确认启动 bug，更不表示禁外发隔离已经验证成功。

## 启动静审

- `cmd/server/main.go:223–234` 会创建数据目录、SQLite 并初始化账号。拟采用全新临时目录和合成密码，不能复用已有 DB；密码通过干净环境注入，避免自动生成密码打印到日志。
- `:236–242` 恢复通知记录并建立 Hub/gRPC。拟用空 DB，不注册 Agent。
- `:244–256` 创建 ACME 对象、启动证书续期循环、创建本地加密 key、启动备份循环。`internal/server/web/certs.go:124–134` 首次续期检查在两分钟后；`internal/server/backup/manager.go:514–545` 启动时处理旧 running、每三十秒检查备份任务。空 DB 无任务不是禁网证明。
- `:270–281` 每小时清理临时 DB 的会话和指标。
- `:285–303` 非空 domain 会进入自动证书分支及额外 HTTP 监听。拟明确置空 domain、TLS 文件和额外 CA；监听仅 IPv4 loopback，通知测试保持关闭，不读取继承的部署环境。
- `internal/server/apps/apps.go:48` 初始化只解析内嵌模板。登录、me、logout 使用本地账号和 session，不需要远端业务操作。

拟执行前仍需证明 OS 隔离成立。没有因为空 DB、未配置渠道或静态分析而直接启动应用。

## 合成探针及严格边界

官方 Go 1.26.5 Darwin arm64 归档 SHA256 为 `efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a`；两轮均复核归档及解包文件。探针只使用 Go 标准库，不导入项目；独立编译成功。系统 sandbox-exec 的 Apple 签名校验通过，但其存在及签名不代表规则能成功运行。

两轮 profile 均拒绝 `network*`，仅尝试允许专用 loopback 端口入站；拒绝 `file-read*`，只允许本轮规范化临时目录、`/System/Library`、`/usr/lib`、`/dev/null`、`/dev/urandom`；写入只允许本轮临时目录；禁止 fork，只允许探针自身初始 exec。没有放开用户目录、整个临时目录、private/var/dev 或任意系统数据读取。

计划检查：主动本地 TCP/UDP、非授权端口监听、全地址监听、用户目录和其他临时目录的合成哨兵读写、子进程均应权限拒绝；临时根读写及指定 loopback 入站回应应成功。只有 EPERM/EACCES 才算负例通过，超时或连接拒绝不算。所有哨兵均为本轮新建无秘密内容。

## 实际结果

1. 第一轮入站规则指定 IPv4 字面地址。sandbox-exec 解析退出 65，报 `host must be * or localhost in network address`。未进入探针检查。
2. 经确认，将地址语法调整为 localhost 专用端口，允许同端口 IPv4/IPv6 loopback，不允许外连。相应增加 IPv6 同端口允许检查，IPv6 其他端口仍拒绝。其余文件和进程限制完全不变。
3. 第二轮进程退出 -6（SIGABRT），stdout/stderr 为空，未输出任何 PASS。具体缺失系统权限或运行原因未确定，不能归因于 OpsHub。

两轮均没有完成权限验证、没有收到固定 loopback 回应。没有在失败后扩大文件白名单、放开外连或跳过门槛运行 Server。

## 证据摘要

证据均在本机新临时目录，不是发布包内容。

| 轮次 | 目录末段 | probe.go SHA256 | probe.sb SHA256 |
|---|---|---|---|
| 1 | `opshub-sandbox-probe-jr2m9696` | `676ff50afeb326a2b0fab0a3387f28d889c9db2035b1f625d48a301aa5516826` | `26904606035a34ed74232bc5d9c8811f062043947aa70fe92eccfcacad005b13` |
| 2 | `opshub-sandbox-probe-2tbxdl7p` | `9e60c3d7800adc63e822e7fd70951db6d428e725dd05d772bf7e2c7310bd8af3` | `3327b04b3c4c272f7be2c14be8a5ed2254adfa2cca6bca818acc4d6732d30d5f` |

共同目录前缀：`$TMPDIR/`。各目录保留编译日志、probe-output.log、probe-stderr.log、result.json。

- 第一轮二进制 SHA256：`a419ab0256acc6c5124321a0717c86c8361ba0b2f10deca60bc579dbc05e163b`。
- 第二轮二进制 SHA256：`45a6b9f030c767bd3151e9c99ee48c752627089e787d872a79baf77afab62b1d`。

## 清理与停止状态

两次控制会话均已结束。父控制程序仅为分配端口短暂 bind 后立即 close，并未留下父监听服务；客户端尝试仅针对本地专用端口。探针子进程已被 communicate 回收。没有创建项目 DB、项目 key 或登录 token。

最终只读复核：ps 的进程名称列表没有 OpsHub/sandbox-exec；lsof 在两轮专用 TCP 端口 63586、63613 无监听。用户目录与系统临时目录中本轮专用合成哨兵名称匹配计数均为零。保留无秘密探针源码、二进制及失败证据，不把这些局部检查称全系统进程审计。

## 下一步门槛

当前 smoke 保持未运行。后续必须先获得并验证可运行的隔离机制，证明必要系统读取范围、拒绝主动网络连接、限定入站、限制写入及子进程；不能为成功而整体开放私有目录或网络。通过独立审查和合成负例后，才另行启动新临时 DB 的限定登录/static smoke，并继续保留最长运行时间、停止和敏感生成物清理要求。
