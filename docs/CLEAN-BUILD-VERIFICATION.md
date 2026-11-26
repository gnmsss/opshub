# CE 候选干净构建验证记录

日期：2026-11-19。本记录汇总隔离环境下的前端类型检查、生产静态构建及 Go 源码编译结果。

## 结论

**现有项目配置下，全前端类型检查、生产静态构建、Go 普通源码编译以及嵌入新 UI 的 Server 编译通过。** 不再仅有通知组件的局部类型检查证据。额外关闭 skipLibCheck 的完整依赖声明检查仍未通过，须单独说明，不能宣传“所有严格检查通过”。

没有运行 Server/Agent 二进制、安装脚本、原仓库运行时或生产部署，没有读取真实日志/密钥/配置，没有向第三方上传项目。仅官方来源下载公开依赖；SRI/摘要校验说明来源字节一致，不证明软件无漏洞。本轮未抓包，不宣称构建进程所有网络流量均已实测为零。

## 纯净输入与工具

- Go：从提交导出 116 个编译/测试输入，只含 cmd/internal/gen/proto、Go manifests、必要 embed 输入；无 `.git`、真实配置和旧依赖目录。嵌入的 install.sh 只作静态编译输入，未执行任何安装脚本。
- 前端：从同一提交导出跟踪 web 树 56 文件，构建后逐个与 Git blob 比较保持不变；不复用原 node_modules。导出归档摘要：`c646918c1be0d1e4249e7539081452bab2e998bcdab65804e0ff83edbc86de4f`。
- Go 1.26.5 Darwin arm64 官方归档 SHA256：`efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a`；解包 15026 个文件逐字节复核。Apple clang/ld 签名复核，离线模块验证通过。
- Node 24.22.3 官方归档 SHA256：`ff6e17d4874b76d272212b908cc020d6e815fba5a6c7eaaa06add725840307fd`。
- 前端 98 个精确版本归档重新从官方 registry 元数据及 tarball 核验，官方 SRI、锁文件 SRI、下载字节匹配；330 条锁定依赖边完整，43 个非当前平台 optional 快照明确跳过。未运行 install/lifecycle 或包管理器自动脚本。初期不完整探索布局没有用于最终构建。
- 锁文件摘要：`8ab6e85dec3e51e5f70dbad0af7be6b8c47e2d139cb5a7094099b3023b0f243e`。只有核验后的 TypeScript 7.0.2、Vite 8.3.5、React插件及其打包器/native工具实际执行。

## 实际完成的检查

| 检查 | 结果 | 范围 |
|---|---|---|
| 离线 go mod verify | 通过 | 已有模块缓存完整性；无依赖下载 |
| cmd/server、cmd/agent 独立编译 | 通过 | 首轮仅占位前端，不作为完整产品 |
| go build ./... | 通过 | 全量普通 Go 源码编译，不执行测试或二进制 |
| 已审四包普通测试 | 通过 | notifications 3.096s、api 2.643s、store 1.400s、secret 0.910s；临时SQLite与合成依赖 |
| 四包 vet | 通过 | 本轮未再次跑race，不能把以前race说成本轮运行 |
| 原全项目 tsc -b | 通过 | src及vite.config；原strict/noUnused/noEmit/skipLibCheck=true |
| 另一次 tsc -p --incremental false | 通过 | 全项目，不是通知组件子集 |
| Vite真实production build | 通过 | 转换3799模块，只打包不启动dev/preview/API代理；emptyOutDir只作用于新临时目录 |
| 同环境重复静态构建 | 通过 | 两次路径和逐文件SHA256相同 |
| 嵌入新dist的Server编译 | 通过 | 校验前端清单后只复制到临时Go树，再离线编译；产物未运行 |

Go E2E会启动完整回环Server/Agent等，未在本轮独立重审其所有副作用，所以没有执行 `go test ./...`、原 `make test` 或其他未重新审核包测试。没有通过遗漏项伪装全测试通过。

## 静态产物与整合摘要

- dist：26文件，2,437,497字节，包含空`.gitkeep`；无额外文件或软链接。
- dist逐文件摘要清单自身SHA256：`183d1bc0b1053998eff70237b6b4482b52a5556c0623578ee544387ca4b2b74f`。
- Go+新dist组合输入141文件；清单SHA256：`f150847c28e503c3a8947bf5de416949f43efbbea873bf89b23e4f5d4da891e7`。
- 含UI的Darwin Server：33,836,850字节，SHA256 `c9f128be1d753c47fba9abd85e6570d2d4de66329be61d61d29a82ee0ed8d4ba`。

只证明同一台机器、同一工具链与输入的两次前端输出一致。没有证明跨平台可复现、Linux发行包可安装、完整前后端浏览器联调或生产可用；没有公开这些产物。

## 额外严格依赖声明检查：43个诊断

`skipLibCheck=false` 退出1，诊断位于依赖声明而非项目源码。本次完整检查不能沿用原通知子集“只有两处TS2430”的说法：

1. `@rc-component/image`、`@rc-component/picker` 两处 TS2430：上游接口继承类型不兼容。
2. Vite声明引用Node类型，而当前manifest没有声明、锁文件没有锁定 `@types/node` 包（只有optional peer提及）；造成TS2688及NodeJS/Buffer/node:*连带诊断。属于项目声明依赖配置缺口，不是业务源码类型错误。
3. Rolldown声明使用 `Symbol.asyncDispose`，项目ES2022/DOM库未包含对应Disposable标准库，产生TS2550，属于声明库兼容配置问题。
4. cascader公开声明引用trigger，但官方包仅在devDependencies声明该包；运行依赖/锁定snapshot无此边，严格依赖布局下出现TS2307，属于上游声明发布依赖缺口。扁平hoist可能掩盖它。

没有为了获得绿灯添加任意依赖、升级版本、修改上游声明、增加any桩或额外hoist。下一项若决定修复严格声明检查，应分别审核锁定Node类型/标准库配置和上游可用修复版本，每项补回归，不直接掩盖错误。当前原配置已能完成构建，无必要把多个上游修复强塞进此验收批。

## 可复现流程（需先重建已验证工具链）

下列是候选复验步骤，不是让用户直接运行未审安装命令；新机器必须先完成工具、模块/包和归档路径校验，不能把原node_modules链接进来。

1. 固定上述提交，仅导出跟踪编译输入及web树到新临时目录，保存Git blob/文件摘要；排除真实数据、日志、`.git`及旧产物。
2. 复核官方Go/Node归档与精确依赖tarball的摘要、无越界路径/危险链接；按锁定依赖图构建隔离node_modules，不执行生命周期脚本。
3. Go设临时HOME/GOCACHE/GOTMPDIR及已核GOMODCACHE，`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off`，使用只读模块模式。执行 `go mod verify`、两cmd构建、`go build ./...`、上述四包 `go test`/`go vet`。输出只写临时bin目录。
4. 在纯净web目录以绝对可信TSC执行 `-b ./tsconfig.json`；用可信Node执行可信Vite入口 `build --config ./vite.config.ts`，NODE_ENV=production、临时HOME，不启动server/dev。保留原脚本最后的空`.gitkeep`。
5. 同环境再构建一次，比较dist路径和逐文件SHA，不仅比较大小。额外运行严格库检查并记录其失败，不覆盖原配置结果。
6. 校验dist清单后复制进临时Go树web/dist，离线 `go build -trimpath` 生成含UI server，保存组合输入/二进制摘要；不运行它。

上述过程使用临时隔离目录保存构建与校验清单，不包含本机持久化配置或生产凭据。

## 仍需独立验收

- 来源、许可与安全发布审查（许可协议见根目录 [LICENSE](../LICENSE)，第三方声明见 [`third_party/notices/`](../third_party/notices/)）；构建通过不能代替发布审查。
- 高权限Agent、安装/升级/恢复脚本的隔离行为复验；未执行真实主机变更。
- 全量业务浏览器联调、Linux发行构建、安装升级和失败恢复；仅通知组件此前有模拟浏览器验收。
- 真实渠道、SSH和数据库接入须另行批准，默认关闭开关未改变。

本批无源码修复，独立提交只保存验证记录；不创建GitHub分支、不合并main/dev、不部署、不改变系统安全设置或许可证。
