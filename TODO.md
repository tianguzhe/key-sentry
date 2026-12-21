# TODO：age 后量子身份代理（age-plugin-keysentry）

> 跨电脑接力用的进度清单。设计与全部决策见 [docs/design/age-identity-agent.md](docs/design/age-identity-agent.md)（文首状态、§11 待决问题、§12 阶段表、§13 决策记录）。功能全部完成后删除本文件。

## 当前状态（2026-12-21）

- 分支：`feat/age-pq-identity`，基于 `main` 的 `5b54ffe`
- 已完成 P0–P2，都在 KeySentryKit 中，App 界面尚未改动：
  - **P0**：引入 mlkem-native v2.1.0（`Sources/CMLKEM`），实现 X-Wing + HPKE 解封（`AgePQ.swift`），与 CryptoKit 对照、与 age CLI 交叉验证都通过
  - **P1**：新增 `KeySentryAgeWire` 模块（Bech32、age 头部、密钥与句柄编码）；新增 `ManagedAgeIdentity`；保险库新增 `ageIdentities` 字段，含 age 身份时写版本 2；备份合并、恢复、部分导出都已接上
  - **P2**：Swift 实现的 scrypt；`AgeFile`（读写口令保护 age 文件）；`AgeIdentityFile`（导入明文或口令保护私钥文件、导出口令保护私钥文件、生成句柄文件）
- 测试：全量 206 项通过（含 97 个 C2SP CCTV 向量），`swiftformat --lint` 通过，App 双架构 Release 构建通过

## 换电脑后开始前

1. `git fetch && git switch feat/age-pq-identity`
2. 安装工具：`brew install xcodegen swiftformat age`，其中 age 需要 ≥ 1.3 才有 `age-keygen -pq`。`expect` 是 macOS 自带的
3. 确认环境：`swift test --package-path Packages/KeySentryKit` 应当 206 项全过，约 90 秒；没装 age 时，CLI 互通测试会显示为 skipped
4. 读设计文档 §6（插件与 IPC 协议）和 §7（审批、锁定与审计），再从下面的 P3 开始

## 剩余任务

### 开工前要先定的问题

- [ ] KeySentry 未运行时，插件是否用 `open -b app.keysentry.mac` 自动拉起它？设计默认不拉起，只报错提示
- [ ] 是否提供"安装命令行插件"功能，把插件软链到 `~/.local/bin` 或 Homebrew 的 bin 目录，方便终端直接 `age -d -i`？建议放到 P4 之后

### P3：socket 服务、审批、审计（开始改动 App，敏感域，需人工审阅）

- [ ] `AgeAgentServer`：监听 `~/.keysentry/age.sock`。优先从 `SSHAgentServer` 抽出公共部分复用（socket 创建、`ExclusiveFileLease`、`getpeereid` 同 UID 校验、并发上限、close-on-exec），不要复制粘贴
- [ ] 协议（§6.2）：帧格式为 4 字节大端长度 + JSON，单帧上限 1 MiB，一个连接只处理一次请求；消息类型放进 `KeySentryAgeWire`，供插件共用
- [ ] 处理顺序（§6.3）：
  1. 解析句柄；
  2. 保险库锁定时走现有的按需解锁流程；
  3. 在进程内试解封；
  4. **全部未命中时不弹审批框**；
  5. 有命中时检查临时授权，没有授权就弹审批框；
  6. 批准后才返回 file key，拒绝或超时则清零丢弃
- [ ] `ApprovalRequest` 新增 `.ageDecrypt(AgeDecryptApprovalRequest)`：显示身份名、文件数、调用进程链，并尽力显示 age 的命令行参数
- [ ] 审批策略复用 `ApprovalPolicy`（默认"每次确认"）；临时授权按"身份 + 已验证的调用程序"区分；锁定时清空授权
- [ ] `AuditEventKind` 新增 `.ageDecrypt`：记录身份、调用链、文件数和结果，**不记录** file key 和 stanza
- [ ] 集成测试：测试中注入自动批准，覆盖锁定、拒绝、超时、未命中、句柄不存在等情况

### P4：插件 CLI 与 KeySentry 界面

- [ ] XcodeGen 新增 tool target `age-plugin-keysentry`，嵌入 `KeySentry.app/Contents/Helpers/`，只链接 `KeySentryAgeWire`
- [ ] 实现 age 插件协议的 `identity-v1` 状态机（规范见 c2sp.org/age-plugin）：只认 `AGE-PLUGIN-KEYSENTRY-1` 句柄和 `mlkem768x25519` stanza；KeySentry 未运行时发送 `error internal`，消息为中文提示
- [ ] 「age 密钥」页面：
  - 生成：`ManagedAgeIdentity.generate`
  - 导入：`AgeIdentityFile.parse` 加 `VaultPayload.addImportedAgeIdentities`；口令保护文件弹框输入口令；导入后可选安全删除原文件（`OpenSSHKeyCodec.secureDeleteFile`）
  - 复制 `age1pq1…` 公钥
  - 导出口令保护私钥：`AgeIdentityFile.exportEncrypted`，口令强度复用 `PasswordStrength`
  - 导出句柄文件：`AgeIdentityFile.handleFileText`
  - 删除，删除前提示数据可能无法再解密
- [ ] "未备份"提醒纳入 `ageIdentitiesMissingFromBackup`；备份导入报告里显示 age 那一部分（`BackupImportReport.summary` 已经支持）
- [ ] 端到端测试：`age -d -i handle.txt file.age` 依次经过插件、socket、审批，最后得到明文

### P5：AgeGUI 适配（在 age-gui 仓库，`/vspj/githubPrj/age-gui`）

- [ ] `ToolLocator`：用 `NSWorkspace.urlForApplication(withBundleIdentifier: "app.keysentry.mac")` 找到 `Contents/Helpers`，拼进 age 子进程的 `environment["PATH"]` 前部（GUI 应用继承的 PATH 只有 `/usr/bin:/bin…`）
- [ ] 把插件报的错误映射成简体中文提示：未运行、已拒绝、超时、无匹配身份、未安装 KeySentry
- [ ] 公钥输入框改为多行，`age1pq1…` 约 1960 字符；提示文案写明支持 PQ 公钥
- [ ] 解密流程不变：用户选择句柄文件，参数数组仍为 `["-d", "-i", path, input]`

### 收尾

- [ ] 补 README 和发布说明，写明：含 age 密钥的保险库会以版本 2 写入，旧版 KeySentry 会拒绝打开，不要降级
- [ ] 删除本文件，并把设计文档状态改为"已实现"

## 开发备忘（踩过的坑）

- 提交前运行 `swiftformat --lint`，提交信息用中文分组要点格式
- zsh 里 `path` 是绑定 `PATH` 的特殊变量，`while read sha path` 会把 PATH 清空，循环变量要换名字
- 测试向量含 CRLF：`Fixtures/age-cctv/.gitattributes` 设了 `-text`；核对 blob 时用 `git hash-object --no-filters`
- 用 expect 驱动 age 口令时，要把脚本写进文件再执行（`expect -c` 不会设置 `$argv`），匹配用 `-nocase`（expect 的 Gate 优化不认 `(?i)`，会一直等到超时）。可参考 `AgeFileTests.swift` 里的 `AgeCLI`
- Swift 中 `"\r\n"` 是一个 Character，文本按行切分要用 `isNewline`
- scrypt work factor 18：Release 构建约 0.5 秒，debug 构建约 30 秒，所以完整测试要跑约 90 秒
- App 双架构构建：`xcodegen generate && xcodebuild -project KeySentry.xcodeproj -scheme KeySentry -configuration Release ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO build`
