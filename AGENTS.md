# AGENTS.md

本文件为在本仓库中工作的 AI 编码代理（Claude Code、Codex、Cursor 等）提供项目上下文。面向用户的功能介绍见 [README.md](README.md)。

## 项目概览

KeySentry：原生 macOS SSH 密钥与证书管家（Swift 6 / SwiftUI / macOS 14+）。私钥加密存放在 `~/.keysentry/vault.ks`，通过自带的 SSH Agent（`~/.keysentry/agent.sock`）对外签名，`~/.ssh` 中不留明文私钥。

## 常用命令

```bash
# 格式化（每次改完 Swift 代码后必跑，规则见 .swiftformat）
swiftformat .
# 只检查格式，不改文件
make lint

# 核心包全部单元测试（XCTest，多进程并行）
make test

# AppState 测试：锁定竞态、审批队列、审计落盘
make test-app

# 运行单个测试类或用例
swift test --package-path Packages/KeySentryKit --filter BiometricUnlockTests
swift test --package-path Packages/KeySentryKit --filter KeySentryKitTests.testVaultCreateUnlockLockAndBundleMigration

# 打包（不含测试）：xcodegen 生成工程 → xcodebuild 双架构 Release（ad-hoc 签名）→ 校验并打包
make package
# 产物：.build/DerivedData/Build/Products/Release/KeySentry.app 与 dist/KeySentry-<版本>-macOS-universal.zip（附 SHA256SUMS）

# 只验证 App 能否编译（Debug，较快）
make build
```

## 工作流程

1. 改完 Swift 代码后执行 `swiftformat .`，再跑测试与构建；`make lint` 应报告 0 个文件需要格式化。
2. `KeySentry.xcodeproj` 与 `Config/Info.plist` 都由 XcodeGen 根据 `project.yml` 生成，不要手改；改 target、构建设置或 Info.plist 键（如 `.keysentry` 文件类型声明）请改 `project.yml` 后执行 `xcodegen generate`。
3. 测试会调用真实的 `/usr/bin/ssh-add`、`/usr/bin/ssh-keygen`（及可选的 `openssl`，缺失时 `XCTSkip`）做交叉验证，需在 macOS 上运行。测试用临时目录隔离文件，Vault 用 `Argon2Parameters.fastForTests` 加速 KDF。`AppTests/` 直接编译 `AppState*.swift`，不以 App 为宿主；`setUp` 用 `CFFIXED_USER_HOME` 把主目录换成临时目录，未生效就终止。不要去掉这个检查，否则测试会改写真实的 `~/.ssh` 与 `~/.keysentry`。
4. 编译开启 `SWIFT_STRICT_CONCURRENCY: complete` 与 Swift 6 语言模式：新增类型需正确满足 `Sendable` / actor 隔离。
5. 不要在验证时直接运行 App：它会占用真实的 `~/.keysentry/vault.ks`（`ExclusiveFileLease`）和 agent socket，与用户正在运行的实例冲突。界面改动交由用户验收。
6. 提交信息用 Conventional Commits 前缀 + 简体中文摘要（如 `feat: …`、`fix: …`、`style: …`），正文按主题分组列出改动。

## 架构

两层：`Packages/KeySentryKit`（SwiftPM，全部业务逻辑，可独立测试）+ `App/`（SwiftUI 外壳，只依赖 Kit 的三个 product）。

### KeySentryKit 模块依赖

`CArgon2`、`CBcryptPBKDF`、`CMLKEM`（vendored C 代码）与 `KeySentryAgeWire` → `KeySentryCore` → `KeySentryAgent` → `KeySentryAudit`；`AgePluginKeySentry`（可执行文件）只依赖 `KeySentryAgeWire`

- **KeySentryCore**
  - `CryptoVault.swift`：`VaultStore`（actor）负责保险库创建 / 解锁 / 锁定 / `update`，以及审计日志、审计 journal 和 Touch ID 封装文件的读写；`VaultCrypto.swift` 实现 Argon2id + AES-256-GCM 信封（`VaultEnvelope`），同一套信封也用于全库迁移包 `.keysentry` 与审计 journal（以 `purpose` 区分）。`KeySentryPaths` 集中定义所有磁盘路径。
  - `BiometricUnlock.swift`：Touch ID 解锁。保险库密钥经 ECDH + HKDF + AES-GCM 封装到安全隔区密钥（`.biometryCurrentSet`），存于 `vault.ks.touchid`；按 vaultID + salt 绑定，改主密码 / 恢复 / 新建时删除，绑定失配或指纹变化时作废。`BiometricKeySealer` 是测试替身的注入点（测试用软件 P-256 密钥，生物识别本身无法自动化）。
  - `Models.swift`：持久化模型，根对象 `VaultPayload`（keys / hosts / Git 路由 / 签名审计 / 轮换计划 / 备份状态等），全部 `Codable`；修改字段必须兼容旧 vault 的解码。
  - `OpenSSHKeyCodec.swift` + `PrivateKeyFormats.swift`：进程内完成密钥生成、多格式导入（OpenSSH / PKCS#1 / SEC1 / PKCS#8，含加密格式）与 bcrypt 加密导出。**设计约束：不调用 `ssh-keygen`、不写任何明文临时文件**；`chacha20-poly1305@openssh.com` 加密私钥刻意不支持。
  - `SSHWire.swift`：SSH 线协议读写与指纹；`SSHSignatureVerifier`：校验 `session-bind` 中的主机签名。
  - 基础设施：`AtomicFileWriter`（写完整文件后原子替换并同步目录，落盘都走它）、`ExclusiveFileLease`（防止多个实例同时写保险库）、`KeyFileSnapshot`（迁移后删除原文件前，核对文件未被替换）、`ProcessRunner`（带超时、并发抽取管道的外部命令执行，仅用于 `ssh` 等只读工具）。
  - `VaultIdleLock`（空闲锁定计时）、`PasswordStrength`（密码强度提示，只提示不阻止）、`SigningAuditExport`（签名记录 CSV / JSON 导出）、`SigningAuditRun`（界面上合并相邻的相同自动放行记录；拒绝、转发、手动批准永不合并，不影响存储与哈希链）。
- **KeySentryAgeWire**（只依赖 Foundation，与插件共用）：Bech32、age 头部与 stanza、密钥与句柄编码；`AgeAgentProtocol`（`~/.keysentry/age.sock` 的帧格式与 JSON 消息）、`AgeAgentClient`、`AgePluginIdentitySession`（age 插件协议 `identity-v1` 状态机）。
- **AgePluginKeySentry**：`age-plugin-keysentry` 的入口。App 内嵌的二进制由 `project.yml` 中的 tool target 用同一份源码构建；SwiftPM target 仅供端到端测试使用。
- **KeySentryAgent**
  - `LocalSocketServer`：SSH Agent 与 age 服务共用的 Unix socket 服务（独占租约、同 UID 校验、并发上限、每客户端一个线程）。
  - `AgeAgentServer` + `AgeAgentCoordinator`（actor）：处理 age 解密请求。顺序固定为：校验句柄 → 按需解锁 → 试解封 → 仅在有命中时审批 → 返回 file key。任一句柄无效就不再尝试其他身份（插件规范要求）。插件位于 `KeySentry.app` 内，因此来源应用从其父进程开始追溯（`ProcessInspector.inspectAgePlugin`），否则会被当成 KeySentry 自己的请求而拒绝解锁。
  - `SSHAgentServer`：Unix socket 上的 ssh-agent 协议实现；`SSHAgentCoordinator`（actor）持有解锁后的密钥，决定每次签名是否放行。审批缓存按 *密钥 + 调用程序可执行文件路径 + 调用方身份 + 目标主机* 生效，可列出与撤销（`activeSigningGrants` / `revokeSigningGrants`）；支持 `session-bind@openssh.com`（`SessionBinding`），经转发的 agent 请求一律弹窗、不走缓存。actor 在等待审批期间可重入，审批返回后会重新校验锁定状态与密钥。
  - 锁定时按需解锁（类似 1Password）：本机客户端请求密钥列表会被挂起并弹出解锁框（`awaitUnlock`），解锁后原请求继续；等待最长 60 秒，客户端断开即结束；多个等待者共用一个弹窗；用户点「暂不解锁」后同一来源应用 5 分钟内不再弹框；经转发的请求永不触发解锁框（防止远端索取主密码）。
  - 菜单栏的会话控制：`backgroundGitKeys` / `revokeBackgroundGit`（锁定时也可用，并清除内存中保留的私钥）与 `pausedUnlockSources` / `resumeUnlockPrompts`。
  - `ProcessInspector`：通过 `LOCAL_PEERPID` 追溯调用进程链（如 `ssh ← git ← zsh ← login ← Ghostty`），并从 argv 推断请求类型与目标。固定记录 4 层父进程，请求类型判断只用这 4 层；未找到 `.app` 时继续向上最多 12 层，以识别来源应用。
- **KeySentryAudit**
  - `RiskScanner`：扫描 `~/.ssh` 的弱算法、宽权限、无口令私钥、证书过期等。
  - `SSHConfigManager`：托管配置只写 `~/.ssh/config.d/keysentry.conf`（公钥 + `IdentitiesOnly yes` + `IdentityAgent`），可还原；检测与其它 agent 的冲突及位置不当的 `Include`。
  - `SSHIncludeInstaller.swift`：唯一会改动用户 `~/.ssh/config` 的代码，只增删 KeySentry 自己的 `Include` 块。必须先生成 `SSHIncludeChange` 供用户预览，再由 `applyIncludeChange` 执行：文件在预览后变化则拒绝，先备份再原子替换，写入符号链接指向的真实文件，未生效则回滚。界面入口统一用 `ConnectSSHButton`；所在视图会随接入状态消失时，把 `ConnectSSHSheet` 挂到视图根部。
  - `RemoteSSHTools`：远端 `sshd -T` 巡检、连通性测试；`KnownHostsFile`：known_hosts 解析与指纹管理。

### App 层

- `AppState`（`@MainActor @Observable`）是唯一的状态中枢：持有 `VaultStore` 与 `SSHAgentServer`，把 coordinator 的审批 / 审计 / 解锁回调桥接到 UI。主体在 `AppState.swift`，按领域拆分为扩展：`AppState+Keys` / `+Age` / `+Hosts` / `+SSHConfig` / `+Audit` / `+Unlock`（按需解锁与 Touch ID）/ `+VaultIO`（备份、导出、打开 `.keysentry`）/ `+Migration` / `+Risk` / `+Remote` / `+Rotation`。关键不变量：
  - `vaultSessionGeneration` 在每次解锁 / 锁定时递增，`updateVault` 与异步任务据此丢弃锁定后才返回的结果，避免解密后的数据回写到 `payload`。
  - 密码解锁与 Touch ID 解锁共用 `unlockVault(usingMasterPassword:open:)`，保证两条路径的收尾（审计恢复、agent 同步、扫描）一致。`masterPasswordVerifiedThisLaunch` 只存在于内存：每次启动后首次解锁必须用主密码。
  - 审批请求走 FIFO `approvalQueue`，并发签名各自获得答复；锁定 / 退出时全部拒绝。
  - 系统休眠、屏幕休眠、锁屏（`com.apple.screenIsLocked`）、快速切换用户及空闲超时都会自动锁定；锁定时同时清空 coordinator 中的密钥与审批缓存。
  - `syncAgentIdentities()` 必须先更新 `ageServer` 再更新 `agentServer`：后者会放行所有等待解锁的客户端，其中包括 age 请求。
  - 解锁状态或密钥变化后需调用 `syncAgentState()` 同步到 agent 并重写托管 ssh config。
  - 签名审计先立即插入 `auditEntries`（UI 即时可见）并写入加密的 audit journal，再合并写入 `vault.ks.audit-logs/` 中当天的文件（每 30 秒、满 100 条、journal 满 1 MB 或锁定 / 退出时；每次只重写当天的文件）。每天一个文件，保留 15 天，共最多 10000 条、32 MB（加密文件超过 64 MB 就无法读回，`writeSealed` 会拒绝写入）；裁剪必须从最旧的一天整天删除，否则哈希链会断（`DailyAuditLog.swift`）。旧版的单文件 `vault.ks.audit-log` 在首次读取时按天拆分；有 journal 时要等 journal 恢复完才能删除它，否则中断后无法判断哪些条目早已保存。改主密码时，附属文件先用新密钥写入 `vault.ks.key-change/`，替换 `vault.ks` 即为提交，再搬到位；读写任何附属文件前必须先调用 `finishKeyChange()`，它会续完或丢弃中断的修改。journal 必须始终覆盖所有尚未确认落盘的条目（`savingAuditEntries` + `pendingAuditEntries`；条数和大小上限与日志相同，只会略去日志本身也不会保留的条目），异常退出后靠它在下次解锁时恢复；落盘失败按同样间隔重试，连续失败 5 次后等下一条记录、锁定或退出再试。
  - 状态提示用 `statusBanner`（底部浮层 `.statusToast`，自动消失、不占布局）/ `errorBanner`（页面顶部，手动关闭）；导出类操作用 `showStatus(_:revealing:)` 附带「在 Finder 中显示」。
- `KeySentryApp.swift`：App 入口与 `KeySentryAppDelegate`（菜单栏常驻，关窗 / ⌘Q 只隐藏不退出；处理 Finder 打开的 `.keysentry` 文件）、菜单栏内容 `MenuBarContentView`、`SigningApprovalPanelController`（锚定状态栏的审批 / 解锁弹窗，内容视图在 `SigningApprovalViews.swift`）。
- `SettingsView`：标准设置窗口（⌘,）。
- 配色分工：墨蓝（`ksAccent` / `ksAction` / `ksSelection`）只用于可交互与选中，金色（`ksBrass` + `ksCabinet`）只用于品牌图标，状态色只表达状态。
- 其余视图按功能分文件组织（`KeysWorkspaceViews`、`AgeIdentitiesViews`、`HostsWorkspaceViews`、`GitRoutesViews`、`KeyServicesAndRotationViews`、`SigningAuditLogView`、`MigrationAndAuditViews`、`VaultGateView`、`AgentDiagnosticsView`、`HostFingerprintCheckViews` 等）。主机列表 `OrderedHostList` 是包装 `NSTableView` 的 `NSViewRepresentable`（拖动排序、右键菜单、⌫ 删除）。
- 通用 UI 组件、颜色（`Color.ks*`）、字体（`Font.ks*`）与尺寸常量在 `WorkspaceDesign.swift`（`Workspace*` 前缀），新视图应复用它们；签名来源图标统一用 `SigningSourceIcon`。

## 约定

- UI 文案、错误描述（`errorDescription`）使用简体中文；代码注释使用英文，重点写安全约束与“为什么”。
- 表单主按钮设 `.keyboardShortcut(.defaultAction)`、取消按钮设 `.cancelAction`；含多行 `TextEditor` 的表单用 ⌘↩ 提交。签名审批的「批准」按钮刻意不绑定回车，防止误按放行。
- 新测试如需访问 `internal` API，放在单独的测试文件中用 `@testable import`，不改动现有测试文件的导入。
- App 未开启沙盒（`com.apple.security.app-sandbox: false`），但启用了 Hardened Runtime。
- 涉及加密、私钥内存、Touch ID、agent 审批策略与解锁流程、对 `~/.ssh` 的写入 / 删除时属于敏感改动，需配套测试并请用户审阅。
