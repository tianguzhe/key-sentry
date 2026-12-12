# AGENTS.md

本文件为在本仓库中工作的 AI 编码代理（Claude Code、Codex、Cursor 等）提供项目上下文。

## 项目概览

KeySentry：原生 macOS SSH 密钥与证书管家（Swift 6 / SwiftUI / macOS 14+）。私钥加密存放在 `~/.keysentry/vault.ks`，通过自带的 SSH Agent（`~/.keysentry/agent.sock`）对外签名，`~/.ssh` 中不留明文私钥。

## 常用命令

```bash
# 核心包全部单元测试（XCTest）
swift test --package-path Packages/KeySentryKit

# 运行单个测试
swift test --package-path Packages/KeySentryKit --filter KeySentryKitTests.testVaultCreateUnlockLockAndBundleMigration

# 完整构建：测试 → xcodegen 生成工程 → xcodebuild Release（ad-hoc 签名）
bash Scripts/build.sh
# 跳过单元测试直接构建
bash Scripts/build.sh --skip-tests
# 产物：.build/DerivedData/Build/Products/Release/KeySentry.app
```

- 每次改完 Swift 代码后，在仓库根目录执行 `swiftformat .`（规则见 `.swiftformat`），格式化后再跑测试/构建并提交。
- `KeySentry.xcodeproj` 由 XcodeGen 根据 `project.yml` 生成，不要手改 `project.pbxproj`；改 target/设置请改 `project.yml` 后执行 `xcodegen generate`。
- 测试会调用真实的 `/usr/bin/ssh-add`、`/usr/bin/ssh-keygen`（及可选的 `openssl`，缺失时 `XCTSkip`）做交叉验证，需在 macOS 上运行。测试用 `makeTempDir` 隔离文件，Vault 用 `Argon2Parameters.fastForTests` 加速 KDF。
- 编译开启 `SWIFT_STRICT_CONCURRENCY: complete` 与 Swift 6 语言模式：新增类型需正确满足 `Sendable` / actor 隔离。

## 架构

两层：`Packages/KeySentryKit`（SwiftPM，全部业务逻辑，可独立测试）+ `App/`（SwiftUI 外壳，只依赖 Kit 的三个 product）。

### KeySentryKit 模块依赖

`CArgon2`、`CBcryptPBKDF`（vendored C 代码）→ `KeySentryCore` → `KeySentryAgent` → `KeySentryAudit`

- **KeySentryCore**
  - `CryptoVault.swift`：`VaultStore`（actor）负责保险库创建/解锁/锁定/`update`；`VaultCrypto` 实现 Argon2id + AES-256-GCM 信封（`VaultEnvelope`），同一套信封也用于全库迁移包 `.keysentry`（以 `purpose` 区分）。`KeySentryPaths` 集中定义所有磁盘路径。
  - `BiometricUnlock.swift`：Touch ID 解锁。保险库密钥经 ECDH + AES-GCM 封装到安全隔区密钥（`.biometryCurrentSet`），存于 `vault.ks.touchid`；按 vaultID + salt 绑定，改主密码/恢复/新建时删除。App 每次启动后首次解锁必须用主密码（`masterPasswordVerifiedThisLaunch`）。
  - `Models.swift`：持久化模型，根对象 `VaultPayload`（keys / hosts / 签名审计 / 轮换计划等），全部 `Codable`，修改字段需考虑旧 vault 的解码兼容。
  - `OpenSSHKeyCodec.swift` + `PrivateKeyFormats.swift`：进程内完成密钥生成、多格式导入（OpenSSH / PKCS#1 / SEC1 / PKCS#8，含加密格式）与 bcrypt 加密导出。**设计约束：不调用 `ssh-keygen`、不写任何明文临时文件**；`chacha20-poly1305@openssh.com` 加密私钥刻意不支持。
  - `SSHWire.swift`：SSH 线协议读写与指纹；`ProcessRunner`：带超时、并发抽取管道的外部命令执行（用于 `ssh` 等只读工具）。
- **KeySentryAgent**
  - `SSHAgentServer`：Unix socket 上的 ssh-agent 协议实现；`SSHAgentCoordinator`（actor）持有解锁后的密钥，决定每次签名是否放行。审批缓存按 *密钥 + 调用程序 + 目标主机* 三元组生效；支持 `session-bind@openssh.com`（`SessionBinding`），经转发的 agent 请求一律弹窗、不走缓存。actor 在等待审批期间可重入，审批返回后会重新校验锁定状态与密钥。
  - 锁定时按需解锁（类似 1Password）：本机客户端请求密钥列表会被挂起并弹出主密码框（`awaitUnlock`），解锁后原请求继续；等待最长 60 秒，客户端断开即结束；多个等待者共用一个弹窗；用户点「暂不解锁」后同一来源应用 5 分钟内不再弹框；经转发的请求永不触发解锁框（防止远端索取主密码）。
  - `ProcessInspector`：通过 `LOCAL_PEERPID` 追溯调用进程链（如 `ssh ← zsh ← Terminal`），并从 argv 推断目标。
- **KeySentryAudit**
  - `RiskScanner`：扫描 `~/.ssh` 的弱算法、宽权限、无口令私钥、证书过期等。
  - `SSHConfigManager`：非侵入式接管——只写 `~/.ssh/config.d/keysentry.conf`（公钥 + `IdentitiesOnly yes` + `IdentityAgent`），可还原；检测与其它 agent 的冲突。
  - `RemoteSSHTools`：远端 `sshd -T` 巡检、连通性测试、known_hosts 解析。

### App 层

- `AppState`（`@MainActor @Observable`）是唯一的状态中枢：持有 `VaultStore` 与 `SSHAgentServer`，把 coordinator 的审批/审计回调桥接到 UI。关键不变量：
  - `vaultSessionGeneration` 在每次解锁/锁定时递增，`updateVault` 据此丢弃锁定后才返回的写入，避免解密后的密钥回写到 `payload`。
  - 审批请求走 FIFO `approvalQueue`，并发签名各自获得答复；锁定/退出时全部拒绝。
  - 系统休眠/屏幕休眠自动锁定；锁定时同时清空 coordinator 中的密钥与审批缓存。
  - 解锁状态或密钥变化后需调用 `syncAgentState()` 同步到 agent 并重写托管 ssh config。
- `KeySentryApp.swift`：App 入口、菜单栏常驻（关窗/Cmd+Q 不退出）、`SigningApprovalPanelController`（锚定状态栏的审批弹窗，内容视图在 `SigningApprovalViews.swift`）。
- 其余视图按功能分文件组织（如 `KeysWorkspaceViews`、`HostsWorkspaceViews`、`SigningAuditLogView`、`SigningApprovalViews`、`HostFingerprintCheckViews`）；通用 UI 组件与尺寸常量在 `WorkspaceDesign.swift`（`Workspace*` 前缀），新视图应复用它们。

## 约定

- UI 文案、错误描述（`errorDescription`）使用简体中文；代码注释使用英文，重点写安全约束与“为什么”。
- App 未开启沙盒（`com.apple.security.app-sandbox: false`），但启用了 Hardened Runtime。
- 涉及加密、私钥内存、agent 审批策略、对 `~/.ssh` 的写入/删除时属于敏感改动，需配套测试并请用户审阅。
