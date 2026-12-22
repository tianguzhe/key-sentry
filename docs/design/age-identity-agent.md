# 设计草案：age 后量子身份代理（age-plugin-keysentry）

> **状态**：已实现（P0–P5）。P5（AgeGUI 适配）在 age-gui 仓库的 `feat/keysentry-plugin` 分支。
> - 解封：`Packages/KeySentryKit/Sources/KeySentryCore/AgePQ.swift`；ML-KEM 来自 `Sources/CMLKEM/`（mlkem-native v2.1.0）。
> - 编码、插件协议与 IPC 消息：`Sources/KeySentryAgeWire/`；插件入口：`Sources/AgePluginKeySentry/`。
> - 数据模型：`AgeIdentityModels.swift`；保险库字段与备份合并见 `VaultPayloadModels.swift`、`CryptoVault.swift`。
> - 口令保护文件与私钥文件的导入导出：`AgeFile.swift`、`AgeIdentityFile.swift`、`Scrypt.swift`。
> - 服务与审批：`Sources/KeySentryAgent/AgeAgent*.swift`、`LocalSocketServer.swift`。
> - 界面：`App/AgeIdentitiesViews.swift`、`App/AppState+Age.swift`。
> - 测试：`Tests/KeySentryKitTests/Age*Tests.swift`，含 CCTV 向量与 `age` CLI 端到端测试。
>
> **目标**：把 age 后量子（ML-KEM-768 + X25519 混合）私钥加密存放在 KeySentry 保险库中，由 KeySentry 完成审批与解封，让 `age` CLI 与 AgeGUI 在解密时不再读取明文私钥文件。模型与现有 SSH Agent 一致：**调用方只提交请求，保险库进程完成审批与密码学操作，只返回结果**。
>
> **关联规范**：[c2sp.org/age](https://c2sp.org/age)（`mlkem768x25519` 收件人类型）、[c2sp.org/age-plugin](https://c2sp.org/age-plugin)（插件 stdio 协议，其中 "Agents for age identities" 一节描述的正是本方案的结构）。

---

## 1. 范围

**目标**

- 在 KeySentry 中生成、导入、导出、删除 age PQ 身份（`AGE-SECRET-KEY-PQ-1…` / `age1pq1…`）。
- 提供 `age-plugin-keysentry`，让任何 age 1.3+ 客户端用 `age -d -i <句柄文件>` 解密发给这些身份的文件。
- 每次解密都经过 KeySentry 审批弹窗，并写入审计记录。
- 保持 KeySentry 最低系统版本 macOS 14，不依赖 macOS 26 才有的 CryptoKit X-Wing。
- AgeGUI 只需少量改动即可使用：注入 PATH、翻译错误信息、多行公钥输入。

**非目标**

- 不支持经典 X25519 身份（`AGE-SECRET-KEY-1…`）。导入时识别并跳过，给出提示。
- 不实现加密（`recipient-v1`）。公钥是标准的 `age1pq1…`，任何 age 客户端都能直接加密，无需插件。
- 不支持 `age1tag` / `age1tagpq` 等硬件标签类型。

## 2. 总体架构

```
AgeGUI / 终端
   │ age -d -i keysentry-<name>.txt file.age
   ▼
age（≥ 1.3）── 从 PATH 找到 age-plugin-keysentry，走 identity-v1 状态机（stdin/stdout）
   ▼
age-plugin-keysentry（短生命周期 CLI，位于 KeySentry.app/Contents/Helpers/）
   │ ~/.keysentry/age.sock（0600，getpeereid 同 UID 校验，LOCAL_PEERPID 溯源）
   ▼
KeySentry.app
   ├─ 解析句柄 → 找到保险库中的身份（锁定则弹解锁框）
   ├─ 在进程内对 mlkem768x25519 stanza 试解封
   ├─ 有命中时弹审批框（无命中时不打扰用户）
   └─ 批准后只返回 32 字节 file key；写审计
```

- **私钥（seed）永不离开 KeySentry 进程**，导出功能除外（见 §5.3）。
- **file key 必然离开 KeySentry**：`age` 要用它解正文。安全边界与 SSH Agent 相同：本机进程可以发起请求，由审批和审计把关。
- **句柄文件不含秘密**，内容形如：

  ```
  # KeySentry age identity: 工作文档
  # public key: age1pq1…
  AGE-PLUGIN-KEYSENTRY-1<bech32(16 字节身份 UUID)>
  ```

  泄露句柄只会暴露"哪个身份"，无法据此解密。

## 3. 密码学

### 3.1 原语来源

| 原语 | 用途 | 来源 |
|---|---|---|
| ML-KEM-768 KeyGen_internal / Decaps | KEM 中的格密码部分 | **mlkem-native**（vendor 为 `CMLKEM`） |
| SHAKE256、SHA3-256 | seed 展开、KEM 合成 | mlkem-native 自带的 `fips202` |
| X25519 | KEM 中的椭圆曲线部分 | CryptoKit `Curve25519.KeyAgreement`（macOS 10.15+） |
| HKDF-SHA256 extract/expand | HPKE 密钥调度 | CryptoKit `HKDF<SHA256>` |
| ChaCha20-Poly1305 | HPKE AEAD | CryptoKit `ChaChaPoly` |
| scrypt | 导出/导入口令加密的身份文件（§5.2、§5.3） | **待定**：vendor Tarsnap `crypto_scrypt`（BSD-2），或在 Swift 中实现（PBKDF2 用 CommonCrypto，再加 Salsa20/8 BlockMix） |
| 随机数 | 生成 seed | `SecRandomCopyBytes` |

不采用的方案：
- CryptoKit X-Wing：需要 macOS 26。
- swift-crypto：在 Apple 平台上只是转发 CryptoKit，X-Wing 同样需要 macOS 26，而且不在 `CryptoExtras` 里。
- liboqs：过重。
- PQClean：参考实现，未经形式化验证。
- libcrux C 版：从 Rust 抽取而来，工具链复杂。

### 3.2 mlkem-native 接入

- 放在 `Packages/KeySentryKit/Sources/CMLKEM/`，附 `LICENSE`（选 MIT 或 ISC）与 `UPSTREAM.md`（记录上游 tag 与 commit），做法同 `CArgon2` / `CBcryptPBKDF`。
- 编译配置：
  - `MLK_CONFIG_PARAMETER_SET=768`；
  - 关闭汇编后端（`MLK_CONFIG_USE_NATIVE_BACKEND_ARITH` / `_FIPS202` 均不设置），只用纯 C。性能对解封一个 32 字节 file key 无关紧要，也避免 SwiftPM 编译 `.S` 文件的麻烦；
  - `MLK_CONFIG_NO_RANDOMIZED_API`：只用 `keypair_derand` 与 `dec`，不需要 mlkem-native 自带的 `randombytes`。
- 需要用到的 `fips202` 内部函数（SHAKE256、SHA3-256）通过 `CMLKEM` 的公开头文件导出。具体做法在实现时按上游 `FIPS202.md` 确定。

### 3.3 MLKEM768-X25519 KEM

age 使用 draft-ietf-hpke-pq-03 / filippo.io/hpke-pq 中的 MLKEM768-X25519。P0 已确认它就是 X-Wing（draft-connolly-cfrg-xwing-kem-09）：age 1.4 生成的 32 字节 seed 可以直接作为 CryptoKit `XWingMLKEM768X25519` 的 seed，推出的公钥与 `age1pq1` 逐字节一致，并能解开 age 的密文。尺寸：

| 项 | 字节 |
|---|---|
| 私钥 seed（`AGE-SECRET-KEY-PQ-1` 载荷） | 32 |
| 公钥（`age1pq1` 载荷）= ML-KEM ek 1184 ‖ X25519 pk 32 | 1216 |
| 封装密钥 enc = ML-KEM ct 1088 ‖ X25519 ct 32 | 1120 |

解封流程：

```
expanded       = SHAKE256(seed, 96)
(ek_M, dk_M)   = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
sk_X           = expanded[64:96];  pk_X = X25519(sk_X, basepoint)
ct_M, ct_X     = enc[0:1088], enc[1088:1120]
ss_M           = ML-KEM-768.Decaps(dk_M, ct_M)
ss_X           = X25519(sk_X, ct_X)
shared_secret  = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 5c2e2f2f5e5c)   # 标签 "\./" "/^\" 放在最后
```

HPKE `kem_id = 0x647a`（X-Wing）。P0 通过两组独立参照确认了以上三点（seed 切分、合成顺序、`kem_id`）：与 CryptoKit X-Wing 比对公钥、共享密钥和完整 HPKE stanza；用真实 `age` CLI 生成的密文做交叉验证，并以 age 头部 MAC 校验解出的 file key。

### 3.4 HPKE OpenBase（RFC 9180，只实现这一个固定组合）

- `suite_id = "HPKE" ‖ I2OSP(kem_id, 2) ‖ I2OSP(0x0001 HKDF-SHA256, 2) ‖ I2OSP(0x0003 ChaCha20Poly1305, 2)`
- `LabeledExtract` / `LabeledExpand` 使用前缀 `"HPKE-v1" ‖ suite_id`
- base 模式密钥调度：`mode = 0x00`，`psk = psk_id = ""`，`info = "age-encryption.org/mlkem768x25519"`
- 推导出 `key`（32 字节）与 `base_nonce`（12 字节）；序号为 0，nonce 即 `base_nonce`
- `aad = ""`；用 `ChaChaPoly.open` 解出 16 字节 file key

### 3.5 stanza 校验（规范要求的 MUST）

- 第一个参数不是 `mlkem768x25519` 的 stanza：**忽略**。
- 参数个数不是 2 → 报 `error stanza`。
- 第二个参数不是 1120 字节的**规范** base64（无填充，拒绝非规范编码）→ 报 `error stanza`。
- body 长度不是 32 字节（16 字节 file key + 16 字节 tag）→ 报 `error stanza`。这条检查必须在尝试解密**之前**做，用于防范 partitioning oracle 攻击。
- AEAD 认证失败表示"不是发给这个身份的"，静默跳过，继续用下一个身份或 stanza 试。

### 3.6 内存卫生

seed、展开后的私钥、共享密钥和 file key 用完后都要清零：Swift 侧用 `Data.resetBytes`，C 侧依赖 mlkem-native 自带的栈清零。与现有说明一致，Swift 无法保证物理清零，只能尽力而为。

## 4. 数据模型与保险库兼容

```swift
public struct ManagedAgeIdentity: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID                 // 也是句柄的载荷
    public var name: String
    public var seed: Data               // 32 字节，只存在于加密保险库内
    public var recipient: String        // 缓存的 age1pq1…，加载时可用 seed 重算校验
    public var approvalPolicy: ApprovalPolicy
    public var createdAt: Date
    public var origin: Origin           // .generated / .imported(fileName)
}
```

- `VaultPayload` 新增 `ageIdentities: [ManagedAgeIdentity]`，解码时用 `decodeIfPresent ?? []`，旧保险库和旧 `.keysentry` 备份照常可读。
- 备份：导出时包含 `ageIdentities`，导入或合并时按 `id` 去重。`backedUpKeyIDs` 同时覆盖 age 身份，因此"未备份"提醒会一并生效。
- **降级保护**（P1 已实现）：现有的 `VaultPayload` 解码逻辑本来就会拒绝高于 `currentVersion` 的版本，已发布的旧版遇到版本 2 会报"不支持的保险库数据版本"，而不是忽略未知字段后再存盘。据此：
  - `currentVersion` 升到 2；
  - 写盘时，只有含 age 身份才写版本 2（并写出 `ageIdentities` 字段），否则保持版本 1，字节与旧版写出的一致。

  效果：用过 age 功能的用户降级时，旧版会拒绝打开保险库，不会静默丢失私钥；没用过的用户仍然可以降级。

## 5. 密钥生命周期

### 5.1 生成

1. `SecRandomCopyBytes` 生成 32 字节 seed，按 §3.3 推出公钥。
2. 存入保险库，界面显示 `age1pq1…` 供复制。

### 5.2 导入

**支持的来源**：拖入文件、选择文件、从剪贴板粘贴。

**支持的格式**：
- 明文身份文件：`age-keygen -pq` 的输出，可能含多行 `#` 注释，也可能含多个身份。
- 口令加密的身份文件：例如 `age-keygen -pq | age -p > key.age` 的产物，即 header 中只有一个 `scrypt` stanza 的 age 文件。需要用户输入口令；用 §3.1 中的 scrypt 推导 wrap key 解出 file key，再按 age v1 格式校验 header MAC 并解密 STREAM 正文。

**处理规则**：
- `AGE-SECRET-KEY-PQ-1…`：解码 seed，重算公钥。若文件里有 `# public key:` 注释，比对两者，不一致时拒绝导入。
- `AGE-SECRET-KEY-1…`（X25519）：跳过，结果中提示"暂不支持经典 X25519 密钥"。
- 其他行（插件身份、乱码）：跳过，并计入导入报告。
- 已存在同一 seed（按公钥判断）：提示重复，不重复导入。

**导入后**：沿用零明文迁移的做法，可选"安全删除原文件"，复用 `OpenSSHKeyCodec.secureDeleteFile`，并保留 APFS/SSD 无法保证物理擦除的说明。

### 5.3 导出

**导出格式**：口令加密的 age 文件，内容即标准身份文本（`# created` / `# public key` 注释加 `AGE-SECRET-KEY-PQ-1…`）。

- 用 scrypt 收件人加密，work factor `logN = 18`（与 `age -p` 默认值一致）。
- 任何 age 1.3+ 都能直接使用：`age -d -i exported.age file.age`，执行时会提示输入口令。

**为什么默认加密**：这符合 KeySentry "不写明文私钥文件"的原则，与单密钥 OpenSSH 导出强制加密的做法一致。

**口令要求**：复用 `PasswordStrength` 的强度门槛。

**明文导出**：不提供。如果确实需要，可以在 P4 评审时再讨论（例如加一个需要二次确认的"导出明文"按钮）。

**导出句柄文件**：与私钥导出是两个独立按钮。句柄文件不含秘密，无需口令。

### 5.4 删除

从保险库移除。删除前提示：用该身份加密的文件，若无其他备份或导出将永久无法解密。

## 6. 插件与 IPC 协议

### 6.1 age-plugin-keysentry

- XcodeGen 新增 `tool` 类型 target。产物嵌入到 `KeySentry.app/Contents/Helpers/age-plugin-keysentry`，随 App 一起签名。
- 实现 `--age-plugin=identity-v1`，其他状态机直接拒绝启动。
- 流程：
  1. 读取阶段 1 的全部 `add-identity` 与 `recipient-stanza`；
  2. 只保留 `mlkem768x25519` stanza，其余按规范忽略；没有这类 stanza 时直接结束，不联系 KeySentry；
  3. 一次性发给 KeySentry；
  4. 在阶段 2 输出 `file-key` 或 `error`，最后发送 `done`。
- 同一次 age 调用（可能解多个文件）只建立一次连接，因此只审批一次。
- KeySentry 未运行时：在阶段 2 发送 `error internal`，消息为"KeySentry 未运行，请先启动 KeySentry"。插件**不负责**拉起 App，以免后台进程静默启动保险库。是否改为用 `open -b app.keysentry.mac` 自动拉起，留作待决问题。
- 插件本身不链接保险库代码，只依赖 KeySentryKit 中新增的轻量模块 `KeySentryAgeWire`。该模块负责：age stanza 文本编解码、Bech32、socket 消息类型。

### 6.2 socket 协议（`~/.keysentry/age.sock`）

**帧格式**：4 字节大端长度 + UTF-8 JSON，单帧上限 1 MiB。一次连接只做一次请求和一次响应。

请求：

```json
{
  "version": 1,
  "identities": ["AGE-PLUGIN-KEYSENTRY-1…"],
  "files": [
    { "index": 0, "stanzas": [ { "index": 0, "args": ["mlkem768x25519", "<base64 enc>"], "body": "<base64>" } ] }
  ]
}
```

响应：

```json
{
  "fileKeys": [ { "index": 0, "key": "<base64 16 字节>" } ],
  "errors":   [ { "identity": { "index": 0, "message": "KeySentry 保险库中没有此句柄对应的 age 密钥" } } ]
}
```

- `errors` 每项的键为 `identity` / `stanza` / `internal`，分别对应插件协议的三种 `error`；`stanza` 带 `file` 与 `index`。
- stanza 的 `index` 是它在 age 发来的该文件全部 stanza 中的序号。插件过滤掉其他类型后仍保留原序号，否则 `error stanza` 会指错位置。
- 被拒绝、超时或锁定时返回 `internal`，消息说明原因。

### 6.3 服务端处理顺序

1. `getpeereid` 校验同一 UID，与 `SSHAgentServer` 一致。用 `LOCAL_PEERPID` 取调用进程链。
2. 解析句柄。无效或不存在的身份逐条报 `identity` 错误，并且不再用其余身份解封（插件规范要求）。是否存在要等解锁后才能判断。
3. 保险库锁定时，走现有"按需解锁"流程弹出解锁框，解锁后继续。
4. 在进程内对每个文件、每个 stanza、每个身份做试解封。
5. **全部未命中**：直接返回空结果，不弹审批框，避免对无关文件打扰用户。
6. **有命中**：弹审批框。批准后返回命中的 file key，拒绝则清零并丢弃。
7. 写审计记录。

实现上复用 `SSHAgentServer` 的 socket 创建、`ExclusiveFileLease`、并发上限和 close-on-exec 逻辑，优先抽出公共部分，避免复制粘贴。

## 7. 审批、锁定与审计

- `ApprovalRequest` 新增 `.ageDecrypt(AgeDecryptApprovalRequest)`，自动继承以下行为：FIFO 队列、60 秒超时、锁定/休眠/退出时全部拒绝、不能按回车批准。
- 弹窗显示：
  - 身份名；
  - 将解密的文件数；
  - 调用进程链与代码签名验证结果（例如 `age-plugin-keysentry ← age ← AgeGUI`）；
  - 尽力显示 `age` 进程的命令行参数，以便看出文件名。插件协议本身不传文件名，这一点是规范层面的限制。
- 每次解密都弹窗确认，不提供审批策略和临时放行。
- 审计：`AuditEventKind` 新增 `.ageDecrypt`，记录身份 ID/名称、调用链、文件数和结果，进入现有的防篡改哈希链。**不记录** file key 和 stanza 内容。
- 锁定行为：锁定时拒绝等待审批的请求；锁定后不放行。

## 8. AgeGUI 侧改动

1. **PATH 注入**：GUI 应用继承的 PATH 只有 `/usr/bin:/bin:/usr/sbin:/sbin`。`ToolLocator` 用 `NSWorkspace.urlForApplication(withBundleIdentifier: "app.keysentry.mac")` 找到 KeySentry.app，取 `Contents/Helpers`，再加上 Homebrew 路径，拼进 age 子进程的 `environment["PATH"]` 前部。只改子进程环境，不改 AgeGUI 自身环境。
2. **解密**：用户照旧选择"私钥文件"（这里选的是句柄文件），参数数组仍是 `["-d", "-i", path, input]`，管线不变。符合 AGENTS.md "只读取用户选择的私钥文件"的约定。
3. **错误映射**：把 age 转述的插件错误（未运行、已拒绝、超时、无匹配身份）翻译成简体中文提示。
4. **加密**：公钥输入框改为多行，以适应约 1960 字符的 `age1pq1…`。提示文案写明支持 PQ 公钥。现有的前缀和长度校验已经能放行 PQ 公钥。
5. 未安装 KeySentry 时，句柄文件解密失败，提示"需要安装并运行 KeySentry"。

## 9. 测试与验证

| 层 | 内容 |
|---|---|
| 向量 | age 官方 testkit 中的 `mlkem768x25519` 用例；hpke-pq-03 / X-Wing 草案的 KAT；mlkem-native 自带的 ACVP 测试（只在引入时跑一次） |
| CLI 交叉 | 测试时调用本机 `age-keygen -pq` 和 `age -r`，生成密钥与密文，验证 Swift 端能解封。未安装 age 时 `XCTSkip`，与现有调用 `ssh-keygen` 的做法一致 |
| 对照组 | 在 macOS 26+ 上用 CryptoKit `XWingMLKEM768X25519` 加 `HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .chaChaPoly)` 对同一输入做比对。**仅在测试中使用** |
| 反例 | 非规范 base64、enc 长度不对、body 长度不对、参数个数不对、篡改 tag、X25519 密钥导入、header MAC 错误 |
| 兼容 | 不含 `ageIdentities` 的旧保险库和旧备份能正常读取；`.keysentry` 导出后再导入，age 身份能完整往返 |
| 导出往返 | KeySentry 导出的加密身份文件，能被真实的 `age -d -i` 使用。口令通过 `expect` 风格的伪终端测试输入，做不到就降为手动验证 |
| 端到端 | `age -d -i handle.txt` 走插件 → socket → 审批（测试中注入自动批准）→ 明文一致 |

## 10. 安全不变量

1. seed 只以保险库密文形式落盘。唯一例外是用户主动发起、口令加密的导出文件。
2. 插件、socket 消息和审计中从不出现 seed 或展开后的私钥。
3. file key 只在审批通过后返回；拒绝、超时或锁定时清零丢弃。
4. 所有 stanza 先做结构校验，再尝试解密；body 必须恰好 32 字节。
5. socket 只服务同一 UID 的进程；目录权限 0700，socket 权限 0600。
6. 外部进程（AgeGUI 调用 age）一律用参数数组启动，不经过 shell，口令不进命令行和日志。

## 11. 风险与待决问题

- **固定向量**（P1 已实现）：收录了 C2SP CCTV 的 19 个 `hybrid` 向量（提交 `b88c4b2`），其中 17 个参与测试。跳过的两个：armor 格式的向量，以及需要 X25519 身份的向量。这些测试不依赖 macOS 26 和本机 age，可在 CI 上运行。
- **scrypt**（P2 已决定）：用 Swift 自己实现，用 RFC 7914 的向量固定行为。在 Release 构建下，work factor 18 约需 0.5 秒（实测 0.53 秒）；debug 构建约 30 秒，因此调用 `age -p` 的互通测试比较慢。
- **自动拉起 App**：插件在 KeySentry 未运行时是否 `open -b` 拉起它？默认不拉起。
- **CLI 使用**：是否在 KeySentry 中提供"安装命令行插件"功能，把插件软链到 `~/.local/bin` 或 Homebrew 的 bin 目录，方便终端直接用 `age`？建议放在 P4 之后。
- **敏感域**：本功能涉及加密、保险库格式和审批权限，每个阶段的 PR 都需要人工审阅。

## 12. 实施阶段

| 阶段 | 内容 | 完成标准 |
|---|---|---|
| P0 | 引入 mlkem-native；实现 KEM 与 HPKE OpenBase 的最小原型 | age CLI 生成的 PQ 密文能被解出 file key；对照组和向量全部通过 |
| P1 | `KeySentryAgeWire`（Bech32、stanza 文本）；`ManagedAgeIdentity` 与保险库字段；生成功能 | 单元测试、旧保险库兼容测试 |
| P2 | 导入（明文和口令加密）、导出（口令加密）、scrypt | 往返测试；与 `age` CLI 交叉验证 |
| P3 | `AgeAgentServer`、`.ageDecrypt` 审批、审计 | 集成测试 |
| P4 | `age-plugin-keysentry` 与打包；KeySentry「age 密钥」界面 | 端到端测试 `age -d -i handle` |
| P5 | AgeGUI：PATH 注入、错误映射、多行公钥 | AgeGUI 现有测试加新增测试；手动走一遍 |

## 13. 决策记录

- 2026-12-21：只支持 PQ（`mlkem768x25519`），不支持经典 X25519。
- 2026-12-21：支持导入已有 PQ 身份，包括明文和口令加密两种格式。
- 2026-12-21：允许导出私钥，默认且仅提供口令加密格式。
- 2026-12-21：密码学实现用 vendor 的 mlkem-native（C）加 macOS 14 已有的 CryptoKit 原语，不依赖 macOS 26 的 CryptoKit X-Wing。
- 2026-12-21：低阶点或单位元导致的 X25519 共享密钥全零，按 CCTV 要求作为格式错误（`malformedStanza`）拒绝，不视为"不是发给本身份的"。CryptoKit 自身已会抛错，这里统一映射错误类型，并保留显式的全零检查。
- 2026-12-21：scrypt 用 Swift 实现（不引入 C 代码）。读取时 work factor 上限为 20（约 1 GiB），age 自身的上限是 22（4 GiB），对常驻 App 风险过高；导出固定用 18，与 `age -p` 一致。
- 2026-12-21：age 文件只做全有或全无的内存解密，正文任一处损坏都不交出任何明文；不支持 ASCII armor 格式。
- 2026-12-21：导入时，`# public key:` 注释与私钥推导出的公钥不一致的私钥会被拒绝并计数；按 `isNewline` 分行以兼容 CRLF 换行。
- 2026-12-21：`VaultPayload` 版本号按内容决定（见 §4 降级保护）。
- 2026-12-21：按选定密钥部分导出备份时，age 身份同样只导出被选中的 ID，避免顺带导出未选的私钥。
- 2026-12-21：mlkem-native 不使用单编译单元 `mlkem_native.c`，改为逐个编译 `src/*.c`；配置全部通过 `Package.swift` 的宏传入，上游文件零修改；通过无宏的薄封装 `cmlkem.h` 供 Swift 调用。
- 2026-12-21：KeySentry 未运行时插件不自动拉起，只报错提示。「安装命令行插件」暂不提供，界面与 README 给出 `PATH` 设置命令。
- 2026-12-21：临时放行除身份与插件的代码签名外，还要求进程链和来源应用一致。对端永远是同一个插件，只看插件签名等于对所有程序放行；后两项未经验证，但只会收窄范围。
- 2026-12-21：插件为 ad-hoc 签名时没有可验证的身份，因此免确认策略不生效，每次都弹窗。用 Developer ID 签名后才会生效。
- 2026-12-21：取代以上两条：age 解密取消审批策略和临时放行，一律每次手动确认。`ManagedAgeIdentity.approvalPolicy` 仅为兼容旧版解码而保留，不再读取。
- 2026-12-21：支持 `age -d -j keysentry`（空载荷的默认句柄），自动试保险库中的全部 age 身份，与 SSH Agent 的体验一致，并作为首选用法；句柄文件保留，用于指定某一把密钥。只有能解开时才弹审批，因此不会增加打扰。
- 2026-12-21：同一请求命中多个身份时，按身份分别审批。
- 2026-12-21：导入后删除原文件的前提是文件内容全部导入成功；含 X25519 等未导入内容时保留原文件。
