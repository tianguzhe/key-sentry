# 设计草案：加密信封格式 v3（跨平台规范）

> **状态**：P1、P2 已实现。编解码见 `Packages/KeySentryKit/Sources/KeySentryCore/VaultEnvelopeV3.swift`，保险库读写与 v1 / v2 → v3 迁移见 `CryptoVault.swift`（`VaultStore`）；现状以源码为准。
>
> **目标**：定义一种不依赖任何语言序列化库的信封格式，让 macOS（Swift / CryptoKit）、浏览器（WASM Argon2id + Web Crypto）以及未来的 CLI / 服务端按同一份规范独立实现，并用同一组测试向量验证逐字节互通。
>
> **关联文档**：[architecture-reuse-and-wasm.md](architecture-reuse-and-wasm.md)（Cookie Editor 与 WebAssembly 适配，浏览器端如何接入本格式）。

---

## 1. 动机：v2 的问题

v2 信封以 JSON 存储，AAD 是在**解密时把头部字段重新序列化**得到的 Foundation `JSONEncoder` 输出（`.sortedKeys` + `.iso8601`）。实际字节形如：

```json
{"formatVersion":2,"kdf":{"iterations":3,"memoryKiB":65536,"parallelism":1},"magic":"KEYSENTRY-VAULT","purpose":"export","salt":"\/\/\/\/+\/8=","vaultID":"09D5D424-AD4C-4210-B7F3-D7D74DCB9B4F"}
```

其他平台要复现它，必须逐条模仿 Foundation 的隐式行为：`/` 转义为 `\/`、`exportedAt` 为 nil 时省略键、UUID 大写、键按字典序递归排序、日期精确到秒。任意一处偏差都会导致 GCM 认证失败。macOS 自身也依赖 `JSONEncoder` 输出长期不变（概率低、可修复，但当前没有固定字节的回归测试能发现变化）。

**v3 的核心原则：AAD 等于从文件中读到的原始头部字节，任何实现都不得重新编码头部。** 实现只需要会解析，不需要会生成逐字节相同的规范化输出。

## 2. 设计目标与非目标

**目标**

- 每个平台都能用标准库（大端整数读写 + 字节切片）完成解析，无需 JSON 规范化、CBOR 或 protobuf 库。
- 在运行 Argon2id 之前完成所有结构校验，恶意文件无法触发大内存分配。
- 每个 purpose 使用独立的 AEAD 密钥（域分离）。
- 保留 v1 / v2 的读取能力，现有 `vault.ks` 与 `.keysentry` 不失效。

**非目标**

- 不支持流式加解密；单个信封仍整体放在内存中（上限沿用 64 MiB）。
- 不规定明文内容格式，明文结构由 purpose 决定。
- 不在 v3 中引入 ChaCha20-Poly1305 等新算法，只为算法演进预留编号。
- 不改变 Touch ID 封装文件（`vault.ks.touchid`）的格式。

## 3. 二进制布局

所有多字节整数均为**大端序**（network byte order）。

### 3.1 头部（header）

| 偏移 | 长度 | 字段 | 类型 | 约束 |
| --- | --- | --- | --- | --- |
| 0 | 8 | `magic` | bytes | 固定为 `4B 53 45 4E 56 00 0D 0A`（`"KSENV\0\r\n"`） |
| 8 | 2 | `version` | u16 | 固定为 `3` |
| 10 | 1 | `kdf_id` | u8 | `1` = Argon2id（version 0x13）；其他值保留，读取时拒绝 |
| 11 | 1 | `aead_id` | u8 | `1` = AES-256-GCM；其他值保留，读取时拒绝 |
| 12 | 4 | `argon2_m` | u32 | 内存 KiB，范围 8192–524288 |
| 16 | 4 | `argon2_t` | u32 | 迭代次数，范围 1–20 |
| 20 | 4 | `argon2_p` | u32 | 并行度，范围 1–16 |
| 24 | 16 | `vault_id` | bytes | UUID 的 16 字节原始值，按 RFC 9562 §4 的大端序排列，与 UUID 字符串去掉连字符后的十六进制顺序一致 |
| 40 | 8 | `created_at` | u64 | Unix 秒；`0` 表示未设置；必须 ≤ 2⁵³−1 |
| 48 | 1 | `salt_len` | u8 | 范围 16–64（写入方固定用 16） |
| 49 | `salt_len` | `salt` | bytes | |
| … | 1 | `nonce_len` | u8 | 当 `aead_id = 1` 时必须为 12 |
| … | `nonce_len` | `nonce` | bytes | |
| … | 1 | `purpose_len` | u8 | 范围 1–32 |
| … | `purpose_len` | `purpose` | bytes | ASCII，仅允许 `[a-z0-9-]` |

`header_end` 为 `purpose` 之后的偏移。头部长度范围为 48 + 1 + 16 + 1 + 12 + 1 + 1 = **80** 至 48 + 1 + 64 + 1 + 12 + 1 + 32 = **159** 字节。

> **说明**
> - Argon2 参数范围与现有 `VaultCrypto.validateKDF` 一致，只把 salt 下限从 8 提到 16（现有写入方一直用 16）。
> - `nonce_len` 对 AES-GCM 是冗余字段，保留它是为了将来引入其他 `aead_id` 时不必改动布局。
> - `created_at` 的上限 2⁵³−1 保证 JavaScript 可以把 `DataView.getBigUint64` 的结果安全转换为 `Number`（`Number.MAX_SAFE_INTEGER`）。
> - Swift 中 `UUID.uuid` 元组的字节顺序就是字符串顺序（已实测 `00112233-4455-…` 得到 `00 11 22 33 44 55 …`），不需要做字节交换。注意不要套用微软 COM GUID 的小端布局。
> - magic 末尾的 `\r\n` 参考 PNG 的做法，用于发现以文本模式传输造成的换行改写。

### 3.2 主体（body）

```
body = ciphertext ‖ tag
```

- `tag` 固定 16 字节，位于文件末尾。
- `ciphertext` 长度 = 总长度 − `header_end` − 16，可以为 0。

### 3.3 AAD

```
AAD = bytes[0 ..< header_end]
```

解析器校验通过后，原样切出这段字节作为 AAD 使用。**不得**根据解析出的字段重新拼装 AAD。

### 3.4 文本形态

二进制是唯一的规范形态。需要放进 JSON 或经文本通道传输（例如同步服务）时，对整个信封做 base64url 编码（RFC 4648 §5；数据长度可由上下文确定时允许省略填充，见 §3.2 与 §5）：

- 写入方：不带 `=` 填充。
- 读取方：接受带填充或不带填充的输入，字母表之外的字符一律拒绝；解码后按二进制规则处理。

文件落盘（`vault.ks`、`.keysentry` 等）一律写二进制，不写 base64。

## 4. 密钥派生

```
K_master = Argon2id(password = UTF-8(NFC(password)),
                    salt     = salt,
                    t = argon2_t, m = argon2_m, p = argon2_p,
                    output   = 32 bytes, version = 0x13)

K_aead   = HKDF-SHA256(IKM  = K_master,
                       salt = 0 字节,
                       info = UTF-8("KeySentry/v3/aead/" ‖ purpose),
                       L    = 32 bytes)
```

- Argon2 版本固定为 0x13：vendored `CArgon2` 的 `argon2id_hash_raw` 使用 `ARGON2_VERSION_NUMBER = ARGON2_VERSION_13`（`include/argon2.h`），WASM 构建必须保持一致。
- HKDF 的 salt 统一传 0 字节。RFC 5869 §2.2 规定“不提供 salt 时取 HashLen 个零字节”；而 0 字节 salt 经 HMAC 补零后结果与之相同。RFC 5869 Test Case 3（0 字节 salt 与 info）已在 CryptoKit 和 Node Web Crypto 上实测通过，传 0 字节或 32 个零字节都得到规范给出的 OKM。为避免歧义，实现一律传 0 字节。
- **口令规范化（v3 规定）**：口令先做 Unicode NFC 规范化，再编码为 UTF-8。同一个字符可能有多种码点序列（例如 `é` 既可以是 `U+00E9`，即 UTF-8 `c3 a9`；也可以是 `U+0065 U+0301`，即 `65 cc 81`），不同系统和输入法给出的形式不一定相同，统一成 NFC 后才能保证同一口令在所有平台上得到同样的字节。纯 ASCII 口令不受影响。
  - 各平台调用：Swift `precomposedStringWithCanonicalMapping`、JS `normalize("NFC")`、.NET `Normalize(NormalizationForm.FormC)`、Java/Android `Normalizer.normalize(s, Normalizer.Form.NFC)`。Swift、JS、Java 已实测：`e` + `U+0301` 规范化后都得到 `c3 a9`。
  - **口令中不得含有未配对的 UTF-16 代理项或 U+FFFD（替换字符）**。设置口令和解锁时都要检查，遇到这种口令直接拒绝，不得静默替换字符。原因：各平台对未配对代理项的处理不同。实测 JS `TextEncoder` 编码成 `ef bf bd`（U+FFFD），Java `getBytes(UTF_8)` 编码成 `3f`（`?`），Swift 则在 `NSString` 桥接为 `String` 时就把它静默替换成 U+FFFD，所以 Swift 端根本看不到代理项。把 U+FFFD 也列为非法后，各平台拒绝的是同一批口令：Swift 只需检查 U+FFFD；JS 用 `String.prototype.isWellFormed()` 加上 U+FFFD 检查；Java 和 .NET 检查代理项配对和 U+FFFD（.NET 的 `Normalize` 遇到未配对代理项会抛 `ArgumentException`）。正常输入的口令不会包含 U+FFFD。
  - v1 / v2 的读取路径保持原样：不做规范化，按原始字节派生。也就是说，Argon2 的口令输入方式由信封版本决定。
- 已解锁的会话缓存的是 `K_master`（对应现在缓存的 `SymmetricKey`），每次加解密时按 purpose 派生 `K_aead`。

参考实现（API 已对照 macOS SDK 的 CryptoKit `.swiftinterface` 与 MDN 核实）：

```swift
// CryptoKit
let kAead = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: kMaster,                       // SymmetricKey
    salt: Data(),
    info: Data("KeySentry/v3/aead/\(purpose)".utf8),
    outputByteCount: 32
)
```

```js
// Web Crypto
const ikm = await crypto.subtle.importKey("raw", kMaster, "HKDF", false, ["deriveKey"]);
const kAead = await crypto.subtle.deriveKey(
  { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
    info: new TextEncoder().encode(`KeySentry/v3/aead/${purpose}`) },
  ikm,
  { name: "AES-GCM", length: 256 },
  false,                       // non-extractable: K_aead never leaves Web Crypto
  ["encrypt", "decrypt"]
);
```

**为什么要加 HKDF**：v2 中 `vault`、`audit-journal`、`audit-log`、`attestation-key` 共用同一把 AES 密钥，只靠 AAD 中的 purpose 区分。v3 改为每个 purpose 一把独立密钥，某一用途出现实现缺陷（例如 nonce 管理错误）时不会波及其他用途。

## 5. 加密流程

1. 校验 purpose 合法，并且已在第 8 节登记。
2. 确定 `salt`：
   - 新建保险库、修改主密码、导出备份：生成 16 字节随机 salt。
   - 已解锁会话重新保存（对应现在的 `sealWithKey` / `sealDataWithKey`）：沿用保险库当前的 salt 和 Argon2 参数。
3. 生成 12 字节随机 nonce（CSPRNG：`SecRandomCopyBytes` / `crypto.getRandomValues`）。
4. 按第 3.1 节写出头部字节，得到 `header`。
5. `(ciphertext, tag) = AES-256-GCM.seal(K_aead, nonce, plaintext, aad = header)`。
6. 输出 `header ‖ ciphertext ‖ tag`。

**nonce 约束**：同一 `K_aead` 下使用随机 96 位 nonce，加密次数上限为 2³²（NIST SP 800-38D §8.3）。保险库重新保存时会沿用 salt，因此 `K_aead` 不变，但实际保存次数远低于这个上限。实现不得使用计数器 nonce，也不得复用 nonce。

## 6. 解密与校验流程

各平台必须按以下顺序执行，**第 1–5 步全部在运行 Argon2id 之前完成**：

1. 总长度 ≤ 64 MiB，且 ≥ 80 + 16。
2. `magic` 完全匹配，`version == 3`。
3. `kdf_id`、`aead_id` 是已知值。
4. Argon2 参数、`created_at`、`salt_len`、`nonce_len`、`purpose_len` 在约束范围内，purpose 字符集合法；`header_end + 16 ≤ 总长度`。
5. 如果调用方指定了期望的 purpose，则必须相等。
6. 派生 `K_master` → `K_aead`。
7. `AES-256-GCM.open(K_aead, nonce, ciphertext, tag, aad = bytes[0 ..< header_end])`。
8. 按 purpose 解码明文。

**错误分类**

| 类别 | 发生阶段 | 对外表现 |
| --- | --- | --- |
| 格式错误 | 第 1–5 步 | 可以给出具体原因（例如“不支持的版本”“参数越界”），不涉及任何秘密 |
| 认证失败 | 第 7 步 | 统一报“密码错误或数据已损坏”，不区分是口令错误还是密文、头部被篡改 |
| 明文解码失败 | 第 8 步 | 当作认证失败处理（与现有 `openWithKey` 的行为一致） |

## 7. 格式识别与兼容

### 7.1 读取分流

| 文件首字节 | 处理 |
| --- | --- |
| `{`（`0x7B`） | 现有 v1 / v2 JSON 路径，行为不变 |
| `K`（`0x4B`），且前 8 字节等于 magic | v3 路径 |
| 其他 | 格式错误 |

v1 / v2 的读取能力**永久保留**。

### 7.2 迁移阶段

| 阶段 | 内容 | 用户可见影响 |
| --- | --- | --- |
| P1 | 实现 v3 读写、测试向量和互操作测试；写入方仍输出 v2 | 无 |
| P2 | 用主密码解锁成功后，立即把 `vault.ks` 及其附属加密文件迁移为 v3（规则见下）；`.keysentry` 导出同时改为 v3 | 旧版 KeySentry 打不开迁移后的保险库，也导入不了新备份 |

不支持降级（见第 14 节），因此不设“先发布读取能力、观察一个版本周期再切换写入”的过渡期，也不在迁移前保留 v2 副本，不提供“导出给旧版本”的选项。v1 / v2 的**读取**能力仍然永久保留，用于打开尚未迁移的保险库和旧备份。

**P2 迁移规则**。由于 v3 的口令要先做 NFC，迁移时必须知道口令本身，因此只能在主密码解锁的那一刻进行。Touch ID 解锁时内存中没有口令，不触发迁移。现有逻辑要求每次启动后首次解锁必须使用主密码（`masterPasswordVerifiedThisLaunch`），所以迁移机会每次启动都会出现。

1. 用 v2 规则（原始字节）解锁成功后，计算 `NFC(口令)`，与原口令逐码点比较。
2. **两者相同**（包括所有 ASCII 口令，这是绝大多数情况）：`K_master` 不变，沿用原 salt、vaultID 和 Argon2 参数，直接重写为 v3。`vault.ks.touchid` 继续有效，因为它绑定的 vaultID 和 salt 都没变。
3. **两者不同**：按“修改主密码”的流程处理。生成新 salt，用 NFC 后的口令重新派生 `K_master`，重写 `vault.ks` 与所有附属文件，并删除 `vault.ks.touchid`（与现有改密码逻辑一致），然后提示用户需要重新启用 Touch ID。用户之后仍然输入同一个口令：无论输入法给出 NFC 还是 NFD 形式，都会被规范化成同样的字节。
4. 每个文件各自通过 `AtomicFileWriter` 原子替换，但多个文件之间不是原子的，中途失败会留下 v2 与 v3 混合的状态。读取端按每个文件自己的版本分流，所以：
   - 第 2 种情况下，混合状态可以正常读取：`K_master` 没变，v2 文件直接用它，v3 文件用它派生的 `K_aead`。下次主密码解锁时，补迁剩下的 v2 文件即可。
   - 第 3 种情况会更换 salt，混合状态无法读取，因此与改主密码共用两步提交（`VaultStore.resealSession`）：先用新密钥把全部附属文件写入 `vault.ks.key-change/`，再替换 `vault.ks`（提交点），最后把附属文件搬到位。中断后，下次访问附属文件时比较 salt：与 `vault.ks` 一致就继续完成，不一致就丢弃。
- 附属文件：`vault.ks.audit-journal`、`vault.ks.audit-logs/` 中的每日文件、`vault.ks.attestation-key` 跟随 `vault.ks` 一起迁移，读取端同时接受 v2 和 v3。

## 8. purpose 注册表

purpose 同时参与 AAD 和 HKDF info，是域分离的唯一依据。新增值必须登记在本表中，且不得复用已登记的值。

| purpose | 使用方 | `vault_id` 含义 | `created_at` |
| --- | --- | --- | --- |
| `vault` | KeySentry `vault.ks` | 保险库 ID | `0` |
| `export` | KeySentry `.keysentry` 迁移备份 | 源保险库 ID | 导出时间（必填） |
| `audit-journal` | KeySentry 未落盘的签名审计 | 保险库 ID | `0` |
| `audit-log` | KeySentry 每日审计日志 | 保险库 ID | `0` |
| `attestation-key` | KeySentry 审计回执签名密钥 | 保险库 ID | `0` |
| `cookie-sync`（拟定） | Cookie Editor 同步数据 | 同步集合 ID（随机 UUID，与 KeySentry 保险库无关） | 加密时间 |

## 9. 测试向量

Swift 与 JavaScript 共用同一个 JSON 文件（拟放在 `Packages/KeySentryKit/Tests/KeySentryKitTests/Fixtures/envelope-v3-vectors.json`，需要在 `Package.swift` 的测试 target 中声明 `resources`）。

```json
{
  "positive": [
    {
      "name": "export-basic",
      "password": "correct horse battery staple",
      "argon2": { "m": 8192, "t": 2, "p": 1 },
      "salt": "<hex>",
      "nonce": "<hex>",
      "vaultID": "<hex 16 bytes>",
      "createdAt": 1767225600,
      "purpose": "export",
      "plaintext": "<hex>",
      "expected": {
        "kMaster": "<hex>",
        "kAead": "<hex>",
        "envelope": "<hex>"
      }
    }
  ],
  "negative": [
    { "name": "unknown-version", "envelope": "<hex>", "error": "format" },
    { "name": "argon2-memory-too-large", "envelope": "<hex>", "error": "format" },
    { "name": "purpose-bad-charset", "envelope": "<hex>", "error": "format" },
    { "name": "tampered-ciphertext", "password": "...", "envelope": "<hex>", "error": "auth" }
  ]
}
```

覆盖要求：

- **正向**：每个已登记的 purpose 至少一条；空明文；salt 长度为 16 和 64 的边界；`created_at` 为 0 和最大值；口令含非 ASCII 字符。向量使用 `fastForTests` 级别的参数，保证测试足够快。
- **中间值**：每条正向向量都给出 `kMaster` 和 `kAead`，方便定位是 Argon2、HKDF 还是 AEAD 环节出错。
- **负向（格式类）**：magic 错误、未知 version / kdf_id / aead_id、每个参数和长度字段越界、purpose 非法字符、`header_end + 16 > 总长度`、超过总长度上限。这些用例必须在不运行 Argon2 的前提下被拒绝（可以用计数替身断言 KDF 未被调用）。
- **负向（认证类）**：在正向向量上逐个翻转头部的每个字节，以及翻转密文、tag 中的字节，结果都必须失败。
- **口令规范化**：同一字符分别以 NFC 和 NFD 形式输入的口令，必须派生出相同的 `kMaster`（例如 `"caf\u00e9"` 与 `"cafe\u0301"`）；含未配对代理项或 U+FFFD 的口令必须在运行 Argon2 之前被拒绝。
- **迁移**：一个 v2 样本使用 NFC 形式的非 ASCII 口令，一个使用 NFD 形式。断言前者迁移后 salt 不变、Touch ID 封装文件保留；后者迁移后 salt 改变、封装文件被删除，并且两种输入形式都能解开迁移后的 v3 文件。
- **v2 回归**：同时补一个固定的 v2 样本文件，锁定 v2 的读取路径。

确定性向量需要在 Swift 侧增加一个只供测试使用的 internal 接口，用于注入 salt 和 nonce。生产代码路径不得暴露这个接口。

## 10. 平台实现指引

v3 只依赖三个原语：Argon2id（v0x13）、HKDF-SHA256、AES-256-GCM（12 字节 nonce、16 字节 tag），以及大端整数和字节切片的读写。下表列出各平台的可用实现，来源为各平台官方文档或源码（2026-12 核实）。**任何新平台的实现都必须通过第 9 节的全部测试向量后才能读写真实数据。**

### 10.1 原语可用性

| 平台 | AES-256-GCM | HKDF-SHA256 | Argon2id v0x13 |
| --- | --- | --- | --- |
| macOS / iOS（Swift） | CryptoKit `AES.GCM` | CryptoKit `HKDF<SHA256>` | vendored `CArgon2` |
| 浏览器 / 扩展 | Web Crypto `AES-GCM` | Web Crypto `HKDF` | `CArgon2` 编译为 WASM |
| Windows（.NET） | `System.Security.Cryptography.AesGcm`（只支持 12 字节 nonce；Windows 上支持 12–16 字节 tag） | `System.Security.Cryptography.HKDF.DeriveKey` | 框架不自带：第三方库，或通过 P/Invoke 调用 `CArgon2` |
| Windows（原生 C/C++） | CNG：`BCRYPT_AES_ALGORITHM` + `BCRYPT_CHAIN_MODE_GCM`（Vista SP1 起） | CNG：`BCRYPT_HKDF_ALGORITHM` + `BCryptKeyDerivation`（Windows 10 起） | 直接编译 `CArgon2` |
| Android（Kotlin / Java） | `Cipher.getInstance("AES/GCM/NoPadding")`（API 10+），`GCMParameterSpec(128, nonce)`，AAD 用 `updateAAD` | 官方 `Mac` / `Cipher` 算法表中没有 HKDF：基于 `Mac.getInstance("HmacSHA256")`（API 1+）按 RFC 5869 实现 extract + expand，或引入第三方库 | Bouncy Castle `Argon2BytesGenerator`，或通过 NDK 编译 `CArgon2` |
| Linux（Swift） | Swift Crypto（BoringSSL 后端，API 与 CryptoKit 相同） | Swift Crypto `HKDF<SHA256>` | `CArgon2` |

> Swift Crypto 的 README 声明支持的是 “Linux and ARM64 Windows”。如果要用 Swift 实现 x64 Windows 版本，需要另行确认；用 .NET 或 C/C++ 实现则不受此限制。

### 10.2 各平台陷阱

- **口令先做 NFC，再编码为 UTF-8**（第 4 节）。注意顺序不能颠倒：规范化必须作用在字符串上，不能作用在字节上。UTF-8 编码这一步：.NET、Java/Kotlin 和 Windows API 的字符串在内存中都是 UTF-16。.NET 用 `Encoding.UTF8.GetBytes`；Bouncy Castle 的 `Argon2Parameters.Builder` 默认使用 `PasswordConverter.UTF8`，但更稳妥的做法是先自行转成 UTF-8，再调用 `generateBytes(byte[], …)`。
- **Bouncy Castle 默认是 Argon2i**：`Argon2Parameters.Builder()` 无参构造的类型是 `ARGON2_i`。必须写 `Builder(Argon2Parameters.ARGON2_id)`，并显式 `.withVersion(ARGON2_VERSION_13)`；内存参数用 `withMemoryAsKB(argon2_m)`，与头部字段单位一致。
- **AES-GCM 的 tag 位置**：Java/Android 的 `Cipher` 输出是 `ciphertext ‖ tag`，与 v3 的 body 布局相同；.NET `AesGcm` 和 CNG 的密文与 tag 是分开的缓冲区；CryptoKit 的 `SealedBox` 分别提供 `ciphertext` 和 `tag`。各实现要按第 3.2 节拆分或拼接。
- **.NET `AesGcm` 要指定 tag 长度**：只带 key 的构造器已标记为 Obsolete，应使用 `new AesGcm(key, tagSizeInBytes: 16)`。
- **HKDF 的 salt**：统一传 0 字节（见第 4 节）。.NET `HKDF.DeriveKey` 的 `salt` 参数不传时取 HashLen 个零字节，结果与传 0 字节相同。仍建议显式传空数组，与规范的写法保持一致。
- **UUID 字节序**：`vault_id` 是大端序（第 3.1 节）。.NET `Guid.ToByteArray()` 默认输出的是**混合字节序**（前三个字段为小端），必须用 `ToByteArray(bigEndian: true)` 或 `new Guid(bytes, bigEndian: true)`（.NET 8 起）；Java `UUID` 用 `getMostSignificantBits` / `getLeastSignificantBits` 按大端写出。
- **无符号整数**：Java 没有无符号整型。读取 Argon2 参数后，先按无符号解释再做范围校验：`Integer.toUnsignedLong` 从 Android API 26 才开始提供，更早的版本用 `value.toLong() and 0xFFFFFFFFL`；Kotlin 也可以直接用 `UInt` / `ULong`。`created_at` 的上限 2⁵³−1 远小于 `Long.MAX_VALUE`，可以直接用 `Long` 存储。
- **内存与线程**：Argon2id 默认需要 64 MiB 内存。Android 上应放在后台线程执行，避免阻塞主线程。`argon2_p > 1` 时单线程实现照样能算出正确结果，只是更慢（`CArgon2` 使用 `ARGON2_NO_THREADS` 编译）。

### 10.3 v3 不负责的部分

信封格式只保证“同一口令在任何平台上都能解开同一个文件”。以下内容需要各平台另行设计：

- **生物识别解锁**：`vault.ks.touchid` 绑定 Mac 的安全隔区，不能跨平台使用。Windows Hello、Android Keystore 等需要各自的封装格式；换平台后先用主密码解锁，再在新平台上重新启用。
- **明文语义**：`VaultPayload` 里的 `~/.ssh` 路径、ssh config 接管、Git 路由等是按 macOS 习惯写的，新平台需要自行解释或转换。
- **明文中的日期**：KeySentry 写入的 JSON 明文里，日期一律是 UTC 的 ISO 8601 加 3 位毫秒（如 `2026-01-01T00:00:00.123Z`，与 JS `toISOString()` 输出一致），毫秒取四舍五入值（与审计哈希链一致）。读取时还要兼容旧版本写入的整秒格式（如 `2026-01-01T00:00:00Z`）。这条约定不属于信封格式本身，但跨平台读取明文时必须遵守。
- **SSH Agent 传输方式**：各平台的 agent 通信机制不同，与加密格式无关。

## 11. 方案取舍

| 方案 | 不采用的原因 |
| --- | --- |
| 保持 v2，写死 JSONEncoder 规则 | 适合只有 macOS 一端的情况；一旦需要多端实现，每一端都要模仿 Foundation 的隐式行为 |
| 规范化 JSON（RFC 8785 JCS） | 每个平台都要引入规范化实现，问题仍然是“各端生成的字节能否一致” |
| 确定性 CBOR | 同上，还要额外依赖 CBOR 库 |
| JWE（PBES2） | RFC 7518 §4.8 的口令方案只用 PBKDF2，JWA 没有定义 Argon2id |
| age | 口令接收方使用 scrypt，负载和文件密钥封装使用 ChaCha20-Poly1305（C2SP age 规范）。Web Crypto 两者都不提供：MDN 列出的 `encrypt()` 算法只有 RSA-OAEP 和 AES-CTR/CBC/GCM，派生算法中也没有 scrypt。浏览器端需要额外引入两套 WASM 实现，并且无法与现有 Argon2id 保险库共用 KDF |
| JSON 外壳 + base64 头部（折中） | 可行：头部按第 3.1 节编码后以 base64 形式存入 JSON，AAD 取解码后的字节，核心原则同样成立。不作为首选，因为文件里会存在两套结构，而“打开就能看懂”的收益有限 |

## 12. 安全不变量

- AAD 始终是读到的原始头部字节，任何实现都不重新编码。
- 结构校验全部在 KDF 之前完成；不认识的 version 或算法编号直接拒绝，不做“尽力解析”。
- 每个 purpose 使用独立的 `K_aead`；purpose 只能取注册表中的值。
- 同一 `K_aead` 下 nonce 不重复，并且只用随机 nonce。
- 认证失败对外只有一种表现。
- v3 的口令一律先做 NFC 规范化再编码为 UTF-8；含未配对代理项或 U+FFFD 的口令直接拒绝，不静默替换。
- 加解密路径不写明文临时文件；日志、错误信息、遥测中不出现口令、密钥或明文。
- 格式的任何变化都要提升 `version`，并保留所有旧版本的读取能力。

## 13. 待决问题

1. `cookie-sync` 是否需要在明文里自带 schema 版本号？建议需要，由 Cookie Editor 的明文规范负责定义，不放进信封头部。

## 14. 决策记录

- **2026-12-18 不支持降级**：迁移前不保留 v2 副本（避免磁盘上多一份同口令加密的旧数据），不提供 v2 导出选项，取消读取能力先行的过渡发布期。用户迁移前应自行导出 `.keysentry` 备份（v2 格式，新版本仍可导入）。
- **2026-12-18 口令 Unicode 规范化：采用 NFC**（规则见第 4 节，迁移见第 7.2 节）。另外两个候选方案及不采用的原因：
  - 不规范化：非 ASCII 口令跨平台时可能解不开，只能靠提示用户使用 ASCII 口令来规避。
  - 解锁时先按原样尝试，失败后再按 NFC 尝试：口令错误时要跑两次 Argon2，解锁耗时翻倍，而且会把规范化问题无限期地带下去。
