# 设计草案：Cookie Editor 与 WebAssembly 适配

> **状态**：设计草案。KeySentry 一侧的前置工作（v3 信封规范、共享测试向量、JS 参考实现）已完成；WASM 构建与 Cookie Editor 尚未开始。
>
> **定位**：本文只讨论浏览器扩展如何接入 KeySentry 的加密格式，以及扩展自身的产品约束。**信封格式、密钥派生、校验顺序和安全不变量以 [envelope-format-v3.md](envelope-format-v3.md) 为准，本文不再重复。**

---

## 1. 背景

Cookie Editor 需要在 Chrome 扩展中加密同步 Cookie，并希望复用 KeySentry 已验证的 Argon2id + AES-256-GCM 加密设计。浏览器不能运行 SwiftUI、CryptoKit、Security、Darwin 或 macOS 文件访问代码，因此复用的是**格式规范**，不是 Swift 代码。

v1 / v2 信封的 AAD 依赖 Foundation `JSONEncoder` 的输出细节，浏览器端难以逐字节复现，所以跨平台互通统一使用 **v3 信封**。

## 2. 分层

```text
┌──────────────────────────────────────────────┐
│ 格式规范：envelope-format-v3.md              │
│ + Fixtures/envelope-v3-vectors.json          │
│ + Scripts/envelope-v3-vectors.mjs（JS 参考） │
└──────────────┬──────────────────┬────────────┘
               │                  │
┌──────────────▼───────┐  ┌───────▼─────────────────────┐
│ macOS（KeySentry）    │  │ 浏览器（Cookie Editor）      │
│ CryptoKit + CArgon2  │  │ Web Crypto + CArgon2 WASM   │
│ Touch ID / SSH Agent │  │ chrome.cookies              │
└──────────────────────┘  └───────┬─────────────────────┘
                                  │ 只传密文
                          ┌───────▼─────────────────────┐
                          │ 同步服务                     │
                          └─────────────────────────────┘
```

- **格式规范**：不是一份共享代码，而是“规范文档 + 测试向量 + 参考实现”。任何实现都必须通过全部测试向量后才能处理真实数据。
- **平台适配**：各平台用自己的原语实现规范，但不得改动信封字段、AAD 或认证规则。
- **产品层**：负责交互和业务流程，不得自行拼接密文、指定 nonce、绕过 AAD，也不得记录明文敏感数据。

## 3. 浏览器端实现

### 3.1 原语映射

| v3 原语 | 浏览器实现 | 参考 |
| --- | --- | --- |
| Argon2id v0x13 | `CArgon2` 编译成 WASM（见 3.2） | v3 规范第 4 节 |
| HKDF-SHA256 | Web Crypto `deriveKey` / `deriveBits`（`HKDF`） | v3 规范第 4 节的代码示例 |
| AES-256-GCM | Web Crypto `encrypt` / `decrypt`（`AES-GCM`，`tagLength: 128`）；输出 `ciphertext ‖ tag`，正好是 v3 body 的布局 | `Scripts/envelope-v3-vectors.mjs` |
| 二进制编解码 | `DataView` 大端读写 | 同上 |

`Scripts/envelope-v3-vectors.mjs` 是按规范独立写的完整 JS 实现：除了 Argon2 用的是 Node 内置的 `crypto.argon2Sync`，其余部分（HKDF、AES-GCM、头部编解码、校验顺序、口令规范化）都只用 Web Crypto 和标准 JS，可以直接作为 Cookie Editor 的起点。移植时只需把 Argon2 换成 WASM 版本。

Web Crypto 在扩展的 service worker 中可用：service worker 始终是安全上下文，而 `crypto.subtle` 只在安全上下文中提供（MDN）。

### 3.2 WASM 模块

- **只编译 `CArgon2`**，编译选项与 `Package.swift` 保持一致（`ARGON2_NO_THREADS`），不引入其他 C 代码。
- **导出接口保持最小**：
  - `argon2id(password, salt, memoryKiB, iterations, parallelism) -> 32 字节`：只负责 Argon2id raw hash，固定 version 0x13，不带 secret 和 associated data。
  - 版本查询。
  - 自检：内置 RFC 9106 §5.3 的 Argon2id 向量，模块加载后先跑一次，失败就拒绝使用。
- **参数校验不在 WASM 里做**：由 JS 层按 v3 规范第 6 节，在调用 WASM 之前完成，这样只维护一份校验逻辑。
- **内存**：WASM 线性内存至少要能放下 `argon2_m` KiB（默认 64 MiB，规范上限 512 MiB），外加少量开销。
- **工具链**：待选型（候选：Emscripten、clang + wasi-sdk），选型时需验证输出与 RFC 9106 向量以及 v3 向量里的 `kMaster` 完全一致。
- AES-GCM 和 HKDF 用 Web Crypto，不在 WASM 里重复实现浏览器已经提供的原语。

### 3.3 Manifest 约束（Chrome MV3）

- **CSP**：要运行 WebAssembly，必须在 `content_security_policy.extension_pages` 里声明 `'wasm-unsafe-eval'`（Chrome 103 起强制要求；默认策略不允许 WASM）。MV3 不允许再放宽到 `'unsafe-eval'` 或远程脚本。

  ```json
  "content_security_policy": {
    "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self';"
  }
  ```

- **Cookie 权限**：`chrome.cookies` 需要 `"cookies"` 权限，并且对每个目标站点都要有 host 权限；没有 host 权限的站点，`getAll()` 不会返回其 Cookie，`set()` 也会失败。
- **按需授权**：站点权限放在 `optional_host_permissions` 里，用户选择要同步的站点时，再通过 `chrome.permissions.request()` 申请，不在安装时申请 `<all_urls>`。这样“只读取用户授权的域名”由浏览器强制执行，不依赖扩展自觉。
- Edge 同样基于 Chromium，但以上行为需要在 Edge 上单独验证。

### 3.4 Service worker 生命周期与密钥缓存

Chrome 会在 service worker 空闲 30 秒后终止它，全局变量随之丢失。因此派生出的密钥不能指望长期留在内存里。可选方案（待定，见第 8 节）：

| 方案 | 说明 | 风险 |
| --- | --- | --- |
| 不缓存 | 每次加解密都要求输入主密码，重新跑 Argon2id | 最安全；体验最差 |
| `chrome.storage.session` | 只保存在内存中、不写盘；扩展被禁用、重载、更新或浏览器重启时清空；默认只有扩展自身的页面和 service worker 能访问 | 只能存可序列化的值，所以要以原始字节形式存放密钥（无法存不可导出的 `CryptoKey`），扩展上下文被攻破时可以读到 |
| 放在扩展页面里 | 由扩展页面（如 popup 或常驻页面）持有不可导出的 `CryptoKey` | 页面关闭后密钥就没了，并且要处理页面和 service worker 之间的通信 |

无论选哪种，`chrome.storage.local` / `sync` 都不得保存密钥或明文 Cookie：官方文档明确说明这两个存储区不加密。

### 3.5 加密与同步流程

1. 用户选择要同步的站点；扩展申请对应的 host 权限，然后读取 Cookie。
2. 把 Cookie 序列化为明文（schema 由 Cookie Editor 定义，并自带 schema 版本号）。
3. 按 v3 规范加密：
   - purpose 固定为 `cookie-sync`（v3 规范第 8 节已登记）；
   - `vault_id` 是同步集合 ID（随机 UUID，与 KeySentry 保险库无关）；
   - `created_at` 填加密时间。
4. 上传整个信封；需要放进 JSON 时，按 v3 规范第 3.4 节做 base64url 编码。
5. 同步服务只保存密文。
6. 另一台设备下载后，先按 v3 规范第 6 节校验并解密，再在本地调用 `chrome.cookies.set()` 写回。

## 4. 同步服务

- 负责认证、密文存储、版本控制、设备撤销和限流。
- **永远拿不到主密码、派生密钥或明文 Cookie**，也不参与解密。
- 可以读取信封头部（purpose、`vault_id`、`created_at`），用于路由和去重；头部是明文，不得往里面放敏感信息。

## 5. 产品层安全约束

格式层的不变量见 v3 规范第 12 节。扩展额外要遵守：

- 日志、错误消息、遥测里不得出现 Cookie、主密码、派生密钥或明文。
- 不得在 `storage.local` / `storage.sync` / IndexedDB 中保存明文 Cookie 或原始密钥字节。
- 只申请用户明确选择的站点权限；用户撤销权限后，立即停止同步该站点。
- 口令先做 NFC 规范化；含未配对代理项或 U+FFFD 的口令直接拒绝（v3 规范第 4 节）。

## 6. 测试要求

- WASM 模块通过 RFC 9106 Argon2id 向量，并且对 `envelope-v3-vectors.json` 里每条正向向量都算出相同的 `kMaster`。
- 扩展的 v3 实现通过 `envelope-v3-vectors.json` 中的全部正向、负向和非法口令用例（共享同一份文件，不另造向量）。
- 双向互通：KeySentry 加密的 v3 信封扩展能解开；扩展加密的信封 Swift 实现能解开。
- 权限测试：没有授权的站点读不到 Cookie，撤销权限后同步停止。
- 存储检查：`storage.local` / `sync` 中找不到明文 Cookie 或密钥。

## 7. 实施步骤

| 步骤 | 内容 | 状态 |
| --- | --- | --- |
| K1 | KeySentry：v3 规范、共享测试向量、Swift 实现、JS 参考实现 | ✅ 已完成（P1） |
| W1 | `CArgon2` → WASM：工具链选型、最小导出接口、自检、通过向量 | 未开始 |
| W2 | Cookie Editor：从 `envelope-v3-vectors.mjs` 移植 v3 编解码，接入 WASM，通过全部向量 | 未开始 |
| W3 | Cookie Editor：权限、Cookie 读写、密钥缓存策略 | 未开始 |
| W4 | 同步服务 | 未开始 |

## 8. 待决问题

1. **密钥缓存策略**（第 3.4 节）：不缓存、`storage.session`，还是放在扩展页面里？
2. **WASM 构建放在哪个仓库**：放在 KeySentry 仓库（与 `CArgon2` 同源，便于同步上游补丁），还是在 Cookie Editor 仓库里复制一份 `CArgon2`？
3. **`cookie-sync` 明文 schema**：字段定义和版本号（v3 规范第 13 节已建议自带版本号）。

## 9. 非目标

- 不把 SwiftUI 应用编译成浏览器扩展。
- 不把 Touch ID 或 Secure Enclave 暴露给 WebAssembly。
- 不让服务端参与 Cookie 解密。
- 第一阶段不引入 Vaultwarden 作为 Cookie 存储后端。
- 不为跨平台另造一套加密协议：所有平台都使用 v3 信封。

## 10. 决策记录

- **初版**：独立实现 Cookie Editor，只复用 KeySentry 的加密格式和底层设计。浏览器端由 WASM 提供 Argon2id，Web Crypto 提供 AES-GCM，Cookie API 只负责浏览器 Cookie 操作。KeySentry 保持 macOS 原生能力，通过共享格式与扩展互通。
- **2026-12-18 改用 v3 信封**：初版计划复用 v2 的 AAD 规则；由于 v2 的 AAD 依赖 Foundation `JSONEncoder` 的输出细节，浏览器端无法可靠复现，改为统一使用 v3（详见 envelope-format-v3.md）。格式相关内容全部移到 v3 规范，本文只保留浏览器适配和产品约束。
