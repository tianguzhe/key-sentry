# 设计草案：AI 凭据代发与远程签名授权

> **状态**：设计草案，Phase 0 前置底座（通用进程溯源 `LocalProcessInspector`、统一审批队列 `ApprovalRequest`、独立加密滚动审计 `vault.ks.audit-logs/` 及其防篡改哈希链与脱敏签名回执）已在代码中落地；业务能力（凭据代发、远程 SSH 证书、远程 Passkey）尚未实现，现有能力以 [AGENTS.md](../../AGENTS.md) 与源码为准。
>
> **目标**：把 KeySentry 在 SSH Agent 上已经验证的模型——**调用方只提交请求，保险库进程完成审批与密码学操作，只返回结果**——
> 推广到 AI Agent 与远程主机（如 AI 产品自带的云端 VPS）需要使用本机凭据的场景。

---

## 1. 安全前提与威胁模型

### 1.1 基本假设

1. **AI Agent 及其运行环境不可信**：本地的 Codex / Claude Code / Gemini CLI 可能被提示词注入；远程 VPS 上运行的是 Agent 执行的任意代码，应按"随时可能被攻破"设计。
2. **远端发来的任何声明都不可信**：目标主机、命令、`origin` 等，只要是对方报上来的，都只能展示为"对方声称"。审批时只采信**本机能独立验证**的信息（本机进程的代码签名、`session-bind` 中的主机签名、证书约束等）。
3. **隐藏密钥 ≠ 收回权限**：代发模式让密钥不进入 Agent，但 Agent 仍能**借用**该凭据的权限（confused deputy）。真正的防线是策略范围 + 人工审批 + 审计，而不是"看不到明文"。

### 1.2 能力对照

| 能力域 | 状态 | 调用方拿到什么 | 留在 KeySentry 内的秘密 | 审批时可信的信息 |
| --- | --- | --- | --- | --- |
| 本地 SSH 签名 | 已有 | 一次性签名 | OpenSSH 私钥 | 本机进程链、代码签名、`session-bind` 验证的主机 |
| AI API 代发 | 草案 | HTTP 响应 | API Key / Token | 本机进程链（仅 Unix socket 可得）、策略匹配结果 |
| 远程 SSH 证书 | 草案 | 5–15 分钟有效的用户证书 | SSH CA 私钥 | 已配对的远程设备身份；证书约束由目标 sshd 强制执行 |
| 远程 Passkey | 草案 | 一次性 WebAuthn 断言 | FIDO2 P-256 私钥 | 仅已配对的远程设备身份；`origin` 由远端填写，**不可验证** |

### 1.3 威胁与残余风险

| 攻击场景 | 防护效果 | 机制 | 残余风险 |
| --- | --- | --- | --- |
| 提示词注入试图读取 `.env` / 环境变量中的 API Key | 防住（代发模式） | 工作区不放明文；代发模式下密钥不进 Agent 进程 | `ks run` 模式下子进程持有明文，见 §2.4 |
| 诱导把 Token 发往 `evil.com` | 密钥本身防住 | 域名白名单；禁止携带凭据跟随跨域重定向 | **权限仍可滥用**：经白名单域名外泄数据（如用 GitHub Token 把私有仓库内容贴进公开 gist）。写操作默认每次审批 |
| 本机其它进程 / 网页滥用代发通道 | 取决于通道形态 | Unix socket + 进程溯源；TCP 代理需额外加固，见 §2.3 | 同用户的恶意本地进程始终是高风险前提 |
| 远程 VPS 被控后导出 SSH 私钥 / Passkey 私钥 | 防住 | 私钥不出本机；远程只能拿到单次签名或短期证书 | 远程在**已批准的那一次**内可以登录目标 |
| 远程 VPS 被控后伪造 Passkey 请求 | **防不住** | — | 远端可自行向目标站索取 challenge 并伪造合法 `clientDataJSON`，见 §4.2 |
| 公网暴露的隧道被陌生人刷请求（审批疲劳） | 防住 | 私有组网或 mTLS；应用层设备配对与认证 | 不得暴露无认证的公网端点 |
| 远程请求诱导输入主密码 | 防住 | 锁定时远程请求直接拒绝，永不弹解锁框（与现有转发策略一致） | — |

---

## 2. 模块一：AI API 凭据代发

### 2.1 三种接入形态

| 形态 | 通道 | 进程溯源 | 适用场景 | 优先级 |
| --- | --- | --- | --- | --- |
| **B. `ks-mcp`（MCP Server）** | stdio ↔ Unix socket | 有（`LOCAL_PEERPID` + 审计令牌） | Agent 直接调用外部 API | **一期** |
| **A. 本地 HTTP 代理 + 占位符** | TCP `127.0.0.1` | **无** | 业务代码（Python / Node）原样运行 | 二期，需 §2.3 加固 |
| **C. `ks run` 子进程注入** | Unix socket | 有 | 非 HTTP 协议（数据库驱动、SigV4、kubectl） | 二期，安全性有限，见 §2.4 |

一期只做形态 B：它能复用现有的 `ProcessInspector`、FIFO 审批队列和加密审计 journal，不引入 TCP 监听面。

### 2.2 形态 B：`ks-mcp`

```mermaid
sequenceDiagram
    participant AI as "Codex / Claude Code"
    participant MCP as "ks-mcp (stdio 子进程)"
    participant KS as "KeySentry.app"
    participant U as "用户"
    participant API as "api.github.com"

    AI->>MCP: broker_http_request(profile, method, path, body)
    MCP->>KS: Unix socket ~/.keysentry/secrets.sock (0600)
    KS->>KS: 进程溯源 + 策略匹配（host / method / path）
    KS->>U: 菜单栏审批（展示 profile、method、完整 URL、进程链）
    U->>KS: 批准
    KS->>API: 注入真实 Header 后发出请求
    API-->>KS: 响应
    KS->>KS: 响应脱敏 + 写审计
    KS-->>MCP: 状态码 + 响应体（不含密钥）
    MCP-->>AI: 工具结果
```

暴露给模型的工具：

1. `list_secret_profiles()`：只返回别名、用途、允许的 host / method / 路径前缀与审批策略，**不返回密钥**。
2. `verify_secret_profile(profile)`（零暴露自检）：由 KeySentry 进程内调用预定义的只读身份/校验端点（如 GitHub `GET /user` 读取 `X-OAuth-Scopes`、Cloudflare `/user/tokens/verify`），在保险库进程内解析并裁剪结果，仅返回最小结构化摘要（`{ valid, principal, scopes, expiresAt }`）；Agent 无需接触明文 Token 或原始响应头即可确认凭据是否可用及权限是否满足。
3. `broker_http_request(profile, method, host, path, query, headers, body)`：由 KeySentry 校验策略、审批、注入凭据并代发。

实现要点：

- **连接 socket 的直接对端是 `ks-mcp`**，它只是中继。应将 `ks-mcp` 内嵌于 `KeySentry.app/Contents/Helpers/`，接入 `secrets.sock` 时先用 `LOCAL_PEERTOKEN` 比对 CDHash 是否与自身内嵌二进制一致（非官方二进制直接连 socket 一律不走缓存并标红警示）。
- **审批缓存与会话绑定**：解释器型 Agent（如跑在 `node` / `python` 下的 CLI）容易在进程名链上冲突。`ks-mcp` 采用每 MCP 会话一条长连接，审批展示展示 `ks-mcp` 之上的进程链，读缓存键绑定到「**连接生命周期 / 父进程 PID + 进程启动时间（`startTimeSeconds`）+ 可执行文件路径 + profile**」，会话退出或连接断开即自动清除。
- **响应体会进入 LLM 上下文**：脱敏只能拦截密钥回显（含原值、URL 编码、Base64 形态及响应头如 `Set-Cookie`），无法阻止响应中的业务数据进入上下文，策略里应能限制可访问的路径并限制单次请求/响应体积上限（如 1–2 MiB，拒绝非文本二进制流）。
- **写入 MCP 客户端配置**（`~/.codex/config.toml` 等）属于对用户配置文件的写操作，参照 `SSHConfigManager` 的非侵入式、可还原做法。

### 2.3 形态 A：本地 HTTP 代理（二期）

业务代码只改两个环境变量即可运行：

```bash
GITHUB_BASE_URL=http://127.0.0.1:18899/route/github
GITHUB_TOKEN=<占位令牌>
```

TCP 端口拿不到 `LOCAL_PEERPID`，**本机任何进程、甚至浏览器里的网页**（DNS rebinding、跨站请求）都能连到代理，占位符本身就成了可用的凭据。因此以下加固为必选项：

1. **占位令牌必须高熵、按会话随机生成**（如 `ks_ref_<256-bit 随机数>`），可撤销、可过期；禁止使用 `ks_ref_github` 这类固定字符串。
2. **校验 `Host` 头**只能是 `127.0.0.1:<port>` / `localhost:<port>`，防 DNS rebinding。
3. **拒绝带 `Origin` 或 `Sec-Fetch-*` 头的请求**，阻断浏览器发起的跨站访问。
4. 只监听回环地址；占位令牌只在**完全匹配**其所属路由与 host 时替换，发错路由一律不替换、直接拒绝。

### 2.4 形态 C：`ks run`（二期）

`ks run --env DB_PASS=dev_pg -- python migrate.py` 把一条凭据只注入该子进程的环境变量。

必须在文档与 UI 中明确：**子进程持有明文，`ks run` 的安全性完全取决于被批准的命令本身**。

- 命令黑名单（`env`、`printenv`）可被 `python -c 'import os; print(os.environ)'` 等轻易绕过，只能作为防误操作提示。
- 输出脱敏挡不住任意变换（hex、倒序、逐字符）或直接经网络外发。
- 同一用户的其它进程可能读取子进程环境变量（如 `ps -E`），待在目标 macOS 版本上验证。
- 唯一可靠的控制是审批：弹窗完整展示 `argv` 与工作目录，不走缓存。

### 2.5 凭据策略模型

```json
{
  "id": "uuid",
  "alias": "github_personal",
  "injectMode": "http_header",
  "headerName": "Authorization",
  "headerPrefix": "Bearer ",
  "allowedHosts": ["api.github.com"],
  "allowedMethods": ["GET", "POST", "PATCH"],
  "allowedPathPrefixes": ["/repos/", "/search/"],
  "readApproval": "ask_every_time | cache_5m",
  "writeApproval": "ask_every_time",
  "enabledForAgents": true
}
```

- 路径用**白名单**（`allowedPathPrefixes`），不用黑名单；且必须先做规范化校验，拒绝绝对 URL、含 `@` / 控制字符（CRLF）及解码前后包含 `..` 或 `//` 的路径，防止前缀绕过。
- 禁止调用方传入或覆盖敏感请求头（大小写无关屏蔽 `Host`、`Cookie`、`Proxy-Authorization`、`Transfer-Encoding`、`Content-Length`、`Connection`、`X-*-Method-Override` 及目标注入头本身），防止用 `GET` + 方法覆写头绕过写审批。
- 写操作（`POST` / `PUT` / `PATCH` / `DELETE`，包括 GraphQL 等 `POST` 端点）默认每次审批，不提供缓存选项；缓存期内的读操作等于给 Agent 一段时间的不受限读权限，应在 UI 中说明。
- 新增字段放进 `VaultPayload` 时必须保持旧 vault 可解码。

### 2.6 HTTP 代发必须用测试固定的安全约束

1. **重定向泄露**：不自动跟随重定向；目标仍在 `allowedHosts` 内才允许携带注入的 Header。
2. **SSRF 与固定 IP 建连**：解析 DNS 后拒绝回环、私网、链路本地与云元数据地址（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`100.64.0.0/10`、`::1`、`fc00::/7`、`fe80::/10`），并**固定使用校验过的 IP 建连**，防止校验与连接之间的 DNS rebinding（凭据显式允许内网目标时除外）。
   - **macOS 实现选型**：标准 `URLSession` 不支持「连指定 IP 同时保持原域名用于 TLS SNI 与证书主机名校验」，`KeySentrySecrets` 应基于 `Network.framework`（`NWConnection` + `NWProtocolTLS` 手动设置 `sec_protocol_options_set_tls_server_name` 为原域名）实现底层传输。
3. **响应体积与流式响应**：一期 `ks-mcp` 为同步工具调用，设置 `maxRequestBytes` / `maxResponseBytes` 上限与超时，一期不透传 `text/event-stream`；二期本地 HTTP 代理再补齐 SSE 逐 chunk 透传与跨 chunk 滑动窗口脱敏。

---

## 3. 模块二：远程 VPS 使用本机 SSH 凭据

### 3.1 通道：由 Mac 主动外连

Mac 通常在 NAT 后，VPS 无法主动连入。

| 方案 | 公网暴露 | 适用 |
| --- | --- | --- |
| `ssh -R` 反向转发 | 无 | 能 ssh 到该 VPS；最简单 |
| Tailscale / WireGuard | 无 | 需要长期在线 |
| Relay + Noise | relay 只见密文 | VPS 不开放 SSH；首次使用 **SPAKE2（PAKE）零知识配对**（一次性配对码不以明文或可离线爆破的哈希经过中继），配对完成后固定 VPS 静态公钥（Noise IK / XK 模式），不长期使用匿名的 NN 握手 |

无论哪种通道，KeySentry 都应**为远程请求单开 listener 与策略**，不与本机 agent socket 混用：经 `ssh -R` 进入的请求，`LOCAL_PEERPID` 查到的是本机 `ssh` 进程，按本机进程链判断会绕过现有的 `isForwarded` 限制。同时，多台 VPS 共用转发通道时不能把通道本身等同于设备身份，所有远程请求应在应用层附带 `device_id + nonce + timestamp + 设备私钥签名`。

### 3.2 方案 A（推荐）：KeySentry 作为 SSH CA 签发短期证书

1. VPS 本地生成临时密钥对，私钥只留在 VPS。
2. VPS 把公钥发给 KeySentry 申请证书。
3. 用户审批后，KeySentry 用 CA 私钥签发 OpenSSH 用户证书：
   - `valid-after`：`now - 60s`（留出时钟偏斜余量）；`valid-before`：5–15 分钟
   - `serial`：单调递增序列号；`key_id`：包含设备名与审批/审计 ID，便于服务器日志反查与 KRL 吊销
   - `principals`：本次所需的登录用户（**严禁空 principals 或通配符 `*`**）
   - `source-address`：VPS 出口 IP 或 CIDR（考虑 IPv4/IPv6 双栈与 NAT，审批弹窗明确展示）
   - 按需 `force-command`，并去掉 `permit-port-forwarding`、`permit-agent-forwarding`
4. 目标服务器通过 `TrustedUserCAKeys` 信任该 CA。
5. CA 私钥权限高于普通用户密钥：默认禁止单密钥明文导出、签发永不缓存，后续优先支持安全隔区（Secure Enclave P-256）托管 CA 私钥。

优点：一次审批对应一张短期证书，被盗也只能在几分钟内、从指定 IP、以指定用户使用；签发后不依赖通道在线；证书 key ID 会出现在服务器日志中，便于审计。
代价：目标服务器需加一行 sshd 配置；KeySentry 需新增 CA 密钥管理与 `*-cert-v01@openssh.com` 编码 / 签发（测试中用 `ssh-keygen -L` 交叉验证）。

### 3.3 方案 B：远程签名代理（目标服务器无法修改时）

VPS 每次登录都经通道回到 KeySentry 做一次签名：

- 依赖 `session-bind@openssh.com`：服务器主机密钥签名可在本机验证，弹窗中的"目标主机"可信；复用现有 `SessionBinding` 与 `SSHSignatureVerifier`。
- 远端声称的命令、仓库等标注为"远端声称"，不作为放行依据。
- 沿用现有转发请求策略：不缓存、不自动批准、不触发解锁弹窗。可选地按"已配对设备 + 密钥 + 已验证主机"授予最长 N 分钟、可随时撤销的授权。

---

## 4. 模块三：远程 Passkey 授权

### 4.1 先考虑替代方案

Passkey 为"真人当面登录"设计，Agent 不应持有它。**优先**在 Mac 上用 Passkey 登录一次，再用 OAuth 设备码流程、细粒度 PAT 或短期 API token 把**限定范围、会过期**的凭据交给 VPS（可交由模块一代发）。只有目标站点只支持 Passkey 且必须由远程浏览器登录时，才使用本模块。

不可行的路径：

- **iCloud 钥匙串 Passkey**：私钥不可导出，第三方 App 也只能为自己 associated domains 下的站点请求断言，无法代理。
- **FIDO Hybrid（扫码）**：要求手机与浏览器所在设备之间的蓝牙近场，VPS 无蓝牙。

### 4.2 信任转移：这是方案本身的代价

原生 Passkey 能防钓鱼，是因为 `clientDataJSON.origin` 由**本机可信浏览器**填写。本方案中它由**远端扩展**填写，KeySentry 无法验证：

- 远端扩展诚实、用户误入钓鱼页：本地对 `origin` / `rpId` 的校验**能拦住**。
- 远端主机被控：攻击者可自行向目标站索取 challenge，构造完全合规的 `clientDataJSON`。弹窗显示的仍是真实的 `https://github.com`，用户批准后登录态落入攻击者手中，**本地校验无效**。

因此弹窗应写明"该请求的网址由远程设备报告"，并只对**确实由你本人在远程浏览器中发起**的登录点批准。

### 4.3 协议流程（一期只支持登录 `get`，不支持远程注册 `create`）

```mermaid
sequenceDiagram
    participant Web as "目标网站"
    participant Ext as "远程浏览器扩展 / CDP 虚拟认证器"
    participant Tun as "已认证通道"
    participant KS as "KeySentry.app"
    participant U as "用户"

    Web->>Ext: navigator.credentials.get({ rpId, challenge, allowCredentials })
    Ext->>Ext: 构造 clientDataJSON = { type, challenge, origin, crossOrigin }
    Ext->>Tun: 请求 (device_id, rpId, clientDataJSON, allowCredentials, nonce, ts)
    Tun->>KS: 送达
    KS->>KS: 1. 设备认证 + nonce / 时间窗防重放<br/>2. origin 与 rpId 一致性校验（PSL）<br/>3. 匹配本地 Passkey
    KS->>U: 「远程 Passkey 登录」弹窗：设备名 + origin（标注为远端报告）+ 账号
    U->>KS: 批准（不绑定回车）
    KS->>KS: authenticatorData = SHA256(rpId) ‖ flags ‖ signCount<br/>ES256 签名 authenticatorData ‖ SHA256(clientDataJSON)
    KS-->>Ext: { credentialId, authenticatorData, signature, userHandle }
    Ext-->>Web: PublicKeyCredential 断言
```

本地校验规则：

- 由本地解析 `clientDataJSON.origin` 的主机名，要求与 `rpId` 相等，或是 `rpId` 的子域且 `rpId` 不是公共后缀（`com`、`co.uk`、`github.io` 等）；`type` 必须为 `webauthn.get`；`origin` 必须为 `https`。公共后缀表（PSL）以受管快照纳入仓库并记录 `UPSTREAM.md`。
- `clientDataJSON` 原样签名，不重新序列化。
- 浏览器扩展 hook `navigator.credentials.get` 面向远程桌面里的普通浏览器（需注意部分严格 CSP / 跨域 SSO 弹窗的兼容边界）；CDP 虚拟认证器面向 Playwright / Puppeteer 等自动化浏览器。

### 4.4 WebAuthn 字段与 Bitwarden `fido2Credentials` 映射

| WebAuthn 要素 | 计算方式 | 来源字段 |
| --- | --- | --- |
| `credentialId` | Base64URL 标识 | `credentialId` |
| `rpIdHash` | `SHA-256(utf8(rpId))` | 由 `rpId` 计算 |
| `flags` | `0x1D` = UP(0x01) \| UV(0x04) \| BE(0x08) \| BS(0x10)，同步型 Passkey 的常见取值 | 无对应字段（与 `discoverable` 无关；`discoverable` 表示是否为常驻凭据） |
| `signCount` | 大端 `u32`；同步型 Passkey 通常为 `0` | `counter` |
| 私钥 | P-256（ES256，alg `-7`），PKCS#8 | `keyValue` / `keyCurve` / `keyAlgorithm` |
| `signature` | `ECDSA_P256_SHA256(authenticatorData ‖ SHA256(clientDataJSON))`，DER 编码 | 本地计算 |
| `userHandle` | Base64URL 原始字节 | `userHandle` |

注意：从 Bitwarden / Vaultwarden 导入的 Passkey 私钥本身可导出，"私钥不出 KeySentry"不等于"私钥只存在于这台 Mac"。

### 4.5 远程 Passkey 审批规则

1. 每次弹窗，不走任何缓存；优先要求 **Touch ID 二次确认**（无 Touch ID 时回退显式确认），既防误触也让 WebAuthn `flags` 中的 `UV`（User Verified）位名副其实。
2. 保险库锁定时直接拒绝，不弹解锁框。
3. 弹窗醒目标注"远程请求"与设备名；批准按钮不绑定回车。
4. 请求带一次性 `nonce` 与短时间窗；弹窗 60 秒未处理自动拒绝；全部写入加密审计日志。

---

## 5. 零知识验证、防篡改审计链与脱敏签名回执

在不暴露私钥、API Token、命令行明文或请求正文的前提下，KeySentry 按场景分层提供可验证保证：

### 5.1 场景分层

| 验证目标 | 机制 | 不暴露的秘密 | 依赖复杂度 |
| --- | --- | --- | --- |
| Agent 核验凭据有效性 / 权限 | `verify_secret_profile` 进程内只读探针 + 裁剪摘要 | API Key / Token、原始响应头 | 低（Phase 1A） |
| 远程设备配对 | SPAKE2（PAKE）零知识配对 | 一次性配对码 | 低（Phase 1B） |
| 审计日志防删改 | `vault.ks.audit-logs/` 顺序哈希链（`sequence` + `previousHash` + `entryHash`） | 保险库主密钥 | 低（**Phase 0 已落地**） |
| 向第三方证明审批合规 | ECDSA P-256 脱敏签名回执（`AuditAttestationReceipt`，优先 Secure Enclave 硬件签名） | 私钥、Token、完整命令行、请求/响应明文 | 低（**Phase 0 已落地**） |
| 向不信任本机 KeySentry 的第三方证明远端 HTTPS 响应 | zkTLS（如 TLSNotary / MPC-TLS） | 请求 Header（如 `Authorization`） | 极高（**当前不引入**） |

### 5.2 防篡改哈希链与脱敏回执约束

- **哈希链（`AuditChainLink`）**：每条写入 `vault.ks.audit-logs/` 的记录带有单调递增 `sequence`、`previousHash` 与域分离 `SHA-256` 摘要 `entryHash`（时间戳按整型毫秒参与摘要，避免跨 JSON 编解码浮点漂移）。滚动裁剪旧窗口时保留最旧记录的 `previousHash` 作为窗口锚点，验证器可检测中间删减、篡改、重排与非法的未链接新条目。
- **脱敏签名回执（`AuditAttestationReceipt`）**：
  - 仅包含脱敏声明（`eventKind`、`decision`、凭据别名与公钥指纹、脱敏目标、已验证代码签名标识、可选的策略摘要 `policyDigest` / 请求体摘要 `requestDigest` 与哈希链锚点），**绝不包含明文密钥、完整命令行或原始请求正文**；
  - 对规范化后的 `claimsJSON` 原始字节做域分离 `ES256` 签名，外部验证方（含跨语言脚本）持设备公开的 P-256 公钥即可独立验签，无需重新序列化；
  - 签名私钥优先在 Apple Secure Enclave 生成（不可导出），无安全隔区环境自动回退为由保险库主密钥加密保护的软件 P-256 密钥（`vault.ks.attestation-key`）。
- **关于 zkTLS 的诚实边界**：在 KeySentry 的本机模型中，`KeySentry.app` 本身就是本机可信计算基（TCB），无需用 MPC-TLS + SNARK 向本机用户证明“KeySentry 没伪造 API 响应”。只有当外部第三方**不信任本机 KeySentry 进程**且要求密码学证明远端 HTTPS 响应时，才属于 zkTLS 的适用域，当前不在核心路线内。

---

## 6. 与 Vaultwarden 联动（可选，最后考虑）

Bitwarden 协议中，同一账号下所有条目最终都由该账号的**用户密钥**保护。"只同步某两个文件夹"只是拉取时的过滤，KeySentry 仍须持有能解密**整个保险库**的密钥，**不构成权限隔离**，反而让 KeySentry 成为全库的又一个攻击面。

如需联动，按隔离强度从高到低：

1. 需要给 Agent / 远程用的凭据直接存入 KeySentry 自己的保险库，不联动。
2. 另建一个 Vaultwarden 账号，只把所需条目通过组织集合（Organization Collection）共享给它，KeySentry 只持有这个账号的凭据。

---

## 7. 工程落地

### 7.1 模块划分

```text
Packages/KeySentryKit/Sources/
├── KeySentryCore/       # 已有：LocalProcessInspector、独立滚动审计 vault.ks.audit-log、AuditAttestation；后续扩展 VaultPayload 可选字段（secrets / sshCA / passkeys / trustedDevices，兼容旧 vault）
├── KeySentryAgent/      # 已有：SSH Agent，SSH argv 解析复用 LocalProcessInspector
├── KeySentryAudit/      # 已有
├── KeySentrySecrets/    # 新增（Phase 1A）：策略匹配、NWConnection 固定 IP + SNI HTTP 代发、SSRF / 重定向防护、脱敏、verify_secret_profile
├── KeySentryRemote/     # 新增（Phase 1B）：SPAKE2 设备配对与认证、SSH CA 签发、远程签名 listener
└── KeySentryPasskey/    # 新增（Phase 3）：WebAuthn 断言签名、origin / rpId 校验（含受管 PSL 快照）

Tools/
├── ks-cli/              # ks-mcp（Phase 1A，内嵌 App）、ks run / ks proxy（Phase 2）
└── passkey-bridge-ext/  # 远程浏览器扩展（Phase 3）
```

### 7.2 复用与约束

- 复用：`VaultStore` 与 `VaultEnvelope`、`AtomicFileWriter`、`LocalProcessInspector`（含基于审计令牌的代码签名校验与 `startTimeSeconds`）、统一 FIFO `approvalQueue`（`ApprovalRequest`）与 `ApprovalPopoverContainer`、`vaultSessionGeneration`、独立加密滚动审计日志 `vault.ks.audit-logs/`（含哈希链与脱敏签名回执）、`awaitUnlock`。
- 每次启动后首次解锁仍必须使用主密码，Touch ID 只用于之后的解锁。
- 全部新增能力都属于敏感改动（加密、凭据外发、审批策略、远程信任边界），需配套测试并经审阅。

---

## 8. 分阶段路线

| 阶段 | 范围 | 状态 / 验收标准 |
| --- | --- | --- |
| **Phase 0** | 通用 `LocalProcessInspector`、统一 `ApprovalRequest` 队列与弹窗外壳、独立滚动审计 `vault.ks.audit-logs/`（多事件类型 + 防篡改哈希链 + 脱敏签名回执） | **已完成**：常规签名不重写 `vault.ks`；旧库与 journal 自动迁移；哈希链可检测篡改/删减；脱敏回执可由外部公钥独立验签且不含明文密钥/命令 |
| **Phase 1A** | `KeySentrySecrets` + `secrets.sock` + 内嵌 `ks-mcp`（含 `verify_secret_profile`）+ 策略与审批 UI | Agent 经 MCP 调通 GitHub API 与零暴露自检且拿不到 Token；写操作每次审批；路径遍历 / 危险 Header / 跨域重定向 / SSRF 与 DNS rebinding 被拒 |
| **Phase 1B** | `KeySentryCore` SSH CA 短期证书签发（§3.2）+ `KeySentryRemote`（`ssh -R` / Tailscale + SPAKE2 配对 + 应用层设备签名） | 签发的证书经 `ssh-keygen -L` 校验约束（`valid-after`/`valid-before`/`serial`/`principals`/`source-address`）正确，过期后无法登录；未配对或签名无效的远程请求被拒 |
| **Phase 2** | 本地 HTTP 代理（含 §2.3 全部加固与 SSE 滑动窗口脱敏）、`ks run`、远程签名代理（§3.3） | 固定占位符与浏览器发起的请求被拒；DNS rebinding 被拒；`ks run` 弹窗完整展示 `argv`；经 `ssh -R` 的请求走远程策略而非本机策略 |
| **Phase 3** | 远程 Passkey 登录（仅 `get`，优先 Touch ID 确认）+ 浏览器扩展 | 远程浏览器用 Passkey 登录成功；`origin` 与 `rpId` 不一致被拦截；锁定时不弹解锁框；弹窗标注 origin 为远端报告 |
| 可选 | Vaultwarden 联动（§6，独立账号方式） | KeySentry 只持有专用账号凭据 |
