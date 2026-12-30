# KeySentry

原生 macOS SSH 密钥与证书管家（Swift 6 / SwiftUI / macOS 14+）。

私钥只以密文形式存放在本机保险库中，由 KeySentry 自带的 SSH Agent 对外签名，`~/.ssh` 里不再留明文私钥。每一次签名都能看到是哪个程序、用哪把密钥、连向哪里，并由你决定是否放行。

## 功能

### 保险库与解锁
- **加密保险库**：Argon2id（64 MiB / 3 次迭代）派生密钥 + AES-256-GCM，存于 `~/.keysentry/vault.ks`。
- **后台 Git 推送和拉取**：在密钥详情的「签名审批策略」中单独开启，每次启动默认关闭，需手动开启。开启时将该密钥的常规审批收紧到「批准后免确认 5 分钟」，保留更严格的设置。自动放行授权仅存于本次进程内存，不随备份恢复。关闭窗口或 ⌘Q 只会隐藏应用，从菜单栏彻底退出后授权失效。同一次运行中，手动锁定、空闲锁定和锁屏后仍有效。限本机 Git 调用系统 `/usr/bin/ssh` 以 `git` 用户进行标准推送或拉取（包括 fetch、clone），要求会话绑定验证通过。自定义 SSH 命令、提交签名、LFS、转发和其他操作沿用原审批策略。SSH 认证无法证明后续仓库操作，后台程序也可以发起推送，建议使用权限受限的 Git 专用密钥。锁定期间最近 2000 条自动放行记录暂存于内存，下次解锁后保存，解锁前退出会丢失这些记录。
- **自动锁定**：系统休眠、屏幕休眠、锁屏、快速切换用户时立即锁定；可设置空闲 5 / 15 / 30 / 60 分钟后锁定，锁定前 60 秒提示。
- **Touch ID 解锁**：保险库密钥封装到安全隔区，只有当前已录入的指纹能取出。每次启动 KeySentry 后首次解锁仍需主密码；新增或删除指纹、修改主密码后自动失效。
- **按需解锁**：保险库锁定时执行 `ssh` / `git`，KeySentry 会弹出解锁框（或直接 Touch ID），解锁后原命令自动继续，无需重新执行。经 Agent 转发的远端请求永远不会触发解锁框。

### SSH Agent 与签名审批
- **进程溯源**：通过 `LOCAL_PEERPID` 追溯发起签名的进程链（如 `ssh ← git ← zsh ← login ← Ghostty`），识别来源应用、Git 推送 / 拉取、SSH 登录、远端命令、文件传输与 SSH 签名用途。
- **按密钥设置审批策略**：每次确认 / 批准后免确认 5 或 30 分钟 / 保险库解锁期间自动放行。弹窗中选择「放行 5 分钟」或「放行 30 分钟」才会记住授权，「批准本次」仅对当前请求有效。临时放行按密钥、已验证的调用程序、登录账号、目标主机及指定端口区分，会话绑定时还会核对主机密钥，可在菜单栏随时撤销。
- **审批弹窗**：锚定在菜单栏图标下方，显示操作、目标、调用进程与代码签名验证结果；60 秒未处理自动拒绝并发送通知。支持 `session-bind@openssh.com`，经 Agent 转发的请求以红色警示且不走缓存。
- **签名记录**：「活动」中保存最近 15 天的签名请求（最多 10000 次），可搜索、按结果筛选、导出 CSV / JSON；菜单栏显示最近 5 次。

### age 文件解密（后量子）
- **age 后量子密钥**：在「密钥 › age 密钥」中生成或导入 `age1pq1…` 密钥（ML-KEM-768 + X25519）。私钥加密存放在保险库中，可导出为受口令保护的 age 私钥文件。不支持经典 X25519 密钥（`AGE-SECRET-KEY-1…`）。
- **解密审批**：`age -d` 通过自带的 `age-plugin-keysentry` 向 KeySentry 请求解密，弹窗显示来源应用、age 命令与文件数，批准后只返回该文件的密钥，私钥不离开 KeySentry。保险库锁定时同样会弹出解锁框，每次解密都写入签名记录。
- **每次手动确认**：age 解密不提供免确认或自动放行，每个请求都需要在弹窗中批准。

### 密钥、主机与 Git
- **密钥管理**：生成 ECDSA P-384 / Ed25519 / RSA-4096；导入 OpenSSH、PKCS#1、SEC1、PKCS#8（含加密格式），支持拖入文件与从剪贴板粘贴；关联 OpenSSH CA 证书并提醒到期。
- **SSH 主机**：「连接」中的受管主机列表（拖动排序、右键菜单），一键测试登录、远端 `sshd -T` 巡检、部署公钥、核对与管理 known_hosts 指纹。
- **Git 路径路由**：按仓库路径（如 `github.com/acme/*`）自动选择密钥，多账号无需配置 Host 别名。
- **密钥轮换追踪**：记录新旧密钥的替换进度，逐项用新密钥验证后安全删除旧密钥。

### 迁移、风险扫描与备份
- **零明文迁移**：扫描 `~/.ssh` 并把私钥加密迁入保险库，验证连通后可删除原文件。
- **风险扫描**：检测弱算法（RSA < 2048、DSA、SHA-1）、过宽文件权限、无口令私钥、过期或临期证书，部分问题可一键修复。
- **加密备份**：整个保险库导出为 `.keysentry` 文件（Argon2id + AES-256-GCM），可在另一台 Mac 恢复或合并；Finder 中双击即可打开。未备份的密钥会在密钥页与菜单栏提醒；备份满 7 天且之后改过密钥、主机或 Git 路由，或备份超过 30 天时，也会提醒重新导出。
- **单密钥导出**：导出标准 OpenSSH 加密私钥（bcrypt 100 轮 + `aes256-gcm@openssh.com`），供其他机器使用。

## 快速上手

1. 下载或自行构建 `KeySentry.app`（见下文），首次启动时创建主密码。**主密码无法找回**，创建后请尽快在「安全中心 › 备份与恢复」中导出一份备份。
2. 在「安全中心 › 零明文迁移」中迁入 `~/.ssh` 里已有的私钥，或在「密钥」中生成新密钥。
3. 点击顶部的 Agent 状态（或按 ⌘,）打开设置，点「接入 SSH…」。核对预览后点「备份并写入」，KeySentry 会备份 `~/.ssh/config`，并在开头添加这一行：

   ```sshconfig
   Include ~/.ssh/config.d/keysentry.conf
   ```

   如果该文件由其他工具管理（如 Nix）而无法直接修改，请按提示手动添加到**第一行**（任何 `Host` 段之前）。

4. 照常使用 `ssh` / `git`，签名请求会出现在审批弹窗和签名记录中。连接异常时可在「设置（⌘,）› 自检」中排查。

### 用 age 解密

需要 age 1.3 或更高版本，且 KeySentry 正在运行。

1. 在「密钥 › age 密钥」中生成密钥，在「更多」中导出公钥文件并发给加密方：`age -R 公钥文件.txt -o file.age file`（加密不需要 KeySentry）。
2. 让 age 能找到插件，然后直接解密。不需要选择私钥文件，KeySentry 会自动找出对应的密钥：

   ```bash
   export PATH="/Applications/KeySentry.app/Contents/Helpers:$PATH"
   age -d -j keysentry -o file file.age
   ```

   如果只想用某一把密钥，可在密钥详情的「接入其他 App」中导出它的句柄文件（不含私钥），改用 `age -d -i 句柄文件.txt`。

其他 App 也可以这样调用 age：把 `KeySentry.app/Contents/Helpers` 加入 age 子进程的 `PATH`，并传入 `-d -j keysentry`。每次解密都需要在弹窗中手动批准。

> **升级提示**：存有 age 密钥的保险库和备份会以数据版本 2 写入，不支持 age 的旧版 KeySentry 会拒绝打开。请不要降级；如需降级，先导出并删除所有 age 密钥。

### SSH 配置的写入范围

KeySentry 的配置都写在 `~/.ssh/config.d/keysentry.conf`。对你自己的 `~/.ssh/config`，只会在你确认预览后于开头添加一行 `Include`，写入前先备份为 `~/.ssh/config.keysentry-backup-*`。在设置中点「停用…」会移除这一行并删除托管配置；手动添加的 `Include` 需自行删除。

## 文件位置

| 路径 | 内容 |
| --- | --- |
| `~/.keysentry/vault.ks` | 加密保险库（SSH 与 age 私钥、主机、审批策略） |
| `~/.keysentry/vault.ks.audit-logs/` | 最近 15 天的签名记录，每天一个文件（加密，带防篡改哈希链） |
| `~/.keysentry/vault.ks.attestation-key` | 签名记录验证回执所用的密钥（加密，首次复制回执或验签公钥时生成） |
| `~/.keysentry/vault.ks.touchid` | Touch ID 解锁用的封装密钥（仅开启时存在，离开本机安全隔区无法使用） |
| `~/.keysentry/vault.ks.audit-journal` | 尚未写入 `audit-logs` 的签名记录（加密，异常退出后用于恢复） |
| `~/.keysentry/agent.sock` | SSH Agent socket（权限 `0600`） |
| `~/.keysentry/age.sock` | age 解密服务 socket（权限 `0600`） |
| `~/.keysentry/pub/` | 公钥文件，供托管配置引用 |
| `~/.ssh/config.d/keysentry.conf` | 托管 SSH 配置（`IdentityAgent` + 公钥 + `IdentitiesOnly yes`） |

## 安全说明与限制

- 私钥的生成、导入与加密导出全部在进程内完成（内置 OpenBSD `bcrypt_pbkdf`），不调用 `ssh-keygen`，不写任何明文临时文件。
- 不支持 `chacha20-poly1305@openssh.com` 加密的私钥，导入前请先用 `ssh-keygen -p -Z aes256-ctr` 转换。
- 解锁期间，解密后的私钥驻留在 KeySentry 进程内存中（已启用 Hardened Runtime 阻止注入）。锁定时会释放未开启后台 Git 的私钥引用，开启的私钥保留到关闭选项或退出应用，但 Swift 无法保证内存被物理清零。
- 删除迁移后的原私钥文件时会先覆写；APFS / SSD 上覆写无法保证物理擦除，请同时开启 FileVault。
- App 未启用沙盒（需要访问 `~/.ssh` 与监听 Agent socket），使用 ad-hoc 签名。

## 构建

需要 Xcode（Swift 6）与 [XcodeGen](https://github.com/yonaskolb/XcodeGen)；检查格式另需 SwiftFormat（`brew install xcodegen swiftformat`）。

```bash
make          # 列出所有命令
make lint     # 检查 Swift 格式
make test     # 核心包单元测试（会调用真实的 ssh-add / ssh-keygen 交叉验证）
make test-app # AppState 测试（在临时主目录中运行，不启动 App）
make package  # 生成 Xcode 工程 → 构建双架构 Release → 校验并打包，不含测试
make clean    # 删除构建产物，包括 dist/ 中的发布包
```

构建脚本会一并编译 `age-plugin-keysentry`，并嵌入 `KeySentry.app/Contents/Helpers/`。

产物 `dist/KeySentry-<版本>-macOS-universal.zip`（附 `SHA256SUMS`）内含同时支持 Apple Silicon（arm64）与 Intel（x86_64）的 `KeySentry.app`。

推送到 `main`、向 `main` 提交 Pull Request 或在 GitHub Actions 中手动运行时，工作流会执行格式检查、测试与构建，并把 ZIP 与校验和上传到该次运行的 **Artifacts**。

参与开发前请阅读 [AGENTS.md](AGENTS.md)，其中包含架构说明、关键不变量与代码约定。
