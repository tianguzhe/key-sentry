# KeySentry · macOS SSH 密钥安全托管工具

零明文私钥落盘的原生 macOS SSH 密钥与证书管家（Swift 6 / SwiftUI / macOS 14+）。

## 核心能力
- **零明文加密托管**：Argon2id (64 MiB / 3 iter) + AES-256-GCM 加密保险库（`~/.keysentry/vault.ks`），系统休眠或手动锁定时立即清空内存私钥引用。
- **本地 SSH Agent + 进程溯源审批**：监听 `~/.keysentry/agent.sock`（`0600`），通过 `LOCAL_PEERPID` 解析发起签名的真实进程链（如 `ssh ← zsh ← Terminal`），按密钥支持「每次弹窗确认 / 放行 N 分钟 / 解锁自动放行」。
- **零明文迁移向导**：自动扫描 `~/.ssh/` → 加密导入保险库 → 写入无侵入 `~/.ssh/config.d/keysentry.conf`（仅落盘公开 `.pub` + `IdentitiesOnly yes` + `IdentityAgent`）→ 验证后安全覆写销毁原磁盘明文私钥。
- **全量安全风险体检**：检测 `RSA < 2048`（含 128/512/1024）、`DSA`、`SHA-1`、`0644` 过宽权限、无口令私钥、过期/临期 OpenSSH CA 证书（`*-cert.pub`）及按需远端 `sshd -T` 巡检。
- **双模式高强度导出**：① 全库加密迁移包 `.keysentry`（Argon2id + AES-256-GCM）；② 单密钥标准 OpenSSH 加密导出（`bcrypt 100 轮 + aes256-gcm@openssh.com`）。

## 构建与运行

```bash
# 运行核心包全部单元测试（含真实 ssh-add -L / ssh-keygen 验证）
swift test --package-path Packages/KeySentryKit

# 生成 Xcode 工程并构建 macOS 应用
bash Scripts/build.sh
```
