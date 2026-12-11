# KeySentry · macOS SSH 密钥安全托管工具

私钥加密托管、`~/.ssh` 零明文残留的原生 macOS SSH 密钥与证书管家（Swift 6 / SwiftUI / macOS 14+）。

## 核心能力
- **零明文加密托管**：Argon2id (64 MiB / 3 iter) + AES-256-GCM 加密保险库（`~/.keysentry/vault.ks`），系统休眠或手动锁定时立即释放内存中的私钥引用（Swift 无法保证内存被物理清零）。
- **本地 SSH Agent + 进程溯源审批**：监听 `~/.keysentry/agent.sock`（`0600`），通过 `LOCAL_PEERPID` 解析发起签名的真实进程链（如 `ssh ← zsh ← Terminal`），按密钥支持「每次弹窗确认 / 放行 N 分钟 / 解锁自动放行」。
- **零明文迁移向导**：扫描 `~/.ssh/` 并将选定私钥加密导入保险库。KeySentry 生成 `~/.ssh/config.d/keysentry.conf` 和公开的 `.pub` 文件，用户可从 Agent 设置复制 `Include` 并自行加入 SSH 配置。验证连通后可删除已迁入的原文件。APFS/SSD 上覆写无法保证物理擦除，请配合 FileVault。
- **全量安全风险体检**：检测 `RSA < 2048`（含 128/512/1024）、`DSA`、`SHA-1`、`0644` 过宽权限、无口令私钥、过期/临期 OpenSSH CA 证书（`*-cert.pub`）及按需远端 `sshd -T` 巡检。
- **双模式高强度导出**：① 全库加密迁移包 `.keysentry`（Argon2id + AES-256-GCM）；② 单密钥标准 OpenSSH 加密导出（`bcrypt 100 轮 + aes256-gcm@openssh.com`）。

## 已知限制
- 私钥的生成、导入（OpenSSH / PKCS#1 / SEC1 / PKCS#8，含加密格式）与加密导出全部在进程内存中完成（内置 OpenBSD `bcrypt_pbkdf`），不调用 `ssh-keygen`、不写任何明文临时文件。唯一不支持的是 `chacha20-poly1305@openssh.com` 加密的私钥：导入时会提示先用 `ssh-keygen -p -Z aes256-ctr` 转换。
- 解锁期间，解密后的私钥驻留在 KeySentry 进程内存中（已启用 Hardened Runtime 以阻止注入）。

## 构建与运行

```bash
# 运行核心包全部单元测试（含真实 ssh-add -L / ssh-keygen 验证）
swift test --package-path Packages/KeySentryKit

# 生成 Xcode 工程，构建并打包 macOS 双架构应用
bash Scripts/build.sh
```

`dist/KeySentry-macOS-universal.zip` 内含同一个 `KeySentry.app`，支持 Apple Silicon（arm64）和 Intel（x86_64），使用 ad-hoc 签名。

推送到 `main`、提交针对 `main` 的 Pull Request 或从 GitHub Actions 手动运行时，工作流会执行测试、验证双架构并上传 ZIP 到对应运行的 **Artifacts**。
