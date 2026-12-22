# TODO：age 后量子身份代理（age-plugin-keysentry）

> KeySentry 侧（P0–P4）已完成，只剩 AgeGUI 适配与人工验收。设计见 [docs/design/age-identity-agent.md](docs/design/age-identity-agent.md)。全部完成后删除本文件。

## 人工验收（界面与真实环境，自动测试覆盖不到）

- [ ] 「密钥与证书 › age 密钥」：生成、导入（明文、口令保护、粘贴、删除原文件）、重命名、导出句柄与私钥、删除
- [ ] 解密审批弹窗：批准、拒绝、60 秒超时通知
- [ ] 锁定状态下执行 `age -d`：弹出解锁框，解锁后继续解密

## P5：AgeGUI 适配（在 age-gui 仓库）

- [ ] `ToolLocator`：用 `NSWorkspace.urlForApplication(withBundleIdentifier: "app.keysentry.mac")` 找到 `Contents/Helpers`，拼进 age 子进程的 `environment["PATH"]` 前部（GUI 应用继承的 PATH 只有 `/usr/bin:/bin…`）
- [ ] 把插件报的错误映射成简体中文提示：未运行、已拒绝、超时、已锁定、无匹配身份、未安装 KeySentry
- [ ] 公钥输入框改为多行，`age1pq1…` 约 1960 字符；提示文案写明支持 PQ 公钥
- [ ] 解密流程不变：用户选择句柄文件，参数数组仍为 `["-d", "-i", path, input]`
