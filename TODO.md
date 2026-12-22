# TODO：age 后量子身份代理（age-plugin-keysentry）

> P0–P5 的代码已完成，只剩人工验收。设计见 [docs/design/age-identity-agent.md](docs/design/age-identity-agent.md)。全部完成后删除本文件。

## 人工验收（界面与真实环境，自动测试覆盖不到）

- [ ] 「密钥与证书 › age 密钥」：生成、导入（明文、口令保护、粘贴、删除原文件）、重命名、导出句柄与私钥、删除
- [ ] 解密审批弹窗：批准、拒绝、60 秒超时通知
- [ ] 锁定状态下执行 `age -d`：弹出解锁框，解锁后继续解密
- [ ] AgeGUI（age-gui 仓库 `feat/keysentry-plugin` 分支）：分别用句柄文件和本地私钥文件解密
