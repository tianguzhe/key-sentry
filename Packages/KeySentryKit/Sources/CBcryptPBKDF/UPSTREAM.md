# CBcryptPBKDF 上游来源

- 上游：[openssh/openssh-portable](https://github.com/openssh/openssh-portable) 的 `openbsd-compat/`
- 版本：`master` 提交 `c90f46b6230826cdadacd6c32b62b0f8106a09da`（2026-03-29，`bcrypt_pbkdf.c` 最近一次改动）
- 许可证：ISC（bcrypt_pbkdf）与 BSD（Blowfish），见同目录 `LICENSE`
- 最近核对：2026-12-13

## 收录的文件

| 本目录 | 上游路径 | 状态 |
|---|---|---|
| `bcrypt_pbkdf.c` | `openbsd-compat/bcrypt_pbkdf.c` | 与上游逐字节相同 |
| `blowfish.c` | `openbsd-compat/blowfish.c` | 与上游逐字节相同（上游最近改动 `158bf854`，2021-11） |
| `blf.h` | `openbsd-compat/blf.h` | 与上游逐字节相同（同上） |

## KeySentry 自己的文件（不要用上游覆盖）

- `includes.h`：替代 openssh-portable 由 autoconf 生成的 `includes.h`，只引入 macOS 上需要的系统头文件，并启用 `memset_s`。
- `crypto_api.h`：替代上游的同名文件。上游带有 SUPERCOP 的 SHA-512 实现，这里改为调用系统 CommonCrypto 的 `CC_SHA512`。
- `include/bcrypt_pbkdf.h`：给 Swift 用的公开头文件，只声明 `bcrypt_pbkdf()`。

## 更新方法

下载上游 `master` 的上述三个文件，与本目录 `diff`；如有变化，替换文件并更新本文件中的提交与核对日期，然后跑全部单元测试（加密 OpenSSH 私钥的导入导出测试会用 `ssh-keygen` 交叉验证 bcrypt_pbkdf）。
