# CMLKEM 上游来源

- 上游：[pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native)（PQCA / Linux 基金会，FIPS 203 ML-KEM）
- 版本：标签 `v2.1.0`（提交 `4d69d6b0358e678e3a694ea1bb8404a41770f68e`，2026-11-26 发布）
- 许可证：Apache-2.0、ISC、MIT 三选一，见同目录 `LICENSE`
- 最近核对：2026-12-21

## 用途

age 后量子收件人 `mlkem768x25519`（X-Wing）需要 ML-KEM-768 和 SHA3-256 / SHAKE256，这些在 macOS 26 之前的 CryptoKit 中没有。X25519、HKDF、ChaCha20-Poly1305 仍用 CryptoKit。设计见 `docs/design/age-identity-agent.md`。

## 收录的文件

`mlkem/` 下的文件与上游 `v2.1.0` 逐字节相同，未做修改：

| 本目录 | 上游路径 |
|---|---|
| `mlkem/mlkem_native.h`、`mlkem/mlkem_native_config.h` | `mlkem/` |
| `mlkem/src/*.c`、`*.h`、`zetas.inc` | `mlkem/src/` |
| `mlkem/src/fips202/*.c`、`*.h` | `mlkem/src/fips202/` |

KeySentry 自己的文件：`include/cmlkem.h`、`cmlkem.c`（无宏的薄封装，供 Swift 调用）、本文件。

未收录：
- `mlkem/mlkem_native.c`（单编译单元，与逐个编译 `src/*.c` 二选一）；
- `mlkem/mlkem_native_asm.S`、`mlkem/src/native/`、`mlkem/src/fips202/native/`（汇编和 intrinsics 后端。解封一个 file key 对性能不敏感，可移植 C 已经足够，也避免 SwiftPM 编译汇编）；
- `dev/`、`proofs/`、`test/`、`examples/` 等。

## 构建配置

在 `Package.swift` 中通过宏配置，不修改上游的 `mlkem_native_config.h`：

- `MLK_CONFIG_PARAMETER_SET=768`
- `MLK_CONFIG_NAMESPACE_PREFIX=ks_mlkem`：避免与其他链接进来的 ML-KEM 实现发生符号冲突
- `MLK_CONFIG_NO_RANDOMIZED_API`：只用 `keypair_derand` 和 `dec`，不需要 `randombytes()`

## 形式化验证范围

上游用 CBMC 证明了 `mlkem/src/*` 和 `mlkem/src/fips202/*` 中 C 代码的内存安全与类型安全（AArch64、x86_64 以外平台的后端和 debug 代码除外）。HOL-Light 的常量时间证明只覆盖汇编后端，而本目录未收录汇编后端。可移植 C 代码的常量时间性由上游的屏障写法和 valgrind 测试保证，未经形式化证明，详见上游 `SOUNDNESS.md`。

## 升级步骤

1. 下载新 tag，替换 `mlkem/` 下上述文件，不要引入 `native/` 目录；
2. 确认 `cmlkem.c` 中的 `_Static_assert` 仍然通过；
3. 运行 `swift test --package-path Packages/KeySentryKit --filter AgePQ`。
