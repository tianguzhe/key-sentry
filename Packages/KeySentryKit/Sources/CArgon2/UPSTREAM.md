# CArgon2 上游来源

- 上游：[P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2)（Argon2 官方参考实现）
- 版本：标签 `20190702`（提交 `62358ba2123abd17fccf2a108a301d4b52c01a7c`）
- 许可证：CC0 1.0 或 Apache 2.0 二选一，见同目录 `LICENSE`
- 最近核对：2026-12-13

## 收录的文件

全部与上游 `20190702` 逐字节相同，未做修改：

| 本目录 | 上游路径 |
|---|---|
| `argon2.c`、`core.c`、`core.h`、`encoding.c`、`encoding.h`、`ref.c`、`thread.c`、`thread.h` | `src/` |
| `blake2/*` | `src/blake2/` |
| `include/argon2.h` | `include/argon2.h` |

未收录：`src/opt.c`（SSE 优化版，与 `ref.c` 二选一，这里只用可移植的参考实现）、`src/run.c`、`src/bench.c`、`src/test.c`、`src/genkat.*`。

## 构建配置

`Package.swift` 中定义 `ARGON2_NO_THREADS`：KeySentry 固定用 `parallelism = 1`，不需要线程支持。

## 与上游 master 的差异

截至核对日期，`master`（`f57e61e19229e23c4445b85494dbf7c07de721cb`，2021-06）相对 `20190702` 只有以下改动，都不影响 macOS 构建，因此未同步：

- 许可证注释中的链接由 `http` 改为 `https`
- Windows 编译开关调整（`_MSC_VER` → `_WIN32`，新增 MinGW 判断）

## 更新方法

逐文件下载上游对应版本，与本目录 `diff`；如有算法代码变化，替换文件并更新本文件中的版本与核对日期，然后跑全部单元测试。`Argon2KnownAnswerTests` 会用 RFC 9106 测试向量核对算法输出，并确认保险库密钥派生仍是 Argon2id v1.3；保险库文件不记录 Argon2 版本，这项测试失败意味着现有保险库将无法打开。
