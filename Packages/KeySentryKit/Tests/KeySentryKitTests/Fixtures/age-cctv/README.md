# age CCTV 测试向量（子集）

- 来源：[C2SP/CCTV](https://github.com/C2SP/CCTV) 的 `age/testdata/`
- 提交：`b88c4b206254ac543df240097e0f1fcc6a664821`
- 收录（共 97 个，每个文件都用 `git hash-object --no-filters` 与上游的 blob SHA 核对过，内容逐字节相同）：
  - P1：`hybrid*`、`armor_hybrid`，共 19 个；
  - P2：`scrypt*`、`stream_*`、`hmac_*`、`stanza_*`、`header_crlf`、`empty`、`version_unsupported`，共 78 个。
- 未收录：其余 `armor_*` 和 `x25519*`，原因是 KeySentry 不处理 ASCII armor，也不支持 X25519 身份。
- 许可：上游 `age/README.md` 声明可以直接收录，不需要署名

格式见上游 `age/README.md`：文件开头是若干行 `key: value`，接一个空行，后面是 age 文件（`compressed: zlib` 表示经过 zlib 压缩）。

用法：
- `AgeWireTests`（hybrid）：解析头部，用 PQ 身份解出 file key，再校验头部 MAC。
- `AgeFileTests`：带 `passphrase` 的向量走完整的 `AgeFile.decrypt`。其余向量（原本用 X25519 身份加密）直接使用向量给出的 `file key`，依次测头部解析、MAC 校验和 STREAM 正文解密，`success` 时再比对正文的 SHA-256。
- 解密失败时，本实现不会交出任何明文，比向量允许的"交出已解密的部分"更严格，因此对 `payload failure` 不比对部分正文的哈希。
- 跳过 `armored: yes` 的向量，因为本实现不处理 ASCII armor。
- 跳过需要经典 X25519 身份的向量（`hybrid_x25519_arg`），因为 KeySentry 不支持 X25519。
