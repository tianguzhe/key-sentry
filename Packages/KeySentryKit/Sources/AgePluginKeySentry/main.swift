import Darwin
import Foundation
import KeySentryAgeWire

// age-plugin-keysentry: forwards age's decryption requests to the running KeySentry app and returns the file keys
// it approves. Holds no key material and never starts KeySentry itself.

guard CommandLine.arguments.dropFirst() == ["--age-plugin=identity-v1"] else {
    FileHandle.standardError.write(Data("""
    age-plugin-keysentry 由 age 自动调用，无需手动运行。
    用法：age -d -i <KeySentry 导出的句柄文件> <加密文件>
    加密时直接使用 age1pq1… 公钥（age -r），不需要此插件。

    """.utf8))
    exit(2)
}

/// Buffered line reader over raw stdin. stdio is avoided because the descriptor is also polled for age's exit.
final class LineReader {
    private var pending: [UInt8] = []
    private var scanned = 0

    func next() -> [UInt8]? {
        while true {
            if let newline = pending[scanned...].firstIndex(of: 0x0A) {
                let line = Array(pending[..<newline])
                pending.removeSubrange(...newline)
                scanned = 0
                return line
            }
            scanned = pending.count
            var buffer = [UInt8](repeating: 0, count: 65536)
            let count = read(STDIN_FILENO, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return nil }
            pending += buffer[..<count]
        }
    }
}

let reader = LineReader()
let session = AgePluginIdentitySession(
    readLine: { reader.next() },
    write: { FileHandle.standardOutput.write(Data($0.utf8)) },
    decrypt: { try AgeAgentClient.send($0, cancelFD: STDIN_FILENO) }
)
do {
    try session.run()
} catch {
    FileHandle.standardError.write(Data("age-plugin-keysentry: \(error.localizedDescription)\n".utf8))
    exit(1)
}
