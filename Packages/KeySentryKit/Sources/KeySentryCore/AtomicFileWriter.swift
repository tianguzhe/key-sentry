import Darwin
import Foundation

/// Writes a complete file before replacing the destination and syncing its directory entry.
/// This keeps a power loss from leaving a partially written vault or managed configuration.
public enum AtomicFileWriter {
    public static func write(_ data: Data, to url: URL, permissions: Int = 0o600) throws {
        let fileManager = FileManager.default
        let directory = url.deletingLastPathComponent()
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)

        let temporary = directory.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
        let fd = open(
            temporary.path,
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
            mode_t(permissions)
        )
        guard fd >= 0 else {
            throw VaultError.ioFailed("无法创建临时文件（errno \(errno)）")
        }

        do {
            try data.withUnsafeBytes { rawBuffer in
                guard let baseAddress = rawBuffer.baseAddress else { return }
                var written = 0
                while written < rawBuffer.count {
                    let count = Darwin.write(fd, baseAddress.advanced(by: written), rawBuffer.count - written)
                    if count > 0 {
                        written += count
                    } else if count < 0, errno == EINTR {
                        continue
                    } else {
                        throw VaultError.ioFailed("写入临时文件失败（errno \(errno)）")
                    }
                }
            }
            guard fchmod(fd, mode_t(permissions)) == 0 else {
                throw VaultError.ioFailed("无法设置文件权限（errno \(errno)）")
            }
            guard fsync(fd) == 0 else {
                throw VaultError.ioFailed("无法同步文件内容（errno \(errno)）")
            }
            guard close(fd) == 0 else {
                throw VaultError.ioFailed("无法关闭临时文件（errno \(errno)）")
            }
        } catch {
            close(fd)
            try? fileManager.removeItem(at: temporary)
            throw error
        }

        guard rename(temporary.path, url.path) == 0 else {
            let error = VaultError.ioFailed("无法替换目标文件（errno \(errno)）")
            try? fileManager.removeItem(at: temporary)
            throw error
        }

        let directoryFD = open(directory.path, O_RDONLY | O_CLOEXEC)
        guard directoryFD >= 0 else {
            throw VaultError.ioFailed("无法打开目标目录（errno \(errno)）")
        }
        defer { close(directoryFD) }
        guard fsync(directoryFD) == 0 else {
            throw VaultError.ioFailed("无法同步目标目录（errno \(errno)）")
        }
    }
}
