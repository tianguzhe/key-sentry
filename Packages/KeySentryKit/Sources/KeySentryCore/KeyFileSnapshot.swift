import CryptoKit
import Darwin
import Foundation

/// Identifies the directory entry and the exact bytes inspected or imported, without retaining private key data.
public struct KeyFileSnapshot: Sendable, Equatable {
    private let device: dev_t
    private let inode: ino_t
    private let targetDevice: dev_t
    private let targetInode: ino_t
    private let digest: Data
    private let size: Int

    public static func read(at url: URL, limit: Int? = nil) throws -> (data: Data, snapshot: Self) {
        var entry = stat()
        guard lstat(url.path, &entry) == 0 else { throw posixError() }
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw posixError() }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }

        var target = stat()
        guard fstat(fd, &target) == 0 else { throw posixError() }
        guard target.st_mode & S_IFMT == S_IFREG, target.st_size >= 0,
              target.st_size < Int.max, limit.map({ target.st_size <= $0 }) ?? true
        else {
            throw VaultError.ioFailed("文件类型或大小超出读取范围")
        }
        // Bound the actual read too: the file may grow after fstat.
        let size = Int(target.st_size)
        var data = Data()
        while data.count <= size {
            let next = try handle.read(upToCount: min(65536, size - data.count + 1))
            guard let next, !next.isEmpty else { break }
            data.append(next)
        }
        guard data.count == size else { throw changed }
        return (data, Self(device: entry.st_dev, inode: entry.st_ino, targetDevice: target.st_dev,
                           targetInode: target.st_ino, digest: Data(SHA256.hash(data: data)), size: size))
    }

    private static var changed: VaultError { .ioFailed("原文件已变化，请重新扫描并核对后再删除") }

    private static func posixError() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

    func remove(at url: URL, fingerprint: String) throws {
        let file = try Self.read(at: url, limit: size)
        guard file.snapshot == self else { throw Self.changed }
        let metadata = try OpenSSHKeyCodec.inspectPrivateKeyData(file.data)
        // Encrypted legacy PEM has no public header. Its snapshot was captured from the bytes decrypted on import.
        if !metadata.isEncrypted {
            let material = try OpenSSHKeyCodec.importPrivateKey(file.data, passphrase: nil)
            guard material.fingerprintSHA256 == fingerprint else { throw Self.changed }
        } else if let current = metadata.fingerprintSHA256, current != fingerprint {
            throw Self.changed
        }
        try removeUnchanged(at: url)
    }

    /// Securely deletes the file only if it is still the entry and the exact bytes this snapshot was taken from.
    public func removeUnchanged(at url: URL) throws {
        guard try Self.read(at: url, limit: size).snapshot == self else { throw Self.changed }
        // Claim the existing entry with an exclusive rename on the same volume. No plaintext copy is written.
        // A concurrent replacement at the original name can no longer be overwritten or unlinked by this operation.
        let claimed = url.deletingLastPathComponent().appendingPathComponent(".keysentry-remove-\(UUID().uuidString)")
        guard renamex_np(url.path, claimed.path, UInt32(RENAME_EXCL)) == 0 else { throw Self.posixError() }
        do {
            guard try Self.read(at: claimed, limit: size).snapshot == self else { throw Self.changed }
            try OpenSSHKeyCodec.secureDeleteFile(at: claimed)
        } catch {
            guard renamex_np(claimed.path, url.path, UInt32(RENAME_EXCL)) == 0 else {
                throw VaultError.ioFailed("原路径已变化，保留的文件位于 \(claimed.path)")
            }
            throw error
        }
    }
}
