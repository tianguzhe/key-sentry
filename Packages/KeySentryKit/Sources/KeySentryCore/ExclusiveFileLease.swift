import Darwin
import Foundation

/// Keep the sidecar inode stable across atomic replacements of the protected file.
public final class ExclusiveFileLease: Sendable {
    private let fd: Int32

    public init(for resource: URL) throws {
        let lockURL = Self.lockURL(for: resource)
        try FileManager.default.createDirectory(at: lockURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let descriptor = open(lockURL.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        if flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            close(descriptor)
            if code == EWOULDBLOCK { throw VaultError.inUse }
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }
        fd = descriptor
    }

    static func lockURL(for resource: URL) -> URL {
        resource.appendingPathExtension("lock")
    }

    deinit { close(fd) }
}
