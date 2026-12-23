import Darwin
import Foundation
import KeySentryCore

/// A reviewed edit of the user's own `~/.ssh/config`: adds or removes the one `Include` line that loads KeySentry's
/// managed snippet. Built by `SSHConfigManager.planInclude…` and carried out only by `applyIncludeChange`, so what the
/// user confirmed on screen is exactly what is written.
public struct SSHIncludeChange: Sendable, Equatable {
    public enum Kind: Sendable { case install, remove }

    public let kind: Kind
    /// The file that will be written. Differs from `~/.ssh/config` when that is a symlink (dotfiles repositories).
    public let fileURL: URL
    /// The exact lines added or removed.
    public let changedText: String
    /// First lines of the file as it is now, for context in the preview.
    public let currentHead: [String]
    public var createsFile: Bool { original == nil }

    fileprivate let original: Data?
    fileprivate let updated: Data
    fileprivate let permissions: Int
}

public extension SSHConfigManager {
    private static let includeMarker = "# KeySentry：载入托管配置（需位于所有 Host 段之前）"

    private static func includeBlock(_ sshDirectory: URL) -> String {
        "\(includeMarker)\n\(managedIncludeDirective(sshDirectory: sshDirectory))\n"
    }

    /// Plans adding the Include as the first line, the only position that applies to every host regardless of what
    /// follows. Nothing is written.
    /// - Returns: nil when an Include that applies to every host is already there.
    /// - Throws: when the file is unreadable, or is not a plain file of this user's that can be replaced safely.
    static func planIncludeInstall(sshDirectory: URL = KeySentryPaths.sshDirectory) throws -> SSHIncludeChange? {
        guard try !hasGlobalManagedInclude(sshDirectory: sshDirectory) else { return nil }
        let file = try editableMainConfig(sshDirectory: sshDirectory)
        let block = includeBlock(sshDirectory)
        let separator = file.data?.isEmpty == false ? "\n" : ""
        return SSHIncludeChange(kind: .install, fileURL: file.url, changedText: block, currentHead: head(of: file.data),
                                original: file.data, updated: Data((block + separator).utf8) + (file.data ?? Data()),
                                permissions: file.permissions)
    }

    /// Plans removing the block written by `planIncludeInstall`.
    /// - Returns: nil when that exact block is absent. A line the user wrote or edited is theirs to remove.
    static func planIncludeRemoval(sshDirectory: URL = KeySentryPaths.sshDirectory) throws -> SSHIncludeChange? {
        let file = try editableMainConfig(sshDirectory: sshDirectory)
        let block = includeBlock(sshDirectory)
        guard let data = file.data, let range = data.range(of: Data(block.utf8)),
              range.lowerBound == data.startIndex || data[range.lowerBound - 1] == 0x0A else { return nil }
        var end = range.upperBound
        // Also drop the blank separator line, so installing and removing restores the file byte for byte.
        if end < data.endIndex, data[end] == 0x0A { end += 1 }
        return SSHIncludeChange(kind: .remove, fileURL: file.url, changedText: block, currentHead: head(of: data),
                                original: data, updated: data[..<range.lowerBound] + data[end...],
                                permissions: file.permissions)
    }

    /// Backs up the current file next to `~/.ssh/config`, then replaces it atomically, keeping its permissions.
    ///
    /// Refuses when the file changed since the plan was made: the preview no longer describes the result, and another
    /// program's edit would be lost. An install that turns out not to take effect is rolled back.
    /// - Returns: the backup's location, or nil when there was no file to back up.
    @discardableResult
    static func applyIncludeChange(_ change: SSHIncludeChange,
                                   sshDirectory: URL = KeySentryPaths.sshDirectory) throws -> URL?
    {
        let current = try editableMainConfig(sshDirectory: sshDirectory)
        guard current.url == change.fileURL, current.data == change.original else {
            throw VaultError.ioFailed("SSH 配置在预览之后已被修改，未写入。请重新打开此窗口核对。")
        }
        var backup: URL?
        if let original = change.original {
            let stamp = Date().formatted(.verbatim("\(year: .defaultDigits)\(month: .twoDigits)\(day: .twoDigits)-\(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased))\(minute: .twoDigits)\(second: .twoDigits)",
                                                   timeZone: .current, calendar: Calendar(identifier: .gregorian)))
            // The random suffix keeps two edits within one second from overwriting the first backup.
            let url = sshDirectory.appendingPathComponent("config.keysentry-backup-\(stamp)-\(UUID().uuidString.prefix(4))")
            try AtomicFileWriter.write(original, to: url, permissions: 0o600)
            backup = url
        }
        try AtomicFileWriter.write(change.updated, to: change.fileURL, permissions: change.permissions)
        // A result that cannot be read back counts as not in effect: throwing here instead would skip the rollback.
        if change.kind == .install, (try? hasGlobalManagedInclude(sshDirectory: sshDirectory)) != true {
            if let original = change.original {
                try AtomicFileWriter.write(original, to: change.fileURL, permissions: change.permissions)
            } else {
                try FileManager.default.removeItem(at: change.fileURL)
            }
            throw VaultError.ioFailed("写入后 Include 未生效，已恢复原文件。请改用手动方式添加。")
        }
        return backup
    }

    private static func head(of data: Data?) -> [String] {
        guard let data, let text = String(data: data, encoding: .utf8) else { return [] }
        return text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).prefix(6).map(String.init)
    }

    /// The main config behind any symlink. Writing through the link's own path would replace the link with a regular
    /// file and silently detach a dotfiles repository.
    private static func editableMainConfig(sshDirectory: URL) throws -> (url: URL, data: Data?, permissions: Int) {
        try validateManagedDirectory(sshDirectory)
        let config = sshDirectory.appendingPathComponent("config")
        var info = stat()
        if lstat(config.path, &info) != 0 {
            guard errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            return (config, nil, 0o600)
        }
        let target = config.resolvingSymlinksInPath()
        // A hard-linked, foreign or read-only file (e.g. generated by Nix) is managed by something else.
        guard stat(target.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_nlink == 1, access(target.path, W_OK) == 0
        else {
            throw VaultError.ioFailed("\(target.path) 不是可直接修改的普通文件，可能由其他工具管理。请手动添加 Include。")
        }
        let data = try KeyFileSnapshot.read(at: target, limit: maxConfigFileBytes).data
        return (target, data, Int(info.st_mode & 0o777))
    }
}
