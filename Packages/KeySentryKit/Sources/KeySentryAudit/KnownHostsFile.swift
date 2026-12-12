import CryptoKit
import Darwin
import Foundation
import KeySentryCore

public struct KnownHostEndpoint: Sendable, Equatable {
    public let host: String
    public let port: Int

    public init?(host: String, port: Int = 22) {
        let host = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard (1...65535).contains(port), !host.isEmpty, !host.hasPrefix("-") else { return nil }
        if host.contains(":") {
            var address = in6_addr()
            guard inet_pton(AF_INET6, host, &address) == 1 else { return nil }
            let bufferLength = Int(INET6_ADDRSTRLEN)
            var canonical = [CChar](repeating: 0, count: bufferLength)
            guard inet_ntop(AF_INET6, &address, &canonical, socklen_t(bufferLength)) != nil else { return nil }
            self.host = String(decoding: canonical.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        } else {
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-_")
            guard host.utf8.count <= 253, host.unicodeScalars.allSatisfy(allowed.contains),
                  host.utf8.contains(where: { $0 != 46 }) else { return nil }
            self.host = host
        }
        self.port = port
    }

    public init?(recordHost: String) {
        if recordHost.hasPrefix("[") {
            guard let bracket = recordHost.firstIndex(of: "]") else { return nil }
            let host = String(recordHost[recordHost.index(after: recordHost.startIndex)..<bracket])
            let suffix = recordHost[recordHost.index(after: bracket)...]
            guard suffix.hasPrefix(":"), let port = Int(suffix.dropFirst()) else { return nil }
            self.init(host: host, port: port)
        } else {
            self.init(host: recordHost)
        }
    }

    public var address: String { port == 22 ? host : "[\(host)]:\(port)" }
}

public struct KnownHostRecord: Sendable, Equatable, Identifiable {
    public enum Kind: Sendable {
        case hostKey, certificate, authority, revoked, unrecognized
    }

    /// 1-based line number in the snapshot the record was parsed from.
    public let id: Int
    public let hosts: [String]
    public let kind: Kind
    public let keyType: String
    public let fingerprint: String?

    /// Whether this line applies to `endpoint`, following OpenSSH pattern rules (wildcards, `!` negation, hashes).
    func applies(to endpoint: KnownHostEndpoint) -> Bool {
        var matched = false
        for field in hosts {
            let negative = field.hasPrefix("!")
            let pattern = negative ? String(field.dropFirst()) : field
            let matches: Bool
            if pattern.contains("*") || pattern.contains("?") {
                let escaped = NSRegularExpression.escapedPattern(for: pattern)
                    .replacingOccurrences(of: "\\*", with: ".*")
                    .replacingOccurrences(of: "\\?", with: ".")
                matches = endpoint.address.range(of: "^\(escaped)$", options: [.regularExpression, .caseInsensitive]) != nil
            } else {
                matches = Self.pattern(pattern, namesExactly: endpoint)
            }
            if matches && negative { return false }
            if matches { matched = true }
        }
        return matched
    }

    /// Whether a positive pattern on this line names `endpoint` itself rather than reaching it through a wildcard.
    func namesExactly(_ endpoint: KnownHostEndpoint) -> Bool {
        hosts.contains { Self.pattern($0, namesExactly: endpoint) }
    }

    static func pattern(_ pattern: String, namesExactly endpoint: KnownHostEndpoint) -> Bool {
        pattern.hasPrefix("|1|") ? matchesHash(pattern, host: endpoint.address) : KnownHostEndpoint(recordHost: pattern) == endpoint
    }

    private static func matchesHash(_ field: String, host: String) -> Bool {
        let values = field.split(separator: "|", omittingEmptySubsequences: false)
        guard values.count == 4, values[0].isEmpty, values[1] == "1",
              let salt = Data(base64Encoded: String(values[2])), salt.count == 20,
              let digest = Data(base64Encoded: String(values[3])) else { return false }
        // OpenSSH known_hosts v1 hashes the exact hostname token using HMAC-SHA1.
        return [host, host.lowercased()].contains { candidate in
            Data(HMAC<Insecure.SHA1>.authenticationCode(for: Data(candidate.utf8), using: SymmetricKey(data: salt))) == digest
        }
    }
}

public struct KnownHostsFile: Sendable {
    private let url: URL
    public let records: [KnownHostRecord]
    private let resolvedURL: URL
    private let source: KeyFileSnapshot?
    private let original: Data

    public static var backupDirectory: URL {
        KeySentryPaths.baseDirectory.appendingPathComponent("known-hosts-backups", isDirectory: true)
    }

    public static func load(from url: URL = KeySentryPaths.sshDirectory.appendingPathComponent("known_hosts")) throws -> Self {
        let resolvedURL = url.resolvingSymlinksInPath().standardizedFileURL
        let file: (data: Data, snapshot: KeyFileSnapshot)
        do {
            file = try KeyFileSnapshot.read(at: url)
        } catch let error as POSIXError where error.code == .ENOENT {
            return Self(url: url, records: [], resolvedURL: resolvedURL, source: nil, original: Data())
        }
        guard url.resolvingSymlinksInPath().standardizedFileURL == resolvedURL else {
            throw RemoteSSHError.knownHostsChanged
        }
        return Self(url: url, records: parse(file.data), resolvedURL: resolvedURL, source: file.snapshot, original: file.data)
    }

    /// Stops trusting the saved keys on the given host-key lines for `endpoint` only: its exact (or hashed) patterns
    /// are removed, other hosts sharing a line keep their trust, and a line left without patterns is dropped.
    /// The original bytes are backed up first.
    /// - Returns: The backup file written before the update.
    /// - Throws: `RemoteSSHError.knownHostsChanged` when a record is not a host key naming `endpoint` in this snapshot
    ///   or the file changed since it was loaded; `RemoteSSHError.knownHostsBusy` while another write holds the lock.
    @discardableResult
    public func removeHost(_ endpoint: KnownHostEndpoint, fromRecords recordIDs: Set<KnownHostRecord.ID>,
                           backupTo directory: URL = Self.backupDirectory) throws -> URL {
        let targets = records.filter { recordIDs.contains($0.id) && $0.kind == .hostKey && $0.namesExactly(endpoint) }
        guard let source, !recordIDs.isEmpty, targets.count == recordIDs.count else {
            throw RemoteSSHError.knownHostsChanged
        }

        var updated: [Data] = []
        for (offset, bytes) in original.split(separator: 0x0A, omittingEmptySubsequences: false).enumerated() {
            guard recordIDs.contains(offset + 1) else {
                updated.append(Data(bytes))
                continue
            }
            // Host-key lines carry no marker, so the first field is the comma-separated pattern list.
            let line = String(decoding: bytes, as: UTF8.self)
            guard let start = line.firstIndex(where: { !$0.isWhitespace }),
                  let end = line[start...].firstIndex(where: \.isWhitespace) else { throw RemoteSSHError.knownHostsChanged }
            let kept = line[start..<end].split(separator: ",")
                .filter { !KnownHostRecord.pattern(String($0), namesExactly: endpoint) }
            if !kept.isEmpty {
                updated.append(Data((String(line[..<start]) + kept.joined(separator: ",") + line[end...]).utf8))
            }
        }

        // The lock lives in KeySentry's own backup directory, never next to the target, so nothing extra lands in
        // ~/.ssh. It is keyed by the resolved path so writes through different symlinks still serialize.
        let lockName = "known-hosts-" + SHA256.hash(data: Data(resolvedURL.path.utf8)).map { String(format: "%02x", $0) }.joined()
        let lease: ExclusiveFileLease
        do {
            lease = try ExclusiveFileLease(for: directory.appendingPathComponent(lockName))
        } catch VaultError.inUse {
            throw RemoteSSHError.knownHostsBusy
        }
        defer { withExtendedLifetime(lease) {} }

        func verifySource() throws {
            guard url.resolvingSymlinksInPath().standardizedFileURL == resolvedURL,
                  (try? KeyFileSnapshot.read(at: url).snapshot) == source else {
                throw RemoteSSHError.knownHostsChanged
            }
        }
        try verifySource()

        let name = "known_hosts-\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString).bak"
        let backup = directory.appendingPathComponent(name)
        guard FileManager.default.createFile(atPath: backup.path, contents: original,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw VaultError.ioFailed("无法备份 known_hosts，原文件已保留。")
        }

        try verifySource()
        try Data(updated.joined(separator: [0x0A])).write(to: resolvedURL, options: .atomic)
        return backup
    }

    static func parse(_ data: Data) -> [KnownHostRecord] {
        data.split(separator: 0x0A, omittingEmptySubsequences: false).enumerated().compactMap { index, bytes in
            let fields = String(decoding: bytes, as: UTF8.self).split(whereSeparator: \.isWhitespace)
            guard let first = fields.first, !first.hasPrefix("#") else { return nil }
            let marker = first.hasPrefix("@") ? String(first) : nil
            let body = marker == nil ? fields[...] : fields.dropFirst()
            let hosts = body.first.map { $0.split(separator: ",").map(String.init) } ?? []
            let keyType = body.dropFirst().first.map(String.init) ?? ""
            let blob = body.dropFirst(2).first.flatMap { Data(base64Encoded: String($0)) }
            var wire = blob.map { SSHWireReader($0) }
            let validBlob = !keyType.isEmpty && (try? wire?.readString()) == keyType && (wire?.remaining ?? 0) > 0
            let kind: KnownHostRecord.Kind
            switch marker {
            case "@cert-authority": kind = .authority
            case "@revoked": kind = .revoked
            case nil where validBlob: kind = keyType.hasSuffix("-cert-v01@openssh.com") ? .certificate : .hostKey
            default: kind = .unrecognized
            }
            return KnownHostRecord(id: index + 1, hosts: hosts, kind: kind, keyType: keyType,
                                   fingerprint: validBlob ? blob.map(SSHFingerprint.sha256) : nil)
        }
    }
}
