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
    public enum Kind: String, Sendable {
        case hostKey = "主机密钥"
        case certificate = "主机证书"
        case authority = "证书颁发机构"
        case revoked = "已撤销"
        case unrecognized = "未识别记录"
    }

    public let id: Int
    public let hosts: [String]
    public let kind: Kind
    public let keyType: String
    public let fingerprint: String?
    public let comment: String
    public let expiresAt: Date?
    public let isDuplicate: Bool

    public var isHashed: Bool { hosts.contains { $0.hasPrefix("|1|") } }

    public func isExpired(at date: Date = Date()) -> Bool {
        expiresAt.map { $0 <= date } ?? false
    }

    public func matches(_ query: String) -> Bool {
        if (hosts + [kind.rawValue, keyType, fingerprint ?? "", comment]).contains(where: { $0.localizedCaseInsensitiveContains(query) }) {
            return true
        }
        if isHashed && ("哈希主机".localizedCaseInsensitiveContains(query) || hosts.contains(where: { Self.matchesHash($0, host: query) })) {
            return true
        }
        return false
    }

    func applies(to endpoint: KnownHostEndpoint) -> Bool {
        var matched = false
        for field in hosts {
            let negative = field.hasPrefix("!")
            let pattern = negative ? String(field.dropFirst()) : field
            let matches: Bool
            if pattern.hasPrefix("|1|") {
                matches = Self.matchesHash(pattern, host: endpoint.address)
            } else if pattern.contains("*") || pattern.contains("?") {
                let escaped = NSRegularExpression.escapedPattern(for: pattern)
                    .replacingOccurrences(of: "\\*", with: ".*")
                    .replacingOccurrences(of: "\\?", with: ".")
                matches = endpoint.address.range(of: "^\(escaped)$", options: [.regularExpression, .caseInsensitive]) != nil
            } else {
                matches = KnownHostEndpoint(recordHost: pattern) == endpoint
            }
            if matches && negative { return false }
            if matches { matched = true }
        }
        return matched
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
    public let url: URL
    public let records: [KnownHostRecord]
    private let resolvedURL: URL
    private let source: KeyFileSnapshot?
    let original: Data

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

    /// Line numbers belong to this snapshot. Deleting a row removes all patterns on that line.
    public func remove(_ recordIDs: Set<KnownHostRecord.ID>, backupTo directory: URL = Self.backupDirectory) throws -> URL? {
        let recordedIDs = Set(records.map(\.id))
        guard !recordIDs.isEmpty, recordIDs.isSubset(of: recordedIDs) else { return nil }
        let updated = original.split(separator: 0x0A, omittingEmptySubsequences: false)
            .enumerated().filter { !recordIDs.contains($0.offset + 1) }.map(\.element)
        return try replace(with: Data(updated.joined(separator: [0x0A])), backupTo: directory)
    }

    @discardableResult
    func replace(with updated: Data, backupTo directory: URL?) throws -> URL? {
        guard let source, updated != original else { return nil }
        // Use the resolved file for same-process and cross-process serialization while preserving the link.
        let lockRoot = directory ?? resolvedURL.deletingLastPathComponent()
        let lockName = "known-hosts-" + SHA256.hash(data: Data(resolvedURL.path.utf8)).map { String(format: "%02x", $0) }.joined()
        let lease = try ExclusiveFileLease(for: lockRoot.appendingPathComponent(lockName))
        defer { withExtendedLifetime(lease) {} }

        func verifySource() throws {
            guard url.resolvingSymlinksInPath().standardizedFileURL == resolvedURL,
                  (try? KeyFileSnapshot.read(at: url).snapshot) == source else {
                throw RemoteSSHError.knownHostsChanged
            }
        }
        try verifySource()

        let backup: URL?
        if let directory {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let name = "known_hosts-\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString).bak"
            let destination = directory.appendingPathComponent(name)
            guard FileManager.default.createFile(atPath: destination.path, contents: original,
                                                 attributes: [.posixPermissions: 0o600]) else {
                throw VaultError.ioFailed("无法备份 known_hosts，原文件已保留。")
            }
            backup = destination
        } else {
            backup = nil
        }

        try verifySource()
        try updated.write(to: resolvedURL, options: .atomic)
        return backup
    }

    private struct TrustKey: Hashable {
        let hosts: [String]
        let keyType: String
        let key: Data
    }

    static func parse(_ data: Data) -> [KnownHostRecord] {
        var seen = Set<TrustKey>()
        return data.split(separator: 0x0A, omittingEmptySubsequences: false).enumerated().compactMap { index, bytes in
            let line = String(decoding: bytes, as: UTF8.self)
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard let first = fields.first, !first.hasPrefix("#") else { return nil }
            let marker = first.hasPrefix("@") ? String(first) : nil
            let body = marker == nil ? fields[...] : fields.dropFirst()
            let hosts = body.first.map { $0.split(separator: ",").map(String.init) } ?? []
            let keyType = body.dropFirst().first.map(String.init) ?? ""
            let encoded = body.dropFirst(2).first.map(String.init)
            let blob = encoded.flatMap { Data(base64Encoded: $0) }
            var wire = blob.map { SSHWireReader($0) }
            let validBlob = !keyType.isEmpty && (try? wire?.readString()) == keyType && (wire?.remaining ?? 0) > 0
            let comment = body.dropFirst(3).joined(separator: " ")
            let certificate = (marker == nil && keyType.hasSuffix("-cert-v01@openssh.com"))
                ? encoded.flatMap { try? OpenSSHKeyCodec.parseCertificateLine("\(keyType) \($0)", kind: .host).info } : nil
            let kind: KnownHostRecord.Kind
            switch marker {
            case "@cert-authority": kind = .authority
            case "@revoked": kind = .revoked
            case nil where certificate != nil: kind = .certificate
            case nil where validBlob && !keyType.hasSuffix("-cert-v01@openssh.com"): kind = .hostKey
            default: kind = .unrecognized
            }
            var isDuplicate = false
            if (kind == .hostKey || kind == .certificate), let blob {
                let key = TrustKey(hosts: hosts, keyType: keyType, key: blob)
                isDuplicate = !seen.insert(key).inserted
            }
            return KnownHostRecord(id: index + 1, hosts: hosts, kind: kind, keyType: keyType,
                                   fingerprint: validBlob ? blob.map(SSHFingerprint.sha256) : nil,
                                   comment: kind == .unrecognized ? line : comment,
                                   expiresAt: certificate?.validBefore, isDuplicate: isDuplicate)
        }
    }
}
