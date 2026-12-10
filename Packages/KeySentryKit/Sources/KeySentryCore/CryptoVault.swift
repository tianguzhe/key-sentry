import CArgon2
import CryptoKit
import Darwin
import Foundation
import Security

public enum VaultError: Error, LocalizedError, Sendable {
    case alreadyExists
    case vaultNotFound
    case locked
    case invalidPasswordOrCorrupted
    case invalidEnvelope(String)
    case kdfFailed(Int32)
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .alreadyExists: return "保险库已存在"
        case .vaultNotFound: return "未找到保险库文件"
        case .locked: return "保险库当前处于锁定状态，请先解锁"
        case .invalidPasswordOrCorrupted: return "主密码错误或密文校验失败"
        case .invalidEnvelope(let msg): return "保险库文件格式无效：\(msg)"
        case .kdfFailed(let code): return "Argon2id 密钥派生失败（错误码 \(code)）"
        case .ioFailed(let msg): return "文件读写失败：\(msg)"
        }
    }
}

public struct Argon2Parameters: Codable, Sendable, Equatable {
    public var memoryKiB: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32

    public static let standard = Argon2Parameters(
        memoryKiB: 65_536, // 64 MiB
        iterations: 3,
        parallelism: 1
    )

    public static let fastForTests = Argon2Parameters(
        memoryKiB: 8_192,
        iterations: 2,
        parallelism: 1
    )

    public init(memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }
}

public struct VaultEnvelope: Codable, Sendable, Equatable {
    public var magic: String
    public var formatVersion: Int
    public var purpose: String
    public var vaultID: UUID
    public var kdf: Argon2Parameters
    public var salt: Data
    public var nonce: Data
    public var ciphertext: Data
    public var tag: Data
    public var exportedAt: Date?

    public static let magicHeader = "KEYSENTRY-VAULT"
}

public enum VaultCrypto {
    public static func randomBytes(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buf -> OSStatus in
            guard let base = buf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            throw VaultError.ioFailed("无法生成安全随机数（\(status)）")
        }
        return data
    }

    /// Allowed bounds when opening an untrusted `.keysentry` or vault file so a crafted header cannot trigger OOM or hang.
    public static let minMemoryKiB: UInt32 = 8_192        // 8 MiB (matches fastForTests)
    public static let maxMemoryKiB: UInt32 = 524_288      // 512 MiB
    public static let maxIterations: UInt32 = 20
    public static let maxParallelism: UInt32 = 16

    public static func validateKDF(_ params: Argon2Parameters, saltLength: Int) throws {
        guard (minMemoryKiB...maxMemoryKiB).contains(params.memoryKiB) else {
            throw VaultError.invalidEnvelope("Argon2 内存参数 \(params.memoryKiB) KiB 超出允许范围（\(minMemoryKiB)–\(maxMemoryKiB)）")
        }
        guard (1...maxIterations).contains(params.iterations) else {
            throw VaultError.invalidEnvelope("Argon2 迭代次数 \(params.iterations) 超出允许范围（1–\(maxIterations)）")
        }
        guard (1...maxParallelism).contains(params.parallelism) else {
            throw VaultError.invalidEnvelope("Argon2 并行度 \(params.parallelism) 超出允许范围（1–\(maxParallelism)）")
        }
        guard (8...64).contains(saltLength) else {
            throw VaultError.invalidEnvelope("盐值长度 \(saltLength) 无效")
        }
    }

    public static func deriveKey(
        password: String,
        salt: Data,
        params: Argon2Parameters = .standard
    ) throws -> SymmetricKey {
        try validateKDF(params, saltLength: salt.count)
        var pwdBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var output = [UInt8](repeating: 0, count: 32)
        defer {
            pwdBytes.resetBytes()
            output.resetBytes()
        }
        let rc: Int32 = pwdBytes.withUnsafeBufferPointer { pwdPtr in
            saltBytes.withUnsafeBufferPointer { saltPtr in
                output.withUnsafeMutableBufferPointer { outPtr in
                    argon2id_hash_raw(
                        params.iterations,
                        params.memoryKiB,
                        params.parallelism,
                        pwdPtr.baseAddress,
                        pwdPtr.count,
                        saltPtr.baseAddress,
                        saltPtr.count,
                        outPtr.baseAddress,
                        outPtr.count
                    )
                }
            }
        }
        guard rc == 0 else {
            throw VaultError.kdfFailed(rc)
        }
        return SymmetricKey(data: output)
    }

    private static func aad(formatVersion: Int, purpose: String, vaultID: UUID) -> Data {
        Data("keysentry|\(purpose)|\(formatVersion)|\(vaultID.uuidString)".utf8)
    }

    public static func seal(
        payload: VaultPayload,
        password: String,
        vaultID: UUID,
        purpose: String = "vault",
        kdf: Argon2Parameters = .standard
    ) throws -> VaultEnvelope {
        let salt = try randomBytes(16)
        let key = try deriveKey(password: password, salt: salt, params: kdf)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let plaintext = try encoder.encode(payload)
        let authData = aad(formatVersion: 1, purpose: purpose, vaultID: vaultID)
        let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: authData)
        return VaultEnvelope(
            magic: VaultEnvelope.magicHeader,
            formatVersion: 1,
            purpose: purpose,
            vaultID: vaultID,
            kdf: kdf,
            salt: salt,
            nonce: Data(sealed.nonce),
            ciphertext: sealed.ciphertext,
            tag: sealed.tag,
            exportedAt: purpose == "export" ? Date() : nil
        )
    }

    public static func open(
        envelope: VaultEnvelope,
        password: String,
        expectedPurpose: String? = nil
    ) throws -> VaultPayload {
        try openReturningKey(envelope: envelope, password: password, expectedPurpose: expectedPurpose).payload
    }

    /// Like `open`, but also returns the derived key so callers that keep the vault unlocked don't have to run
    /// Argon2id (64 MiB, deliberately slow) a second time.
    static func openReturningKey(
        envelope: VaultEnvelope,
        password: String,
        expectedPurpose: String? = nil
    ) throws -> (payload: VaultPayload, key: SymmetricKey) {
        guard envelope.magic == VaultEnvelope.magicHeader, envelope.formatVersion == 1 else {
            throw VaultError.invalidEnvelope("不兼容的文件魔数或版本")
        }
        if let expectedPurpose, envelope.purpose != expectedPurpose {
            throw VaultError.invalidEnvelope("文件用途不匹配（期望 \(expectedPurpose)，实际 \(envelope.purpose)）")
        }
        let key = try deriveKey(password: password, salt: envelope.salt, params: envelope.kdf)
        let authData = aad(formatVersion: envelope.formatVersion, purpose: envelope.purpose, vaultID: envelope.vaultID)
        let nonce: AES.GCM.Nonce
        do {
            nonce = try AES.GCM.Nonce(data: envelope.nonce)
        } catch {
            throw VaultError.invalidEnvelope("Nonce 长度无效")
        }
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: envelope.ciphertext, tag: envelope.tag)
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(box, using: key, authenticating: authData)
        } catch {
            throw VaultError.invalidPasswordOrCorrupted
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try decoder.decode(VaultPayload.self, from: plaintext), key)
    }

    public static func sealWithKey(
        payload: VaultPayload,
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        kdf: Argon2Parameters = .standard
    ) throws -> VaultEnvelope {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let plaintext = try encoder.encode(payload)
        let authData = aad(formatVersion: 1, purpose: "vault", vaultID: vaultID)
        let sealed = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: authData)
        return VaultEnvelope(
            magic: VaultEnvelope.magicHeader,
            formatVersion: 1,
            purpose: "vault",
            vaultID: vaultID,
            kdf: kdf,
            salt: salt,
            nonce: Data(sealed.nonce),
            ciphertext: sealed.ciphertext,
            tag: sealed.tag,
            exportedAt: nil
        )
    }
}

public actor VaultStore {
    public let vaultURL: URL
    public let kdfParameters: Argon2Parameters

    private var vaultID: UUID?
    private var salt: Data?
    private var activeKDF: Argon2Parameters?
    private var activeKey: SymmetricKey?
    private var payload: VaultPayload?

    public init(vaultURL: URL = KeySentryPaths.vaultFileURL, kdfParameters: Argon2Parameters = .standard) {
        self.vaultURL = vaultURL
        self.kdfParameters = kdfParameters
    }

    public var isInitialized: Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    public var isUnlocked: Bool {
        activeKey != nil && payload != nil
    }

    public func createNew(masterPassword: String) throws -> VaultPayload {
        guard !isInitialized else { throw VaultError.alreadyExists }
        let id = UUID()
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultCrypto.deriveKey(password: masterPassword, salt: salt, params: kdfParameters)
        let initial = VaultPayload()
        let envelope = try VaultCrypto.sealWithKey(
            payload: initial,
            symmetricKey: key,
            salt: salt,
            vaultID: id,
            kdf: kdfParameters
        )
        try writeEnvelope(envelope)
        self.vaultID = id
        self.salt = salt
        self.activeKDF = kdfParameters
        self.activeKey = key
        self.payload = initial
        return initial
    }

    public func unlock(masterPassword: String) throws -> VaultPayload {
        let envelope = try readEnvelope(from: vaultURL)
        let (opened, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        self.vaultID = envelope.vaultID
        self.salt = envelope.salt
        self.activeKDF = envelope.kdf
        self.activeKey = key
        self.payload = opened
        return opened
    }

    public func lock() {
        self.activeKDF = nil
        self.activeKey = nil
        self.payload = nil
    }

    public func currentPayload() throws -> VaultPayload {
        guard let payload else { throw VaultError.locked }
        return payload
    }

    public func update(_ transform: @Sendable (inout VaultPayload) throws -> Void) throws -> VaultPayload {
        guard var current = payload, let activeKey, let salt, let vaultID else {
            throw VaultError.locked
        }
        try transform(&current)
        current.updatedAt = Date()
        let envelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        try writeEnvelope(envelope)
        self.payload = current
        return current
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String) throws {
        let current = try unlock(masterPassword: currentPassword)
        let newID = self.vaultID ?? UUID()
        let newSalt = try VaultCrypto.randomBytes(16)
        let newKey = try VaultCrypto.deriveKey(password: newPassword, salt: newSalt, params: kdfParameters)
        let envelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: newKey,
            salt: newSalt,
            vaultID: newID,
            kdf: kdfParameters
        )
        try writeEnvelope(envelope)
        self.vaultID = newID
        self.salt = newSalt
        self.activeKDF = kdfParameters
        self.activeKey = newKey
        self.payload = current
    }

    /// Exports the entire vault (or selected keys/hosts) as a high-strength `.keysentry` encrypted bundle.
    public func exportEncryptedBundle(
        to destinationURL: URL,
        exportPassword: String,
        selectedKeyIDs: Set<UUID>? = nil
    ) throws {
        guard let current = payload, let vaultID else { throw VaultError.locked }
        var exportPayload = current
        if let selectedKeyIDs {
            exportPayload.keys = current.keys.filter { selectedKeyIDs.contains($0.id) }
            exportPayload.hosts = current.hosts.filter { h in
                guard let kid = h.keyID else { return false }
                return selectedKeyIDs.contains(kid)
            }
            exportPayload.gitRoutes = current.gitRoutes.filter { selectedKeyIDs.contains($0.keyID) }
            exportPayload.auditLog = []
            exportPayload.rotationPlans = current.rotationPlans.filter {
                selectedKeyIDs.contains($0.oldKeyID) && selectedKeyIDs.contains($0.newKeyID)
            }
        }
        let envelope = try VaultCrypto.seal(
            payload: exportPayload,
            password: exportPassword,
            vaultID: vaultID,
            purpose: "export",
            kdf: kdfParameters
        )
        try writeEnvelope(envelope, to: destinationURL)
    }

    /// Imports keys and hosts from an encrypted `.keysentry` bundle, deduplicating by SHA-256 fingerprint.
    /// Bundles are untrusted input: keys are re-parsed and self-tested (recomputing public blobs/fingerprints/lines),
    /// and hosts failing `ManagedHost.validate()` are dropped and counted in `skippedHosts`.
    public func importEncryptedBundle(from sourceURL: URL, exportPassword: String) throws -> (addedKeys: Int, addedHosts: Int, skippedHosts: Int) {
        let envelope = try readEnvelope(from: sourceURL)
        let imported = try VaultCrypto.open(envelope: envelope, password: exportPassword, expectedPurpose: "export")
        guard var current = payload, let activeKey, let salt, let vaultID else {
            throw VaultError.locked
        }
        var addedKeys = 0
        var addedHosts = 0
        var existingFingerprints = Set(current.keys.map(\.fingerprintSHA256))
        var keyIDRemap: [UUID: UUID] = [:]
        let verifiedKeys = Self.sanitizeImportedKeys(imported.keys)
        for key in verifiedKeys {
            if let match = current.keys.first(where: { $0.fingerprintSHA256 == key.fingerprintSHA256 }) {
                keyIDRemap[key.id] = match.id
            } else if existingFingerprints.insert(key.fingerprintSHA256).inserted {
                current.keys.append(key)
                keyIDRemap[key.id] = key.id
                addedKeys += 1
            }
        }
        var existingAliases = Set(current.hosts.map(\.alias))
        let (safeHosts, skippedHosts) = Self.partitionSafeHosts(imported.hosts)
        let validKeyIDs = Set(current.keys.map(\.id))
        for var host in safeHosts {
            if let kid = host.keyID {
                if let mapped = keyIDRemap[kid] {
                    host.keyID = mapped
                } else if !validKeyIDs.contains(kid) {
                    host.keyID = nil
                }
            }
            if existingAliases.insert(host.alias).inserted {
                current.hosts.append(host)
                addedHosts += 1
            }
        }
        var existingRouteKeys = Set(current.gitRoutes.map(\.routeKey))
        for var route in imported.gitRoutes {
            guard (try? route.validate()) != nil else { continue }
            if let mapped = keyIDRemap[route.keyID] {
                route.keyID = mapped
            } else if !validKeyIDs.contains(route.keyID) {
                continue
            }
            if existingRouteKeys.insert(route.routeKey).inserted {
                current.gitRoutes.append(route)
            }
        }
        current.updatedAt = Date()
        let outEnvelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        try writeEnvelope(outEnvelope)
        self.payload = current
        return (addedKeys, addedHosts, skippedHosts)
    }

    /// Creates a brand new vault directly from an encrypted `.keysentry` backup (migration to a new Mac).
    /// Keys are re-validated via sign/verify self-test and hosts failing `ManagedHost.validate()` are dropped.
    public func restoreNewVault(from sourceURL: URL, exportPassword: String, newMasterPassword: String) throws -> (payload: VaultPayload, skippedHosts: Int) {
        guard !isInitialized else { throw VaultError.alreadyExists }
        let envelope = try readEnvelope(from: sourceURL)
        var restored = try VaultCrypto.open(envelope: envelope, password: exportPassword, expectedPurpose: "export")
        restored.keys = Self.sanitizeImportedKeys(restored.keys)
        let validKeyIDs = Set(restored.keys.map(\.id))
        let (safeHosts, skippedHosts) = Self.partitionSafeHosts(restored.hosts)
        var seenAliases = Set<String>()
        restored.hosts = safeHosts.compactMap { host in
            guard seenAliases.insert(host.alias).inserted else { return nil }
            var copy = host
            if let kid = copy.keyID, !validKeyIDs.contains(kid) {
                copy.keyID = nil
            }
            return copy
        }
        var seenRouteKeys = Set<String>()
        restored.gitRoutes = restored.gitRoutes.compactMap { route in
            guard (try? route.validate()) != nil,
                  validKeyIDs.contains(route.keyID),
                  seenRouteKeys.insert(route.routeKey).inserted else {
                return nil
            }
            return route
        }
        let validHostIDs = Set(restored.hosts.map(\.id))
        restored.rotationPlans = restored.rotationPlans.compactMap { plan in
            guard validKeyIDs.contains(plan.oldKeyID), validKeyIDs.contains(plan.newKeyID) else {
                return nil
            }
            var copy = plan
            copy.targets = plan.targets.map { t in
                var tc = t
                if let hid = tc.hostID, !validHostIDs.contains(hid) {
                    tc.hostID = nil
                }
                return tc
            }
            return copy
        }
        let id = envelope.vaultID
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultCrypto.deriveKey(password: newMasterPassword, salt: salt, params: kdfParameters)
        let vaultEnv = try VaultCrypto.sealWithKey(
            payload: restored,
            symmetricKey: key,
            salt: salt,
            vaultID: id,
            kdf: kdfParameters
        )
        try writeEnvelope(vaultEnv)
        self.vaultID = id
        self.salt = salt
        self.activeKDF = kdfParameters
        self.activeKey = key
        self.payload = restored
        return (restored, skippedHosts)
    }

    /// Re-parses and self-tests keys coming from an untrusted `.keysentry` bundle so spoofed fingerprints,
    /// mismatched public/private blobs, injected newlines in `publicKeyLine`, or mismatched certs cannot enter the vault.
    private static func sanitizeImportedKeys(_ keys: [ManagedSSHKey]) -> [ManagedSSHKey] {
        var result: [ManagedSSHKey] = []
        var seenFingerprints = Set<String>()
        for rawKey in keys {
            guard let material = try? OpenSSHKeyCodec.importPrivateKey(rawKey.privateKeyOpenSSH, passphrase: nil),
                  seenFingerprints.insert(material.fingerprintSHA256).inserted else {
                continue
            }
            var verifiedCert: CertificateInfo?
            if let cert = rawKey.certificate,
               let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(cert.rawCertLine),
               parsedCert.innerPublicKeyBlob == material.publicKeyBlob {
                verifiedCert = parsedCert.info
            }
            let safeComment = OpenSSHKeyCodec.sanitizePublicKeyComment(rawKey.comment.isEmpty ? material.comment : rawKey.comment)
            var copy = rawKey
            copy.comment = safeComment
            copy.algorithm = material.algorithm
            copy.fingerprintSHA256 = material.fingerprintSHA256
            copy.publicKeyBlob = material.publicKeyBlob
            copy.publicKeyLine = OpenSSHKeyCodec.formatPublicKeyLine(
                keyType: material.algorithm.sshKeyType,
                blob: material.publicKeyBlob,
                comment: safeComment
            )
            copy.privateKeyOpenSSH = material.normalizedOpenSSHPEM
            copy.certificate = verifiedCert
            result.append(copy)
        }
        return result
    }

    private static func partitionSafeHosts(_ hosts: [ManagedHost]) -> (safe: [ManagedHost], skipped: Int) {
        let safe = hosts.filter { (try? $0.validate()) != nil }
        return (safe, hosts.count - safe.count)
    }

    private func writeEnvelope(_ envelope: VaultEnvelope, to url: URL? = nil) throws {
        let target = url ?? vaultURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Only tighten directory permissions on our own vault directory; never chmod user-chosen export folders (e.g. ~/Desktop).
        if url == nil || dir.standardizedFileURL == vaultURL.deletingLastPathComponent().standardizedFileURL {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(envelope)

        let tmp = dir.appendingPathComponent(".\(target.lastPathComponent).tmp-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw VaultError.ioFailed("无法创建临时文件（目录不可写或磁盘空间不足）：\(dir.path)")
        }
        do {
            _ = try FileManager.default.replaceItemAt(target, withItemAt: tmp)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
        } catch {
            try? FileManager.default.removeItem(at: tmp)
            throw VaultError.ioFailed(error.localizedDescription)
        }
    }

    private func readEnvelope(from url: URL) throws -> VaultEnvelope {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw VaultError.vaultNotFound
        }
        let data = try Data(contentsOf: url)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(VaultEnvelope.self, from: data)
        } catch {
            throw VaultError.invalidEnvelope(error.localizedDescription)
        }
    }
}

public enum KeySentryPaths {
    public static var homeDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
    }

    public static var baseDirectory: URL {
        homeDirectory.appendingPathComponent(".keysentry", isDirectory: true)
    }

    public static var vaultFileURL: URL {
        baseDirectory.appendingPathComponent("vault.ks")
    }

    public static var agentSocketURL: URL {
        baseDirectory.appendingPathComponent("agent.sock")
    }

    public static var publicKeysDirectory: URL {
        baseDirectory.appendingPathComponent("pub", isDirectory: true)
    }

    public static var sshDirectory: URL {
        homeDirectory.appendingPathComponent(".ssh", isDirectory: true)
    }

    public static var sshConfigURL: URL {
        sshDirectory.appendingPathComponent("config")
    }

    public static var sshConfigDDirectory: URL {
        sshDirectory.appendingPathComponent("config.d", isDirectory: true)
    }

    public static var managedSSHConfigURL: URL {
        sshConfigDDirectory.appendingPathComponent("keysentry.conf")
    }
}
