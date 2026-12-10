import CArgon2
import CryptoKit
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

    public static func deriveKey(
        password: String,
        salt: Data,
        params: Argon2Parameters = .standard
    ) throws -> SymmetricKey {
        let pwdBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var output = [UInt8](repeating: 0, count: 32)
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
        let key = SymmetricKey(data: output)
        for i in output.indices { output[i] = 0 }
        return key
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
        self.activeKey = key
        self.payload = initial
        return initial
    }

    public func unlock(masterPassword: String) throws -> VaultPayload {
        let envelope = try readEnvelope(from: vaultURL)
        let (opened, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        self.vaultID = envelope.vaultID
        self.salt = envelope.salt
        self.activeKey = key
        self.payload = opened
        return opened
    }

    public func lock() {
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
            kdf: kdfParameters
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
            exportPayload.auditLog = []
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
    /// Bundles are untrusted input: hosts failing `ManagedHost.validate()` are dropped and counted in `skippedHosts`.
    public func importEncryptedBundle(from sourceURL: URL, exportPassword: String) throws -> (addedKeys: Int, addedHosts: Int, skippedHosts: Int) {
        let envelope = try readEnvelope(from: sourceURL)
        let imported = try VaultCrypto.open(envelope: envelope, password: exportPassword, expectedPurpose: "export")
        guard var current = payload, let activeKey, let salt, let vaultID else {
            throw VaultError.locked
        }
        var addedKeys = 0
        var addedHosts = 0
        let existingFingerprints = Set(current.keys.map(\.fingerprintSHA256))
        var keyIDRemap: [UUID: UUID] = [:]
        for key in imported.keys {
            if let match = current.keys.first(where: { $0.fingerprintSHA256 == key.fingerprintSHA256 }) {
                keyIDRemap[key.id] = match.id
            } else if !existingFingerprints.contains(key.fingerprintSHA256) {
                current.keys.append(key)
                keyIDRemap[key.id] = key.id
                addedKeys += 1
            }
        }
        let existingAliases = Set(current.hosts.map(\.alias))
        let (safeHosts, skippedHosts) = Self.partitionSafeHosts(imported.hosts)
        for var host in safeHosts {
            if let kid = host.keyID, let mapped = keyIDRemap[kid] {
                host.keyID = mapped
            }
            if !existingAliases.contains(host.alias) {
                current.hosts.append(host)
                addedHosts += 1
            }
        }
        current.updatedAt = Date()
        let outEnvelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: kdfParameters
        )
        try writeEnvelope(outEnvelope)
        self.payload = current
        return (addedKeys, addedHosts, skippedHosts)
    }

    /// Creates a brand new vault directly from an encrypted `.keysentry` backup (migration to a new Mac).
    /// Hosts failing `ManagedHost.validate()` are dropped (see `importEncryptedBundle`).
    public func restoreNewVault(from sourceURL: URL, exportPassword: String, newMasterPassword: String) throws -> (payload: VaultPayload, skippedHosts: Int) {
        guard !isInitialized else { throw VaultError.alreadyExists }
        let envelope = try readEnvelope(from: sourceURL)
        var restored = try VaultCrypto.open(envelope: envelope, password: exportPassword, expectedPurpose: "export")
        let (safeHosts, skippedHosts) = Self.partitionSafeHosts(restored.hosts)
        restored.hosts = safeHosts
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
        self.activeKey = key
        self.payload = restored
        return (restored, skippedHosts)
    }

    private static func partitionSafeHosts(_ hosts: [ManagedHost]) -> (safe: [ManagedHost], skipped: Int) {
        let safe = hosts.filter { (try? $0.validate()) != nil }
        return (safe, hosts.count - safe.count)
    }

    private func writeEnvelope(_ envelope: VaultEnvelope, to url: URL? = nil) throws {
        let target = url ?? vaultURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(envelope)

        let tmp = dir.appendingPathComponent(".\(target.lastPathComponent).tmp-\(UUID().uuidString)")
        FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600])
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
