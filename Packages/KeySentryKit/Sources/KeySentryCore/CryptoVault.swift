import CArgon2
import CryptoKit
import Darwin
import Foundation
import Security

public enum VaultError: Error, LocalizedError, Sendable, Equatable {
    /// Why a file chosen as a migration backup cannot be one.
    public enum NotABackupReason: Sendable, Equatable {
        case missing, vaultFile, foreignFile
    }

    case inUse
    case protectedDestination
    case alreadyExists
    case vaultNotFound
    case locked
    case invalidPasswordOrCorrupted
    /// A backup is sealed with the password chosen at export, which users easily confuse with the master password.
    case wrongBackupPassword
    case notABackup(NotABackupReason)
    case invalidEnvelope(String)
    case kdfFailed(Int32)
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .inUse: return "另一份 KeySentry 正在使用此文件，请切换到已打开的应用"
        case .protectedDestination: return "此位置用于当前保险库，请另选导出文件"
        case .alreadyExists: return "保险库已存在"
        case .vaultNotFound: return "未找到保险库文件"
        case .locked: return "保险库当前处于锁定状态，请先解锁"
        case .invalidPasswordOrCorrupted: return "主密码错误或密文校验失败"
        case .wrongBackupPassword: return "备份密码错误，或备份文件已损坏。请输入导出这份备份时设置的密码，它不是保险库的登录密码。"
        case .notABackup(.missing): return "找不到所选的备份文件，它可能已被移动或删除"
        case .notABackup(.vaultFile):
            return "所选文件是 KeySentry 保险库本身（vault.ks），不能直接恢复。请在原电脑的「备份与导出」中导出 .keysentry 备份后选择它"
        case .notABackup(.foreignFile): return "所选文件不是 KeySentry 迁移备份，请选择导出的 .keysentry 文件"
        case let .invalidEnvelope(msg): return "保险库文件格式无效：\(msg)"
        case let .kdfFailed(code): return "Argon2id 密钥派生失败（错误码 \(code)）"
        case let .ioFailed(msg): return "文件读写失败：\(msg)"
        }
    }
}

public struct Argon2Parameters: Codable, Sendable, Equatable {
    public var memoryKiB: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32

    public static let standard = Argon2Parameters(
        memoryKiB: 65536, // 64 MiB
        iterations: 3,
        parallelism: 1
    )

    public static let fastForTests = Argon2Parameters(
        memoryKiB: 8192,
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
    public static let currentFormatVersion = 2
    public static let maxEnvelopeBytes = 64 * 1024 * 1024

    private struct AuthenticatedHeader: Codable {
        let magic: String
        let formatVersion: Int
        let purpose: String
        let vaultID: UUID
        let kdf: Argon2Parameters
        let salt: Data
        let exportedAt: Date?
    }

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
    public static let minMemoryKiB: UInt32 = 8192 // 8 MiB (matches fastForTests)
    public static let maxMemoryKiB: UInt32 = 524_288 // 512 MiB
    public static let maxIterations: UInt32 = 20
    public static let maxParallelism: UInt32 = 16

    public static func validateKDF(_ params: Argon2Parameters, saltLength: Int) throws {
        guard (minMemoryKiB ... maxMemoryKiB).contains(params.memoryKiB) else {
            throw VaultError.invalidEnvelope("Argon2 内存参数 \(params.memoryKiB) KiB 超出允许范围（\(minMemoryKiB)–\(maxMemoryKiB)）")
        }
        guard (1 ... maxIterations).contains(params.iterations) else {
            throw VaultError.invalidEnvelope("Argon2 迭代次数 \(params.iterations) 超出允许范围（1–\(maxIterations)）")
        }
        guard (1 ... maxParallelism).contains(params.parallelism) else {
            throw VaultError.invalidEnvelope("Argon2 并行度 \(params.parallelism) 超出允许范围（1–\(maxParallelism)）")
        }
        guard (8 ... 64).contains(saltLength) else {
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

    private static func legacyAAD(formatVersion: Int, purpose: String, vaultID: UUID) -> Data {
        Data("keysentry|\(purpose)|\(formatVersion)|\(vaultID.uuidString)".utf8)
    }

    private static func authenticatedAAD(
        magic: String,
        formatVersion: Int,
        purpose: String,
        vaultID: UUID,
        kdf: Argon2Parameters,
        salt: Data,
        exportedAt: Date?
    ) -> Data {
        let header = AuthenticatedHeader(
            magic: magic,
            formatVersion: formatVersion,
            purpose: purpose,
            vaultID: vaultID,
            kdf: kdf,
            salt: salt,
            exportedAt: exportedAt
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return try! encoder.encode(header)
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
        return try sealEncodedData(
            plaintext,
            symmetricKey: key,
            salt: salt,
            vaultID: vaultID,
            purpose: purpose,
            kdf: kdf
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
        let key = try deriveKey(password: password, salt: envelope.salt, params: envelope.kdf)
        return try (openWithKey(envelope: envelope, symmetricKey: key, expectedPurpose: expectedPurpose), key)
    }

    static func openWithKey(
        envelope: VaultEnvelope,
        symmetricKey: SymmetricKey,
        expectedPurpose: String? = nil
    ) throws -> VaultPayload {
        let plaintext = try openDataWithKey(envelope: envelope, symmetricKey: symmetricKey, expectedPurpose: expectedPurpose)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(VaultPayload.self, from: plaintext)
        } catch {
            throw VaultError.invalidPasswordOrCorrupted
        }
    }

    static func openDataReturningKey(
        envelope: VaultEnvelope,
        password: String,
        expectedPurpose: String? = nil
    ) throws -> (data: Data, key: SymmetricKey) {
        let key = try deriveKey(password: password, salt: envelope.salt, params: envelope.kdf)
        return try (openDataWithKey(envelope: envelope, symmetricKey: key, expectedPurpose: expectedPurpose), key)
    }

    static func openDataWithKey(
        envelope: VaultEnvelope,
        symmetricKey: SymmetricKey,
        expectedPurpose: String? = nil
    ) throws -> Data {
        guard envelope.magic == VaultEnvelope.magicHeader,
              (1 ... currentFormatVersion).contains(envelope.formatVersion)
        else {
            throw VaultError.invalidEnvelope("不兼容的文件魔数或版本")
        }
        if let expectedPurpose, envelope.purpose != expectedPurpose {
            throw VaultError.invalidEnvelope("文件用途不匹配（期望 \(expectedPurpose)，实际 \(envelope.purpose)）")
        }
        guard envelope.nonce.count == 12, envelope.tag.count == 16 else {
            throw VaultError.invalidEnvelope("Nonce 或认证标签长度无效")
        }
        let authData: Data
        if envelope.formatVersion == 1 {
            authData = legacyAAD(formatVersion: envelope.formatVersion, purpose: envelope.purpose, vaultID: envelope.vaultID)
        } else {
            authData = authenticatedAAD(
                magic: envelope.magic,
                formatVersion: envelope.formatVersion,
                purpose: envelope.purpose,
                vaultID: envelope.vaultID,
                kdf: envelope.kdf,
                salt: envelope.salt,
                exportedAt: envelope.exportedAt
            )
        }
        let nonce: AES.GCM.Nonce
        do {
            nonce = try AES.GCM.Nonce(data: envelope.nonce)
        } catch {
            throw VaultError.invalidEnvelope("Nonce 长度无效")
        }
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: envelope.ciphertext, tag: envelope.tag)
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(box, using: symmetricKey, authenticating: authData)
        } catch {
            throw VaultError.invalidPasswordOrCorrupted
        }
        return plaintext
    }

    public static func sealWithKey(
        payload: VaultPayload,
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        kdf: Argon2Parameters = .standard
    ) throws -> VaultEnvelope {
        try validateKDF(kdf, saltLength: salt.count)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let plaintext = try encoder.encode(payload)
        return try sealEncodedData(
            plaintext,
            symmetricKey: symmetricKey,
            salt: salt,
            vaultID: vaultID,
            purpose: "vault",
            kdf: kdf
        )
    }

    static func sealDataWithKey(
        _ data: Data,
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        purpose: String,
        kdf: Argon2Parameters
    ) throws -> VaultEnvelope {
        try validateKDF(kdf, saltLength: salt.count)
        return try sealEncodedData(
            data,
            symmetricKey: symmetricKey,
            salt: salt,
            vaultID: vaultID,
            purpose: purpose,
            kdf: kdf
        )
    }

    private static func sealEncodedData(
        _ plaintext: Data,
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        purpose: String,
        kdf: Argon2Parameters
    ) throws -> VaultEnvelope {
        let formatVersion = currentFormatVersion
        let exportedAt = purpose == "export" ? Date() : nil
        let authData = authenticatedAAD(
            magic: VaultEnvelope.magicHeader,
            formatVersion: formatVersion,
            purpose: purpose,
            vaultID: vaultID,
            kdf: kdf,
            salt: salt,
            exportedAt: exportedAt
        )
        let sealed = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: authData)
        return VaultEnvelope(
            magic: VaultEnvelope.magicHeader,
            formatVersion: formatVersion,
            purpose: purpose,
            vaultID: vaultID,
            kdf: kdf,
            salt: salt,
            nonce: Data(sealed.nonce),
            ciphertext: sealed.ciphertext,
            tag: sealed.tag,
            exportedAt: exportedAt
        )
    }
}

public struct BackupImportReport: Sendable {
    public fileprivate(set) var addedKeys = 0
    public fileprivate(set) var addedHosts = 0
    public fileprivate(set) var duplicateKeys: [String] = []
    public fileprivate(set) var duplicateHosts: [String] = []
    public fileprivate(set) var failedKeys: [String] = []
    public fileprivate(set) var failedHosts: [String] = []
    public fileprivate(set) var notes: [String] = []

    public var summary: String {
        "密钥：成功 \(addedKeys)，重复 \(duplicateKeys.count)，失败 \(failedKeys.count)；主机：成功 \(addedHosts)，重复 \(duplicateHosts.count)，失败 \(failedHosts.count)"
    }

    public var details: [String] {
        failedKeys.map { "密钥失败 · " + $0 } + failedHosts.map { "主机失败 · " + $0 }
            + duplicateKeys.map { "重复密钥 · " + $0 } + duplicateHosts.map { "重复主机 · " + $0 } + notes
    }
}

private struct AuditJournalPayload: Codable, Sendable {
    let version: Int
    let vaultID: UUID
    let entries: [SigningAuditEntry]
}

public actor VaultStore {
    public let vaultURL: URL
    public let kdfParameters: Argon2Parameters

    private let auditJournalURL: URL
    private let biometricWrapURL: URL
    private var writerLease: ExclusiveFileLease?
    private var vaultID: UUID?
    private var salt: Data?
    private var activeKDF: Argon2Parameters?
    private var activeKey: SymmetricKey?
    private var payload: VaultPayload?

    public init(vaultURL: URL = KeySentryPaths.vaultFileURL, kdfParameters: Argon2Parameters = .standard) {
        let resolvedVaultURL = vaultURL.resolvingSymlinksInPath().standardizedFileURL
        self.vaultURL = resolvedVaultURL
        self.kdfParameters = kdfParameters
        auditJournalURL = resolvedVaultURL.appendingPathExtension("audit-journal")
        biometricWrapURL = resolvedVaultURL.appendingPathExtension("touchid")
    }

    // MARK: Touch ID unlock

    public var isBiometricUnlockEnabled: Bool {
        FileManager.default.fileExists(atPath: biometricWrapURL.path)
    }

    /// Wraps the vault key to a new Secure Enclave key. Requires an unlocked session *and* the master password,
    /// so a passer-by at an unlocked Mac cannot switch the vault to Touch ID on their own.
    public func enableBiometricUnlock(masterPassword: String, sealer: BiometricKeySealer = .secureEnclave) throws {
        guard isUnlocked else { throw VaultError.locked }
        let envelope = try readEnvelope(from: vaultURL)
        let (_, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        let wrap = try BiometricKeyWrap.seal(key, vaultID: envelope.vaultID, salt: envelope.salt, sealer: sealer)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try AtomicFileWriter.write(encoder.encode(wrap), to: biometricWrapURL, permissions: 0o600)
    }

    public func disableBiometricUnlock() throws {
        guard isBiometricUnlockEnabled else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: biometricWrapURL)
    }

    /// Reads the wrap for the current vault. A wrap made for an earlier master password (different salt) or another
    /// vault is deleted here, before Touch ID is ever shown, and reported as `.invalidated`.
    public func biometricUnlockWrap() throws -> BiometricKeyWrap {
        guard isBiometricUnlockEnabled else { throw BiometricUnlockError.notEnabled }
        let wrap: BiometricKeyWrap
        do {
            wrap = try JSONDecoder().decode(BiometricKeyWrap.self, from: Data(contentsOf: biometricWrapURL))
        } catch {
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        let envelope = try readEnvelope(from: vaultURL)
        guard wrap.vaultID == envelope.vaultID, wrap.salt == envelope.salt else {
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        return wrap
    }

    /// Unlocks with a key recovered through Touch ID. The key is the same Argon2id output the master password
    /// yields, so the session is indistinguishable from a password unlock.
    public func unlock(biometricKey key: SymmetricKey) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let envelope = try readEnvelope(from: vaultURL)
        let opened: VaultPayload
        do {
            opened = try VaultCrypto.openWithKey(envelope: envelope, symmetricKey: key, expectedPurpose: "vault")
        } catch VaultError.invalidPasswordOrCorrupted {
            // Salt matched but the key does not open the vault: the wrap is not trustworthy, so drop it.
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        vaultID = envelope.vaultID
        salt = envelope.salt
        activeKDF = envelope.kdf
        activeKey = key
        writerLease = lease
        payload = opened
        return opened
    }

    public var isInitialized: Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    public var isUnlocked: Bool {
        activeKey != nil && payload != nil
    }

    /// Persists pending audit entries in a separate envelope so a failed Vault write does not lose them on restart.
    public func writeAuditJournal(_ entries: [SigningAuditEntry]) throws {
        guard let activeKey, let salt, let vaultID, let activeKDF else { throw VaultError.locked }
        guard entries.count <= 1000 else {
            throw VaultError.ioFailed("待保存的签名审计记录过多")
        }
        guard !entries.isEmpty else {
            try clearAuditJournal()
            return
        }
        let payload = AuditJournalPayload(version: 1, vaultID: vaultID, entries: entries)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let envelope = try VaultCrypto.sealDataWithKey(
            encoder.encode(payload),
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            purpose: "audit-journal",
            kdf: activeKDF
        )
        try writeEnvelope(envelope, to: auditJournalURL)
    }

    public func readAuditJournal() throws -> [SigningAuditEntry] {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return [] }
        let envelope = try readEnvelope(from: auditJournalURL)
        guard envelope.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计 journal 不属于当前保险库")
        }
        let data = try VaultCrypto.openDataWithKey(
            envelope: envelope,
            symmetricKey: activeKey,
            expectedPurpose: "audit-journal"
        )
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let journal = try decoder.decode(AuditJournalPayload.self, from: data)
        guard journal.version == 1, journal.vaultID == vaultID, journal.entries.count <= 1000 else {
            throw VaultError.invalidEnvelope("审计 journal 版本或大小无效")
        }
        return journal.entries
    }

    public func clearAuditJournal() throws {
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: auditJournalURL)
    }

    public func createNew(masterPassword: String) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        guard !isInitialized else { throw VaultError.alreadyExists }
        try clearAuditJournal()
        try disableBiometricUnlock()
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
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        writerLease = lease
        payload = initial
        return initial
    }

    public func unlock(masterPassword: String) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let envelope = try readEnvelope(from: vaultURL)
        let (opened, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        vaultID = envelope.vaultID
        salt = envelope.salt
        activeKDF = envelope.kdf
        activeKey = key
        writerLease = lease
        payload = opened
        return opened
    }

    public func lock() {
        activeKDF = nil
        activeKey = nil
        payload = nil
        writerLease = nil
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
        payload = current
        return current
    }

    /// Serialize deletion with key removal and vault locking.
    public func removeMigratedFile(at url: URL, snapshot: KeyFileSnapshot, fingerprint: String,
                                   validateConfiguration: @Sendable () throws -> Void = {}) throws
    {
        guard let payload else { throw VaultError.locked }
        guard payload.keys.contains(where: { $0.fingerprintSHA256 == fingerprint }) else {
            throw VaultError.ioFailed("保险库中未找到对应私钥，已保留原文件")
        }
        try validateConfiguration()
        try snapshot.remove(at: url, fingerprint: fingerprint)
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String) throws {
        let current = try unlock(masterPassword: currentPassword)
        let newID = vaultID ?? UUID()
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
        // The wrap holds the old key; the new salt already makes it unusable, deleting it just says so plainly.
        try? disableBiometricUnlock()
        vaultID = newID
        salt = newSalt
        activeKDF = kdfParameters
        activeKey = newKey
        payload = current
    }

    public nonisolated func validateExportDestination(_ destination: URL) throws {
        let path = destination.resolvingSymlinksInPath().standardizedFileURL.path
        var item = stat()
        let exists = stat(path, &item) == 0
        for protected in [vaultURL, ExclusiveFileLease.lockURL(for: vaultURL)] {
            var original = stat()
            if path == protected.path || (exists && stat(protected.path, &original) == 0
                && original.st_dev == item.st_dev && original.st_ino == item.st_ino)
            {
                throw VaultError.protectedDestination
            }
        }
    }

    /// Exports the entire vault (or selected keys/hosts) as a high-strength `.keysentry` encrypted bundle.
    public func exportEncryptedBundle(
        to destinationURL: URL,
        exportPassword: String,
        selectedKeyIDs: Set<UUID>? = nil
    ) throws {
        guard let current = payload, let vaultID else { throw VaultError.locked }
        try validateExportDestination(destinationURL)
        var exportPayload = current
        exportPayload.verifiedSSHIdentities = []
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
    /// and hosts failing `ManagedHost.validate()` are dropped and listed in `BackupImportReport.failedHosts`.
    public func importEncryptedBundleWithReport(from sourceURL: URL, exportPassword: String, localSSHHosts: [ManagedHost] = []) throws -> BackupImportReport {
        guard var current = payload, let activeKey, let salt, let vaultID else { throw VaultError.locked }
        let imported = try openBackup(at: sourceURL, password: exportPassword).payload
        var report = BackupImportReport()
        _ = Self.mergeRecords(imported, into: &current, localSSHHosts: localSSHHosts, report: &report)
        current.updatedAt = Date()
        let outEnvelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        try writeEnvelope(outEnvelope)
        payload = current
        return report
    }

    /// Creates a brand new vault directly from an encrypted `.keysentry` backup (migration to a new Mac).
    /// Keys are re-validated via sign/verify self-test and hosts failing `ManagedHost.validate()` are dropped.
    public func restoreNewVaultWithReport(from sourceURL: URL, exportPassword: String, newMasterPassword: String, localSSHHosts: [ManagedHost] = []) throws -> (payload: VaultPayload, report: BackupImportReport) {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        guard !isInitialized else { throw VaultError.alreadyExists }
        try clearAuditJournal()
        try disableBiometricUnlock()
        let (source, sourceVaultID, sourceExportedAt) = try openBackup(at: sourceURL, password: exportPassword)
        var restored = source
        restored.keys = []
        restored.hosts = []
        restored.gitRoutes = []
        restored.verifiedSSHIdentities = []
        var report = BackupImportReport()
        let keyIDs = Self.mergeRecords(source, into: &restored, localSSHHosts: localSSHHosts, report: &report)
        let validHostIDs = Set(restored.hosts.map(\.id))
        restored.rotationPlans = restored.rotationPlans.compactMap { plan in
            guard let oldID = keyIDs[plan.oldKeyID], let newID = keyIDs[plan.newKeyID], oldID != newID else {
                return nil
            }
            var copy = plan
            copy.oldKeyID = oldID
            copy.newKeyID = newID
            copy.targets = plan.targets.map { t in
                var tc = t
                if let hid = tc.hostID, !validHostIDs.contains(hid) {
                    tc.hostID = nil
                }
                return tc
            }
            return copy
        }
        // Every restored key came from this bundle, so it is backed up as of the bundle's own export time.
        restored.lastBackupAt = sourceExportedAt ?? Date()
        restored.backedUpKeyIDs = Set(restored.keys.map(\.id))
        let id = sourceVaultID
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
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        writerLease = lease
        payload = restored
        return (restored, report)
    }

    /// Re-parses and self-tests keys coming from an untrusted `.keysentry` bundle so spoofed fingerprints,
    /// mismatched public/private blobs, injected newlines in `publicKeyLine`, or mismatched certs cannot enter the vault.
    private static func mergeRecords(_ source: VaultPayload, into current: inout VaultPayload, localSSHHosts: [ManagedHost], report: inout BackupImportReport) -> [UUID: UUID] {
        var fingerprints: [String: UUID] = [:]
        for key in current.keys { fingerprints[key.fingerprintSHA256] = key.id }
        let originalIDs = Set(current.keys.map(\.id))
        let incomingIDs = Set(source.keys.map(\.id))
        var usedIDs = originalIDs
        var remapped: [UUID: UUID] = [:]
        for rawKey in source.keys {
            let material: ParsedPrivateKeyMaterial
            do { material = try OpenSSHKeyCodec.importPrivateKey(rawKey.privateKeyOpenSSH, passphrase: nil) }
            catch {
                report.failedKeys.append("\(rawKey.name)（\(error.localizedDescription)）")
                continue
            }
            var verifiedCert: CertificateInfo?
            if let cert = rawKey.certificate,
               let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(cert.rawCertLine),
               parsedCert.innerPublicKeyBlob == material.publicKeyBlob
            {
                verifiedCert = parsedCert.info
            }
            if rawKey.certificate != nil, verifiedCert == nil { report.notes.append("证书校验失败 · " + rawKey.name) }
            if let id = fingerprints[material.fingerprintSHA256] {
                report.duplicateKeys.append(rawKey.name)
                if let existing = current.keys.first(where: { $0.id == id }),
                   let verifiedCert, verifiedCert.rawCertBlob != existing.certificate?.rawCertBlob
                {
                    report.notes.append("「\(existing.name)」的备份证书与本机不同，已保留本机设置。请在密钥详情的「OpenSSH CA 证书」中核对并更新。")
                }
                remapped[rawKey.id] = id
                continue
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
            if usedIDs.contains(copy.id) { copy.id = UUID() }
            usedIDs.insert(copy.id)
            fingerprints[material.fingerprintSHA256] = copy.id
            remapped[rawKey.id] = copy.id
            current.keys.append(copy)
            report.addedKeys += 1
        }
        let localByAlias = Dictionary(grouping: localSSHHosts) { $0.alias.lowercased() }
        var conflictingAliases = Set<String>()
        var aliases = Set(current.hosts.map { $0.alias.lowercased() })
        var hostIDs = Set(current.hosts.map(\.id))
        for var host in source.hosts {
            do { try host.validate() }
            catch {
                report.failedHosts.append("\(host.alias)（\(error.localizedDescription)）")
                continue
            }
            let alias = host.alias.lowercased()
            if let local = localByAlias[alias]?.first(where: {
                $0.hostName.caseInsensitiveCompare(host.hostName) != .orderedSame || $0.user != host.user || $0.port != host.port
            }) {
                conflictingAliases.insert(alias)
                report.failedHosts.append("\(host.alias) · 备份 \(host.user)@\(host.hostName):\(host.port)，本机 \(local.user)@\(local.hostName):\(local.port)。已跳过此主机和密钥绑定，请在 SSH 主机页核对。")
                continue
            }
            guard aliases.insert(host.alias.lowercased()).inserted else {
                report.duplicateHosts.append(host.alias)
                continue
            }
            if let original = host.keyID {
                host.keyID = remapped[original] ?? (!incomingIDs.contains(original) && originalIDs.contains(original) ? original : nil)
                if host.keyID == nil { report.notes.append("关联密钥未恢复 · " + host.alias) }
            }
            if hostIDs.contains(host.id) { host.id = UUID() }
            hostIDs.insert(host.id)
            current.hosts.append(host)
            report.addedHosts += 1
        }
        var routeKeys = Set(current.gitRoutes.map(\.routeKey))
        for var route in source.gitRoutes {
            if conflictingAliases.contains(route.normalizedHost) {
                report.notes.append("已跳过同名主机的 Git 路径路由 · " + route.displayPattern)
                continue
            }
            guard (try? route.validate()) != nil,
                  let keyID = remapped[route.keyID] ?? (!incomingIDs.contains(route.keyID) && originalIDs.contains(route.keyID) ? route.keyID : nil),
                  routeKeys.insert(route.routeKey).inserted else { continue }
            route.keyID = keyID
            current.gitRoutes.append(route)
        }
        return remapped
    }

    private func writeEnvelope(_ envelope: VaultEnvelope, to url: URL? = nil) throws {
        if let url { try validateExportDestination(url) }
        let target = url ?? vaultURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Only tighten directory permissions on our own vault directory; never chmod user-chosen export folders (e.g. ~/Desktop).
        if url == nil || dir.standardizedFileURL == vaultURL.deletingLastPathComponent().standardizedFileURL {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(envelope)
        try AtomicFileWriter.write(data, to: target, permissions: 0o600)
    }

    private func readEnvelope(from url: URL) throws -> VaultEnvelope {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw VaultError.vaultNotFound
        }
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw VaultError.ioFailed("无法读取保险库文件（errno \(errno)）") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG,
              info.st_size >= 0,
              info.st_size <= Int64(VaultCrypto.maxEnvelopeBytes)
        else {
            throw VaultError.invalidEnvelope("文件类型或大小超出允许范围")
        }
        let expectedSize = Int(info.st_size)
        var data = Data(capacity: expectedSize)
        while data.count <= expectedSize {
            let count = min(65536, expectedSize - data.count + 1)
            guard let chunk = try handle.read(upToCount: count), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        guard data.count == expectedSize else {
            throw VaultError.ioFailed("保险库文件在读取期间发生变化，请重试")
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(VaultEnvelope.self, from: data)
        } catch {
            // The decoder's own message is generic system English; the useful fact is that this is not our format.
            throw VaultError.invalidEnvelope("文件内容不是 KeySentry 格式")
        }
    }

    /// Opens a `.keysentry` migration bundle, naming the usual mistakes (wrong file, wrong password) precisely.
    private func openBackup(at url: URL, password: String) throws -> (payload: VaultPayload, vaultID: UUID, exportedAt: Date?) {
        guard FileManager.default.fileExists(atPath: url.path) else { throw VaultError.notABackup(.missing) }
        let envelope: VaultEnvelope
        do {
            envelope = try readEnvelope(from: url)
        } catch VaultError.invalidEnvelope {
            throw VaultError.notABackup(.foreignFile)
        }
        guard envelope.magic == VaultEnvelope.magicHeader else { throw VaultError.notABackup(.foreignFile) }
        guard envelope.purpose == "export" else {
            throw VaultError.notABackup(envelope.purpose == "vault" ? .vaultFile : .foreignFile)
        }
        do {
            return try (VaultCrypto.open(envelope: envelope, password: password, expectedPurpose: "export"),
                        envelope.vaultID, envelope.exportedAt)
        } catch VaultError.invalidPasswordOrCorrupted {
            throw VaultError.wrongBackupPassword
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
}
