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
    /// The password contains characters that platforms encode differently (unpaired surrogates or U+FFFD).
    case invalidPasswordEncoding
    case kdfFailed(Int32)
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .inUse: "另一份 KeySentry 正在使用此文件，请切换到已打开的应用"
        case .protectedDestination: "此位置用于当前保险库，请另选导出文件"
        case .alreadyExists: "保险库已存在"
        case .vaultNotFound: "未找到保险库文件"
        case .locked: "保险库当前处于锁定状态，请先解锁"
        case .invalidPasswordOrCorrupted: "主密码错误或密文校验失败"
        case .wrongBackupPassword: "备份密码错误，或备份文件已损坏。请输入导出这份备份时设置的密码，它不是保险库的登录密码。"
        case .notABackup(.missing): "找不到所选的备份文件，它可能已被移动或删除"
        case .notABackup(.vaultFile):
            "所选文件是 KeySentry 保险库本身（vault.ks），不能直接恢复。请在原电脑的「安全中心 › 备份与恢复」中导出 .keysentry 备份后选择它"
        case .notABackup(.foreignFile): "所选文件不是 KeySentry 迁移备份，请选择导出的 .keysentry 文件"
        case let .invalidEnvelope(msg): "保险库文件格式无效：\(msg)"
        case .invalidPasswordEncoding: "主密码包含无效字符（如替换字符 U+FFFD），请重新输入"
        case let .kdfFailed(code): "Argon2id 密钥派生失败（错误码 \(code)）"
        case let .ioFailed(msg): "文件读写失败：\(msg)"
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
    ) throws -> Data {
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
        // Frozen: the v2 AAD must stay byte-identical to what older releases computed, so no milliseconds here.
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(header)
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
        encoder.dateEncodingStrategy = .iso8601Milliseconds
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
        decoder.dateDecodingStrategy = .iso8601Milliseconds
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
        let authData: Data = if envelope.formatVersion == 1 {
            legacyAAD(formatVersion: envelope.formatVersion, purpose: envelope.purpose, vaultID: envelope.vaultID)
        } else {
            try authenticatedAAD(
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
        encoder.dateEncodingStrategy = .iso8601Milliseconds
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
        let authData = try authenticatedAAD(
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
