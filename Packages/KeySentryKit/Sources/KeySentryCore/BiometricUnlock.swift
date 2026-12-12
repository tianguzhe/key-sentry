import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum BiometricUnlockError: Error, LocalizedError, Sendable, Equatable {
    /// Touch ID unlock has not been turned on for this vault.
    case notEnabled
    /// The user dismissed the Touch ID sheet or chose to type the master password instead.
    case cancelled
    /// The stored wrap can no longer open the vault: fingerprints were added or removed (the Secure Enclave key is
    /// bound to the enrolled set), or the vault was re-keyed. The wrap must be discarded and re-created.
    case invalidated
    case unavailable(String)

    public var errorDescription: String? {
        switch self {
        case .notEnabled: return "尚未开启 Touch ID 解锁"
        case .cancelled: return "已取消 Touch ID"
        case .invalidated: return "Touch ID 设置已变化，Touch ID 解锁已自动关闭。请用主密码解锁后重新开启。"
        case let .unavailable(reason): return reason
        }
    }
}

/// Whether this Mac can use Touch ID unlock right now (sensor present, fingers enrolled, not locked out).
public enum BiometricAvailability: Sendable, Equatable {
    case available
    case unavailable(String)

    public static var current: BiometricAvailability {
        guard SecureEnclave.isAvailable else { return .unavailable("此 Mac 没有安全隔区，无法使用 Touch ID 解锁") }
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return .available }
        switch (error as? LAError)?.code {
        case .biometryNotEnrolled: return .unavailable("尚未在「系统设置 › 触控 ID 与密码」中录入指纹")
        case .biometryLockout: return .unavailable("Touch ID 已被锁定，请先用登录密码解锁 Mac")
        default: return .unavailable("此 Mac 不支持 Touch ID")
        }
    }
}

/// Produces the recipient key a vault key is wrapped to. Production uses a Secure Enclave key whose use requires
/// the currently enrolled fingerprints; tests substitute a software key because biometry cannot be automated.
public struct BiometricKeySealer: Sendable {
    let makeRecipient: @Sendable () throws -> (publicKey: P256.KeyAgreement.PublicKey, storedKey: Data)

    public static let secureEnclave = BiometricKeySealer {
        var error: Unmanaged<CFError>?
        // .biometryCurrentSet: enrolling or removing a finger permanently invalidates the key, so a fingerprint
        // added later (which only needs the login password) can never open the vault.
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error
        ) else {
            throw BiometricUnlockError.unavailable("无法创建 Touch ID 访问控制：\(error?.takeRetainedValue().localizedDescription ?? "未知错误")")
        }
        do {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            return (key.publicKey, key.dataRepresentation)
        } catch {
            throw BiometricUnlockError.unavailable("无法在安全隔区中创建密钥：\(error.localizedDescription)")
        }
    }

    static func software(_ key: P256.KeyAgreement.PrivateKey) -> BiometricKeySealer {
        BiometricKeySealer { (key.publicKey, key.rawRepresentation) }
    }
}

/// The vault key, sealed (ECIES-style) to a Secure Enclave key. Stored next to the vault; on its own it is useless
/// without this Mac's Secure Enclave and a matching fingerprint.
///
/// Binding: `vaultID` + `salt` identify the exact master-password derivation the key came from. A password change
/// or restore gives the vault a new salt, so a stale wrap is detected before any decryption is attempted.
public struct BiometricKeyWrap: Codable, Sendable, Equatable {
    static let currentVersion = 1
    private static let info = Data("KeySentry biometric unlock v1".utf8)

    let version: Int
    let vaultID: UUID
    let salt: Data
    /// Secure Enclave `dataRepresentation`: an opaque handle only this Mac's enclave can use.
    let recipientKey: Data
    let ephemeralPublicKey: Data
    let sealedKey: Data

    static func seal(_ key: SymmetricKey, vaultID: UUID, salt: Data, sealer: BiometricKeySealer) throws -> BiometricKeyWrap {
        let recipient = try sealer.makeRecipient()
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient.publicKey)
        let ephemeralPublic = ephemeral.publicKey.x963Representation
        let wrapKey = derive(secret, vaultID: vaultID, salt: salt, ephemeralPublic: ephemeralPublic)
        let sealed = try key.withUnsafeBytes { raw in
            try AES.GCM.seal(Data(raw), using: wrapKey, authenticating: aad(vaultID: vaultID, salt: salt))
        }
        guard let combined = sealed.combined else { throw BiometricUnlockError.unavailable("无法封装保险库密钥") }
        return BiometricKeyWrap(version: currentVersion, vaultID: vaultID, salt: salt, recipientKey: recipient.storedKey,
                                ephemeralPublicKey: ephemeralPublic, sealedKey: combined)
    }

    /// Shows the Touch ID sheet, then recovers the vault key inside the Secure Enclave.
    /// - Throws: `.cancelled` when the user dismisses the sheet or picks the password fallback; `.invalidated`
    ///   when the enclave key no longer works (fingerprint set changed); `.unavailable` for lockout and the like.
    public func unwrap(reason: String) async throws -> SymmetricKey {
        let context = LAContext()
        context.localizedFallbackTitle = "输入主密码"
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch let error as LAError {
            switch error.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback: throw BiometricUnlockError.cancelled
            case .biometryLockout: throw BiometricUnlockError.unavailable("Touch ID 已被锁定，请输入主密码")
            case .biometryNotEnrolled: throw BiometricUnlockError.invalidated
            default: throw BiometricUnlockError.unavailable("Touch ID 验证失败：\(error.localizedDescription)")
            }
        }
        // The context is already authenticated, so the enclave does not prompt a second time. A failure here
        // after a successful scan means the key was invalidated by a fingerprint change.
        do {
            let recipient = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: recipientKey,
                                                                           authenticationContext: context)
            return try unwrap { try recipient.sharedSecretFromKeyAgreement(with: $0) }
        } catch {
            throw BiometricUnlockError.invalidated
        }
    }

    func unwrap(agreement: (P256.KeyAgreement.PublicKey) throws -> SharedSecret) throws -> SymmetricKey {
        guard version == Self.currentVersion else { throw BiometricUnlockError.invalidated }
        let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
        let wrapKey = try Self.derive(agreement(ephemeral), vaultID: vaultID, salt: salt, ephemeralPublic: ephemeralPublicKey)
        let opened = try AES.GCM.open(AES.GCM.SealedBox(combined: sealedKey), using: wrapKey,
                                      authenticating: Self.aad(vaultID: vaultID, salt: salt))
        return SymmetricKey(data: opened)
    }

    private static func derive(_ secret: SharedSecret, vaultID: UUID, salt: Data, ephemeralPublic: Data) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt,
                                       sharedInfo: info + aad(vaultID: vaultID, salt: salt) + ephemeralPublic,
                                       outputByteCount: 32)
    }

    private static func aad(vaultID: UUID, salt: Data) -> Data {
        Data(vaultID.uuidString.utf8) + salt
    }
}
