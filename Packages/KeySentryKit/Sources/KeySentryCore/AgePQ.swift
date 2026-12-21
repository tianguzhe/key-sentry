import CMLKEM
import CryptoKit
import Foundation
import KeySentryAgeWire

/// Errors from the age post-quantum (`mlkem768x25519`) identity implementation.
public enum AgePQError: Error, Equatable, Sendable {
    /// The identity seed is not exactly 32 bytes.
    case invalidSeed
    /// A stanza tagged `mlkem768x25519` violates the format (wrong argument count, non-canonical base64, wrong
    /// lengths). Per the age spec this indicates an invalid header and must be reported, not silently skipped.
    case malformedStanza(String)
    /// mlkem-native reported a failure that cannot happen for a well-formed key (e.g. secret key self-check).
    case primitiveFailure(String)
}

/// Outcome of trial-unwrapping one recipient stanza with one identity.
public enum AgePQUnwrapResult: Equatable, Sendable {
    /// The stanza was addressed to this identity; carries the 16-byte age file key.
    case fileKey(Data)
    /// Well-formed `mlkem768x25519` stanza, but AEAD authentication failed: it belongs to another identity.
    case notAddressedToIdentity
    /// Not an `mlkem768x25519` stanza. The age spec requires identities to ignore unknown stanza types.
    case unsupportedStanzaType
}

/// age `mlkem768x25519` identities: X-Wing (draft-connolly-cfrg-xwing-kem) wrapped in HPKE base mode with
/// HKDF-SHA256 and ChaCha20-Poly1305, as specified by c2sp.org/age.
///
/// ML-KEM-768, SHAKE256 and SHA3-256 come from the vendored mlkem-native (`CMLKEM`); X25519, HKDF and
/// ChaCha20-Poly1305 come from CryptoKit, all available on macOS 14. CryptoKit's own X-Wing would require
/// macOS 26, which is why it is used only as a test oracle.
public enum AgePQ {
    public static let stanzaType = "mlkem768x25519"
    public static let seedByteCount = 32
    public static let publicKeyByteCount = 1216
    public static let encapsulatedKeyByteCount = 1120
    public static let fileKeyByteCount = 16

    static let hpkeInfo = Data("age-encryption.org/mlkem768x25519".utf8)
    /// HPKE identifiers: X-Wing (0x647a), HKDF-SHA256 (0x0001), ChaCha20Poly1305 (0x0003).
    static let hpkeSuiteID = Data("HPKE".utf8) + Data([0x64, 0x7A, 0x00, 0x01, 0x00, 0x03])
    /// X-Wing combiner label `\./` `/^\` (hex 5c2e2f2f5e5c).
    static let xWingLabel: [UInt8] = [0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C]

    private static let mlkemPublicKeyByteCount = Int(CMLKEM768_PUBLICKEYBYTES)
    private static let mlkemSecretKeyByteCount = Int(CMLKEM768_SECRETKEYBYTES)
    private static let mlkemCiphertextByteCount = Int(CMLKEM768_CIPHERTEXTBYTES)

    /// The 1216-byte X-Wing encapsulation key (`age1pq1…` payload) for a 32-byte identity seed.
    public static func publicKey(seed: Data) throws -> Data {
        var key = try ExpandedKey(seed: seed)
        defer { key.wipe() }
        return Data(key.mlkemPublicKey) + key.x25519PublicKey
    }

    /// Trial-unwraps one recipient stanza.
    ///
    /// - Parameters:
    ///   - arguments: The stanza arguments including the type, e.g. `["mlkem768x25519", "<base64 enc>"]`.
    ///   - body: The decoded stanza body.
    ///   - seed: The 32-byte identity seed.
    /// - Throws: `AgePQError.malformedStanza` for an `mlkem768x25519` stanza that breaks the spec's MUST rules;
    ///   `AgePQError.invalidSeed` for a bad seed.
    public static func unwrap(arguments: [String], body: Data, seed: Data) throws -> AgePQUnwrapResult {
        guard arguments.first == stanzaType else { return .unsupportedStanzaType }
        guard arguments.count == 2 else {
            throw AgePQError.malformedStanza("需要 2 个参数，实际为 \(arguments.count) 个")
        }
        guard let enc = AgeBase64.decodeCanonical(arguments[1]), enc.count == encapsulatedKeyByteCount else {
            throw AgePQError.malformedStanza("封装密钥不是 \(encapsulatedKeyByteCount) 字节的规范 Base64")
        }
        // The spec requires the length check before decrypting, to avoid partitioning-oracle attacks.
        guard body.count == fileKeyByteCount + 16 else {
            throw AgePQError.malformedStanza("正文长度应为 \(fileKeyByteCount + 16) 字节，实际为 \(body.count) 字节")
        }

        var sharedSecret = try decapsulate(encapsulatedKey: enc, seed: seed)
        defer { sharedSecret.resetBytes() }
        guard let fileKey = try openBase(sharedSecret: sharedSecret, ciphertext: body) else {
            return .notAddressedToIdentity
        }
        return .fileKey(fileKey)
    }

    // MARK: - X-Wing

    /// X-Wing Decapsulate (draft-connolly-cfrg-xwing-kem §5.5). Returns the 32-byte shared secret.
    static func decapsulate(encapsulatedKey enc: Data, seed: Data) throws -> [UInt8] {
        precondition(enc.count == encapsulatedKeyByteCount)
        var key = try ExpandedKey(seed: seed)
        defer { key.wipe() }

        let ctM = [UInt8](enc.prefix(mlkemCiphertextByteCount))
        let ctX = enc.suffix(32)

        var ssM = [UInt8](repeating: 0, count: Int(CMLKEM768_SHAREDSECRETBYTES))
        defer { ssM.resetBytes() }
        // ML-KEM decapsulation uses implicit rejection: a tampered ct_M yields a pseudorandom secret, so the
        // failure surfaces later as an AEAD error. A non-zero return only means the secret key is inconsistent.
        let rc = cmlkem768_dec(&ssM, ctM, key.mlkemSecretKey)
        guard rc == 0 else { throw AgePQError.primitiveFailure("ML-KEM 解封装失败（\(rc)）") }

        let xPrivate = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: key.x25519SecretKey)
        // A low-order or identity X25519 share yields an all-zero secret. X-Wing itself does not check this,
        // but age (and the CCTV vectors) require rejecting it as an invalid header rather than a non-match.
        // CryptoKit already throws for it; the explicit check keeps the guarantee if that behavior changes.
        let lowOrder = AgePQError.malformedStanza("封装密钥中的 X25519 部分是低阶点")
        var ssX: [UInt8]
        do {
            let xPeer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ctX)
            ssX = try xPrivate.sharedSecretFromKeyAgreement(with: xPeer).withUnsafeBytes { [UInt8]($0) }
        } catch {
            throw lowOrder
        }
        defer { ssX.resetBytes() }
        guard ssX.reduce(0, |) != 0 else { throw lowOrder }

        var combinerInput = ssM + ssX + [UInt8](ctX) + [UInt8](key.x25519PublicKey) + xWingLabel
        defer { combinerInput.resetBytes() }
        var shared = [UInt8](repeating: 0, count: 32)
        cmlkem_sha3_256(&shared, combinerInput, combinerInput.count)
        return shared
    }

    /// The X-Wing decapsulation key expanded from its 32-byte seed (draft §5.2 `expandDecapsulationKey`).
    /// Never persisted or transmitted: the draft forbids exchanging expanded keys between implementations.
    private struct ExpandedKey {
        let mlkemPublicKey: [UInt8]
        var mlkemSecretKey: [UInt8]
        var x25519SecretKey: [UInt8]
        let x25519PublicKey: Data

        init(seed: Data) throws {
            guard seed.count == AgePQ.seedByteCount else { throw AgePQError.invalidSeed }
            let seedBytes = [UInt8](seed)
            var expanded = [UInt8](repeating: 0, count: 96)
            defer { expanded.resetBytes() }
            cmlkem_shake256(&expanded, expanded.count, seedBytes, seedBytes.count)

            var pk = [UInt8](repeating: 0, count: AgePQ.mlkemPublicKeyByteCount)
            var sk = [UInt8](repeating: 0, count: AgePQ.mlkemSecretKeyByteCount)
            // coins = d || z = expanded[0:64], matching ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64]).
            var coins = [UInt8](expanded[0 ..< 64])
            defer { coins.resetBytes() }
            let rc = cmlkem768_keypair_derand(&pk, &sk, coins)
            guard rc == 0 else {
                sk.resetBytes()
                throw AgePQError.primitiveFailure("ML-KEM 密钥生成失败（\(rc)）")
            }

            let xSecret = [UInt8](expanded[64 ..< 96])
            let xPrivate = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: xSecret)
            mlkemPublicKey = pk
            mlkemSecretKey = sk
            x25519SecretKey = xSecret
            x25519PublicKey = xPrivate.publicKey.rawRepresentation
        }

        mutating func wipe() {
            mlkemSecretKey.resetBytes()
            x25519SecretKey.resetBytes()
        }
    }

    // MARK: - HPKE (RFC 9180) base mode, Open only

    /// HPKE OpenBase for sequence number 0 with empty AAD. Returns nil when authentication fails.
    static func openBase(sharedSecret: [UInt8], ciphertext: Data) throws -> Data? {
        let pskIDHash = labeledExtract(salt: Data(), label: "psk_id_hash", ikm: Data())
        let infoHash = labeledExtract(salt: Data(), label: "info_hash", ikm: hpkeInfo)
        let context = Data([0x00]) + pskIDHash + infoHash // mode_base
        let secret = labeledExtract(salt: Data(sharedSecret), label: "secret", ikm: Data())
        let key = labeledExpand(prk: secret, label: "key", info: context, length: 32)
        let baseNonce = labeledExpand(prk: secret, label: "base_nonce", info: context, length: 12)

        let tagStart = ciphertext.index(ciphertext.endIndex, offsetBy: -16)
        let box = try ChaChaPoly.SealedBox(
            nonce: ChaChaPoly.Nonce(data: baseNonce),
            ciphertext: ciphertext[ciphertext.startIndex ..< tagStart],
            tag: ciphertext[tagStart...]
        )
        do {
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: Data())
        } catch CryptoKitError.authenticationFailure {
            return nil
        }
    }

    private static func labeledExtract(salt: Data, label: String, ikm: Data) -> Data {
        let labeled = Data("HPKE-v1".utf8) + hpkeSuiteID + Data(label.utf8) + ikm
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: labeled), salt: salt)
        return Data(prk)
    }

    private static func labeledExpand(prk: Data, label: String, info: Data, length: Int) -> Data {
        let labeledInfo = Data([UInt8(length >> 8), UInt8(length & 0xFF)]) + Data("HPKE-v1".utf8) + hpkeSuiteID
            + Data(label.utf8) + info
        let okm = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: labeledInfo, outputByteCount: length)
        return okm.withUnsafeBytes { Data($0) }
    }
}
