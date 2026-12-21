import CryptoKit
import Foundation
import KeySentryAgeWire

/// Failures reading an age file, in the categories of the age test suite (C2SP CCTV `expect:` values).
public enum AgeFileError: Error, Equatable, Sendable, LocalizedError {
    /// The header is not well-formed, including invalid `scrypt` stanzas and work factors above the limit.
    case malformedHeader(String)
    /// The header is fine but no stanza could be unwrapped. For passphrase files this means a wrong passphrase.
    case noMatch
    /// A file key was unwrapped but the header MAC does not verify: the header was tampered with.
    case headerMACMismatch
    /// The STREAM payload is truncated, reordered or tampered with. No plaintext is released.
    case corruptPayload(String)
    /// ASCII-armored (`-----BEGIN AGE ENCRYPTED FILE-----`) input, which KeySentry does not read.
    case armorUnsupported

    public var errorDescription: String? {
        switch self {
        case let .malformedHeader(detail): "age 文件头无效：\(detail)"
        case .noMatch: "口令错误，或文件不是用口令加密的"
        case .headerMACMismatch: "age 文件头校验失败，文件可能被篡改"
        case let .corruptPayload(detail): "age 文件内容损坏：\(detail)"
        case .armorUnsupported: "暂不支持 ASCII armor 格式的 age 文件，请使用二进制格式（加密时不加 -a）"
        }
    }
}

/// age v1 files protected by a passphrase (the `scrypt` recipient), plus the shared STREAM payload format.
/// KeySentry uses this only for passphrase-protected identity files; it never decrypts user data itself.
public enum AgeFile {
    /// age's default and `age -p`'s work factor.
    public static let defaultScryptWorkFactor = 18
    /// Upper bound accepted when reading. scrypt needs 128 * 8 * 2^logN bytes, so 20 caps a crafted file at
    /// 1 GiB (age itself allows 22, i.e. 4 GiB, which is too much to allocate inside a long-running app).
    public static let maxScryptWorkFactor = 20

    static let chunkSize = 64 * 1024
    private static let tagSize = 16
    private static let scryptLabel = Array("age-encryption.org/v1/scrypt".utf8)

    // MARK: - Decrypt

    /// Decrypts a passphrase-protected age file entirely in memory.
    public static func decrypt(_ file: Data, passphrase: String) throws -> Data {
        guard !file.starts(with: Data("-----BEGIN AGE ENCRYPTED FILE-----".utf8)) else {
            throw AgeFileError.armorUnsupported
        }
        let header: AgeHeader
        do { header = try AgeHeader.parse(file) } catch let AgeHeaderError.malformed(detail) {
            throw AgeFileError.malformedHeader(detail)
        }
        guard var fileKey = try unwrapScrypt(header.stanzas, passphrase: passphrase) else { throw AgeFileError.noMatch }
        defer { fileKey.resetBytes() }
        guard verifyMAC(header, fileKey: Data(fileKey)) else { throw AgeFileError.headerMACMismatch }
        return try decryptPayload(file[(file.startIndex + header.payloadOffset)...], fileKey: Data(fileKey))
    }

    /// Unwraps the file key from a header's `scrypt` stanza. Returns nil when there is no scrypt stanza or the
    /// passphrase is wrong.
    static func unwrapScrypt(_ stanzas: [AgeStanza], passphrase: String) throws -> [UInt8]? {
        let scrypt = stanzas.filter { $0.arguments.first == "scrypt" }
        guard let stanza = scrypt.first else { return nil }
        // A passphrase stanza must stand alone so a file "encrypted with a password" is authenticated by it.
        guard stanzas.count == 1 else { throw AgeFileError.malformedHeader("scrypt stanza 不能与其他 stanza 并存") }
        guard stanza.arguments.count == 3 else { throw AgeFileError.malformedHeader("scrypt stanza 参数个数错误") }
        guard let salt = AgeBase64.decodeCanonical(stanza.arguments[1]), salt.count == 16 else {
            throw AgeFileError.malformedHeader("scrypt 盐值无效")
        }
        let workFactorText = stanza.arguments[2]
        // ^[1-9][0-9]*$, checked textually first so huge values cannot overflow the conversion.
        guard let first = workFactorText.utf8.first, (0x31 ... 0x39).contains(first),
              workFactorText.utf8.allSatisfy({ (0x30 ... 0x39).contains($0) }), workFactorText.count <= 2,
              let workFactor = Int(workFactorText)
        else { throw AgeFileError.malformedHeader("scrypt work factor 格式错误") }
        guard workFactor <= maxScryptWorkFactor else {
            throw AgeFileError.malformedHeader("scrypt work factor \(workFactor) 超过上限 \(maxScryptWorkFactor)")
        }
        guard stanza.body.count == 32 else { throw AgeFileError.malformedHeader("scrypt stanza 正文长度错误") }

        var password = Array(passphrase.utf8)
        defer { password.resetBytes() }
        var wrapKey = try Scrypt.derive(password: password, salt: scryptLabel + salt, logN: workFactor, r: 8, p: 1,
                                        length: 32)
        defer { wrapKey.resetBytes() }
        let box = try ChaChaPoly.SealedBox(combined: Data(count: 12) + stanza.body)
        do {
            return try Array(ChaChaPoly.open(box, using: SymmetricKey(data: wrapKey)))
        } catch CryptoKitError.authenticationFailure {
            return nil
        }
    }

    static func verifyMAC(_ header: AgeHeader, fileKey: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(header.mac, authenticating: header.macInput, using: macKey(fileKey))
    }

    private static func macKey(_ fileKey: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: fileKey), salt: Data(),
                               info: Data("header".utf8), outputByteCount: 32)
    }

    /// Decrypts the STREAM payload (16-byte nonce followed by 64 KiB ChaCha20-Poly1305 chunks).
    /// All-or-nothing: on any failure no plaintext is returned.
    static func decryptPayload(_ payload: Data, fileKey: Data) throws -> Data {
        // The age test suite classifies a missing or short nonce as a header failure, not a payload failure.
        guard payload.count >= 16 else { throw AgeFileError.malformedHeader("缺少 payload nonce") }
        let nonce = payload.prefix(16)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: fileKey), salt: nonce,
                                         info: Data("payload".utf8), outputByteCount: 32)
        var position = payload.startIndex + 16
        guard position < payload.endIndex else { throw AgeFileError.corruptPayload("没有任何数据块") }

        var plaintext = Data()
        var counter: UInt64 = 0
        while position < payload.endIndex {
            let remaining = payload.endIndex - position
            // A chunk is final iff nothing follows it; a full-size final chunk is allowed.
            let isFinal = remaining <= chunkSize + tagSize
            let length = isFinal ? remaining : chunkSize + tagSize
            guard length >= tagSize else { throw AgeFileError.corruptPayload("数据块缺少认证标签") }
            let chunk = payload[position ..< position + length]
            let opened: Data
            do {
                opened = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: chunkNonce(counter, final: isFinal) + chunk),
                                             using: key)
            } catch {
                throw AgeFileError.corruptPayload("第 \(counter + 1) 个数据块认证失败")
            }
            // Only an otherwise empty payload may end with an empty chunk.
            if isFinal, opened.isEmpty, counter > 0 { throw AgeFileError.corruptPayload("末尾数据块为空") }
            plaintext.append(opened)
            position += length
            counter += 1
        }
        return plaintext
    }

    /// 11-byte big-endian counter followed by the last-chunk flag.
    private static func chunkNonce(_ counter: UInt64, final: Bool) -> Data {
        var nonce = Data(count: 3)
        nonce.append(contentsOf: withUnsafeBytes(of: counter.bigEndian) { Array($0) })
        nonce.append(final ? 1 : 0)
        return nonce
    }

    // MARK: - Encrypt

    /// Encrypts `plaintext` to a passphrase, producing a standard age v1 file that `age -d` can read.
    public static func encrypt(_ plaintext: Data, passphrase: String,
                               workFactor: Int = defaultScryptWorkFactor) throws -> Data
    {
        precondition((1 ... maxScryptWorkFactor).contains(workFactor))
        var fileKey = try Array(VaultCrypto.randomBytes(16))
        defer { fileKey.resetBytes() }
        let salt = try VaultCrypto.randomBytes(16)

        var password = Array(passphrase.utf8)
        defer { password.resetBytes() }
        var wrapKey = try Scrypt.derive(password: password, salt: scryptLabel + salt, logN: workFactor, r: 8, p: 1,
                                        length: 32)
        defer { wrapKey.resetBytes() }
        let wrapped = try ChaChaPoly.seal(fileKey, using: SymmetricKey(data: wrapKey), nonce: ChaChaPoly.Nonce(data: Data(count: 12)))
        let stanza = AgeStanza(arguments: ["scrypt", AgeBase64.encode(salt), String(workFactor)],
                               body: wrapped.ciphertext + wrapped.tag)

        let headerText = AgeHeader.versionLine + "\n" + stanza.encoded + "---"
        let mac = HMAC<SHA256>.authenticationCode(for: Data(headerText.utf8), using: macKey(Data(fileKey)))
        var file = Data((headerText + " " + AgeBase64.encode(Data(mac)) + "\n").utf8)

        let nonce = try VaultCrypto.randomBytes(16)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: Data(fileKey)), salt: nonce,
                                         info: Data("payload".utf8), outputByteCount: 32)
        file.append(nonce)
        var offset = plaintext.startIndex
        var counter: UInt64 = 0
        repeat {
            let end = min(offset + chunkSize, plaintext.endIndex)
            let isFinal = end == plaintext.endIndex
            let sealed = try ChaChaPoly.seal(plaintext[offset ..< end], using: key,
                                             nonce: ChaChaPoly.Nonce(data: chunkNonce(counter, final: isFinal)))
            file.append(sealed.ciphertext)
            file.append(sealed.tag)
            offset = end
            counter += 1
        } while offset < plaintext.endIndex
        return file
    }
}
