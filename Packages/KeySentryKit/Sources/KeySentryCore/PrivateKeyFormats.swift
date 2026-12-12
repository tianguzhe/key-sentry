import CBcryptPBKDF
import CommonCrypto
import CryptoKit
import Foundation
import Security

// Native (in-memory) private key format handling. Nothing in this file writes key material to disk or spawns
// processes: decrypted keys only ever live in process memory, which is what "zero plaintext on disk" requires.

// MARK: - Normalized OpenSSH material builder

extension OpenSSHKeyCodec {
    /// Builds an unencrypted "openssh-key-v1" key (the vault's storage format) from raw key fields.
    /// - Parameters:
    ///   - publicFields: fields after the key-type string in the public key blob.
    ///   - privateFields: fields after the key-type string in the private section (before the comment).
    static func buildMaterial(
        algorithm: KeyAlgorithm,
        keyType: String,
        comment: String,
        publicFields: (inout SSHWireWriter) -> Void,
        privateFields: (inout SSHWireWriter) -> Void
    ) -> ParsedPrivateKeyMaterial {
        var pub = SSHWireWriter()
        pub.writeString(keyType)
        publicFields(&pub)

        let checkInt = UInt32.random(in: 1 ... UInt32.max)
        var priv = SSHWireWriter()
        priv.writeUInt32(checkInt)
        priv.writeUInt32(checkInt)
        priv.writeString(keyType)
        privateFields(&priv)
        priv.writeString(comment)
        padPrivateSection(&priv, blockSize: 8)

        return ParsedPrivateKeyMaterial(
            algorithm: algorithm,
            comment: comment,
            publicKeyBlob: pub.data,
            publicKeyLine: formatPublicKeyLine(keyType: keyType, blob: pub.data, comment: comment),
            fingerprintSHA256: SSHFingerprint.sha256(of: pub.data),
            normalizedOpenSSHPEM: encodeOpenSSHPrivateKeyPEM(publicKeyBlob: pub.data, privateSection: priv.data)
        )
    }

    static func ed25519Material(seed: Data, comment: String) throws -> ParsedPrivateKeyMaterial {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let pubBytes = key.publicKey.rawRepresentation
        return buildMaterial(
            algorithm: .ed25519,
            keyType: "ssh-ed25519",
            comment: comment,
            publicFields: { $0.writeData(pubBytes) },
            privateFields: {
                $0.writeData(pubBytes)
                $0.writeData(key.rawRepresentation + pubBytes) // OpenSSH stores seed || public key
            }
        )
    }

    static func ecdsaMaterial(curve: ECCurve, scalar: Data, comment: String) throws -> ParsedPrivateKeyMaterial {
        let d = try leftPadStrict(scalar, to: curve.scalarLength)
        let q: Data
        switch curve {
        case .p256: q = try P256.Signing.PrivateKey(rawRepresentation: d).publicKey.x963Representation
        case .p384: q = try P384.Signing.PrivateKey(rawRepresentation: d).publicKey.x963Representation
        case .p521: q = try P521.Signing.PrivateKey(rawRepresentation: d).publicKey.x963Representation
        }
        return buildMaterial(
            algorithm: curve.algorithm,
            keyType: curve.sshKeyType,
            comment: comment,
            publicFields: {
                $0.writeString(curve.sshCurveName)
                $0.writeData(q)
            },
            privateFields: {
                $0.writeString(curve.sshCurveName)
                $0.writeData(q)
                $0.writeMPInt(d)
            }
        )
    }

    static func rsaMaterial(_ k: RSAPrivateComponents, comment: String) -> ParsedPrivateKeyMaterial {
        buildMaterial(
            algorithm: .rsa(bits: SSHWireReader.bitLength(ofMagnitude: k.n)),
            keyType: "ssh-rsa",
            comment: comment,
            publicFields: {
                $0.writeMPInt(k.e)
                $0.writeMPInt(k.n)
            },
            privateFields: {
                $0.writeMPInt(k.n)
                $0.writeMPInt(k.e)
                $0.writeMPInt(k.d)
                $0.writeMPInt(k.iqmp)
                $0.writeMPInt(k.p)
                $0.writeMPInt(k.q)
            }
        )
    }

    /// Signs and verifies a random challenge with freshly imported material. Catches internally inconsistent keys
    /// (e.g. garbage that still parsed after decrypting with a wrong passphrase) before they enter the vault.
    static func selfTest(_ material: ParsedPrivateKeyMaterial) throws {
        let challenge = try VaultCrypto.randomBytes(32)
        // 0x02: rsa-sha2-256 for RSA; ignored for other algorithms.
        let sig = try signInMemory(unencryptedOpenSSHPEM: material.normalizedOpenSSHPEM, dataToSign: challenge, flags: 0x02)
        guard SSHSignatureVerifier.verify(signatureBlob: sig, for: challenge, publicKeyBlob: material.publicKeyBlob) else {
            throw SSHKeyCodecError.corruptedKey("私钥自检失败（公私钥不匹配或数据损坏）")
        }
    }
}

enum ECCurve {
    case p256, p384, p521

    var scalarLength: Int {
        switch self {
        case .p256: return 32
        case .p384: return 48
        case .p521: return 66
        }
    }

    var sshCurveName: String {
        switch self {
        case .p256: return "nistp256"
        case .p384: return "nistp384"
        case .p521: return "nistp521"
        }
    }

    var sshKeyType: String { "ecdsa-sha2-\(sshCurveName)" }

    var algorithm: KeyAlgorithm {
        switch self {
        case .p256: return .ecdsaP256
        case .p384: return .ecdsaP384
        case .p521: return .ecdsaP521
        }
    }

    static func from(oid: Data) -> ECCurve? {
        switch [UInt8](oid) {
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]: return .p256 // prime256v1
        case [0x2B, 0x81, 0x04, 0x00, 0x22]: return .p384 // secp384r1
        case [0x2B, 0x81, 0x04, 0x00, 0x23]: return .p521 // secp521r1
        default: return nil
        }
    }

    /// Field primes of the NIST curves, used to recognise explicit (SpecifiedECDomain) parameters as written by
    /// LibreSSL-based ssh-keygen. Matching the prime, not the key length, matters: secp256k1 and brainpoolP256r1
    /// also use 32-byte scalars, and guessing the curve would silently import a different key.
    private static let primes: [(ECCurve, Data)] = [
        (.p256, Data(hex: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")),
        (.p384, Data(hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")),
        (.p521, Data(hex: "01" + String(repeating: "ff", count: 65))),
    ]

    /// ECParameters ::= CHOICE { namedCurve OID, specifiedCurve SEQUENCE { version, fieldID { prime-field OID, p }, … } }
    static func from(parameters r: inout DERReader) throws -> ECCurve {
        if r.peekTag == DERReader.Tag.oid {
            if let curve = try from(oid: r.readOID()) { return curve }
        } else if r.peekTag == DERReader.Tag.sequence {
            var specified = try r.readSequence()
            _ = try specified.readInteger() // version
            var fieldID = try specified.readSequence()
            _ = try fieldID.readOID() // prime-field
            let prime = try fieldID.readInteger()
            if let match = primes.first(where: { $0.1 == prime }) { return match.0 }
        }
        throw SSHKeyCodecError.unsupportedKeyType("EC 曲线（仅支持 NIST P-256 / P-384 / P-521）")
    }
}

struct RSAPrivateComponents {
    var n: Data
    var e: Data
    var d: Data
    var p: Data
    var q: Data
    /// q^-1 mod p (PKCS#1 "coefficient"; OpenSSH "iqmp").
    var iqmp: Data

    /// PKCS#1 RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dP, dQ, qInv }
    init(pkcs1DER: Data) throws {
        var outer = try DERReader.sequence(pkcs1DER)
        _ = try outer.readInteger() // version
        n = try outer.readInteger()
        e = try outer.readInteger()
        d = try outer.readInteger()
        p = try outer.readInteger()
        q = try outer.readInteger()
        _ = try outer.readInteger() // dP
        _ = try outer.readInteger() // dQ
        iqmp = try outer.readInteger()
    }
}

// MARK: - OpenSSH "openssh-key-v1" encryption (bcrypt KDF)

enum OpenSSHCipher {
    enum Mode { case ctr, cbc, gcm }

    struct Spec {
        let name: String
        let keyLength: Int
        let ivLength: Int
        let blockSize: Int
        let authLength: Int
        let mode: Mode
        let algorithm: CCAlgorithm
    }

    /// The format written by "high-strength export".
    static let exportCipher = "aes256-gcm@openssh.com"

    /// Upper bound for bcrypt rounds read from a key file; a crafted file with a huge count would otherwise hang
    /// the app (each round costs roughly 5–10 ms; OpenSSH defaults to 16, careful users pick 100–500).
    static let maxImportRounds: UInt32 = 2048

    static func spec(_ name: String) throws -> Spec {
        let aes = CCAlgorithm(kCCAlgorithmAES)
        switch name {
        case "aes128-ctr": return Spec(name: name, keyLength: 16, ivLength: 16, blockSize: 16, authLength: 0, mode: .ctr, algorithm: aes)
        case "aes192-ctr": return Spec(name: name, keyLength: 24, ivLength: 16, blockSize: 16, authLength: 0, mode: .ctr, algorithm: aes)
        case "aes256-ctr": return Spec(name: name, keyLength: 32, ivLength: 16, blockSize: 16, authLength: 0, mode: .ctr, algorithm: aes)
        case "aes128-cbc": return Spec(name: name, keyLength: 16, ivLength: 16, blockSize: 16, authLength: 0, mode: .cbc, algorithm: aes)
        case "aes192-cbc": return Spec(name: name, keyLength: 24, ivLength: 16, blockSize: 16, authLength: 0, mode: .cbc, algorithm: aes)
        case "aes256-cbc": return Spec(name: name, keyLength: 32, ivLength: 16, blockSize: 16, authLength: 0, mode: .cbc, algorithm: aes)
        case "3des-cbc": return Spec(name: name, keyLength: 24, ivLength: 8, blockSize: 8, authLength: 0, mode: .cbc, algorithm: CCAlgorithm(kCCAlgorithm3DES))
        case "aes128-gcm@openssh.com": return Spec(name: name, keyLength: 16, ivLength: 12, blockSize: 16, authLength: 16, mode: .gcm, algorithm: aes)
        case "aes256-gcm@openssh.com": return Spec(name: name, keyLength: 32, ivLength: 12, blockSize: 16, authLength: 16, mode: .gcm, algorithm: aes)
        default:
            // chacha20-poly1305@openssh.com uses OpenSSH's own ChaCha20 construction, which CryptoKit doesn't expose.
            throw SSHKeyCodecError.unsupportedKeyType(
                "私钥加密算法 \(name)；请先执行 ssh-keygen -p -Z aes256-ctr -f <文件> 转换后再导入"
            )
        }
    }

    static func bcryptPBKDF(passphrase: String, salt: Data, rounds: UInt32, length: Int) throws -> [UInt8] {
        let pass = Array(passphrase.utf8)
        guard !pass.isEmpty else { throw SSHKeyCodecError.wrongPassphrase }
        var out = [UInt8](repeating: 0, count: length)
        let saltBytes = Array(salt)
        let rc = pass.withUnsafeBufferPointer { p in
            p.withMemoryRebound(to: CChar.self) { cp in
                bcrypt_pbkdf(cp.baseAddress, cp.count, saltBytes, saltBytes.count, &out, out.count, rounds)
            }
        }
        guard rc == 0 else { throw SSHKeyCodecError.corruptedKey("bcrypt_pbkdf 参数无效") }
        return out
    }

    /// Encrypts or decrypts `input` (already a multiple of the block size). For GCM, `tag` is the 16-byte tag:
    /// verified on decrypt, produced on encrypt.
    static func crypt(
        _ spec: Spec,
        encrypt: Bool,
        key: [UInt8],
        iv: [UInt8],
        input: Data,
        tag: Data? = nil
    ) throws -> (output: Data, tag: Data?) {
        switch spec.mode {
        case .gcm:
            let symmetric = SymmetricKey(data: key)
            let nonce = try AES.GCM.Nonce(data: iv)
            if encrypt {
                let sealed = try AES.GCM.seal(input, using: symmetric, nonce: nonce)
                return (sealed.ciphertext, sealed.tag)
            }
            guard let tag else { throw SSHKeyCodecError.corruptedKey("缺少 GCM 认证标签") }
            do {
                let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: input, tag: tag)
                return try (AES.GCM.open(box, using: symmetric), nil)
            } catch {
                throw SSHKeyCodecError.wrongPassphrase
            }

        case .ctr, .cbc:
            var cryptor: CCCryptorRef?
            let mode = CCMode(spec.mode == .ctr ? kCCModeCTR : kCCModeCBC)
            // CTR mode in CommonCrypto is always big-endian counter (what OpenSSH uses); no options needed.
            var status = CCCryptorCreateWithMode(
                CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                mode,
                spec.algorithm,
                CCPadding(ccNoPadding),
                iv,
                key,
                key.count,
                nil, 0, 0,
                CCModeOptions(0),
                &cryptor
            )
            guard status == kCCSuccess, let cryptor else {
                throw SSHKeyCodecError.corruptedKey("初始化 \(spec.name) 失败（\(status)）")
            }
            defer { CCCryptorRelease(cryptor) }
            var out = [UInt8](repeating: 0, count: input.count)
            var moved = 0
            status = input.withUnsafeBytes { inBuf in
                CCCryptorUpdate(cryptor, inBuf.baseAddress, inBuf.count, &out, out.count, &moved)
            }
            guard status == kCCSuccess, moved == input.count else {
                throw SSHKeyCodecError.corruptedKey("\(spec.name) 加解密失败（\(status)）")
            }
            return (Data(out), nil)
        }
    }
}

extension OpenSSHKeyCodec {
    /// Decrypts a passphrase-protected "openssh-key-v1" key (binary body, after base64) entirely in memory.
    static func decryptOpenSSHPrivateKey(raw: Data, passphrase: String) throws -> ParsedPrivateKeyMaterial {
        var r = SSHWireReader(raw)
        guard try r.readBytes(15) == Data("openssh-key-v1\0".utf8) else {
            throw SSHKeyCodecError.corruptedKey("缺少 openssh-key-v1 文件头")
        }
        let cipherName = try r.readString()
        let kdfName = try r.readString()
        let kdfOptions = try r.readData()
        guard try r.readUInt32() == 1 else { throw SSHKeyCodecError.corruptedKey("仅支持单密钥文件") }
        let publicKeyBlob = try r.readData()
        // The private section's length prefix covers only the ciphertext; an AEAD tag follows it.
        let encryptedLength = try Int(r.readUInt32())

        guard kdfName == "bcrypt" else { throw SSHKeyCodecError.unsupportedKeyType("密钥派生函数 \(kdfName)") }
        let spec = try OpenSSHCipher.spec(cipherName)
        guard encryptedLength % spec.blockSize == 0, r.remaining >= encryptedLength + spec.authLength else {
            throw SSHKeyCodecError.corruptedKey("加密私钥长度无效")
        }
        let ciphertext = try r.readBytes(encryptedLength)
        let tag = spec.authLength > 0 ? try r.readBytes(spec.authLength) : nil

        var kdf = SSHWireReader(kdfOptions)
        let salt = try kdf.readData()
        let rounds = try kdf.readUInt32()
        guard rounds >= 1, rounds <= OpenSSHCipher.maxImportRounds else {
            throw SSHKeyCodecError.corruptedKey("bcrypt 轮数 \(rounds) 超出允许范围（1–\(OpenSSHCipher.maxImportRounds)）")
        }

        var derived = try OpenSSHCipher.bcryptPBKDF(passphrase: passphrase, salt: salt, rounds: rounds, length: spec.keyLength + spec.ivLength)
        defer { derived.resetBytes() }
        let plain = try OpenSSHCipher.crypt(
            spec,
            encrypt: false,
            key: Array(derived[0 ..< spec.keyLength]),
            iv: Array(derived[spec.keyLength...]),
            input: ciphertext,
            tag: tag
        ).output

        // Matching check integers are OpenSSH's own wrong-passphrase signal for unauthenticated ciphers.
        var check = SSHWireReader(plain)
        guard try check.readUInt32() == check.readUInt32() else { throw SSHKeyCodecError.wrongPassphrase }

        // A section padded to the cipher block size (16) is also a valid unencrypted section (multiple of 8).
        let pem = encodeOpenSSHPrivateKeyPEM(publicKeyBlob: publicKeyBlob, privateSection: plain)
        return try parseUnencryptedOpenSSHPrivateKey(pem)
    }

    /// Re-encrypts an unencrypted vault key as a standard passphrase-protected OpenSSH key, in memory.
    static func encryptOpenSSHPrivateKey(unencryptedOpenSSHPEM: Data, passphrase: String, rounds: UInt32) throws -> Data {
        let raw = try extractPEMBody(
            String(decoding: unencryptedOpenSSHPEM, as: UTF8.self),
            beginMarker: "-----BEGIN OPENSSH PRIVATE KEY-----",
            endMarker: "-----END OPENSSH PRIVATE KEY-----"
        )
        var r = SSHWireReader(raw)
        guard try r.readBytes(15) == Data("openssh-key-v1\0".utf8),
              try r.readString() == "none",
              try r.readString() == "none"
        else {
            throw SSHKeyCodecError.exportFailed("源私钥不是未加密的 OpenSSH 格式")
        }
        _ = try r.readData() // kdfoptions
        _ = try r.readUInt32() // nkeys
        let publicKeyBlob = try r.readData()
        let section = try r.readData()

        // Re-pad the private section to the cipher block size with OpenSSH's 1,2,3,… padding.
        let content = try parseOpenSSHPrivateSection(section).contentLength
        let spec = try OpenSSHCipher.spec(OpenSSHCipher.exportCipher)
        var padded = SSHWireWriter()
        padded.writeRaw(section.prefix(content))
        padPrivateSection(&padded, blockSize: spec.blockSize)

        let salt = try VaultCrypto.randomBytes(16)
        var derived = try OpenSSHCipher.bcryptPBKDF(passphrase: passphrase, salt: salt, rounds: rounds, length: spec.keyLength + spec.ivLength)
        defer { derived.resetBytes() }
        let sealed = try OpenSSHCipher.crypt(
            spec,
            encrypt: true,
            key: Array(derived[0 ..< spec.keyLength]),
            iv: Array(derived[spec.keyLength...]),
            input: padded.data
        )

        var kdfOptions = SSHWireWriter()
        kdfOptions.writeData(salt)
        kdfOptions.writeUInt32(rounds)

        var w = SSHWireWriter()
        w.writeRaw(Data("openssh-key-v1\0".utf8))
        w.writeString(spec.name)
        w.writeString("bcrypt")
        w.writeData(kdfOptions.data)
        w.writeUInt32(1)
        w.writeData(publicKeyBlob)
        w.writeData(sealed.output)
        if let tag = sealed.tag { w.writeRaw(tag) }
        return armorOpenSSHPrivateKey(w.data)
    }
}

// MARK: - Legacy PEM (PKCS#1 / SEC1, optionally "Proc-Type: 4,ENCRYPTED") and PKCS#8

extension OpenSSHKeyCodec {
    static func parseLegacyPEM(_ text: String, passphrase: String?) throws -> ParsedPrivateKeyMaterial {
        let blocks: [(label: String, kind: LegacyKind)] = [
            ("RSA PRIVATE KEY", .pkcs1RSA),
            ("EC PRIVATE KEY", .sec1EC),
            ("ENCRYPTED PRIVATE KEY", .pkcs8Encrypted),
            ("PRIVATE KEY", .pkcs8),
            ("DSA PRIVATE KEY", .dsa),
        ]
        guard let block = blocks.first(where: { text.contains("-----BEGIN \($0.label)-----") }) else {
            throw SSHKeyCodecError.invalidPEM
        }
        let (headers, body) = try pemHeadersAndBody(text, label: block.label)

        switch block.kind {
        case .dsa:
            throw SSHKeyCodecError.unsupportedKeyType("DSA（已被 OpenSSH 废弃，请改用 ECDSA P-384）")

        case .pkcs8Encrypted:
            guard let passphrase else { throw SSHKeyCodecError.passphraseRequired }
            return try materialFromPKCS8(decryptPKCS8(body, passphrase: passphrase), wrongPassphraseOnParseError: true)

        case .pkcs8:
            return try materialFromPKCS8(body, wrongPassphraseOnParseError: false)

        case .pkcs1RSA, .sec1EC:
            var der = body
            let encrypted = headers["Proc-Type"]?.contains("ENCRYPTED") == true
            if encrypted {
                guard let passphrase else { throw SSHKeyCodecError.passphraseRequired }
                guard let dekInfo = headers["DEK-Info"] else { throw SSHKeyCodecError.corruptedKey("缺少 DEK-Info") }
                der = try decryptTraditionalPEM(body, dekInfo: dekInfo, passphrase: passphrase)
            }
            do {
                return try block.kind == .pkcs1RSA
                    ? rsaMaterial(RSAPrivateComponents(pkcs1DER: der), comment: "")
                    : try materialFromSEC1(der, curveHint: nil)
            } catch {
                // CBC with PKCS#7 padding passes ~1/256 wrong passphrases; the DER then fails to parse.
                if encrypted { throw SSHKeyCodecError.wrongPassphrase }
                throw error
            }
        }
    }

    private enum LegacyKind { case pkcs1RSA, sec1EC, pkcs8, pkcs8Encrypted, dsa }

    private static func pemHeadersAndBody(_ text: String, label: String) throws -> (headers: [String: String], body: Data) {
        guard let start = text.range(of: "-----BEGIN \(label)-----"),
              let end = text.range(of: "-----END \(label)-----", range: start.upperBound ..< text.endIndex)
        else {
            throw SSHKeyCodecError.invalidPEM
        }
        var headers: [String: String] = [:]
        var base64 = ""
        for line in text[start.upperBound ..< end.lowerBound].components(separatedBy: .newlines) {
            if let colon = line.firstIndex(of: ":") {
                headers[String(line[..<colon]).trimmingCharacters(in: .whitespaces)] =
                    String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            } else {
                base64 += line.filter { !$0.isWhitespace }
            }
        }
        guard let body = Data(base64Encoded: base64) else { throw SSHKeyCodecError.corruptedKey("PEM Base64 解码失败") }
        return (headers, body)
    }

    /// OpenSSL "traditional" PEM encryption: key = EVP_BytesToKey(MD5, passphrase, salt = IV[0..<8], 1 iteration).
    private static func decryptTraditionalPEM(_ body: Data, dekInfo: String, passphrase: String) throws -> Data {
        let parts = dekInfo.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count == 2, let iv = Data(hexString: parts[1]) else { throw SSHKeyCodecError.corruptedKey("DEK-Info 无效") }
        let (algorithm, keyLength, blockSize): (CCAlgorithm, Int, Int)
        switch parts[0].uppercased() {
        case "AES-128-CBC": (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 16, 16)
        case "AES-192-CBC": (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 24, 16)
        case "AES-256-CBC": (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 32, 16)
        case "DES-EDE3-CBC": (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithm3DES), 24, 8)
        default: throw SSHKeyCodecError.unsupportedKeyType("PEM 加密算法 \(parts[0])")
        }
        guard iv.count == blockSize else { throw SSHKeyCodecError.corruptedKey("DEK-Info IV 长度无效") }

        var key = [UInt8]()
        var previous = Data()
        let pass = Data(passphrase.utf8)
        let salt = iv.prefix(8)
        while key.count < keyLength {
            previous = Data(Insecure.MD5.hash(data: previous + pass + salt))
            key.append(contentsOf: previous)
        }
        key = Array(key.prefix(keyLength))
        defer { key.resetBytes() }
        return try cbcDecryptPKCS7(body, algorithm: algorithm, key: key, iv: Array(iv))
    }

    /// PKCS#8 EncryptedPrivateKeyInfo with PBES2 (PBKDF2 + AES-CBC / 3DES-CBC), the format of
    /// `ssh-keygen -m PKCS8` and `openssl pkcs8 -topk8`.
    private static func decryptPKCS8(_ der: Data, passphrase: String) throws -> Data {
        var info = try DERReader.sequence(der)
        var algId = try info.readSequence()
        guard try algId.readOID() == OID.pbes2 else { throw SSHKeyCodecError.unsupportedKeyType("PKCS#8 加密方案（仅支持 PBES2）") }
        var params = try algId.readSequence()
        var kdfAlg = try params.readSequence()
        guard try kdfAlg.readOID() == OID.pbkdf2 else { throw SSHKeyCodecError.unsupportedKeyType("PKCS#8 密钥派生（仅支持 PBKDF2）") }
        var kdfParams = try kdfAlg.readSequence()
        let salt = try kdfParams.readOctetString()
        let iterations = try kdfParams.readSmallInteger()
        var prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1) // PKCS#5 default when prf is absent
        while !kdfParams.isAtEnd {
            if kdfParams.peekTag == DERReader.Tag.integer {
                _ = try kdfParams.readInteger() // optional keyLength; implied by the cipher
            } else {
                var prfAlg = try kdfParams.readSequence()
                switch try prfAlg.readOID() {
                case OID.hmacSHA1: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
                case OID.hmacSHA256: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
                case OID.hmacSHA384: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA384)
                case OID.hmacSHA512: prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
                default: throw SSHKeyCodecError.unsupportedKeyType("PBKDF2 PRF")
                }
            }
        }
        guard (1 ... 10_000_000).contains(iterations) else { throw SSHKeyCodecError.corruptedKey("PBKDF2 迭代次数无效") }

        var encAlg = try params.readSequence()
        let (algorithm, keyLength, blockSize): (CCAlgorithm, Int, Int)
        switch try encAlg.readOID() {
        case OID.aes128CBC: (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 16, 16)
        case OID.aes192CBC: (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 24, 16)
        case OID.aes256CBC: (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithmAES), 32, 16)
        case OID.desEDE3CBC: (algorithm, keyLength, blockSize) = (CCAlgorithm(kCCAlgorithm3DES), 24, 8)
        default: throw SSHKeyCodecError.unsupportedKeyType("PKCS#8 加密算法")
        }
        let iv = try encAlg.readOctetString()
        guard iv.count == blockSize else {
            throw SSHKeyCodecError.corruptedKey("PKCS#8 IV 长度无效（期望 \(blockSize) 字节，实际 \(iv.count) 字节）")
        }
        let encrypted = try info.readOctetString()

        var key = [UInt8](repeating: 0, count: keyLength)
        defer { key.resetBytes() }
        let pass = Array(passphrase.utf8)
        let saltBytes = Array(salt)
        let status = pass.withUnsafeBufferPointer { p in
            p.withMemoryRebound(to: CChar.self) { cp in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), cp.baseAddress, cp.count, saltBytes, saltBytes.count, prf, UInt32(iterations), &key, key.count)
            }
        }
        guard status == kCCSuccess else { throw SSHKeyCodecError.corruptedKey("PBKDF2 失败（\(status)）") }
        return try cbcDecryptPKCS7(encrypted, algorithm: algorithm, key: key, iv: Array(iv))
    }

    private static func cbcDecryptPKCS7(_ input: Data, algorithm: CCAlgorithm, key: [UInt8], iv: [UInt8]) throws -> Data {
        var out = [UInt8](repeating: 0, count: input.count + 16)
        var moved = 0
        let status = input.withUnsafeBytes { inBuf in
            CCCrypt(CCOperation(kCCDecrypt), algorithm, CCOptions(kCCOptionPKCS7Padding), key, key.count, iv, inBuf.baseAddress, inBuf.count, &out, out.count, &moved)
        }
        // A wrong key almost always yields invalid PKCS#7 padding.
        guard status == kCCSuccess else { throw SSHKeyCodecError.wrongPassphrase }
        return Data(out.prefix(moved))
    }

    /// PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, privateKey OCTET STRING, ... }
    private static func materialFromPKCS8(_ der: Data, wrongPassphraseOnParseError: Bool) throws -> ParsedPrivateKeyMaterial {
        do {
            var info = try DERReader.sequence(der)
            _ = try info.readInteger()
            var algId = try info.readSequence()
            let algorithm = try algId.readOID()
            let privateKey = try info.readOctetString()
            switch algorithm {
            case OID.rsaEncryption:
                return try rsaMaterial(RSAPrivateComponents(pkcs1DER: privateKey), comment: "")
            case OID.ecPublicKey:
                let curve = try ECCurve.from(parameters: &algId)
                return try materialFromSEC1(privateKey, curveHint: curve)
            case OID.ed25519:
                // CurvePrivateKey ::= OCTET STRING (the 32-byte seed), wrapped in the PrivateKeyInfo OCTET STRING.
                return try ed25519Material(seed: DERReader.octetString(privateKey), comment: "")
            default:
                throw SSHKeyCodecError.unsupportedKeyType("PKCS#8 算法 OID \(algorithm.map { String(format: "%02x", $0) }.joined())")
            }
        } catch let error as SSHKeyCodecError where wrongPassphraseOnParseError {
            if case .unsupportedKeyType = error { throw error }
            throw SSHKeyCodecError.wrongPassphrase
        } catch {
            if wrongPassphraseOnParseError { throw SSHKeyCodecError.wrongPassphrase }
            throw error
        }
    }

    /// ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters OPTIONAL, [1] publicKey OPTIONAL }
    private static func materialFromSEC1(_ der: Data, curveHint: ECCurve?) throws -> ParsedPrivateKeyMaterial {
        var seq = try DERReader.sequence(der)
        _ = try seq.readInteger()
        let scalar = try seq.readOctetString()
        var curve = curveHint
        if seq.peekTag == 0xA0 {
            var params = try seq.readExplicit(tag: 0xA0)
            curve = try ECCurve.from(parameters: &params)
        }
        guard let curve else {
            throw SSHKeyCodecError.unsupportedKeyType("EC 私钥缺少曲线参数")
        }
        let material = try ecdsaMaterial(curve: curve, scalar: scalar, comment: "")
        // If the file carries its public key, it must match the one derived from the scalar.
        if seq.peekTag == 0xA1 {
            var wrapper = try seq.readExplicit(tag: 0xA1)
            let bits = try wrapper.readBitString()
            var blob = SSHWireReader(material.publicKeyBlob)
            _ = try blob.readString()
            _ = try blob.readString()
            guard try blob.readData() == bits else {
                throw SSHKeyCodecError.corruptedKey("EC 私钥与文件内嵌公钥不一致")
            }
        }
        return material
    }
}

// MARK: - RSA generation (Security.framework, in memory)

extension OpenSSHKeyCodec {
    static func generateRSAInMemory(bits: Int, comment: String) throws -> ParsedPrivateKeyMaterial {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
            // Never persist to the keychain: the vault is the only storage.
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error),
              let der = SecKeyCopyExternalRepresentation(key, &error) as Data?
        else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "未知错误"
            throw SSHKeyCodecError.corruptedKey("RSA 密钥生成失败：\(msg)")
        }
        return try rsaMaterial(RSAPrivateComponents(pkcs1DER: der), comment: comment)
    }
}

// MARK: - Minimal DER reader

/// Just enough ASN.1 DER parsing for PKCS#1, SEC1 and PKCS#8 private keys. Definite lengths only.
struct DERReader {
    enum Tag {
        static let integer: UInt8 = 0x02
        static let bitString: UInt8 = 0x03
        static let octetString: UInt8 = 0x04
        static let oid: UInt8 = 0x06
        static let sequence: UInt8 = 0x30
    }

    private let bytes: [UInt8]
    private var index = 0

    init(_ data: Data) { bytes = Array(data) }

    /// Reads a single top-level SEQUENCE from `data` and returns a reader over its contents.
    static func sequence(_ data: Data) throws -> DERReader {
        var r = DERReader(data)
        return try r.readSequence()
    }

    static func octetString(_ data: Data) throws -> Data {
        var r = DERReader(data)
        return try r.readOctetString()
    }

    var isAtEnd: Bool { index >= bytes.count }
    var peekTag: UInt8? { isAtEnd ? nil : bytes[index] }

    mutating func readSequence() throws -> DERReader { try DERReader(read(tag: Tag.sequence)) }
    mutating func readOctetString() throws -> Data { try read(tag: Tag.octetString) }
    mutating func readOID() throws -> Data { try read(tag: Tag.oid) }

    /// Returns the content of a BIT STRING with no unused bits (the only form used for keys).
    mutating func readBitString() throws -> Data {
        let raw = try read(tag: Tag.bitString)
        guard raw.first == 0 else { throw SSHKeyCodecError.corruptedKey("DER BIT STRING 格式不支持") }
        return Data(raw.dropFirst())
    }

    mutating func readExplicit(tag: UInt8) throws -> DERReader { try DERReader(read(tag: tag)) }

    /// Returns the positive magnitude without the DER sign-padding zero.
    mutating func readInteger() throws -> Data {
        var value = try read(tag: Tag.integer)
        while value.count > 1, value.first == 0 { value.removeFirst() }
        return Data(value)
    }

    mutating func readSmallInteger() throws -> Int {
        let magnitude = try readInteger()
        guard magnitude.count <= 4 else { throw SSHKeyCodecError.corruptedKey("DER 整数过大") }
        return magnitude.reduce(0) { $0 << 8 | Int($1) }
    }

    private mutating func read(tag expected: UInt8) throws -> Data {
        guard index < bytes.count, bytes[index] == expected else {
            throw SSHKeyCodecError.corruptedKey("DER 结构不符合预期")
        }
        index += 1
        guard index < bytes.count else { throw SSHKeyCodecError.corruptedKey("DER 数据截断") }
        var length = Int(bytes[index])
        index += 1
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard count >= 1, count <= 4, index + count <= bytes.count else { throw SSHKeyCodecError.corruptedKey("DER 长度无效") }
            length = bytes[index ..< (index + count)].reduce(0) { $0 << 8 | Int($1) }
            index += count
        }
        guard length >= 0, index + length <= bytes.count else { throw SSHKeyCodecError.corruptedKey("DER 数据截断") }
        defer { index += length }
        return Data(bytes[index ..< (index + length)])
    }
}

private enum OID {
    static let rsaEncryption = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
    static let ecPublicKey = Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
    static let ed25519 = Data([0x2B, 0x65, 0x70])
    static let pbes2 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D])
    static let pbkdf2 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C])
    static let hmacSHA1 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07])
    static let hmacSHA256 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09])
    static let hmacSHA384 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0A])
    static let hmacSHA512 = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0B])
    static let aes128CBC = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02])
    static let aes192CBC = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16])
    static let aes256CBC = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A])
    static let desEDE3CBC = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07])
}

extension Array where Element == UInt8 {
    /// Best-effort wipe of derived key material using `memset_s` so the compiler won't elide the store.
    /// (Swift may still have made copies elsewhere; see README "known limitations".)
    mutating func resetBytes() {
        let byteCount = count
        guard byteCount > 0 else { return }
        withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress {
                _ = memset_s(base, byteCount, 0, byteCount)
            }
        }
    }
}

private extension Data {
    /// For compile-time constants only.
    init(hex: String) {
        self = Data(hexString: hex)!
    }

    init?(hexString: String) {
        guard hexString.count % 2 == 0 else { return nil }
        var out = Data(capacity: hexString.count / 2)
        var idx = hexString.startIndex
        while idx < hexString.endIndex {
            let next = hexString.index(idx, offsetBy: 2)
            guard let byte = UInt8(hexString[idx ..< next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        self = out
    }
}
