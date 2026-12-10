import CryptoKit
import Foundation
import Security

public enum SSHKeyCodecError: Error, LocalizedError, Sendable {
    case invalidPEM
    case passphraseRequired
    case wrongPassphrase
    case unsupportedKeyType(String)
    case corruptedKey(String)
    case certificateMismatch
    case signingFailed(String)
    case exportFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidPEM: return "无法识别的 SSH 密钥或证书格式"
        case .passphraseRequired: return "该私钥已设置口令，需要输入口令后才能导入保险库"
        case .wrongPassphrase: return "私钥口令不正确"
        case .unsupportedKeyType(let t): return "暂不支持的密钥类型：\(t)"
        case .corruptedKey(let msg): return "密钥解析失败：\(msg)"
        case .certificateMismatch: return "证书内的公钥与当前密钥不匹配"
        case .signingFailed(let msg): return "SSH 签名失败：\(msg)"
        case .exportFailed(let msg): return "高强度导出失败：\(msg)"
        }
    }
}

public struct InspectedPrivateKeyMetadata: Sendable, Equatable {
    public var algorithm: KeyAlgorithm
    public var isEncrypted: Bool
    public var comment: String
    public var publicKeyBlob: Data?
    public var fingerprintSHA256: String?
    public var formatDescription: String

    public init(
        algorithm: KeyAlgorithm,
        isEncrypted: Bool,
        comment: String,
        publicKeyBlob: Data?,
        fingerprintSHA256: String?,
        formatDescription: String
    ) {
        self.algorithm = algorithm
        self.isEncrypted = isEncrypted
        self.comment = comment
        self.publicKeyBlob = publicKeyBlob
        self.fingerprintSHA256 = fingerprintSHA256
        self.formatDescription = formatDescription
    }
}

public struct ParsedPrivateKeyMaterial: Sendable {
    public var algorithm: KeyAlgorithm
    public var comment: String
    public var publicKeyBlob: Data
    public var publicKeyLine: String
    public var fingerprintSHA256: String
    /// Normalized unencrypted OpenSSH private key PEM (stored encrypted inside KeySentry vault).
    public var normalizedOpenSSHPEM: Data
}

public enum OpenSSHKeyCodec {
    // MARK: - Key Generation (In-Memory)

    public static func generateEd25519(comment: String = "") throws -> ParsedPrivateKeyMaterial {
        let privateKey = Curve25519.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation // 32 bytes
        let pubBytes = privateKey.publicKey.rawRepresentation // 32 bytes

        var pubWriter = SSHWireWriter()
        pubWriter.writeString("ssh-ed25519")
        pubWriter.writeData(pubBytes)
        let pubBlob = pubWriter.data

        let checkInt = UInt32.random(in: 1...UInt32.max)
        var privSection = SSHWireWriter()
        privSection.writeUInt32(checkInt)
        privSection.writeUInt32(checkInt)
        privSection.writeString("ssh-ed25519")
        privSection.writeData(pubBytes)
        var combined64 = Data()
        combined64.append(seed)
        combined64.append(pubBytes)
        privSection.writeData(combined64)
        privSection.writeString(comment)
        padPrivateSection(&privSection, blockSize: 8)

        let pemData = encodeOpenSSHPrivateKeyPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)
        let pubLine = formatPublicKeyLine(keyType: "ssh-ed25519", blob: pubBlob, comment: comment)
        return ParsedPrivateKeyMaterial(
            algorithm: .ed25519,
            comment: comment,
            publicKeyBlob: pubBlob,
            publicKeyLine: pubLine,
            fingerprintSHA256: SSHFingerprint.sha256(of: pubBlob),
            normalizedOpenSSHPEM: pemData
        )
    }

    public static func generateECDSAP256(comment: String = "") throws -> ParsedPrivateKeyMaterial {
        let privateKey = P256.Signing.PrivateKey()
        let pubX963 = privateKey.publicKey.x963Representation // 65 bytes (0x04 || X || Y)
        let dScalar = privateKey.rawRepresentation // 32 bytes

        var pubWriter = SSHWireWriter()
        pubWriter.writeString("ecdsa-sha2-nistp256")
        pubWriter.writeString("nistp256")
        pubWriter.writeData(pubX963)
        let pubBlob = pubWriter.data

        let checkInt = UInt32.random(in: 1...UInt32.max)
        var privSection = SSHWireWriter()
        privSection.writeUInt32(checkInt)
        privSection.writeUInt32(checkInt)
        privSection.writeString("ecdsa-sha2-nistp256")
        privSection.writeString("nistp256")
        privSection.writeData(pubX963)
        privSection.writeMPInt(dScalar)
        privSection.writeString(comment)
        padPrivateSection(&privSection, blockSize: 8)

        let pemData = encodeOpenSSHPrivateKeyPEM(publicKeyBlob: pubBlob, privateSection: privSection.data)
        let pubLine = formatPublicKeyLine(keyType: "ecdsa-sha2-nistp256", blob: pubBlob, comment: comment)
        return ParsedPrivateKeyMaterial(
            algorithm: .ecdsaP256,
            comment: comment,
            publicKeyBlob: pubBlob,
            publicKeyLine: pubLine,
            fingerprintSHA256: SSHFingerprint.sha256(of: pubBlob),
            normalizedOpenSSHPEM: pemData
        )
    }

    public static func generateRSA(bits: Int = 4096, comment: String = "") throws -> ParsedPrivateKeyMaterial {
        guard bits >= 2048 else {
            throw SSHKeyCodecError.unsupportedKeyType("拒绝生成弱 RSA-\(bits) 密钥，最低要求 2048 位（推荐 4096 位或 Ed25519）")
        }
        // Generate via ssh-keygen in an ephemeral 0700 temp dir (canonical OpenSSH format). The unencrypted key touches
        // disk briefly and is deleted right after; see secureDeleteFile for why that is not a guaranteed erase.
        return try withEphemeralSecureDirectory { dir in
            let keyFile = dir.appendingPathComponent("id_rsa")
            let res = try runProcess(
                "/usr/bin/ssh-keygen",
                arguments: ["-t", "rsa", "-b", "\(bits)", "-N", "", "-C", comment, "-f", keyFile.path, "-q"]
            )
            guard res.exitCode == 0 else {
                throw SSHKeyCodecError.corruptedKey("RSA 密钥生成失败：\(res.stderr)")
            }
            let pem = try Data(contentsOf: keyFile)
            return try parseUnencryptedOpenSSHPrivateKey(pem)
        }
    }

    // MARK: - Inspection (Safe Read-Only, Works Even for Encrypted or Legacy Weak Keys)

    public static func inspectPrivateKeyData(_ data: Data) throws -> InspectedPrivateKeyMetadata {
        guard let text = String(data: data, encoding: .utf8) else {
            throw SSHKeyCodecError.invalidPEM
        }
        if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let raw = try extractPEMBody(text, beginMarker: "-----BEGIN OPENSSH PRIVATE KEY-----", endMarker: "-----END OPENSSH PRIVATE KEY-----")
            var reader = SSHWireReader(raw)
            let magic = try reader.readBytes(15)
            guard magic == Data("openssh-key-v1\0".utf8) else {
                throw SSHKeyCodecError.corruptedKey("缺少 openssh-key-v1 文件头")
            }
            let cipher = try reader.readString()
            let kdf = try reader.readString()
            _ = try reader.readData() // kdfoptions
            let numKeys = try reader.readUInt32()
            guard numKeys >= 1 else { throw SSHKeyCodecError.corruptedKey("未包含公钥数据") }
            let pubBlob = try reader.readData()
            let alg = try parseAlgorithm(fromPublicKeyBlob: pubBlob)
            let encrypted = !(cipher == "none" && kdf == "none")

            var comment = ""
            if !encrypted {
                let privBlob = try reader.readData()
                if let parsed = try? parseOpenSSHPrivateSection(privBlob) {
                    comment = parsed.comment
                }
            }
            return InspectedPrivateKeyMetadata(
                algorithm: alg,
                isEncrypted: encrypted,
                comment: comment,
                publicKeyBlob: pubBlob,
                fingerprintSHA256: SSHFingerprint.sha256(of: pubBlob),
                formatDescription: encrypted ? "OpenSSH (\(cipher)/\(kdf))" : "OpenSSH (明文无口令)"
            )
        }

        // Legacy PEM formats (PKCS#1 RSA, SEC1 EC, DSA, PKCS#8)
        let isEncrypted = text.contains("ENCRYPTED") || text.contains("Proc-Type: 4,ENCRYPTED")
        if text.contains("BEGIN DSA PRIVATE KEY") {
            return InspectedPrivateKeyMetadata(
                algorithm: .dsa(bits: 1024),
                isEncrypted: isEncrypted,
                comment: "",
                publicKeyBlob: nil,
                fingerprintSHA256: nil,
                formatDescription: isEncrypted ? "Legacy PEM DSA (已加密)" : "Legacy PEM DSA (明文无口令)"
            )
        }
        if text.contains("BEGIN RSA PRIVATE KEY") {
            var bits = 0
            if !isEncrypted,
               let body = try? extractPEMBody(text, beginMarker: "-----BEGIN RSA PRIVATE KEY-----", endMarker: "-----END RSA PRIVATE KEY-----"),
               let parsedBits = parsePKCS1RSAModulusBits(body) {
                bits = parsedBits
            }
            return InspectedPrivateKeyMetadata(
                algorithm: .rsa(bits: bits > 0 ? bits : 2048),
                isEncrypted: isEncrypted,
                comment: "",
                publicKeyBlob: nil,
                fingerprintSHA256: nil,
                formatDescription: isEncrypted ? "Legacy PEM RSA (已加密)" : "Legacy PEM RSA (明文无口令)"
            )
        }
        if text.contains("BEGIN EC PRIVATE KEY") {
            return InspectedPrivateKeyMetadata(
                algorithm: .ecdsaP256,
                isEncrypted: isEncrypted,
                comment: "",
                publicKeyBlob: nil,
                fingerprintSHA256: nil,
                formatDescription: isEncrypted ? "Legacy PEM EC (已加密)" : "Legacy PEM EC (明文无口令)"
            )
        }
        if text.contains("BEGIN PRIVATE KEY") || text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
            return InspectedPrivateKeyMetadata(
                algorithm: .unknown("PKCS#8"),
                isEncrypted: isEncrypted,
                comment: "",
                publicKeyBlob: nil,
                fingerprintSHA256: nil,
                formatDescription: isEncrypted ? "PKCS#8 (已加密)" : "PKCS#8 (明文无口令)"
            )
        }

        throw SSHKeyCodecError.invalidPEM
    }

    /// Imports an OpenSSH or Legacy PEM private key (encrypted or unencrypted) into normalized unencrypted OpenSSH PEM for vault storage.
    public static func importPrivateKey(_ data: Data, passphrase: String? = nil) throws -> ParsedPrivateKeyMaterial {
        let meta = try inspectPrivateKeyData(data)
        if !meta.isEncrypted,
           let text = String(data: data, encoding: .utf8),
           text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
            return try parseUnencryptedOpenSSHPrivateKey(data)
        }
        if meta.isEncrypted && passphrase == nil {
            throw SSHKeyCodecError.passphraseRequired
        }
        // Use system ssh-keygen in an ephemeral 0700 directory to decrypt / normalize into OpenSSH format, then delete.
        // The decrypted key touches disk briefly (see secureDeleteFile).
        return try withEphemeralSecureDirectory { dir in
            let tempKey = dir.appendingPathComponent("import_key")
            FileManager.default.createFile(atPath: tempKey.path, contents: data, attributes: [.posixPermissions: 0o600])
            // Old passphrase comes from askpass (never argv); an unencrypted legacy PEM uses an explicit empty one.
            let res: (exitCode: Int32, stdout: String, stderr: String)
            if let passphrase {
                res = try runKeygenWithSecret(
                    passphrase,
                    arguments: ["-p", "-N", "", "-o", "-f", tempKey.path, "-q"],
                    in: dir
                )
            } else {
                res = try runProcess("/usr/bin/ssh-keygen", arguments: ["-p", "-P", "", "-N", "", "-o", "-f", tempKey.path, "-q"])
            }
            guard res.exitCode == 0 else {
                if res.stderr.localizedCaseInsensitiveContains("incorrect passphrase") ||
                    res.stderr.localizedCaseInsensitiveContains("bad passphrase") {
                    throw SSHKeyCodecError.wrongPassphrase
                }
                throw SSHKeyCodecError.corruptedKey(res.stderr.isEmpty ? "无法转换私钥格式" : res.stderr)
            }
            let normalized = try Data(contentsOf: tempKey)
            return try parseUnencryptedOpenSSHPrivateKey(normalized)
        }
    }

    // MARK: - High-Strength OpenSSH Export (bcrypt 100 rounds + aes256-gcm@openssh.com)

    public static func exportHighStrengthOpenSSHPrivateKey(
        unencryptedOpenSSHPEM: Data,
        passphrase: String,
        bcryptRounds: Int = 100
    ) throws -> Data {
        guard passphrase.count >= 8 else {
            throw SSHKeyCodecError.exportFailed("高强度导出必须设置至少 8 位强口令")
        }
        return try withEphemeralSecureDirectory { dir in
            let tempKey = dir.appendingPathComponent("export_key")
            FileManager.default.createFile(atPath: tempKey.path, contents: unencryptedOpenSSHPEM, attributes: [.posixPermissions: 0o600])
            // New passphrase (asked twice by ssh-keygen) comes from askpass, never argv.
            let res = try runKeygenWithSecret(
                passphrase,
                arguments: [
                    "-p",
                    "-P", "",
                    "-a", "\(max(bcryptRounds, 64))",
                    "-Z", "aes256-gcm@openssh.com",
                    "-o",
                    "-f", tempKey.path,
                    "-q",
                ],
                in: dir
            )
            guard res.exitCode == 0 else {
                throw SSHKeyCodecError.exportFailed(res.stderr.isEmpty ? "ssh-keygen 加密失败" : res.stderr)
            }
            return try Data(contentsOf: tempKey)
        }
    }

    // MARK: - Public Key & OpenSSH CA Certificate Parsing

    public static func parsePublicKeyLine(_ line: String) throws -> (algorithm: KeyAlgorithm, blob: Data, comment: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
        guard parts.count >= 2 else { throw SSHKeyCodecError.invalidPEM }
        guard let blob = Data(base64Encoded: String(parts[1])) else {
            throw SSHKeyCodecError.corruptedKey("公钥 Base64 编码无效")
        }
        let alg = try parseAlgorithm(fromPublicKeyBlob: blob)
        let comment = parts.count >= 3 ? String(parts[2]) : ""
        return (alg, blob, comment)
    }

    public static func parseCertificateLine(_ line: String) throws -> (info: CertificateInfo, innerPublicKeyBlob: Data) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
        guard parts.count >= 2 else { throw SSHKeyCodecError.invalidPEM }
        let typeStr = String(parts[0])
        guard typeStr.contains("-cert-v01@openssh.com") else {
            throw SSHKeyCodecError.invalidPEM
        }
        guard let certBlob = Data(base64Encoded: String(parts[1])) else {
            throw SSHKeyCodecError.corruptedKey("证书 Base64 编码无效")
        }

        var r = SSHWireReader(certBlob)
        let wireType = try r.readString()
        guard wireType == typeStr else {
            throw SSHKeyCodecError.corruptedKey("证书类型头不一致")
        }
        _ = try r.readData() // nonce

        // Extract inner public key blob matching base key type
        var innerPub = SSHWireWriter()
        switch wireType {
        case "ssh-ed25519-cert-v01@openssh.com":
            let pk = try r.readData()
            innerPub.writeString("ssh-ed25519")
            innerPub.writeData(pk)
        case "ssh-rsa-cert-v01@openssh.com":
            let e = try r.readData()
            let n = try r.readData()
            innerPub.writeString("ssh-rsa")
            innerPub.writeData(e)
            innerPub.writeData(n)
        case "ecdsa-sha2-nistp256-cert-v01@openssh.com",
             "ecdsa-sha2-nistp384-cert-v01@openssh.com",
             "ecdsa-sha2-nistp521-cert-v01@openssh.com":
            let baseType = wireType.replacingOccurrences(of: "-cert-v01@openssh.com", with: "")
            let curve = try r.readString()
            let q = try r.readData()
            innerPub.writeString(baseType)
            innerPub.writeString(curve)
            innerPub.writeData(q)
        case "ssh-dss-cert-v01@openssh.com":
            let p = try r.readData()
            let q = try r.readData()
            let g = try r.readData()
            let y = try r.readData()
            innerPub.writeString("ssh-dss")
            innerPub.writeData(p)
            innerPub.writeData(q)
            innerPub.writeData(g)
            innerPub.writeData(y)
        default:
            throw SSHKeyCodecError.unsupportedKeyType(wireType)
        }

        let serial = try r.readUInt64()
        _ = try r.readUInt32() // cert type (1=user, 2=host)
        let keyID = try r.readString()

        let principalsData = try r.readData()
        var pr = SSHWireReader(principalsData)
        var principals: [String] = []
        while pr.remaining > 0 {
            principals.append(try pr.readString())
        }

        let validAfterRaw = try r.readUInt64()
        let validBeforeRaw = try r.readUInt64()
        _ = try r.readData() // critical options

        let extData = try r.readData()
        var er = SSHWireReader(extData)
        var extensions: [String] = []
        while er.remaining > 0 {
            let extName = try er.readString()
            _ = try er.readData()
            extensions.append(extName)
        }

        _ = try r.readData() // reserved
        let caKeyBlob = try r.readData()
        _ = try r.readData() // signature

        let validAfter = Date(timeIntervalSince1970: TimeInterval(min(validAfterRaw, UInt64(Int64.max))))
        let validBefore = validBeforeRaw == UInt64.max
            ? Date.distantFuture
            : Date(timeIntervalSince1970: TimeInterval(min(validBeforeRaw, UInt64(Int64.max))))

        let info = CertificateInfo(
            certType: wireType,
            serial: serial,
            keyID: keyID,
            validPrincipals: principals,
            validAfter: validAfter,
            validBefore: validBefore,
            extensions: extensions,
            caFingerprintSHA256: SSHFingerprint.sha256(of: caKeyBlob),
            rawCertLine: trimmed,
            rawCertBlob: certBlob
        )
        return (info, innerPub.data)
    }

    // MARK: - Pure In-Memory SSH Agent Signing

    /// Produces an RFC SSH Agent wire signature blob for the given data and flags (0x02 = rsa-sha2-256, 0x04 = rsa-sha2-512).
    public static func signInMemory(
        unencryptedOpenSSHPEM: Data,
        dataToSign: Data,
        flags: UInt32
    ) throws -> Data {
        let raw = try extractPEMBody(
            String(decoding: unencryptedOpenSSHPEM, as: UTF8.self),
            beginMarker: "-----BEGIN OPENSSH PRIVATE KEY-----",
            endMarker: "-----END OPENSSH PRIVATE KEY-----"
        )
        var reader = SSHWireReader(raw)
        let magic = try reader.readBytes(15)
        guard magic == Data("openssh-key-v1\0".utf8) else {
            throw SSHKeyCodecError.corruptedKey("无效的 OpenSSH 私钥头")
        }
        let cipher = try reader.readString()
        let kdf = try reader.readString()
        guard cipher == "none", kdf == "none" else {
            throw SSHKeyCodecError.corruptedKey("内存签名要求已解包的 OpenSSH 私钥")
        }
        _ = try reader.readData() // kdfoptions
        _ = try reader.readUInt32() // numKeys
        _ = try reader.readData() // pubBlob
        let privSection = try reader.readData()

        var pr = SSHWireReader(privSection)
        let check1 = try pr.readUInt32()
        let check2 = try pr.readUInt32()
        guard check1 == check2 else {
            throw SSHKeyCodecError.corruptedKey("私钥校验和不一致")
        }
        let keyType = try pr.readString()

        switch keyType {
        case "ssh-ed25519":
            _ = try pr.readData() // pub 32
            let priv64 = try pr.readData()
            guard priv64.count >= 32 else { throw SSHKeyCodecError.corruptedKey("Ed25519 私钥长度无效") }
            let seed = priv64.prefix(32)
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            let sig = try key.signature(for: dataToSign)
            var out = SSHWireWriter()
            out.writeString("ssh-ed25519")
            out.writeData(sig)
            return out.data

        case "ecdsa-sha2-nistp256":
            _ = try pr.readString() // curve
            _ = try pr.readData() // Q
            let d = leftPad(try pr.readMPIntMagnitude(), to: 32)
            let key = try P256.Signing.PrivateKey(rawRepresentation: d)
            let sig = try key.signature(for: dataToSign)
            return encodeECDSASignature(alg: keyType, rawSig: sig.rawRepresentation, halfLen: 32)

        case "ecdsa-sha2-nistp384":
            _ = try pr.readString()
            _ = try pr.readData()
            let d = leftPad(try pr.readMPIntMagnitude(), to: 48)
            let key = try P384.Signing.PrivateKey(rawRepresentation: d)
            let sig = try key.signature(for: dataToSign)
            return encodeECDSASignature(alg: keyType, rawSig: sig.rawRepresentation, halfLen: 48)

        case "ecdsa-sha2-nistp521":
            _ = try pr.readString()
            _ = try pr.readData()
            let d = leftPad(try pr.readMPIntMagnitude(), to: 66)
            let key = try P521.Signing.PrivateKey(rawRepresentation: d)
            let sig = try key.signature(for: dataToSign)
            return encodeECDSASignature(alg: keyType, rawSig: sig.rawRepresentation, halfLen: 66)

        case "ssh-rsa":
            let n = try pr.readMPIntMagnitude()
            let e = try pr.readMPIntMagnitude()
            let d = try pr.readMPIntMagnitude()
            let iqmp = try pr.readMPIntMagnitude()
            let p = try pr.readMPIntMagnitude()
            let q = try pr.readMPIntMagnitude()
            return try signRSAInMemory(n: n, e: e, d: d, p: p, q: q, iqmp: iqmp, dataToSign: dataToSign, flags: flags)

        default:
            throw SSHKeyCodecError.unsupportedKeyType(keyType)
        }
    }

    // MARK: - Internal Helpers

    public static func parseUnencryptedOpenSSHPrivateKey(_ data: Data) throws -> ParsedPrivateKeyMaterial {
        guard let text = String(data: data, encoding: .utf8) else {
            throw SSHKeyCodecError.invalidPEM
        }
        let raw = try extractPEMBody(text, beginMarker: "-----BEGIN OPENSSH PRIVATE KEY-----", endMarker: "-----END OPENSSH PRIVATE KEY-----")
        var reader = SSHWireReader(raw)
        let magic = try reader.readBytes(15)
        guard magic == Data("openssh-key-v1\0".utf8) else {
            throw SSHKeyCodecError.corruptedKey("无效的 OpenSSH 私钥头")
        }
        let cipher = try reader.readString()
        let kdf = try reader.readString()
        guard cipher == "none", kdf == "none" else {
            throw SSHKeyCodecError.passphraseRequired
        }
        _ = try reader.readData() // kdfoptions
        let numKeys = try reader.readUInt32()
        guard numKeys >= 1 else { throw SSHKeyCodecError.corruptedKey("未包含公钥") }
        let pubBlob = try reader.readData()
        let privSection = try reader.readData()
        let parsedPriv = try parseOpenSSHPrivateSection(privSection)
        let alg = try parseAlgorithm(fromPublicKeyBlob: pubBlob)
        let pubLine = formatPublicKeyLine(keyType: alg.sshKeyType, blob: pubBlob, comment: parsedPriv.comment)
        return ParsedPrivateKeyMaterial(
            algorithm: alg,
            comment: parsedPriv.comment,
            publicKeyBlob: pubBlob,
            publicKeyLine: pubLine,
            fingerprintSHA256: SSHFingerprint.sha256(of: pubBlob),
            normalizedOpenSSHPEM: data
        )
    }

    public static func parseAlgorithm(fromPublicKeyBlob blob: Data) throws -> KeyAlgorithm {
        var r = SSHWireReader(blob)
        let keyType = try r.readString()
        switch keyType {
        case "ssh-ed25519":
            return .ed25519
        case "ecdsa-sha2-nistp256":
            return .ecdsaP256
        case "ecdsa-sha2-nistp384":
            return .ecdsaP384
        case "ecdsa-sha2-nistp521":
            return .ecdsaP521
        case "ssh-rsa":
            _ = try r.readMPIntMagnitude() // e
            let n = try r.readMPIntMagnitude()
            return .rsa(bits: SSHWireReader.bitLength(ofMagnitude: n))
        case "ssh-dss":
            let p = try r.readMPIntMagnitude()
            return .dsa(bits: SSHWireReader.bitLength(ofMagnitude: p))
        default:
            return .unknown(keyType)
        }
    }

    private static func parseOpenSSHPrivateSection(_ data: Data) throws -> (keyType: String, comment: String) {
        var r = SSHWireReader(data)
        let c1 = try r.readUInt32()
        let c2 = try r.readUInt32()
        guard c1 == c2 else { throw SSHKeyCodecError.corruptedKey("私钥校验和错误") }
        let keyType = try r.readString()
        switch keyType {
        case "ssh-ed25519":
            _ = try r.readData()
            _ = try r.readData()
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            _ = try r.readString()
            _ = try r.readData()
            _ = try r.readData()
        case "ssh-rsa":
            for _ in 0..<6 { _ = try r.readData() }
        case "ssh-dss":
            for _ in 0..<5 { _ = try r.readData() }
        default:
            return (keyType, "")
        }
        let comment = try r.readString()
        return (keyType, comment)
    }

    private static func encodeOpenSSHPrivateKeyPEM(publicKeyBlob: Data, privateSection: Data) -> Data {
        var w = SSHWireWriter()
        w.writeRaw(Data("openssh-key-v1\0".utf8))
        w.writeString("none")
        w.writeString("none")
        w.writeData(Data())
        w.writeUInt32(1)
        w.writeData(publicKeyBlob)
        w.writeData(privateSection)

        let b64 = w.data.base64EncodedString()
        var lines: [String] = ["-----BEGIN OPENSSH PRIVATE KEY-----"]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<next]))
            idx = next
        }
        lines.append("-----END OPENSSH PRIVATE KEY-----")
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    private static func padPrivateSection(_ writer: inout SSHWireWriter, blockSize: Int) {
        let remainder = writer.data.count % blockSize
        if remainder != 0 {
            let needed = blockSize - remainder
            for i in 1...needed {
                writer.writeByte(UInt8(i))
            }
        }
    }

    public static func formatPublicKeyLine(keyType: String, blob: Data, comment: String) -> String {
        let b64 = blob.base64EncodedString()
        return comment.isEmpty ? "\(keyType) \(b64)" : "\(keyType) \(b64) \(comment)"
    }

    private static func extractPEMBody(_ text: String, beginMarker: String, endMarker: String) throws -> Data {
        guard let startRange = text.range(of: beginMarker),
              let endRange = text.range(of: endMarker, range: startRange.upperBound..<text.endIndex) else {
            throw SSHKeyCodecError.invalidPEM
        }
        let body = text[startRange.upperBound..<endRange.lowerBound]
            .components(separatedBy: .newlines)
            .filter { !$0.contains(":") }
            .joined()
            .filter { !$0.isWhitespace }
        guard let decoded = Data(base64Encoded: body) else {
            throw SSHKeyCodecError.corruptedKey("PEM Base64 解码失败")
        }
        return decoded
    }

    private static func encodeECDSASignature(alg: String, rawSig: Data, halfLen: Int) -> Data {
        let rBytes = Data(rawSig.prefix(halfLen))
        let sBytes = Data(rawSig.suffix(halfLen))
        var inner = SSHWireWriter()
        inner.writeMPInt(rBytes)
        inner.writeMPInt(sBytes)
        var out = SSHWireWriter()
        out.writeString(alg)
        out.writeData(inner.data)
        return out.data
    }

    static func leftPad(_ data: Data, to length: Int) -> Data {
        if data.count == length { return data }
        if data.count > length { return Data(data.suffix(length)) }
        var out = Data(repeating: 0, count: length - data.count)
        out.append(data)
        return out
    }

    // MARK: - In-Memory RSA Signing via PKCS#1 DER + Security.framework

    private static func signRSAInMemory(
        n: Data,
        e: Data,
        d: Data,
        p: Data,
        q: Data,
        iqmp: Data,
        dataToSign: Data,
        flags: UInt32
    ) throws -> Data {
        let pMinus1 = BigUInt.subtractOne(p)
        let qMinus1 = BigUInt.subtractOne(q)
        let dP = BigUInt.modulo(d, by: pMinus1)
        let dQ = BigUInt.modulo(d, by: qMinus1)

        let pkcs1DER = DEREncoder.sequence([
            DEREncoder.integer(Data([0])),
            DEREncoder.integer(n),
            DEREncoder.integer(e),
            DEREncoder.integer(d),
            DEREncoder.integer(p),
            DEREncoder.integer(q),
            DEREncoder.integer(dP),
            DEREncoder.integer(dQ),
            DEREncoder.integer(iqmp),
        ])

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: SSHWireReader.bitLength(ofMagnitude: n),
        ]
        var cfError: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(pkcs1DER as CFData, attrs as CFDictionary, &cfError) else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData 失败"
            throw SSHKeyCodecError.signingFailed(msg)
        }

        let sigAlgName: String
        let secAlg: SecKeyAlgorithm
        if (flags & 0x04) != 0 {
            sigAlgName = "rsa-sha2-512"
            secAlg = .rsaSignatureMessagePKCS1v15SHA512
        } else if (flags & 0x02) != 0 {
            sigAlgName = "rsa-sha2-256"
            secAlg = .rsaSignatureMessagePKCS1v15SHA256
        } else {
            sigAlgName = "ssh-rsa"
            secAlg = .rsaSignatureMessagePKCS1v15SHA1
        }

        guard let sigCF = SecKeyCreateSignature(secKey, secAlg, dataToSign as CFData, &cfError) else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "RSA 签名失败"
            throw SSHKeyCodecError.signingFailed(msg)
        }
        var out = SSHWireWriter()
        out.writeString(sigAlgName)
        out.writeData(sigCF as Data)
        return out.data
    }

    private static func parsePKCS1RSAModulusBits(_ der: Data) -> Int? {
        // Minimal ASN.1 DER reader for SEQUENCE { INTEGER version, INTEGER modulus, ... }
        var idx = 0
        func readLength() -> Int? {
            guard idx < der.count else { return nil }
            let first = Int(der[idx]); idx += 1
            if (first & 0x80) == 0 { return first }
            let count = first & 0x7f
            guard count > 0, count <= 4, idx + count <= der.count else { return nil }
            var len = 0
            for _ in 0..<count {
                len = (len << 8) | Int(der[idx]); idx += 1
            }
            return len
        }
        guard idx < der.count, der[idx] == 0x30 else { return nil }
        idx += 1
        guard readLength() != nil else { return nil }
        // version INTEGER
        guard idx < der.count, der[idx] == 0x02 else { return nil }
        idx += 1
        guard let vLen = readLength(), idx + vLen <= der.count else { return nil }
        idx += vLen
        // modulus INTEGER
        guard idx < der.count, der[idx] == 0x02 else { return nil }
        idx += 1
        guard let nLen = readLength(), idx + nLen <= der.count else { return nil }
        let nData = der[idx..<(idx + nLen)]
        return SSHWireReader.bitLength(ofMagnitude: Data(nData))
    }

    // MARK: - Ephemeral Secure Temp File & Secure Shredding

    /// Overwrites a file with random bytes and zeros, then deletes it.
    ///
    /// Best effort only: on APFS (copy-on-write) and SSDs (wear levelling, TRIM) the overwrite usually lands on new
    /// blocks, so the original data may remain physically recoverable. Real protection for data at rest is FileVault.
    /// UI copy must not promise an unrecoverable erase.
    public static func secureDeleteFile(at url: URL) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? Int, size > 0 {
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                if let rand = try? VaultCrypto.randomBytes(size) {
                    try? handle.seek(toOffset: 0)
                    try? handle.write(contentsOf: rand)
                }
                let zeros = Data(repeating: 0, count: size)
                try? handle.seek(toOffset: 0)
                try? handle.write(contentsOf: zeros)
                try? handle.synchronize()
            }
        }
        try fm.removeItem(at: url)
    }

    private static func withEphemeralSecureDirectory<T>(_ body: (URL) throws -> T) throws -> T {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("keysentry-ephemeral-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer {
            if let items = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                for item in items {
                    try? secureDeleteFile(at: item)
                }
            }
            try? FileManager.default.removeItem(at: dir)
        }
        return try body(dir)
    }

    /// Runs `ssh-keygen` answering every passphrase prompt with `secret`.
    ///
    /// argv and the environment of any process are readable by every same-user process on macOS
    /// (`ps -wwE`, `KERN_PROCARGS2`), so the secret is never passed there. Instead it is written to a 0600 file
    /// inside the caller's 0700 ephemeral directory (which `withEphemeralSecureDirectory` wipes) and handed over
    /// through an askpass helper with `SSH_ASKPASS_REQUIRE=force`. ssh-keygen strips the trailing newline itself;
    /// passphrases cannot contain newlines with this mechanism (nor via an interactive prompt).
    private static func runKeygenWithSecret(
        _ secret: String,
        arguments: [String],
        in dir: URL
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let fm = FileManager.default
        let secretURL = dir.appendingPathComponent("askpass-secret")
        let helperURL = dir.appendingPathComponent("askpass.sh")
        guard fm.createFile(atPath: secretURL.path, contents: Data(secret.utf8), attributes: [.posixPermissions: 0o600]) else {
            throw SSHKeyCodecError.corruptedKey("无法创建临时口令文件")
        }
        // The ephemeral dir name is a UUID, so the path needs no shell quoting beyond the single quotes.
        let script = "#!/bin/sh\nexec /bin/cat '\(secretURL.path)'\n"
        guard fm.createFile(atPath: helperURL.path, contents: Data(script.utf8), attributes: [.posixPermissions: 0o700]) else {
            throw SSHKeyCodecError.corruptedKey("无法创建 askpass 辅助脚本")
        }
        var env = ProcessInfo.processInfo.environment
        env["SSH_ASKPASS"] = helperURL.path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        return try runProcess("/usr/bin/ssh-keygen", arguments: arguments, environment: env)
    }

    private static func runProcess(
        _ executable: String,
        arguments: [String],
        environment: [String: String]? = nil
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        // RSA-4096 generation can take several seconds; the deadline only guards against a wedged ssh-keygen.
        let out = try ProcessRunner.run(executable, arguments: arguments, environment: environment, timeout: 120)
        return (
            out.exitCode,
            out.stdout.trimmingCharacters(in: .whitespacesAndNewlines),
            out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }
}

// MARK: - Minimal Big-Endian Unsigned Integer Math (for RSA CRT dP, dQ)

private enum BigUInt {
    static func subtractOne(_ bytes: Data) -> Data {
        var b = Array(bytes)
        var i = b.count - 1
        while i >= 0 {
            if b[i] > 0 {
                b[i] -= 1
                break
            } else {
                b[i] = 0xff
                i -= 1
            }
        }
        return trim(Data(b))
    }

    static func modulo(_ dividend: Data, by divisor: Data) -> Data {
        let mod = trim(divisor)
        guard !mod.isEmpty, !(mod.count == 1 && mod.first == 0) else { return Data([0]) }
        var rem = Data([0])
        for byte in dividend {
            for shift in stride(from: 7, through: 0, by: -1) {
                let bit = (byte >> shift) & 1
                rem = shiftLeftAddBit(rem, bit: bit)
                if compare(rem, mod) >= 0 {
                    rem = subtract(rem, mod)
                }
            }
        }
        return trim(rem)
    }

    private static func trim(_ data: Data) -> Data {
        var b = data
        while b.count > 1 && b.first == 0 { b.removeFirst() }
        return Data(b)
    }

    private static func shiftLeftAddBit(_ data: Data, bit: UInt8) -> Data {
        var out = Array(data)
        var carry = bit
        for i in stride(from: out.count - 1, through: 0, by: -1) {
            let nextCarry = (out[i] & 0x80) >> 7
            out[i] = (out[i] << 1) | carry
            carry = nextCarry
        }
        if carry != 0 { out.insert(carry, at: 0) }
        return trim(Data(out))
    }

    private static func compare(_ a: Data, _ b: Data) -> Int {
        let ta = trim(a), tb = trim(b)
        if ta.count != tb.count { return ta.count < tb.count ? -1 : 1 }
        for (x, y) in zip(ta, tb) {
            if x != y { return x < y ? -1 : 1 }
        }
        return 0
    }

    private static func subtract(_ a: Data, _ b: Data) -> Data {
        let ta = Array(trim(a)), tb = Array(trim(b))
        var out = ta
        var borrow: Int = 0
        let diff = ta.count - tb.count
        for i in stride(from: ta.count - 1, through: 0, by: -1) {
            let bv = i >= diff ? Int(tb[i - diff]) : 0
            var sub = Int(out[i]) - bv - borrow
            if sub < 0 {
                sub += 256
                borrow = 1
            } else {
                borrow = 0
            }
            out[i] = UInt8(sub)
        }
        return trim(Data(out))
    }
}

enum DEREncoder {
    static func integer(_ positiveMagnitude: Data) -> Data {
        var bytes = positiveMagnitude
        while bytes.count > 1 && bytes.first == 0 { bytes.removeFirst() }
        bytes = Data(bytes)
        if bytes.isEmpty { bytes = Data([0]) }
        if let first = bytes.first, (first & 0x80) != 0 {
            bytes.insert(0, at: bytes.startIndex)
        }
        return tlv(tag: 0x02, content: bytes)
    }

    static func sequence(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return tlv(tag: 0x30, content: body)
    }

    private static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        let len = content.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else {
            var lenBytes: [UInt8] = []
            var rem = len
            while rem > 0 {
                lenBytes.insert(UInt8(rem & 0xff), at: 0)
                rem >>= 8
            }
            out.append(UInt8(0x80 | lenBytes.count))
            out.append(contentsOf: lenBytes)
        }
        out.append(content)
        return out
    }
}
