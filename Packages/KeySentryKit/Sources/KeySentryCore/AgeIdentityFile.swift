import Foundation
import KeySentryAgeWire

/// What an age identity file contained, before it touches the vault.
public struct ParsedAgeIdentityFile: Equatable, Sendable {
    /// Seeds of the post-quantum identities, in file order, deduplicated.
    public internal(set) var seeds: [Data] = []
    /// Classic `AGE-SECRET-KEY-1…` lines, which KeySentry does not support.
    public internal(set) var skippedX25519 = 0
    /// Other recognisable key lines (plugin identities, other key types).
    public internal(set) var skippedOther = 0
    /// PQ keys whose preceding `# public key:` comment names a different recipient. Rejected: either the file
    /// was edited by hand or it is trying to make the user trust the wrong public key.
    public internal(set) var mismatchedPublicKeys = 0
    /// Lines that are neither comments nor parseable keys.
    public internal(set) var invalidLines = 0
}

public enum AgeIdentityFileError: Error, Equatable, Sendable, LocalizedError {
    case tooLarge
    case notUTF8
    /// The file is passphrase-protected and no passphrase was given; the UI should ask for one.
    case passphraseRequired
    /// The file is an age-encrypted file, but not to a passphrase (e.g. encrypted to a recipient).
    case notPassphraseProtected
    case decryptionFailed(AgeFileError)

    public var errorDescription: String? {
        switch self {
        case .tooLarge: "文件过大，不像是 age 私钥文件"
        case .notUTF8: "文件不是文本格式，无法识别为 age 私钥文件"
        case .passphraseRequired: "该私钥文件受口令保护，请输入口令"
        case .notPassphraseProtected: "该文件是加密给其他公钥的 age 文件，只能导入明文或口令保护的私钥文件"
        case let .decryptionFailed(error): error.errorDescription
        }
    }
}

/// Reading and writing age identity files (`age-keygen` format), optionally passphrase-protected (`age -p`).
public enum AgeIdentityFile {
    /// Identity files are a few kilobytes; anything far larger is rejected before parsing or decrypting.
    static let maxFileSize = 1 << 20

    /// Whether `data` is a binary age file (as opposed to a plaintext identity file).
    public static func isAgeEncrypted(_ data: Data) -> Bool {
        data.starts(with: Data((AgeHeader.versionLine + "\n").utf8))
            || data.starts(with: Data("-----BEGIN AGE ENCRYPTED FILE-----".utf8))
    }

    /// Parses a plaintext or passphrase-protected identity file.
    public static func parse(_ data: Data, passphrase: String?) throws -> ParsedAgeIdentityFile {
        guard data.count <= maxFileSize else { throw AgeIdentityFileError.tooLarge }
        guard isAgeEncrypted(data) else { return try parsePlaintext(data) }
        // Report armor before asking for a passphrase that could not help.
        guard data.starts(with: Data((AgeHeader.versionLine + "\n").utf8)) else {
            throw AgeIdentityFileError.decryptionFailed(.armorUnsupported)
        }

        // Only passphrase-protected files can be opened here; anything else would need an identity we lack.
        if let header = try? AgeHeader.parse(data), !header.stanzas.contains(where: { $0.arguments.first == "scrypt" }) {
            throw AgeIdentityFileError.notPassphraseProtected
        }
        guard let passphrase else { throw AgeIdentityFileError.passphraseRequired }
        var plaintext: Data
        do { plaintext = try AgeFile.decrypt(data, passphrase: passphrase) } catch let error as AgeFileError {
            throw AgeIdentityFileError.decryptionFailed(error)
        }
        defer { plaintext.resetBytes(in: 0 ..< plaintext.count) }
        return try parsePlaintext(plaintext)
    }

    private static func parsePlaintext(_ data: Data) throws -> ParsedAgeIdentityFile {
        guard let text = String(data: data, encoding: .utf8) else { throw AgeIdentityFileError.notUTF8 }
        var result = ParsedAgeIdentityFile()
        var declaredRecipient: String?
        // Split on isNewline: "\r\n" is a single Character in Swift, so splitting on "\n" would leave a CRLF
        // file as one long line (a "comment") and silently import nothing.
        for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("#") {
                // age-keygen writes "# public key: <recipient>" right before the key it describes.
                if line.hasPrefix("# public key: ") { declaredRecipient = String(line.dropFirst("# public key: ".count)) }
                continue
            }
            defer { declaredRecipient = nil }
            do {
                let seed = try AgeKeyEncoding.decodePQSecretKey(line)
                if let declaredRecipient,
                   try declaredRecipient != AgeKeyEncoding.encodePQRecipient(publicKey: AgePQ.publicKey(seed: seed))
                {
                    result.mismatchedPublicKeys += 1
                    continue
                }
                if !result.seeds.contains(seed) { result.seeds.append(seed) }
            } catch AgeKeyEncoding.DecodeError.unsupportedX25519 {
                result.skippedX25519 += 1
            } catch AgeKeyEncoding.DecodeError.unexpectedType {
                result.skippedOther += 1
            } catch {
                result.invalidLines += 1
            }
        }
        return result
    }

    // MARK: - Export

    /// The secret identity file text, in `age-keygen` format. Only ever handed to `AgeFile.encrypt`.
    static func identityText(_ identity: ManagedAgeIdentity) -> String {
        """
        # created: \(ISO8601DateFormatter().string(from: identity.createdAt))
        # public key: \(identity.recipient)
        \(AgeKeyEncoding.encodePQSecretKey(seed: identity.seed))

        """
    }

    /// A passphrase-protected identity file usable directly with `age -d -i <file>` (age prompts for the
    /// passphrase). There is deliberately no plaintext export.
    public static func exportEncrypted(_ identity: ManagedAgeIdentity, passphrase: String,
                                       workFactor: Int = AgeFile.defaultScryptWorkFactor) throws -> Data
    {
        var text = Data(identityText(identity).utf8)
        defer { text.resetBytes(in: 0 ..< text.count) }
        return try AgeFile.encrypt(text, passphrase: passphrase, workFactor: workFactor)
    }

    /// The non-secret handle file passed to `age -d -i` to decrypt through KeySentry.
    public static func handleFileText(_ identity: ManagedAgeIdentity) -> String {
        """
        # KeySentry age identity: \(identity.name.replacingOccurrences(of: "\n", with: " "))
        # 本文件不含私钥：解密时 age 会通过 age-plugin-keysentry 请 KeySentry 审批并完成解密。
        # public key: \(identity.recipient)
        \(identity.pluginHandle)

        """
    }
}

public extension VaultPayload {
    /// Adds imported seeds as new identities, skipping ones already in the vault (matched by recipient).
    /// Names are `baseName`, `baseName 2`, … when a file holds several keys.
    ///
    /// - Returns: The identities that were added, and how many were already present.
    mutating func addImportedAgeIdentities(_ parsed: ParsedAgeIdentityFile, baseName: String,
                                           fileName: String?) throws -> (added: [ManagedAgeIdentity], duplicates: Int)
    {
        var recipients = Set(ageIdentities.map(\.recipient))
        var added: [ManagedAgeIdentity] = []
        var duplicates = 0
        for seed in parsed.seeds {
            let name = parsed.seeds.count == 1 ? baseName : "\(baseName) \(added.count + duplicates + 1)"
            let identity = try ManagedAgeIdentity(name: name, seed: seed, origin: .imported(fileName: fileName))
            guard recipients.insert(identity.recipient).inserted else {
                duplicates += 1
                continue
            }
            ageIdentities.append(identity)
            added.append(identity)
        }
        return (added, duplicates)
    }
}
