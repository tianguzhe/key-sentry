import Foundation

/// String forms of age post-quantum keys and KeySentry plugin handles (c2sp.org/age, c2sp.org/age-plugin).
public enum AgeKeyEncoding {
    public static let pqSecretKeyHRP = "age-secret-key-pq-"
    public static let pqRecipientHRP = "age1pq"
    public static let x25519SecretKeyHRP = "age-secret-key-"
    /// Plugin identities use the HRP `AGE-PLUGIN-<NAME>-`; the binary is `age-plugin-<name>`.
    public static let pluginName = "keysentry"
    public static let pluginHandleHRP = "age-plugin-keysentry-"

    public enum DecodeError: Error, Equatable, Sendable {
        /// Not valid Bech32 (bad checksum, mixed case, bad characters).
        case malformed
        /// A classic X25519 `AGE-SECRET-KEY-1…`, which KeySentry deliberately does not support.
        case unsupportedX25519
        /// Valid Bech32, but not the expected kind of key.
        case unexpectedType(hrp: String)
        /// Right kind, wrong payload length.
        case invalidLength(Int)
    }

    /// `AGE-SECRET-KEY-PQ-1…` for a 32-byte seed. Uppercase, as age writes identities.
    public static func encodePQSecretKey(seed: Data) -> String {
        precondition(seed.count == 32, "age PQ seed must be 32 bytes")
        return Bech32.encode(hrp: pqSecretKeyHRP, data: seed).uppercased()
    }

    /// The 32-byte seed inside an `AGE-SECRET-KEY-PQ-1…` string.
    public static func decodePQSecretKey(_ text: String) throws -> Data {
        guard let (hrp, data) = Bech32.decode(text) else { throw DecodeError.malformed }
        guard hrp == pqSecretKeyHRP else {
            throw hrp == x25519SecretKeyHRP ? DecodeError.unsupportedX25519 : DecodeError.unexpectedType(hrp: hrp)
        }
        guard data.count == 32 else { throw DecodeError.invalidLength(data.count) }
        return data
    }

    /// `age1pq1…` for a 1216-byte X-Wing encapsulation key. Lowercase, as age writes recipients.
    public static func encodePQRecipient(publicKey: Data) -> String {
        precondition(publicKey.count == 1216, "age PQ recipient must be 1216 bytes")
        return Bech32.encode(hrp: pqRecipientHRP, data: publicKey)
    }

    public static func decodePQRecipient(_ text: String) throws -> Data {
        guard let (hrp, data) = Bech32.decode(text) else { throw DecodeError.malformed }
        guard hrp == pqRecipientHRP else { throw DecodeError.unexpectedType(hrp: hrp) }
        guard data.count == 1216 else { throw DecodeError.invalidLength(data.count) }
        return data
    }

    /// `AGE-PLUGIN-KEYSENTRY-1…` naming a vault identity by its UUID. Contains no secret material.
    public static func encodePluginHandle(id: UUID) -> String {
        Bech32.encode(hrp: pluginHandleHRP, data: withUnsafeBytes(of: id.uuid) { Data($0) }).uppercased()
    }

    /// The data-less identity `age -d -j keysentry` sends when the user names the plugin instead of a handle file.
    public static let defaultPluginHandle = Bech32.encode(hrp: pluginHandleHRP, data: Data()).uppercased()

    public static func decodePluginHandle(_ text: String) throws -> UUID {
        guard let (hrp, data) = Bech32.decode(text) else { throw DecodeError.malformed }
        guard hrp == pluginHandleHRP else { throw DecodeError.unexpectedType(hrp: hrp) }
        guard data.count == 16 else { throw DecodeError.invalidLength(data.count) }
        let b = Array(data)
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }
}
