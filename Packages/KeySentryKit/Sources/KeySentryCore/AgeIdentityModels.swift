import Foundation
import KeySentryAgeWire

/// An age post-quantum identity held in the vault. The seed is the only secret; everything else is derived or
/// descriptive. See docs/design/age-identity-agent.md.
public struct ManagedAgeIdentity: Codable, Sendable, Identifiable, Equatable {
    public enum Origin: Codable, Sendable, Equatable {
        case generated
        /// `fileName` is the last path component of the imported file, kept for display only.
        case imported(fileName: String?)
    }

    /// Also the payload of the plugin handle, so it must never change once a handle file has been exported.
    public var id: UUID
    public var name: String
    /// 32-byte X-Wing seed (the `AGE-SECRET-KEY-PQ-1` payload). Lives only inside the encrypted vault.
    public var seed: Data
    /// `age1pq1…`, cached because deriving it costs an ML-KEM key generation. Always recomputed when a record
    /// crosses a trust boundary (see `revalidated()`).
    public var recipient: String
    /// Not used: every decryption is approved by hand. Still stored because builds that read this field require it,
    /// and dropping it would make them unable to open the vault.
    public var approvalPolicy: ApprovalPolicy
    public var createdAt: Date
    public var origin: Origin

    /// Builds an identity from a seed, deriving the recipient.
    public init(id: UUID = UUID(), name: String, seed: Data, approvalPolicy: ApprovalPolicy = .alwaysAsk,
                createdAt: Date = Date(), origin: Origin) throws
    {
        self.id = id
        self.name = name
        self.seed = seed
        recipient = try AgeKeyEncoding.encodePQRecipient(publicKey: AgePQ.publicKey(seed: seed))
        self.approvalPolicy = approvalPolicy
        self.createdAt = createdAt
        self.origin = origin
    }

    /// Generates a fresh identity from the system CSPRNG.
    public static func generate(name: String) throws -> ManagedAgeIdentity {
        try ManagedAgeIdentity(name: name, seed: VaultCrypto.randomBytes(AgePQ.seedByteCount), origin: .generated)
    }

    /// The non-secret `AGE-PLUGIN-KEYSENTRY-1…` string that `age -d -i` uses to route decryption to KeySentry.
    public var pluginHandle: String { AgeKeyEncoding.encodePluginHandle(id: id) }

    /// `SHA256:…` of the public key, a short stand-in for the ~1960-character recipient in prompts and audit logs.
    public var fingerprintSHA256: String {
        // An unparseable cached recipient cannot come from `init`; hash its text rather than hide the record.
        SSHFingerprint.sha256(of: (try? AgeKeyEncoding.decodePQRecipient(recipient)) ?? Data(recipient.utf8))
    }

    /// Re-derives the recipient from the seed for records coming from untrusted input (backups), so a crafted
    /// record cannot display one recipient while decrypting for another.
    public func revalidated() throws -> ManagedAgeIdentity {
        var copy = self
        copy.recipient = try AgeKeyEncoding.encodePQRecipient(publicKey: AgePQ.publicKey(seed: seed))
        return copy
    }
}
