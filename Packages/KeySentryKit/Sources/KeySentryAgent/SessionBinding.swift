import Foundation
import KeySentryCore

/// One verified `session-bind@openssh.com` record (OpenSSH >= 8.9, PROTOCOL.agent).
///
/// Before authenticating, `ssh` binds its agent connection to the SSH session: it sends the server host key,
/// the session identifier (exchange hash) and the server's signature over it. Once verified, the agent knows
/// which server a later signature is really for (proven by the host key, unlike spoofable argv), and whether
/// the connection is a forwarded agent channel. When `ssh` forwards the agent, it first binds the forwarding
/// hop with `isForwarding = true`; the remote ssh then appends its own binding for the next hop.
public struct SessionBinding: Sendable, Equatable {
    public static let extensionName = "session-bind@openssh.com"
    /// Same cap as OpenSSH's ssh-agent (AGENT_MAX_SESSION_IDS).
    public static let maxBindingsPerConnection = 16

    public let hostKeyBlob: Data
    public let sessionID: Data
    public let isForwarding: Bool

    public var hostKeyFingerprint: String { SSHFingerprint.sha256(of: hostKeyBlob) }

    public init(hostKeyBlob: Data, sessionID: Data, isForwarding: Bool) {
        self.hostKeyBlob = hostKeyBlob
        self.sessionID = sessionID
        self.isForwarding = isForwarding
    }

    /// Parses the extension body that follows the extension name and verifies the host-key signature.
    /// Returns nil if the body is malformed or the signature does not verify.
    public static func parseAndVerify(_ reader: inout SSHWireReader) -> SessionBinding? {
        guard let hostKey = try? reader.readData(),
              let sessionID = try? reader.readData(),
              let signature = try? reader.readData(),
              let forwarding = try? reader.readByte(),
              reader.remaining == 0,
              hostKey.count <= 256 * 1024,
              sessionID.count <= 64,
              signature.count <= 64 * 1024,
              !sessionID.isEmpty,
              forwarding <= 1,
              SSHSignatureVerifier.verify(signatureBlob: signature, for: sessionID, publicKeyBlob: hostKey)
        else {
            return nil
        }
        return SessionBinding(hostKeyBlob: hostKey, sessionID: sessionID, isForwarding: forwarding != 0)
    }
}
