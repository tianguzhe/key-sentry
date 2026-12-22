import Foundation

/// The plugin side of the age `identity-v1` state machine (c2sp.org/age-plugin), independent of real pipes and
/// sockets so it can be driven by tests.
public struct AgePluginIdentitySession {
    /// The only recipient stanza type KeySentry identities can unwrap.
    public static let supportedStanzaType = "mlkem768x25519"

    /// Next input line without its newline, or nil at end of input.
    private let readLine: () -> [UInt8]?
    private let write: (String) -> Void
    private let decrypt: (AgeDecryptRequest) throws -> AgeDecryptResponse

    public init(readLine: @escaping () -> [UInt8]?, write: @escaping (String) -> Void,
                decrypt: @escaping (AgeDecryptRequest) throws -> AgeDecryptResponse)
    {
        self.readLine = readLine
        self.write = write
        self.decrypt = decrypt
    }

    /// Runs both phases. Decryption problems are reported to age inside the protocol; only a client that breaks the
    /// protocol or disappears makes this throw.
    public func run() throws {
        let request = try readRequest()
        var response = AgeDecryptResponse()
        // Nothing here can match a KeySentry identity, so do not make the user unlock the vault for it.
        if !request.files.isEmpty {
            do { response = try decrypt(request) } catch AgeAgentClient.Failure.cancelled {
                throw AgeAgentClient.Failure.cancelled
            } catch {
                response = .failure(error.localizedDescription)
            }
        }

        for fileKey in response.fileKeys {
            try send(["file-key", String(fileKey.index)], body: fileKey.key)
        }
        for error in response.errors {
            switch error {
            case let .identity(index, message):
                try send(["error", "identity", String(index)], body: Data(message.utf8))
            case let .stanza(file, index, message):
                try send(["error", "stanza", String(file), String(index)], body: Data(message.utf8))
            case let .internal(message):
                try send(["error", "internal"], body: Data(message.utf8))
            }
        }
        write(AgeStanza(arguments: ["done"], body: Data()).encoded)
    }

    /// Phase 1: collects identities and stanzas until `done`. Unknown commands are ignored, as the spec requires.
    private func readRequest() throws -> AgeDecryptRequest {
        var identities: [String] = []
        var files: [AgeDecryptRequest.File] = []
        var stanzaCounts: [Int: Int] = [:]
        while true {
            let stanza = try nextStanza()
            switch stanza.arguments[0] {
            case "done":
                return AgeDecryptRequest(identities: identities, files: files)
            case "add-identity":
                guard stanza.arguments.count == 2 else { throw AgeHeaderError.malformed("add-identity 参数错误") }
                identities.append(stanza.arguments[1])
            case "recipient-stanza":
                guard stanza.arguments.count >= 3, let file = Int(stanza.arguments[1]), file >= 0 else {
                    throw AgeHeaderError.malformed("recipient-stanza 参数错误")
                }
                let index = stanzaCounts[file, default: 0]
                stanzaCounts[file] = index + 1
                guard stanza.arguments[2] == Self.supportedStanzaType else { continue }
                let entry = AgeDecryptRequest.Stanza(index: index, args: Array(stanza.arguments[2...]), body: stanza.body)
                if let position = files.firstIndex(where: { $0.index == file }) {
                    files[position].stanzas.append(entry)
                } else {
                    files.append(.init(index: file, stanzas: [entry]))
                }
            default:
                continue
            }
        }
    }

    /// Sends a phase 2 command and consumes age's reply. `ok`, `fail` and `unsupported` need no distinction: none of
    /// the commands sent here has an alternative to fall back to.
    private func send(_ arguments: [String], body: Data) throws {
        write(AgeStanza(arguments: arguments, body: body).encoded)
        _ = try nextStanza()
    }

    private func nextStanza() throws -> AgeStanza {
        guard let line = readLine() else { throw AgeAgentClient.Failure.cancelled }
        return try AgeStanza.parse(startLine: line[...]) {
            guard let next = readLine() else { throw AgeAgentClient.Failure.cancelled }
            return next[...]
        }
    }
}
