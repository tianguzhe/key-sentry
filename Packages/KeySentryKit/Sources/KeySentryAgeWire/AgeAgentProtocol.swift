import Foundation

/// Messages between `age-plugin-keysentry` and KeySentry over `~/.keysentry/age.sock`.
///
/// Each message is a 4-byte big-endian length followed by JSON. A connection carries exactly one request and one
/// response. The plugin must keep its write side open while waiting: the server treats EOF as "the client gave up"
/// and withdraws the prompt.
public enum AgeAgentProtocol {
    public static let version = 1
    public static let maxFrameSize = 1 << 20

    public static var socketURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".keysentry", isDirectory: true).appendingPathComponent("age.sock")
    }

    public static func frame(_ payload: Data) -> Data {
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { Data($0) } + payload
    }

    /// The payload length announced by a frame header, or nil when it is outside the protocol's limits.
    public static func payloadLength(_ header: Data) -> Int? {
        guard header.count == 4 else { return nil }
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        return (1 ... maxFrameSize).contains(length) ? length : nil
    }
}

public struct AgeDecryptRequest: Codable, Equatable, Sendable {
    public struct Stanza: Codable, Equatable, Sendable {
        /// Position among all stanzas age sent for this file, including the ones the plugin dropped: age resolves
        /// `error stanza` indices against its own numbering.
        public var index: Int
        public var args: [String]
        public var body: Data

        public init(index: Int, args: [String], body: Data) {
            self.index = index
            self.args = args
            self.body = body
        }
    }

    public struct File: Codable, Equatable, Sendable {
        public var index: Int
        public var stanzas: [Stanza]

        public init(index: Int, stanzas: [Stanza]) {
            self.index = index
            self.stanzas = stanzas
        }
    }

    public var version: Int
    /// `AGE-PLUGIN-KEYSENTRY-1…` handles in the order age sent them.
    public var identities: [String]
    public var files: [File]

    public init(version: Int = AgeAgentProtocol.version, identities: [String], files: [File]) {
        self.version = version
        self.identities = identities
        self.files = files
    }
}

public struct AgeDecryptResponse: Codable, Equatable, Sendable {
    public struct FileKey: Codable, Equatable, Sendable {
        public var index: Int
        public var key: Data

        public init(index: Int, key: Data) {
            self.index = index
            self.key = key
        }
    }

    /// Mirrors the three `error` variants of the age plugin protocol.
    public enum Failure: Codable, Equatable, Sendable {
        case identity(index: Int, message: String)
        case stanza(file: Int, index: Int, message: String)
        case `internal`(message: String)
    }

    /// Files with neither a key nor a failure were simply not encrypted to the given identities.
    public var fileKeys: [FileKey]
    public var errors: [Failure]

    public init(fileKeys: [FileKey] = [], errors: [Failure] = []) {
        self.fileKeys = fileKeys
        self.errors = errors
    }

    public static func failure(_ message: String) -> AgeDecryptResponse {
        AgeDecryptResponse(errors: [.internal(message: message)])
    }
}
