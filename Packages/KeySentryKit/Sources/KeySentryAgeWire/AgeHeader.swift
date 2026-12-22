import Foundation

/// One recipient stanza: `-> arg0 arg1 …` followed by a base64 body (c2sp.org/age "Recipient stanza").
/// `arguments[0]` is the stanza type. The same text form is used by the age plugin IPC protocol.
public struct AgeStanza: Equatable, Sendable {
    public var arguments: [String]
    public var body: Data

    public init(arguments: [String], body: Data) {
        self.arguments = arguments
        self.body = body
    }

    /// Serialized stanza including the trailing newline. Bodies are wrapped at 64 columns and always end with
    /// a line shorter than 64 characters (possibly empty), so the body length is unambiguous.
    public var encoded: String {
        var text = "->" + arguments.map { " " + $0 }.joined() + "\n"
        var body = Substring(AgeBase64.encode(body))
        while body.count >= 64 {
            text += body.prefix(64) + "\n"
            body = body.dropFirst(64)
        }
        return text + body + "\n"
    }

    /// Parses one stanza whose `-> …` line has already been read, pulling body lines from `nextLine`.
    static func parse(startLine: ArraySlice<UInt8>, nextLine: () throws -> ArraySlice<UInt8>) throws -> AgeStanza {
        guard startLine.starts(with: Array("-> ".utf8)) else { throw AgeHeaderError.malformed("无效的 stanza 起始行") }
        let arguments = startLine.dropFirst(3).split(separator: 0x20, omittingEmptySubsequences: false)
        guard !arguments.isEmpty, arguments.allSatisfy({ !$0.isEmpty && $0.allSatisfy { (0x21 ... 0x7E).contains($0) } })
        else { throw AgeHeaderError.malformed("stanza 参数格式错误") }

        var bodyText = ""
        while true {
            let bodyLine = try nextLine()
            guard bodyLine.count <= 64 else { throw AgeHeaderError.malformed("stanza 正文行超过 64 列") }
            bodyText += String(decoding: bodyLine, as: UTF8.self)
            if bodyLine.count < 64 { break }
        }
        guard let body = AgeBase64.decodeCanonical(bodyText) else {
            throw AgeHeaderError.malformed("stanza 正文不是规范 Base64")
        }
        return AgeStanza(arguments: arguments.map { String(decoding: $0, as: UTF8.self) }, body: body)
    }
}

public enum AgeHeaderError: Error, Equatable, Sendable {
    case malformed(String)
}

/// A parsed age v1 header. Parsing is strict: anything the spec does not allow is a header failure, because
/// the MAC is computed over the original bytes and lenient parsing could mask a re-encoding mismatch.
public struct AgeHeader: Equatable, Sendable {
    public static let versionLine = "age-encryption.org/v1"

    public var stanzas: [AgeStanza]
    /// The bytes the header MAC covers: everything up to and including `---`.
    public var macInput: Data
    public var mac: Data
    /// Offset of the first payload byte (the 16-byte STREAM nonce) in the parsed file.
    public var payloadOffset: Int

    /// Parses the header at the start of a binary (non-armored) age file.
    public static func parse(_ file: Data) throws -> AgeHeader {
        let bytes = [UInt8](file)
        var position = 0

        func nextLine() throws -> ArraySlice<UInt8> {
            guard let end = bytes[position...].firstIndex(of: 0x0A) else { throw AgeHeaderError.malformed("头部缺少换行") }
            defer { position = end + 1 }
            return bytes[position ..< end]
        }

        guard try String(decoding: nextLine(), as: UTF8.self) == versionLine else {
            throw AgeHeaderError.malformed("不支持的 age 版本行")
        }

        var stanzas: [AgeStanza] = []
        while true {
            let lineStart = position
            let line = try nextLine()
            if line.starts(with: Array("---".utf8)) {
                // `--- <mac>`; the MAC input ends right after `---`.
                guard line.count > 4, line[line.startIndex + 3] == 0x20,
                      let mac = AgeBase64.decodeCanonical(String(decoding: line.dropFirst(4), as: UTF8.self)),
                      mac.count == 32
                else { throw AgeHeaderError.malformed("头部 MAC 行格式错误") }
                return AgeHeader(stanzas: stanzas, macInput: Data(bytes[..<(lineStart + 3)]), mac: mac,
                                 payloadOffset: position)
            }
            try stanzas.append(AgeStanza.parse(startLine: line, nextLine: nextLine))
        }
    }
}
