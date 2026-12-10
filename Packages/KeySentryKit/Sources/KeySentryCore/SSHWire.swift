import CryptoKit
import Foundation

public enum SSHWireError: Error, LocalizedError, Sendable {
    case truncated
    case invalidUTF8
    case invalidFormat(String)

    public var errorDescription: String? {
        switch self {
        case .truncated: return "SSH 二进制数据不完整"
        case .invalidUTF8: return "SSH 字段包含非法 UTF-8 编码"
        case .invalidFormat(let msg): return "SSH 数据格式无效：\(msg)"
        }
    }
}

public struct SSHWireReader: Sendable {
    public let data: Data
    public private(set) var offset: Int = 0

    public init(_ data: Data) {
        self.data = data
    }

    public var remaining: Int { data.count - offset }

    public mutating func readByte() throws -> UInt8 {
        guard offset + 1 <= data.count else { throw SSHWireError.truncated }
        defer { offset += 1 }
        return data[data.startIndex + offset]
    }

    public mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else { throw SSHWireError.truncated }
        let slice = data[(data.startIndex + offset)..<(data.startIndex + offset + count)]
        offset += count
        return Data(slice)
    }

    public mutating func readUInt32() throws -> UInt32 {
        let b = try readBytes(4)
        return (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
    }

    public mutating func readUInt64() throws -> UInt64 {
        let hi = UInt64(try readUInt32())
        let lo = UInt64(try readUInt32())
        return (hi << 32) | lo
    }

    public mutating func readData() throws -> Data {
        let len = Int(try readUInt32())
        guard len >= 0, len <= remaining else { throw SSHWireError.truncated }
        return try readBytes(len)
    }

    public mutating func readString() throws -> String {
        let raw = try readData()
        guard let str = String(data: raw, encoding: .utf8) else {
            throw SSHWireError.invalidUTF8
        }
        return str
    }

    /// Reads an SSH mpint and returns its positive big-endian magnitude bytes (without leading zero padding).
    public mutating func readMPIntMagnitude() throws -> Data {
        var raw = try readData()
        while raw.count > 1 && raw.first == 0 {
            raw.removeFirst()
        }
        return Data(raw)
    }

    /// Returns the exact bit length of a big-endian unsigned integer.
    public static func bitLength(ofMagnitude bytes: Data) -> Int {
        var trimmed = bytes
        while let first = trimmed.first, first == 0 {
            trimmed.removeFirst()
        }
        guard let first = trimmed.first else { return 0 }
        let leadingZeros = first.leadingZeroBitCount
        return (trimmed.count - 1) * 8 + (8 - leadingZeros)
    }
}

public struct SSHWireWriter: Sendable {
    public private(set) var data = Data()

    public init() {}

    public mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeRaw(_ bytes: Data) {
        data.append(bytes)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        data.append(UInt8((value >> 24) & 0xff))
        data.append(UInt8((value >> 16) & 0xff))
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }

    public mutating func writeUInt64(_ value: UInt64) {
        writeUInt32(UInt32((value >> 32) & 0xffff_ffff))
        writeUInt32(UInt32(value & 0xffff_ffff))
    }

    public mutating func writeData(_ value: Data) {
        writeUInt32(UInt32(value.count))
        data.append(value)
    }

    public mutating func writeString(_ value: String) {
        writeData(Data(value.utf8))
    }

    public mutating func writeMPInt(_ positiveMagnitude: Data) {
        var bytes = positiveMagnitude
        while bytes.count > 1 && bytes.first == 0 {
            bytes.removeFirst()
        }
        if bytes.isEmpty || (bytes.count == 1 && bytes.first == 0) {
            writeUInt32(0)
            return
        }
        if let first = bytes.first, (first & 0x80) != 0 {
            var padded = Data([0])
            padded.append(bytes)
            writeData(padded)
        } else {
            writeData(bytes)
        }
    }
}

public enum SSHFingerprint {
    public static func sha256(of publicKeyBlob: Data) -> String {
        let digest = SHA256.hash(data: publicKeyBlob)
        let b64 = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }
}
