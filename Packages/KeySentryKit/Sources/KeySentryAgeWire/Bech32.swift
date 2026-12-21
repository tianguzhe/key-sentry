import Foundation

/// Bech32 (BIP-173, checksum constant 1) as used by age, without BIP-173's 90-character limit:
/// age recipients and identities are far longer (an `age1pq1…` recipient is ~1960 characters).
public enum Bech32 {
    private static let charset = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l".utf8)
    private static let reverse: [Int8] = {
        var table = [Int8](repeating: -1, count: 128)
        for (index, byte) in charset.enumerated() { table[Int(byte)] = Int8(index) }
        return table
    }()

    /// Encodes `data` under `hrp`. The result is lowercase; callers uppercase identities themselves.
    public static func encode(hrp: String, data: Data) -> String {
        let hrp = hrp.lowercased()
        let values = convertBits(Array(data), from: 8, to: 5, pad: true)!
        let checksum = createChecksum(hrp: hrp, values: values)
        return hrp + "1" + String(decoding: (values + checksum).map { charset[Int($0)] }, as: UTF8.self)
    }

    /// Decodes a Bech32 string. Returns the lowercase HRP and the payload, or nil if the string is malformed,
    /// mixes upper- and lowercase, has a bad checksum, or has non-zero padding bits.
    public static func decode(_ text: String) -> (hrp: String, data: Data)? {
        let bytes = Array(text.utf8)
        guard bytes.allSatisfy({ (0x21 ... 0x7E).contains($0) }) else { return nil }
        let hasLower = bytes.contains { (0x61 ... 0x7A).contains($0) }
        let hasUpper = bytes.contains { (0x41 ... 0x5A).contains($0) }
        guard !(hasLower && hasUpper) else { return nil }
        let lower = bytes.map { (0x41 ... 0x5A).contains($0) ? $0 + 0x20 : $0 }

        guard let separator = lower.lastIndex(of: UInt8(ascii: "1")), separator >= 1,
              lower.count - separator - 1 >= 6 else { return nil }
        let hrp = String(decoding: lower[..<separator], as: UTF8.self)
        var values: [UInt8] = []
        values.reserveCapacity(lower.count - separator - 1)
        for byte in lower[(separator + 1)...] {
            guard byte < 128, reverse[Int(byte)] >= 0 else { return nil }
            values.append(UInt8(reverse[Int(byte)]))
        }
        guard polymod(expandHRP(hrp) + values) == 1, let data = convertBits(Array(values.dropLast(6)), from: 5, to: 8, pad: false) else { return nil }
        return (hrp, Data(data))
    }

    private static func polymod(_ values: [UInt8]) -> UInt32 {
        let generator: [UInt32] = [0x3B6A_57B2, 0x2650_8E6D, 0x1EA1_19FA, 0x3D42_33DD, 0x2A14_62B3]
        var checksum: UInt32 = 1
        for value in values {
            let top = checksum >> 25
            checksum = (checksum & 0x1FFFFFF) << 5 ^ UInt32(value)
            for i in 0 ..< 5 where (top >> i) & 1 == 1 { checksum ^= generator[i] }
        }
        return checksum
    }

    private static func expandHRP(_ hrp: String) -> [UInt8] {
        let bytes = Array(hrp.utf8)
        return bytes.map { $0 >> 5 } + [0] + bytes.map { $0 & 31 }
    }

    private static func createChecksum(hrp: String, values: [UInt8]) -> [UInt8] {
        let mod = polymod(expandHRP(hrp) + values + [0, 0, 0, 0, 0, 0]) ^ 1
        return (0 ..< 6).map { UInt8((mod >> (5 * (5 - $0))) & 31) }
    }

    /// Regroups bits. When decoding (`pad == false`), leftover bits must be fewer than `from` and all zero,
    /// so every payload has exactly one valid encoding.
    private static func convertBits(_ input: [UInt8], from: Int, to: Int, pad: Bool) -> [UInt8]? {
        var accumulator = 0
        var bits = 0
        var output: [UInt8] = []
        let maxValue = (1 << to) - 1
        for value in input {
            guard Int(value) >> from == 0 else { return nil }
            accumulator = (accumulator << from) | Int(value)
            bits += from
            while bits >= to {
                bits -= to
                output.append(UInt8((accumulator >> bits) & maxValue))
            }
        }
        if pad {
            if bits > 0 { output.append(UInt8((accumulator << (to - bits)) & maxValue)) }
        } else if bits >= from || (accumulator << (to - bits)) & maxValue != 0 {
            return nil
        }
        return output
    }
}

/// Base64 as used in the age header: standard alphabet, no padding, canonical encodings only (RFC 4648 §3.5).
public enum AgeBase64 {
    public static func decodeCanonical(_ text: some StringProtocol) -> Data? {
        let text = String(text)
        guard !text.contains("=") else { return nil }
        let padded = text + String(repeating: "=", count: (4 - text.count % 4) % 4)
        guard let data = Data(base64Encoded: padded) else { return nil }
        // Re-encoding rejects encodings whose unused trailing bits are non-zero.
        return encode(data) == text ? data : nil
    }

    public static func encode(_ data: Data) -> String {
        var text = data.base64EncodedString()
        while text.hasSuffix("=") { text.removeLast() }
        return text
    }
}
