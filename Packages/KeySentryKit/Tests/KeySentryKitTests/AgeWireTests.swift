import CryptoKit
import Foundation
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

final class AgeWireTests: XCTestCase {
    // MARK: - Bech32

    func testBech32BIP173ValidStrings() throws {
        for valid in ["A12UEL5L", "a12uel5l", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw"] {
            let decoded = try XCTUnwrap(Bech32.decode(valid), valid)
            XCTAssertEqual(Bech32.encode(hrp: decoded.hrp, data: decoded.data), valid.lowercased(), valid)
        }
    }

    func testBech32RejectsInvalidStrings() {
        let valid = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw"
        var flipped = Array(valid)
        flipped[10] = flipped[10] == "q" ? "p" : "q"
        for invalid in [
            "A12UeL5L", // mixed case
            "1qzzfhee", // empty HRP
            "x1b4n0q5v", // 'b' is not in the data charset
            "li1dgmt3", // checksum too short
            "a12uel5l ", // space is outside 0x21...0x7E
            String(flipped), // checksum mismatch
        ] {
            XCTAssertNil(Bech32.decode(invalid), invalid)
        }
    }

    func testBech32HasNoLengthLimit() throws {
        let data = Data((0 ..< 1216).map { UInt8($0 & 0xFF) })
        let encoded = Bech32.encode(hrp: "age1pq", data: data)
        XCTAssertGreaterThan(encoded.count, 1900)
        XCTAssertEqual(try XCTUnwrap(Bech32.decode(encoded)).data, data)
    }

    // MARK: - Key encodings

    func testKeyEncodingsRoundTripAndRejectWrongKinds() throws {
        let seed = Data((0 ..< 32).map { UInt8($0) })
        let secret = AgeKeyEncoding.encodePQSecretKey(seed: seed)
        XCTAssertTrue(secret.hasPrefix("AGE-SECRET-KEY-PQ-1"))
        XCTAssertEqual(try AgeKeyEncoding.decodePQSecretKey(secret), seed)
        XCTAssertEqual(try AgeKeyEncoding.decodePQSecretKey(secret.lowercased()), seed, "Bech32 不区分整体大小写")

        let recipient = try AgeKeyEncoding.encodePQRecipient(publicKey: AgePQ.publicKey(seed: seed))
        XCTAssertTrue(recipient.hasPrefix("age1pq1"))
        XCTAssertEqual(try AgeKeyEncoding.decodePQRecipient(recipient), try AgePQ.publicKey(seed: seed))

        let id = UUID()
        let handle = AgeKeyEncoding.encodePluginHandle(id: id)
        XCTAssertTrue(handle.hasPrefix("AGE-PLUGIN-KEYSENTRY-1"))
        XCTAssertEqual(try AgeKeyEncoding.decodePluginHandle(handle), id)

        let x25519 = Bech32.encode(hrp: "age-secret-key-", data: seed).uppercased()
        XCTAssertThrowsError(try AgeKeyEncoding.decodePQSecretKey(x25519)) {
            XCTAssertEqual($0 as? AgeKeyEncoding.DecodeError, .unsupportedX25519)
        }
        XCTAssertThrowsError(try AgeKeyEncoding.decodePQSecretKey(handle)) {
            XCTAssertEqual($0 as? AgeKeyEncoding.DecodeError, .unexpectedType(hrp: "age-plugin-keysentry-"))
        }
        let shortSeed = Bech32.encode(hrp: "age-secret-key-pq-", data: seed.prefix(31)).uppercased()
        XCTAssertThrowsError(try AgeKeyEncoding.decodePQSecretKey(shortSeed)) {
            XCTAssertEqual($0 as? AgeKeyEncoding.DecodeError, .invalidLength(31))
        }
        XCTAssertThrowsError(try AgeKeyEncoding.decodePQSecretKey("AGE-SECRET-KEY-PQ-1NOTBECH32")) {
            XCTAssertEqual($0 as? AgeKeyEncoding.DecodeError, .malformed)
        }
    }

    // MARK: - Header

    func testHeaderParsesAndReencodes() throws {
        let stanzas = [
            AgeStanza(arguments: ["a"], body: Data()),
            AgeStanza(arguments: ["b", "c"], body: Data(repeating: 7, count: 48)), // exactly 64 base64 chars
            AgeStanza(arguments: ["d"], body: Data(repeating: 9, count: 100)),
        ]
        let text = "age-encryption.org/v1\n" + stanzas.map(\.encoded).joined() + "---"
        let mac = Data(repeating: 1, count: 32)
        let file = Data((text + " " + AgeBase64.encode(mac) + "\n").utf8) + Data([0xAA, 0xBB])

        let header = try AgeHeader.parse(file)
        XCTAssertEqual(header.stanzas, stanzas)
        XCTAssertEqual(header.mac, mac)
        XCTAssertEqual(header.macInput, Data(text.utf8))
        XCTAssertEqual(file[header.payloadOffset...], Data([0xAA, 0xBB]))
        XCTAssertTrue(stanzas[1].encoded.hasSuffix("\n\n"), "64 列整的正文必须以空行结束")
    }

    func testHeaderRejectsMalformedInput() {
        let mac = " " + AgeBase64.encode(Data(repeating: 1, count: 32))
        let full64 = String(repeating: "A", count: 64)
        for (reason, text) in [
            ("版本行", "age-encryption.org/v2\n---\(mac)\n"),
            ("空参数", "age-encryption.org/v1\n-> a  b\n\n---\(mac)\n"),
            ("缺少参数", "age-encryption.org/v1\n->\n\n---\(mac)\n"),
            ("非规范正文", "age-encryption.org/v1\n-> a\nAB\n---\(mac)\n"),
            ("正文缺少结尾短行", "age-encryption.org/v1\n-> a\n\(full64)\n---\(mac)\n"),
            ("正文行超长", "age-encryption.org/v1\n-> a\n\(full64)A\n\n---\(mac)\n"),
            ("MAC 缺少空格", "age-encryption.org/v1\n---" + AgeBase64.encode(Data(repeating: 1, count: 32)) + "\n"),
            ("MAC 长度", "age-encryption.org/v1\n--- " + AgeBase64.encode(Data(repeating: 1, count: 31)) + "\n"),
            ("截断", "age-encryption.org/v1\n-> a\n"),
        ] {
            XCTAssertThrowsError(try AgeHeader.parse(Data(text.utf8)), reason)
        }
    }

    // MARK: - CCTV vectors

    /// Runs every applicable C2SP CCTV `hybrid` vector through header parsing and PQ unwrapping.
    /// See `Fixtures/age-cctv/README.md` for provenance and what is skipped.
    func testCCTVHybridVectors() throws {
        let dir = try XCTUnwrap(Bundle.module.url(forResource: "age-cctv", withExtension: nil, subdirectory: "Fixtures"))
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            .filter { $0.hasPrefix("hybrid") || $0.hasPrefix("armor_hybrid") }.sorted()
        XCTAssertEqual(names.count, 19)

        var checked: [String] = []
        var skipped: [String] = []
        for name in names {
            let vector = try CCTVVector(Data(contentsOf: dir.appendingPathComponent(name)))
            if vector.fields["armored"] == ["yes"] { skipped.append(name); continue }
            let seeds = try vector.identities.compactMap { identity -> Data? in
                do { return try AgeKeyEncoding.decodePQSecretKey(identity) }
                catch AgeKeyEncoding.DecodeError.unsupportedX25519 { return nil }
            }
            if seeds.count != vector.identities.count { skipped.append(name); continue }

            let outcome = Self.decryptHeader(vector.file, seeds: seeds)
            switch vector.fields["expect"]?.first {
            case "success":
                guard case let .success(fileKey, header) = outcome else { XCTFail("\(name): \(outcome)"); continue }
                XCTAssertEqual(fileKey, try vector.hex("file key"), name)
                XCTAssertTrue(AgeTestSupport.macVerifies(header, fileKey: fileKey), name)
                XCTAssertEqual(Data(("age-encryption.org/v1\n" + header.stanzas.map(\.encoded).joined() + "---").utf8),
                               header.macInput, "\(name): 头部重新编码后必须与原文一致")
            case "no match":
                guard case .noMatch = outcome else { XCTFail("\(name): \(outcome)"); continue }
            case "header failure":
                guard case let .headerFailure(error) = outcome else { XCTFail("\(name): \(outcome)"); continue }
                // Must be a format verdict, not an incidental library error, so callers can report it as such.
                let isFormatError = switch error {
                case is AgeHeaderError: true
                case let error as AgePQError: if case .malformedStanza = error { true } else { false }
                default: false
                }
                XCTAssertTrue(isFormatError, "\(name): 应为格式错误，实际为 \(error)")
            default:
                XCTFail("\(name): 未处理的 expect \(vector.fields["expect"] ?? [])")
            }
            checked.append(name)
        }
        XCTAssertEqual(skipped, ["armor_hybrid", "hybrid_x25519_arg"])
        XCTAssertEqual(checked.count, 17)
    }

    private enum HeaderOutcome {
        case success(Data, AgeHeader)
        case noMatch
        case headerFailure(Error)
    }

    /// age client semantics restricted to the header: parse, then trial-unwrap stanzas in order with every
    /// identity. A malformed stanza fails the whole header even if another stanza would have matched.
    private static func decryptHeader(_ file: Data, seeds: [Data]) -> HeaderOutcome {
        do {
            let header = try AgeHeader.parse(file)
            var fileKey: Data?
            for stanza in header.stanzas {
                for seed in seeds {
                    if case let .fileKey(key) = try AgePQ.unwrap(arguments: stanza.arguments, body: stanza.body,
                                                                 seed: seed), fileKey == nil
                    {
                        fileKey = key
                    }
                }
            }
            return fileKey.map { .success($0, header) } ?? .noMatch
        } catch {
            return .headerFailure(error)
        }
    }
}

/// One CCTV vector: `key: value` lines, a blank line, then the (optionally zlib-compressed) age file.
struct CCTVVector {
    var fields: [String: [String]] = [:]
    var file: Data

    var identities: [String] { fields["identity"] ?? [] }

    init(_ raw: Data) throws {
        let separator = try XCTUnwrap(raw.range(of: Data("\n\n".utf8)))
        for line in String(decoding: raw[..<separator.lowerBound], as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            fields[parts[0], default: []].append(parts[1])
        }
        let body = Data(raw[separator.upperBound...])
        if fields["compressed"] == ["zlib"] {
            // NSData's .zlib is raw DEFLATE (RFC 1951): drop the 2-byte zlib header and 4-byte Adler-32 trailer.
            file = try (body.dropFirst(2).dropLast(4) as NSData).decompressed(using: .zlib) as Data
        } else {
            file = body
        }
    }

    func hex(_ key: String) throws -> Data {
        let text = try XCTUnwrap(fields[key]?.first)
        var data = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            try data.append(XCTUnwrap(UInt8(text[index ..< next], radix: 16)))
            index = next
        }
        return data
    }
}
