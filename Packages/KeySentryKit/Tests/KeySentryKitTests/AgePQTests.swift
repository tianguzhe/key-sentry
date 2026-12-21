import CryptoKit
import Foundation
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

/// Pins the age `mlkem768x25519` implementation (vendored mlkem-native + CryptoKit) to two independent references:
/// the real `age` CLI, and CryptoKit's own X-Wing on macOS 26+. Interop failures here mean files encrypted by
/// other age clients could not be decrypted, so these are not optional.
final class AgePQTests: XCTestCase {
    // MARK: - age CLI cross-check

    func testUnwrapsFileKeyFromAgeCLICiphertext() throws {
        let ageKeygen = try locateTool("age-keygen")
        let age = try locateTool("age")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("agepq-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let keyURL = dir.appendingPathComponent("key.txt")
        try run(ageKeygen, ["-pq", "-o", keyURL.path])
        let keyText = try String(contentsOf: keyURL, encoding: .utf8)
        let secret = try XCTUnwrap(keyText.split(separator: "\n").first { $0.hasPrefix("AGE-SECRET-KEY-PQ-1") })
        let recipient = try XCTUnwrap(keyText.split(separator: "\n").first { $0.hasPrefix("# public key: ") })
            .dropFirst("# public key: ".count)

        let seed = try AgeKeyEncoding.decodePQSecretKey(String(secret))
        XCTAssertEqual(AgeKeyEncoding.encodePQSecretKey(seed: seed), String(secret), "私钥编码必须能原样往返")
        XCTAssertEqual(try AgeKeyEncoding.encodePQRecipient(publicKey: AgePQ.publicKey(seed: seed)), String(recipient),
                       "由 seed 推出的公钥必须与 age 一致")

        // Two files to rule out a lucky constant; each must unwrap and pass its own header MAC.
        for plaintext in ["hello pq", String(repeating: "x", count: 100_000)] {
            let plainURL = dir.appendingPathComponent("plain.txt")
            let encURL = dir.appendingPathComponent("msg.age")
            try? FileManager.default.removeItem(at: encURL)
            try Data(plaintext.utf8).write(to: plainURL)
            try run(age, ["-r", String(recipient), "-o", encURL.path, plainURL.path])

            let file = try Data(contentsOf: encURL)
            let header = try AgeHeader.parse(file)
            XCTAssertEqual(header.stanzas.count, 1)
            let stanza = header.stanzas[0]
            guard case let .fileKey(fileKey) = try AgePQ.unwrap(arguments: stanza.arguments, body: stanza.body,
                                                                seed: seed)
            else { return XCTFail("应当解出 file key") }
            XCTAssertEqual(fileKey.count, 16)
            XCTAssertTrue(AgeTestSupport.macVerifies(header, fileKey: fileKey), "file key 必须能通过 age 头部 MAC 校验")
        }
    }

    // MARK: - CryptoKit X-Wing oracle (macOS 26+)

    func testMatchesCryptoKitXWing() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("CryptoKit X-Wing 需要 macOS 26") }
        let suite = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .chaChaPoly)

        for _ in 0 ..< 20 {
            let seed = randomBytes(32)
            let reference = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            XCTAssertEqual(try AgePQ.publicKey(seed: seed), reference.publicKey.rawRepresentation)

            // Raw KEM: same shared secret for a CryptoKit encapsulation.
            let encapsulation = try reference.publicKey.encapsulate()
            let shared = try AgePQ.decapsulate(encapsulatedKey: encapsulation.encapsulated, seed: seed)
            XCTAssertEqual(Data(shared), encapsulation.sharedSecret.withUnsafeBytes { Data($0) })

            // Full HPKE stanza: CryptoKit seals a file key exactly as age does, AgePQ unwraps it.
            let fileKey = randomBytes(16)
            var sender = try HPKE.Sender(recipientKey: reference.publicKey, ciphersuite: suite, info: AgePQ.hpkeInfo)
            let body = try sender.seal(fileKey, authenticating: Data())
            let arguments = [AgePQ.stanzaType, AgeBase64.encode(sender.encapsulatedKey)]
            XCTAssertEqual(try AgePQ.unwrap(arguments: arguments, body: body, seed: seed), .fileKey(fileKey))

            // A different identity must report "not addressed", never a wrong key.
            XCTAssertEqual(try AgePQ.unwrap(arguments: arguments, body: body, seed: randomBytes(32)),
                           .notAddressedToIdentity)
        }
    }

    // MARK: - Spec MUST rules

    func testStanzaValidation() throws {
        let seed = randomBytes(32)
        let enc = AgeBase64.encode(randomBytes(AgePQ.encapsulatedKeyByteCount))
        let body = randomBytes(32)

        XCTAssertEqual(try AgePQ.unwrap(arguments: ["X25519", "abc"], body: body, seed: seed), .unsupportedStanzaType)
        XCTAssertEqual(try AgePQ.unwrap(arguments: [], body: body, seed: seed), .unsupportedStanzaType)

        assertMalformed([AgePQ.stanzaType], body, seed)
        assertMalformed([AgePQ.stanzaType, enc, "extra"], body, seed)
        assertMalformed([AgePQ.stanzaType, enc + "="], body, seed)
        assertMalformed([AgePQ.stanzaType, AgeBase64.encode(randomBytes(1119))], body, seed)
        assertMalformed([AgePQ.stanzaType, AgeBase64.encode(randomBytes(1121))], body, seed)
        assertMalformed([AgePQ.stanzaType, enc], randomBytes(31), seed)
        assertMalformed([AgePQ.stanzaType, enc], randomBytes(33), seed)

        // Random enc/body: well-formed but undecryptable, so it belongs to "someone else".
        XCTAssertEqual(try AgePQ.unwrap(arguments: [AgePQ.stanzaType, enc], body: body, seed: seed),
                       .notAddressedToIdentity)

        XCTAssertThrowsError(try AgePQ.unwrap(arguments: [AgePQ.stanzaType, enc], body: body, seed: randomBytes(31))) {
            XCTAssertEqual($0 as? AgePQError, .invalidSeed)
        }
        XCTAssertThrowsError(try AgePQ.publicKey(seed: randomBytes(33))) {
            XCTAssertEqual($0 as? AgePQError, .invalidSeed)
        }
    }

    func testCanonicalBase64() {
        XCTAssertEqual(AgeBase64.decodeCanonical("AAA"), Data([0, 0]))
        XCTAssertNil(AgeBase64.decodeCanonical("AAB"), "末尾未使用的比特非零，属于非规范编码")
        XCTAssertNil(AgeBase64.decodeCanonical("AAA="), "age 不允许填充")
        XCTAssertNil(AgeBase64.decodeCanonical("A"))
        XCTAssertEqual(AgeBase64.decodeCanonical(""), Data())
    }

    func testTamperedStanzaIsNotAddressed() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("CryptoKit X-Wing 需要 macOS 26") }
        let seed = randomBytes(32)
        let reference = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        let suite = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        var sender = try HPKE.Sender(recipientKey: reference.publicKey, ciphersuite: suite, info: AgePQ.hpkeInfo)
        let body = try sender.seal(randomBytes(16), authenticating: Data())
        let enc = sender.encapsulatedKey

        var badTag = body
        badTag[badTag.count - 1] ^= 0x01
        XCTAssertEqual(try AgePQ.unwrap(arguments: [AgePQ.stanzaType, AgeBase64.encode(enc)], body: badTag, seed: seed),
                       .notAddressedToIdentity)

        // Flipping a bit in the ML-KEM part triggers implicit rejection; in the X25519 part, a different secret.
        for index in [0, enc.count - 1] {
            var badEnc = enc
            badEnc[index] ^= 0x01
            XCTAssertEqual(try AgePQ.unwrap(arguments: [AgePQ.stanzaType, AgeBase64.encode(badEnc)], body: body,
                                            seed: seed), .notAddressedToIdentity)
        }
    }

    // MARK: - Helpers

    private func assertMalformed(_ arguments: [String], _ body: Data, _ seed: Data, line: UInt = #line) {
        XCTAssertThrowsError(try AgePQ.unwrap(arguments: arguments, body: body, seed: seed), line: line) { error in
            guard case .malformedStanza = error as? AgePQError else {
                return XCTFail("应为 malformedStanza，实际为 \(error)", line: line)
            }
        }
    }

    private func randomBytes(_ count: Int) -> Data {
        Data((0 ..< count).map { _ in UInt8.random(in: 0 ... 255) })
    }

    private func locateTool(_ name: String) throws -> URL {
        for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
            let url = URL(fileURLWithPath: dir).appendingPathComponent(name)
            if FileManager.default.isExecutableFile(atPath: url.path) { return url }
        }
        throw XCTSkip("\(name) 未安装")
    }

    private func run(_ executable: URL, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0, "\(executable.lastPathComponent) \(arguments) 失败")
    }
}

// MARK: - Shared helpers

enum AgeTestSupport {
    /// c2sp.org/age "Header MAC": HMAC-SHA256 keyed with HKDF-SHA256(file key, salt "", info "header").
    static func macVerifies(_ header: AgeHeader, fileKey: Data) -> Bool {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: fileKey), salt: Data(),
                                         info: Data("header".utf8), outputByteCount: 32)
        return HMAC<SHA256>.isValidAuthenticationCode(header.mac, authenticating: header.macInput, using: key)
    }
}
