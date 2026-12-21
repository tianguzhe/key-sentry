import Foundation
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

final class AgeIdentityFileTests: XCTestCase {
    private func identity(_ name: String = "id") throws -> ManagedAgeIdentity {
        try ManagedAgeIdentity.generate(name: name)
    }

    // MARK: - Plaintext files

    func testParsesAgeKeygenOutput() throws {
        let cli = try AgeCLI()
        let dir = try AgeCLI.makeTempDir(self)
        let keyURL = dir.appendingPathComponent("key.txt")
        try cli.run(["-pq", "-o", keyURL.path], executable: cli.ageKeygen)
        let text = try String(contentsOf: keyURL, encoding: .utf8)
        let secret = try XCTUnwrap(text.split(separator: "\n").first { $0.hasPrefix("AGE-SECRET-KEY-PQ-1") })

        let parsed = try AgeIdentityFile.parse(Data(text.utf8), passphrase: nil)
        XCTAssertEqual(parsed.seeds, try [AgeKeyEncoding.decodePQSecretKey(String(secret))])
        XCTAssertEqual(parsed.mismatchedPublicKeys, 0, "age-keygen 写的公钥注释必须能对上")
        XCTAssertEqual(parsed.invalidLines, 0)
    }

    func testClassifiesEveryKindOfLine() throws {
        let a = try identity(), b = try identity(), c = try identity()
        let x25519 = Bech32.encode(hrp: "age-secret-key-", data: Data(repeating: 1, count: 32)).uppercased()
        let plugin = Bech32.encode(hrp: "age-plugin-yubikey-", data: Data(repeating: 2, count: 20)).uppercased()
        let lines = [
            "# created: 2026-01-01T00:00:00Z",
            "# public key: \(a.recipient)",
            AgeKeyEncoding.encodePQSecretKey(seed: a.seed),
            "",
            "# public key: \(a.recipient)", // names the wrong key for b
            AgeKeyEncoding.encodePQSecretKey(seed: b.seed),
            "  " + AgeKeyEncoding.encodePQSecretKey(seed: c.seed) + "  ",
            AgeKeyEncoding.encodePQSecretKey(seed: a.seed), // duplicate
            x25519,
            plugin,
            "not a key",
        ]
        let parsed = try AgeIdentityFile.parse(Data(lines.joined(separator: "\r\n").utf8), passphrase: nil)
        XCTAssertEqual(parsed.seeds, [a.seed, c.seed])
        XCTAssertEqual(parsed.mismatchedPublicKeys, 1)
        XCTAssertEqual(parsed.skippedX25519, 1)
        XCTAssertEqual(parsed.skippedOther, 1)
        XCTAssertEqual(parsed.invalidLines, 1)
    }

    func testRejectsUnusableFiles() throws {
        XCTAssertThrowsError(try AgeIdentityFile.parse(Data(repeating: 0x41, count: (1 << 20) + 1), passphrase: nil)) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .tooLarge)
        }
        XCTAssertThrowsError(try AgeIdentityFile.parse(Data([0xFF, 0xFE, 0x00]), passphrase: nil)) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .notUTF8)
        }
        XCTAssertThrowsError(try AgeIdentityFile.parse(Data("-----BEGIN AGE ENCRYPTED FILE-----\n".utf8), passphrase: "p")) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .decryptionFailed(.armorUnsupported))
        }
        // An age file encrypted to a recipient (here a CCTV hybrid vector) cannot be opened with a passphrase.
        let dir = try XCTUnwrap(Bundle.module.url(forResource: "age-cctv", withExtension: nil, subdirectory: "Fixtures"))
        let encryptedToRecipient = try CCTVVector(Data(contentsOf: dir.appendingPathComponent("hybrid"))).file
        XCTAssertThrowsError(try AgeIdentityFile.parse(encryptedToRecipient, passphrase: nil)) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .notPassphraseProtected)
        }
    }

    // MARK: - Passphrase-protected files

    func testEncryptedExportRoundTrips() throws {
        let id = try identity("工作文档")
        let file = try AgeIdentityFile.exportEncrypted(id, passphrase: "Export#Pass 1", workFactor: 10)
        XCTAssertTrue(AgeIdentityFile.isAgeEncrypted(file))
        XCTAssertNil(file.range(of: Data("AGE-SECRET-KEY".utf8)), "导出文件中不能出现明文私钥")

        XCTAssertThrowsError(try AgeIdentityFile.parse(file, passphrase: nil)) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .passphraseRequired)
        }
        XCTAssertThrowsError(try AgeIdentityFile.parse(file, passphrase: "wrong")) {
            XCTAssertEqual($0 as? AgeIdentityFileError, .decryptionFailed(.noMatch))
        }
        let parsed = try AgeIdentityFile.parse(file, passphrase: "Export#Pass 1")
        XCTAssertEqual(parsed.seeds, [id.seed])
        XCTAssertEqual(parsed.mismatchedPublicKeys, 0)
    }

    /// The design promise: an exported identity works with stock `age -d -i <file>`, which prompts for the
    /// passphrase. The reverse direction (`age -p` output) is covered by `AgeFileTests.testInteropWithAgeCLI`.
    func testExportedIdentityDecryptsWithAgeCLI() throws {
        let cli = try AgeCLI()
        let dir = try AgeCLI.makeTempDir(self)
        let id = try identity()
        let passphrase = "Export#Pass 2026"
        let identityURL = dir.appendingPathComponent("exported.age")
        try AgeIdentityFile.exportEncrypted(id, passphrase: passphrase, workFactor: 12).write(to: identityURL)

        let plainURL = dir.appendingPathComponent("plain.txt")
        try Data("secret message".utf8).write(to: plainURL)
        let encryptedURL = dir.appendingPathComponent("msg.age")
        try cli.run(["-r", id.recipient, "-o", encryptedURL.path, plainURL.path])
        let outURL = dir.appendingPathComponent("out.txt")
        try cli.run(["-d", "-i", identityURL.path, "-o", outURL.path, encryptedURL.path], passphrase: passphrase)
        XCTAssertEqual(try String(contentsOf: outURL, encoding: .utf8), "secret message")
    }

    // MARK: - Vault merge and handle files

    func testAddImportedIdentitiesNamesAndDeduplicates() throws {
        let existing = try identity("已有")
        let fresh1 = try identity(), fresh2 = try identity()
        var payload = VaultPayload(ageIdentities: [existing])
        var parsed = ParsedAgeIdentityFile()
        parsed.seeds = [fresh1.seed, existing.seed, fresh2.seed]

        let result = try payload.addImportedAgeIdentities(parsed, baseName: "导入", fileName: "keys.txt")
        XCTAssertEqual(result.duplicates, 1)
        XCTAssertEqual(result.added.map(\.name), ["导入 1", "导入 3"])
        XCTAssertEqual(result.added.map(\.recipient), [fresh1.recipient, fresh2.recipient])
        XCTAssertEqual(result.added.first?.origin, .imported(fileName: "keys.txt"))
        XCTAssertEqual(payload.ageIdentities.count, 3)

        var single = ParsedAgeIdentityFile()
        single.seeds = try [identity().seed]
        XCTAssertEqual(try payload.addImportedAgeIdentities(single, baseName: "单个", fileName: nil).added.map(\.name),
                       ["单个"])
    }

    func testHandleFileContainsNoSecret() throws {
        let id = try identity("多行\n名称")
        let text = AgeIdentityFile.handleFileText(id)
        XCTAssertFalse(text.contains("AGE-SECRET-KEY"))
        XCTAssertFalse(text.contains("多行\n名称"), "名称中的换行不能破坏注释行")
        let handleLine = try XCTUnwrap(text.split(separator: "\n").first { $0.hasPrefix("AGE-PLUGIN-KEYSENTRY-1") })
        XCTAssertEqual(try AgeKeyEncoding.decodePluginHandle(String(handleLine)), id.id)
    }
}
