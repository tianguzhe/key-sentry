import CryptoKit
import Foundation
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

final class AgeFileTests: XCTestCase {
    // MARK: - CCTV

    /// Every non-hybrid CCTV vector in the fixtures. Passphrase vectors go through `AgeFile.decrypt`; the others
    /// (X25519-encrypted) use the vector's file key to exercise header parsing, the MAC and STREAM directly.
    func testCCTVVectors() throws {
        let dir = try XCTUnwrap(Bundle.module.url(forResource: "age-cctv", withExtension: nil, subdirectory: "Fixtures"))
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            .filter { $0 != "README.md" && !$0.hasPrefix(".") && !$0.hasPrefix("hybrid") && !$0.hasPrefix("armor_") }.sorted()
        XCTAssertEqual(names.count, 78)

        var tally: [String: Int] = [:]
        for name in names {
            let vector = try CCTVVector(Data(contentsOf: dir.appendingPathComponent(name)))
            let expect = try XCTUnwrap(vector.fields["expect"]?.first, name)
            tally[expect, default: 0] += 1

            let result: Result<Data, Error>
            if let passphrase = vector.fields["passphrase"]?.first {
                result = Result { try AgeFile.decrypt(vector.file, passphrase: passphrase) }
            } else {
                let fileKey = try vector.hex("file key")
                result = Result { try Self.decrypt(vector.file, fileKey: fileKey) }
            }

            switch (expect, result) {
            case let ("success", .success(plaintext)):
                XCTAssertEqual(Data(SHA256.hash(data: plaintext)), try vector.hex("payload"), name)
            case let ("header failure", .failure(error)):
                guard case .malformedHeader = error as? AgeFileError else { XCTFail("\(name): \(error)"); continue }
            case let ("no match", .failure(error)):
                XCTAssertEqual(error as? AgeFileError, .noMatch, name)
            case let ("HMAC failure", .failure(error)):
                XCTAssertEqual(error as? AgeFileError, .headerMACMismatch, name)
            case let ("payload failure", .failure(error)):
                guard case .corruptPayload = error as? AgeFileError else { XCTFail("\(name): \(error)"); continue }
            default:
                XCTFail("\(name): 期望 \(expect)，实际 \(result)")
            }
        }
        XCTAssertEqual(tally, ["success": 12, "header failure": 43, "no match": 4, "HMAC failure": 1,
                               "payload failure": 18])
    }

    /// The `AgeFile.decrypt` pipeline with a known file key in place of a passphrase.
    private static func decrypt(_ file: Data, fileKey: Data) throws -> Data {
        let header: AgeHeader
        do { header = try AgeHeader.parse(file) } catch { throw AgeFileError.malformedHeader("\(error)") }
        guard AgeFile.verifyMAC(header, fileKey: fileKey) else { throw AgeFileError.headerMACMismatch }
        return try AgeFile.decryptPayload(file[(file.startIndex + header.payloadOffset)...], fileKey: fileKey)
    }

    // MARK: - Round trips

    func testRoundTripAcrossChunkBoundaries() throws {
        let chunk = AgeFile.chunkSize
        for size in [0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk] {
            let plaintext = Data((0 ..< size).map { UInt8(truncatingIfNeeded: $0 &* 31) })
            let file = try AgeFile.encrypt(plaintext, passphrase: "口令 Pass#1", workFactor: 10)
            XCTAssertEqual(try AgeFile.decrypt(file, passphrase: "口令 Pass#1"), plaintext, "size \(size)")
            XCTAssertThrowsError(try AgeFile.decrypt(file, passphrase: "wrong")) {
                XCTAssertEqual($0 as? AgeFileError, .noMatch)
            }
        }
    }

    func testRejectsArmorAndExcessiveWorkFactor() throws {
        XCTAssertThrowsError(try AgeFile.decrypt(Data("-----BEGIN AGE ENCRYPTED FILE-----\n".utf8), passphrase: "x")) {
            XCTAssertEqual($0 as? AgeFileError, .armorUnsupported)
        }
        // A file claiming logN = 21 must be refused before any memory is allocated for it.
        let file = try AgeFile.encrypt(Data("x".utf8), passphrase: "p", workFactor: 10)
        let tampered = String(decoding: file, as: UTF8.self).replacingOccurrences(of: " 10\n", with: " 21\n")
        XCTAssertThrowsError(try AgeFile.decrypt(Data(tampered.utf8), passphrase: "p")) {
            guard case .malformedHeader = $0 as? AgeFileError else { return XCTFail("\($0)") }
        }
    }

    // MARK: - age CLI interop (passphrases go through a TTY, hence expect)

    func testInteropWithAgeCLI() throws {
        let age = try AgeCLI()
        let dir = try AgeCLI.makeTempDir(self)
        let plaintext = Data((0 ..< 70000).map { UInt8(truncatingIfNeeded: $0 &* 7) })
        let passphrase = "Interop#Pass 2026"

        // KeySentry → age
        let ours = dir.appendingPathComponent("ours.age")
        try AgeFile.encrypt(plaintext, passphrase: passphrase, workFactor: 12).write(to: ours)
        let decryptedByAge = dir.appendingPathComponent("ours.out")
        try age.run(["-d", "-o", decryptedByAge.path, ours.path], passphrase: passphrase)
        XCTAssertEqual(try Data(contentsOf: decryptedByAge), plaintext)

        // age → KeySentry (age -p always uses logN 18)
        let input = dir.appendingPathComponent("plain.bin")
        try plaintext.write(to: input)
        let theirs = dir.appendingPathComponent("theirs.age")
        try age.run(["-p", "-o", theirs.path, input.path], passphrase: passphrase, confirm: true)
        XCTAssertEqual(try AgeFile.decrypt(Data(contentsOf: theirs), passphrase: passphrase), plaintext)
    }
}

/// Drives the real `age` binary; passphrases are typed into its TTY prompt through `expect`.
struct AgeCLI {
    let age: URL
    let ageKeygen: URL
    private let expect = URL(fileURLWithPath: "/usr/bin/expect")

    init() throws {
        func locate(_ name: String) throws -> URL {
            for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
                let url = URL(fileURLWithPath: dir).appendingPathComponent(name)
                if FileManager.default.isExecutableFile(atPath: url.path) { return url }
            }
            throw XCTSkip("\(name) 未安装")
        }
        age = try locate("age")
        ageKeygen = try locate("age-keygen")
        guard FileManager.default.isExecutableFile(atPath: expect.path) else { throw XCTSkip("expect 未安装") }
    }

    static func makeTempDir(_ test: XCTestCase) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("age-cli-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        test.addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    /// Runs `age` with `arguments`. With a passphrase, answers its prompt(s); the passphrase is passed to expect
    /// through the environment, never on a command line.
    func run(_ arguments: [String], executable: URL? = nil, passphrase: String? = nil, confirm: Bool = false) throws {
        let process = Process()
        var scriptURL: URL?
        defer { if let scriptURL { try? FileManager.default.removeItem(at: scriptURL) } }
        if let passphrase {
            process.executableURL = expect
            var script = "set timeout 60\nspawn -noecho {*}$argv\n"
            script += #"expect -nocase -re "passphrase.*: "; send -- "$env(KS_TEST_PASSPHRASE)\r""# + "\n"
            if confirm { script += #"expect -nocase -re "confirm.*: "; send -- "$env(KS_TEST_PASSPHRASE)\r""# + "\n" }
            script += "expect eof\ncatch wait result\nexit [lindex $result 3]\n"
            // `expect -c` does not populate $argv, so the script goes in a file: `expect file args…` does.
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("age-\(UUID().uuidString).exp")
            try script.write(to: url, atomically: true, encoding: .utf8)
            scriptURL = url
            process.arguments = [url.path, (executable ?? age).path] + arguments
            process.environment = ProcessInfo.processInfo.environment.merging(["KS_TEST_PASSPHRASE": passphrase]) { $1 }
        } else {
            process.executableURL = executable ?? age
            process.arguments = arguments
        }
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let log = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw NSError(domain: "AgeCLI", code: Int(process.terminationStatus), userInfo: [
                NSLocalizedDescriptionKey: "\((executable ?? age).lastPathComponent) \(arguments) 失败：\(String(decoding: log, as: UTF8.self))",
            ])
        }
    }
}
