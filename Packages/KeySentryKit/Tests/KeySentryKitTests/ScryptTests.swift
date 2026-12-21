import Foundation
@testable import KeySentryCore
import XCTest

/// Pins the Swift scrypt to RFC 7914 §11-12. The N = 2^20 vector is omitted: it needs 1 GiB and minutes in debug.
final class ScryptTests: XCTestCase {
    private func hex(_ text: String) -> [UInt8] {
        let clean = text.filter { !$0.isWhitespace }
        return stride(from: 0, to: clean.count, by: 2).map {
            let start = clean.index(clean.startIndex, offsetBy: $0)
            return UInt8(clean[start ..< clean.index(start, offsetBy: 2)], radix: 16)!
        }
    }

    func testPBKDF2OneIterationVector() {
        XCTAssertEqual(Scrypt.pbkdf2SHA256OneIteration(password: Array("passwd".utf8), salt: Array("salt".utf8),
                                                       length: 64), hex("""
            55 ac 04 6e 56 e3 08 9f ec 16 91 c2 25 44 b6 05 f9 41 85 21 6d de 04 65 e6 8b 9d 57 c2 0d ac bc
            49 ca 9c cc f1 79 b6 45 99 16 64 b3 9d 77 ef 31 7c 71 b8 45 b1 e3 0b d5 09 11 20 41 d3 a1 97 83
            """))
    }

    func testRFC7914Vectors() throws {
        XCTAssertEqual(try Scrypt.derive(password: [], salt: [], logN: 4, r: 1, p: 1, length: 64), hex("""
        77 d6 57 62 38 65 7b 20 3b 19 ca 42 c1 8a 04 97 f1 6b 48 44 e3 07 4a e8 df df fa 3f ed e2 14 42
        fc d0 06 9d ed 09 48 f8 32 6a 75 3a 0f c8 1f 17 e8 d3 e0 fb 2e 0d 36 28 cf 35 e2 0c 38 d1 89 06
        """))
        XCTAssertEqual(try Scrypt.derive(password: Array("password".utf8), salt: Array("NaCl".utf8),
                                         logN: 10, r: 8, p: 16, length: 64), hex("""
            fd ba be 1c 9d 34 72 00 78 56 e7 19 0d 01 e9 fe 7c 6a d7 cb c8 23 78 30 e7 73 76 63 4b 37 31 62
            2e af 30 d9 2e 22 a3 88 6f f1 09 27 9d 98 30 da c7 27 af b9 4a 83 ee 6d 83 60 cb df a2 cc 06 40
            """))
        XCTAssertEqual(try Scrypt.derive(password: Array("pleaseletmein".utf8), salt: Array("SodiumChloride".utf8),
                                         logN: 14, r: 8, p: 1, length: 64), hex("""
            70 23 bd cb 3a fd 73 48 46 1c 06 cd 81 fd 38 eb fd a8 fb ba 90 4f 8e 3e a9 b5 43 f6 54 5d a1 f2
            d5 43 29 55 61 3f 0f cf 62 d4 97 05 24 2a 9a f9 e6 1e 85 dc 0d 65 1e 40 df cf 01 7b 45 57 58 87
            """))
    }

    func testRejectsInvalidParameters() {
        for (logN, r, p) in [(0, 8, 1), (31, 8, 1), (10, 0, 1), (10, 8, 0)] {
            XCTAssertThrowsError(try Scrypt.derive(password: [], salt: [], logN: logN, r: r, p: p, length: 32)) {
                XCTAssertEqual($0 as? Scrypt.Error, .invalidParameters)
            }
        }
    }
}
