import CArgon2
import CryptoKit
import Foundation
@testable import KeySentryCore
import XCTest

/// Pins the vendored Argon2 to the standard: vault envelopes do not record the Argon2 version, so a change in the
/// algorithm (e.g. after updating CArgon2 from upstream) would silently make every existing vault unopenable.
final class Argon2KnownAnswerTests: XCTestCase {
    private func argon2id(password: [UInt8], salt: [UInt8], secret: [UInt8] = [], ad: [UInt8] = [],
                          tCost: UInt32, mCost: UInt32, lanes: UInt32, version: argon2_version) -> (Int32, [UInt8])
    {
        var password = password, salt = salt, secret = secret, ad = ad
        var out = [UInt8](repeating: 0, count: 32)
        let rc = password.withUnsafeMutableBufferPointer { pwd in
            salt.withUnsafeMutableBufferPointer { salt in
                secret.withUnsafeMutableBufferPointer { secret in
                    ad.withUnsafeMutableBufferPointer { ad in
                        out.withUnsafeMutableBufferPointer { out in
                            var context = argon2_context()
                            context.out = out.baseAddress
                            context.outlen = UInt32(out.count)
                            context.pwd = pwd.baseAddress
                            context.pwdlen = UInt32(pwd.count)
                            context.salt = salt.baseAddress
                            context.saltlen = UInt32(salt.count)
                            context.secret = secret.baseAddress
                            context.secretlen = UInt32(secret.count)
                            context.ad = ad.baseAddress
                            context.adlen = UInt32(ad.count)
                            context.t_cost = tCost
                            context.m_cost = mCost
                            context.lanes = lanes
                            context.threads = 1
                            context.version = version.rawValue
                            return argon2_ctx(&context, Argon2_id)
                        }
                    }
                }
            }
        }
        return (rc, out)
    }

    private func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// RFC 9106 §5.3, Argon2id test vector (version 0x13).
    func testRFC9106Argon2idVector() {
        XCTAssertEqual(ARGON2_VERSION_NUMBER, ARGON2_VERSION_13)
        let (rc, tag) = argon2id(password: [UInt8](repeating: 1, count: 32), salt: [UInt8](repeating: 2, count: 16),
                                 secret: [UInt8](repeating: 3, count: 8), ad: [UInt8](repeating: 4, count: 12),
                                 tCost: 3, mCost: 32, lanes: 4, version: ARGON2_VERSION_13)
        XCTAssertEqual(rc, ARGON2_OK.rawValue)
        XCTAssertEqual(hex(tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    }

    /// The key the vault actually uses must be plain Argon2id v1.3 (no secret, no associated data).
    func testVaultKeyDerivationIsArgon2idV13() throws {
        let password = "Master#Password2026"
        let salt = Data((0 ..< 16).map { UInt8($0) })
        let params = Argon2Parameters.fastForTests
        let derived = try VaultCrypto.deriveKey(password: password, salt: salt, params: params)
            .withUnsafeBytes { Array($0) }

        let v13 = argon2id(password: Array(password.utf8), salt: Array(salt), tCost: params.iterations,
                           mCost: params.memoryKiB, lanes: params.parallelism, version: ARGON2_VERSION_13)
        XCTAssertEqual(v13.0, ARGON2_OK.rawValue)
        XCTAssertEqual(derived, v13.1)

        let v10 = argon2id(password: Array(password.utf8), salt: Array(salt), tCost: params.iterations,
                           mCost: params.memoryKiB, lanes: params.parallelism, version: ARGON2_VERSION_10)
        XCTAssertNotEqual(derived, v10.1, "a v1.0 derivation must not match")
    }
}
