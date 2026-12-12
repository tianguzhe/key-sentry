import CryptoKit
import Foundation
@testable import KeySentryCore
import XCTest

/// Touch ID itself cannot be automated, so these tests drive the wrap with a software P-256 key in place of the
/// Secure Enclave key. Everything after the key agreement (HKDF, AES-GCM, vault binding) is the production path.
final class BiometricUnlockTests: XCTestCase {
    private let password = "Master#Password2026"

    private func makeStore() async throws -> (VaultStore, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ks-touchid-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: password)
        return (store, vaultURL)
    }

    func testWrappedKeyUnlocksVaultAfterLock() async throws {
        let (store, vaultURL) = try await makeStore()
        _ = try await store.update { $0.hosts.append(ManagedHost(alias: "rn", hostName: "example.com")) }
        let recipient = P256.KeyAgreement.PrivateKey()
        try await store.enableBiometricUnlock(masterPassword: password, sealer: .software(recipient))

        let wrapURL = vaultURL.appendingPathExtension("touchid")
        let mode = try FileManager.default.attributesOfItem(atPath: wrapURL.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        await store.lock()
        let wrap = try await store.biometricUnlockWrap()
        let key = try wrap.unwrap { try recipient.sharedSecretFromKeyAgreement(with: $0) }
        let opened = try await store.unlock(biometricKey: key)
        XCTAssertEqual(opened.hosts.map(\.alias), ["rn"])
        let unlocked = await store.isUnlocked
        XCTAssertTrue(unlocked)
        // The recovered session can write, i.e. it holds the real vault key.
        _ = try await store.update { $0.hosts[0].alias = "rn2" }
    }

    func testEnableRequiresUnlockedVaultAndCorrectPassword() async throws {
        let (store, _) = try await makeStore()
        let sealer = BiometricKeySealer.software(P256.KeyAgreement.PrivateKey())
        do {
            try await store.enableBiometricUnlock(masterPassword: "wrong-password", sealer: sealer)
            XCTFail("wrong master password must not enable Touch ID")
        } catch VaultError.invalidPasswordOrCorrupted {}
        var enabled = await store.isBiometricUnlockEnabled
        XCTAssertFalse(enabled)

        await store.lock()
        do {
            try await store.enableBiometricUnlock(masterPassword: password, sealer: sealer)
            XCTFail("a locked vault must not enable Touch ID")
        } catch VaultError.locked {}
        enabled = await store.isBiometricUnlockEnabled
        XCTAssertFalse(enabled)
    }

    func testWrongRecipientKeyCannotUnwrap() async throws {
        let (store, _) = try await makeStore()
        try await store.enableBiometricUnlock(masterPassword: password, sealer: .software(P256.KeyAgreement.PrivateKey()))
        let wrap = try await store.biometricUnlockWrap()
        let other = P256.KeyAgreement.PrivateKey()
        XCTAssertThrowsError(try wrap.unwrap { try other.sharedSecretFromKeyAgreement(with: $0) })
    }

    func testChangingMasterPasswordDropsWrap() async throws {
        let (store, _) = try await makeStore()
        let recipient = P256.KeyAgreement.PrivateKey()
        try await store.enableBiometricUnlock(masterPassword: password, sealer: .software(recipient))
        let oldWrap = try await store.biometricUnlockWrap()
        let oldKey = try oldWrap.unwrap { try recipient.sharedSecretFromKeyAgreement(with: $0) }

        try await store.changeMasterPassword(currentPassword: password, newPassword: "Another#Password2026")
        let enabled = await store.isBiometricUnlockEnabled
        XCTAssertFalse(enabled)

        // Even a key recovered before the change must not open the re-keyed vault.
        await store.lock()
        do {
            _ = try await store.unlock(biometricKey: oldKey)
            XCTFail("old vault key must not unlock after a password change")
        } catch BiometricUnlockError.invalidated {}
    }

    func testStaleWrapForOtherSaltIsDiscardedBeforePrompt() async throws {
        let (store, vaultURL) = try await makeStore()
        try await store.enableBiometricUnlock(masterPassword: password, sealer: .software(P256.KeyAgreement.PrivateKey()))
        let wrapURL = vaultURL.appendingPathExtension("touchid")
        let staleWrap = try Data(contentsOf: wrapURL)

        // Simulate a wrap left behind by an earlier master password (e.g. restored from a file backup).
        try await store.changeMasterPassword(currentPassword: password, newPassword: "Another#Password2026")
        try staleWrap.write(to: wrapURL)

        do {
            _ = try await store.biometricUnlockWrap()
            XCTFail("a wrap bound to another salt must be rejected")
        } catch BiometricUnlockError.invalidated {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: wrapURL.path))
    }

    func testCorruptWrapIsDiscarded() async throws {
        let (store, vaultURL) = try await makeStore()
        let wrapURL = vaultURL.appendingPathExtension("touchid")
        try Data("not json".utf8).write(to: wrapURL)
        do {
            _ = try await store.biometricUnlockWrap()
            XCTFail("corrupt wrap must be rejected")
        } catch BiometricUnlockError.invalidated {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: wrapURL.path))
    }
}
