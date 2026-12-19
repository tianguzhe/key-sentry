import CryptoKit
import Foundation
@testable import KeySentryCore
import XCTest

/// v1/v2 → v3 migration inside `VaultStore` (spec: docs/design/envelope-format-v3.md §7.2).
final class VaultFormatMigrationTests: XCTestCase {
    private let asciiPassword = "Master#Password2026"
    /// NFD spelling ("e" + U+0301, "u" + U+0308): NFC changes its bytes, so migration must re-key.
    private let nfdPassword = "cafe\u{301} 密码 u\u{308}"
    private let nfcPassword = "caf\u{e9} 密码 \u{fc}"

    private func makeTempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("keysentry-v3-migration-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func makeEntry(_ name: String) -> SigningAuditEntry {
        SigningAuditEntry(
            // Whole seconds: the chain hash uses milliseconds but the audit files store ISO 8601 seconds, so a
            // sub-second timestamp fails `verifyAuditChain` after any reload, in v2 as well (pre-existing, not v3).
            timestamp: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down)),
            keyID: nil,
            keyName: name,
            keyFingerprint: "SHA256:\(name)",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh",
            callerChain: "ssh",
            callerPID: 42,
            decision: .approvedOnce,
            targetHost: "git@github.com"
        )
    }

    private struct LegacyVault {
        let store: VaultStore
        let vaultURL: URL
        let salt: Data
        let key: SymmetricKey
        let attestationPublicKey: Data
    }

    /// Writes a v2 `vault.ks` the way older releases did, then fills every sidecar through a Touch ID session, which
    /// keeps writing v2 because it has no password to check.
    private func makeLegacyVault(password: String, withTouchID recipient: P256.KeyAgreement.PrivateKey? = nil)
        async throws -> LegacyVault
    {
        let vaultURL = try makeTempDir().appendingPathComponent("vault.ks")
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultCrypto.deriveKey(password: password, salt: salt, params: .fastForTests)
        let payload = VaultPayload(hosts: [ManagedHost(alias: "legacy", hostName: "example.com")])
        let envelope = try VaultCrypto.sealWithKey(payload: payload, symmetricKey: key, salt: salt, vaultID: UUID(),
                                                   kdf: .fastForTests)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(envelope).write(to: vaultURL)

        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.unlock(biometricKey: key)
        _ = try await store.appendAuditEntries([makeEntry("rolled")])
        let attestation = try await store.attestationPublicKey(provider: .software(P256.Signing.PrivateKey()))
        try await store.writeAuditJournal([makeEntry("journaled")])
        if let recipient {
            try await store.enableBiometricUnlock(masterPassword: password, sealer: .software(recipient))
        }
        await store.lock()

        for url in sidecarURLs(of: vaultURL) + [vaultURL] {
            XCTAssertFalse(try isV3(url), "setup must produce v2 files: \(url.lastPathComponent)")
        }
        return LegacyVault(store: store, vaultURL: vaultURL, salt: salt, key: key,
                           attestationPublicKey: attestation.publicKeyX963)
    }

    private func sidecarURLs(of vaultURL: URL) -> [URL] {
        ["audit-log", "attestation-key", "audit-journal"].map { vaultURL.appendingPathExtension($0) }
    }

    private func isV3(_ url: URL) throws -> Bool {
        try VaultEnvelopeV3.hasV3Magic(Data(contentsOf: url))
    }

    private func headerSalt(_ url: URL) throws -> Data {
        try VaultEnvelopeV3.parse(Data(contentsOf: url)).header.salt
    }

    /// Everything a migrated vault must still contain, checked through a fresh master-password unlock.
    private func assertContentsSurvived(_ legacy: LegacyVault, password: String,
                                        file: StaticString = #filePath, line: UInt = #line) async throws
    {
        await legacy.store.lock()
        let reopened = try await legacy.store.unlock(masterPassword: password)
        XCTAssertEqual(reopened.hosts.map(\.alias), ["legacy"], file: file, line: line)
        let log = try await legacy.store.readAuditLog()
        XCTAssertEqual(log.map(\.keyName), ["rolled"], file: file, line: line)
        let journal = try await legacy.store.readAuditJournal()
        XCTAssertEqual(journal.map(\.keyName), ["journaled"], file: file, line: line)
        let attestation = try await legacy.store.attestationPublicKey(provider: .software(P256.Signing.PrivateKey()))
        XCTAssertEqual(attestation.publicKeyX963, legacy.attestationPublicKey, "signer must survive", file: file, line: line)
        let chain = try await legacy.store.verifyAuditChain()
        XCTAssertTrue(chain.isValid, file: file, line: line)
    }

    // MARK: - Migration

    func testNFCPasswordMigratesInPlaceAndKeepsTouchID() async throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let legacy = try await makeLegacyVault(password: asciiPassword, withTouchID: recipient)

        _ = try await legacy.store.unlock(masterPassword: asciiPassword)
        let failure = await legacy.store.formatMigrationFailure
        XCTAssertNil(failure)
        for url in sidecarURLs(of: legacy.vaultURL) + [legacy.vaultURL] {
            XCTAssertTrue(try isV3(url), "\(url.lastPathComponent) must be v3 after migration")
            XCTAssertEqual(try headerSalt(url), legacy.salt, "same salt: the key did not change")
        }
        try await assertContentsSurvived(legacy, password: asciiPassword)

        // Same key, same salt: the existing Touch ID wrap still unlocks the v3 vault.
        await legacy.store.lock()
        let wrap = try await legacy.store.biometricUnlockWrap()
        let key = try wrap.unwrap { try recipient.sharedSecretFromKeyAgreement(with: $0) }
        let opened = try await legacy.store.unlock(biometricKey: key)
        XCTAssertEqual(opened.hosts.map(\.alias), ["legacy"])
    }

    func testNonNFCPasswordIsRekeyedAndDropsTouchID() async throws {
        let legacy = try await makeLegacyVault(password: nfdPassword, withTouchID: P256.KeyAgreement.PrivateKey())
        let wrapURL = legacy.vaultURL.appendingPathExtension("touchid")
        XCTAssertTrue(FileManager.default.fileExists(atPath: wrapURL.path))

        _ = try await legacy.store.unlock(masterPassword: nfdPassword)
        let failure = await legacy.store.formatMigrationFailure
        XCTAssertNil(failure)
        let newSalt = try headerSalt(legacy.vaultURL)
        XCTAssertNotEqual(newSalt, legacy.salt, "a non-NFC password needs a new key, hence a new salt")
        for url in sidecarURLs(of: legacy.vaultURL) {
            XCTAssertTrue(try isV3(url))
            XCTAssertEqual(try headerSalt(url), newSalt)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: wrapURL.path), "old wrap holds the old key")

        // Both spellings of the password now open the vault.
        try await assertContentsSurvived(legacy, password: nfdPassword)
        try await assertContentsSurvived(legacy, password: nfcPassword)
    }

    func testTouchIDSessionDoesNotMigrate() async throws {
        let legacy = try await makeLegacyVault(password: asciiPassword)
        _ = try await legacy.store.unlock(biometricKey: legacy.key)
        _ = try await legacy.store.update { $0.hosts[0].alias = "still-v2" }
        XCTAssertFalse(try isV3(legacy.vaultURL), "no password, so no migration and no v3 writes")
        await legacy.store.lock()
        let reopened = try await legacy.store.unlock(masterPassword: asciiPassword)
        XCTAssertEqual(reopened.hosts.map(\.alias), ["still-v2"])
        XCTAssertTrue(try isV3(legacy.vaultURL))
    }

    func testPasswordWithReplacementCharacterStaysV2AndReportsFailure() async throws {
        let password = "abc\u{FFFD}def"
        let legacy = try await makeLegacyVault(password: password)
        let opened = try await legacy.store.unlock(masterPassword: password)
        XCTAssertEqual(opened.hosts.map(\.alias), ["legacy"], "the unlock itself must still succeed")
        let failure = await legacy.store.formatMigrationFailure
        XCTAssertNotNil(failure)
        XCTAssertFalse(try isV3(legacy.vaultURL))
        _ = try await legacy.store.update { $0.hosts[0].alias = "edited" }
        XCTAssertFalse(try isV3(legacy.vaultURL), "writes stay v2 because the v3 key cannot be derived")
    }

    func testInterruptedMigrationWithMixedFilesStillOpensAndCompletes() async throws {
        let legacy = try await makeLegacyVault(password: asciiPassword)
        // Simulate a crash after vault.ks was rewritten but before the sidecars: rewrite only vault.ks as v3.
        let payload = try VaultCrypto.open(
            envelope: JSONDecoder.iso8601.decode(VaultEnvelope.self, from: Data(contentsOf: legacy.vaultURL)),
            password: asciiPassword
        )
        let vaultID = try JSONDecoder.iso8601.decode(VaultEnvelope.self, from: Data(contentsOf: legacy.vaultURL)).vaultID
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        try VaultEnvelopeV3.seal(encoder.encode(payload), masterKey: legacy.key, salt: legacy.salt, kdf: .fastForTests,
                                 vaultID: vaultID, purpose: "vault").write(to: legacy.vaultURL)
        XCTAssertFalse(try isV3(legacy.vaultURL.appendingPathExtension("audit-log")))

        // A v3 vault.ks means the session writes v3; sidecars are still read in v2 and rewritten on the next write.
        try await assertContentsSurvived(legacy, password: asciiPassword)
        _ = try await legacy.store.appendAuditEntries([makeEntry("after")])
        XCTAssertTrue(try isV3(legacy.vaultURL.appendingPathExtension("audit-log")))
    }

    // MARK: - New vaults, password changes and backups

    func testNewVaultIsV3AndAcceptsBothUnicodeSpellings() async throws {
        let vaultURL = try makeTempDir().appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: nfdPassword)
        XCTAssertTrue(try isV3(vaultURL))
        await store.lock()
        _ = try await store.unlock(masterPassword: nfcPassword)
    }

    func testNewVaultRejectsNonPortablePassword() async throws {
        let vaultURL = try makeTempDir().appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        do {
            _ = try await store.createNew(masterPassword: "bad\u{FFFD}")
            XCTFail("expected invalidPasswordEncoding")
        } catch VaultError.invalidPasswordEncoding {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaultURL.path))
    }

    func testChangeMasterPasswordOnLegacyVaultWritesV3() async throws {
        let legacy = try await makeLegacyVault(password: asciiPassword)
        try await legacy.store.changeMasterPassword(currentPassword: asciiPassword, newPassword: "New#Password2027")
        for url in sidecarURLs(of: legacy.vaultURL) + [legacy.vaultURL] {
            XCTAssertTrue(try isV3(url))
        }
        try await assertContentsSurvived(legacy, password: "New#Password2027")
    }

    func testExportIsV3AndRestores() async throws {
        let dir = try makeTempDir()
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: asciiPassword)
        _ = try await store.update { $0.hosts.append(ManagedHost(alias: "exported", hostName: "example.com")) }
        let bundle = dir.appendingPathComponent("backup.keysentry")
        let before = Date()
        try await store.exportEncryptedBundle(to: bundle, exportPassword: "Backup#2026")
        XCTAssertTrue(try isV3(bundle))
        let header = try VaultEnvelopeV3.parse(Data(contentsOf: bundle)).header
        XCTAssertEqual(header.purpose, "export")
        XCTAssertGreaterThanOrEqual(TimeInterval(header.createdAt), before.timeIntervalSince1970.rounded(.down))

        let restoredStore = try VaultStore(vaultURL: makeTempDir().appendingPathComponent("vault.ks"),
                                           kdfParameters: .fastForTests)
        let restored = try await restoredStore.restoreNewVaultWithReport(from: bundle, exportPassword: "Backup#2026",
                                                                         newMasterPassword: asciiPassword)
        XCTAssertEqual(restored.payload.hosts.map(\.alias), ["exported"])
        XCTAssertEqual(restored.payload.lastBackupAt.map { Int($0.timeIntervalSince1970) }, Int(header.createdAt))
        do {
            _ = try await restoredStore.importEncryptedBundleWithReport(from: bundle, exportPassword: "wrong")
            XCTFail("expected wrongBackupPassword")
        } catch VaultError.wrongBackupPassword {}
    }

    func testV3VaultFileIsRejectedAsBackup() async throws {
        let dir = try makeTempDir()
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: asciiPassword)
        let copy = dir.appendingPathComponent("copy.keysentry")
        try FileManager.default.copyItem(at: vaultURL, to: copy)
        let other = try VaultStore(vaultURL: makeTempDir().appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        do {
            _ = try await other.restoreNewVaultWithReport(from: copy, exportPassword: asciiPassword,
                                                          newMasterPassword: asciiPassword)
            XCTFail("expected notABackup(.vaultFile)")
        } catch VaultError.notABackup(.vaultFile) {}
    }
}

private extension JSONDecoder {
    static var iso8601: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
