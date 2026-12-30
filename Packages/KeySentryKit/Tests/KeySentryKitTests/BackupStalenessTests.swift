import KeySentryAudit
@testable import KeySentryCore
import XCTest

/// When an existing backup that already holds every key should still be replaced.
final class BackupStalenessTests: XCTestCase {
    private let exportedAt = Date(timeIntervalSince1970: 1_800_000_000)
    private func days(_ count: Double) -> Date { exportedAt.addingTimeInterval(count * 86400) }

    private func backedUpPayload() throws -> VaultPayload {
        var payload = try VaultPayload(keys: [makeKey()], hosts: [
            ManagedHost(alias: "a", hostName: "a.example"), ManagedHost(alias: "b", hostName: "b.example"),
        ])
        payload.recordBackup(of: payload.allKeyIDs, at: exportedAt)
        return payload
    }

    private func makeKey() throws -> ManagedSSHKey {
        let key = try OpenSSHKeyCodec.generateEd25519()
        return ManagedSSHKey(name: "fixture", algorithm: key.algorithm, fingerprintSHA256: key.fingerprintSHA256,
                             publicKeyLine: key.publicKeyLine, publicKeyBlob: key.publicKeyBlob,
                             privateKeyOpenSSH: key.normalizedOpenSSHPEM, approvalPolicy: .alwaysAsk)
    }

    func testStalenessRules() throws {
        var payload = try backedUpPayload()
        XCTAssertNil(payload.backupStaleness(at: days(29)))
        XCTAssertEqual(payload.backupStaleness(at: days(30)), .old)

        payload.configurationChangedAt = days(1)
        XCTAssertNil(payload.backupStaleness(at: days(6)), "A recent backup is not reported right after an edit")
        XCTAssertEqual(payload.backupStaleness(at: days(7)), .configurationChanged)

        payload.configurationChangedAt = days(-1)
        XCTAssertNil(payload.backupStaleness(at: days(7)), "Changes before the export are in the backup")

        try payload.keys.append(makeKey())
        XCTAssertNil(payload.backupStaleness(at: days(60)), "A key missing from the backup has its own reminder")
        XCTAssertNil(VaultPayload().backupStaleness(at: days(60)))
    }

    func testOnlyRestorableContentCountsAsAChange() throws {
        let payload = try backedUpPayload()
        var used = payload
        used.keys[0].lastUsedAt = days(2)
        used.keys[0].updatedAt = days(2)
        used.keys[0].dismissedObservedServices = ["git@example.com:22"]
        used.hosts.reverse()
        used.recordBackup(of: used.allKeyIDs, at: days(3))
        XCTAssertTrue(used.hasSameBackupContent(as: payload))

        let edits: [(inout VaultPayload) throws -> Void] = [
            { $0.keys[0].approvalPolicy = .autoWhileUnlocked },
            { $0.keys[0].name = "renamed" },
            { $0.hosts[0].port = 2222 },
            { $0.hosts.removeLast() },
            { $0.gitRoutes = [GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: $0.keys[0].id)] },
            { $0.ageIdentities = try [ManagedAgeIdentity.generate(name: "age")] },
        ]
        for (index, edit) in edits.enumerated() {
            var changed = payload
            try edit(&changed)
            XCTAssertFalse(changed.hasSameBackupContent(as: payload), "edit \(index)")
        }
    }

    func testStoreRecordsChangesAndRestoreStartsClean() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("backup-staleness-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "master-password")
        let key = try makeKey()
        let added = try await store.update { $0.keys = [key] }
        let changedAt = try XCTUnwrap(added.configurationChangedAt)

        let used = try await store.update { $0.keys[0].lastUsedAt = Date() }
        XCTAssertEqual(used.configurationChangedAt, changedAt)
        await store.lock()
        let reopened = try await store.unlock(masterPassword: "master-password")
        let reopenedChange = try XCTUnwrap(reopened.configurationChangedAt)
        XCTAssertEqual(reopenedChange.timeIntervalSince(changedAt), 0, accuracy: 0.001)

        let backup = dir.appendingPathComponent("backup.keysentry")
        try await store.exportEncryptedBundle(to: backup, exportPassword: "export-password")
        let other = VaultStore(vaultURL: dir.appendingPathComponent("other.ks"), kdfParameters: .fastForTests)
        let restored = try await other.restoreNewVaultWithReport(from: backup, exportPassword: "export-password",
                                                                 newMasterPassword: "master-password")
        XCTAssertNil(restored.payload.configurationChangedAt)
        XCTAssertNil(restored.payload.backupStaleness())

        // Merging a backup that adds nothing is not a change; one that adds a key is.
        _ = try await other.importEncryptedBundleWithReport(from: backup, exportPassword: "export-password")
        let unchanged = try await other.currentPayload()
        XCTAssertNil(unchanged.configurationChangedAt)
        let empty = VaultStore(vaultURL: dir.appendingPathComponent("empty.ks"), kdfParameters: .fastForTests)
        _ = try await empty.createNew(masterPassword: "master-password")
        _ = try await empty.importEncryptedBundleWithReport(from: backup, exportPassword: "export-password")
        let merged = try await empty.currentPayload()
        XCTAssertNotNil(merged.configurationChangedAt)
    }

    func testScannerReportsAStaleBackup() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("stale-scan-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        var payload = try backedUpPayload()
        payload.lastBackupAt = Date().addingTimeInterval(-8 * 86400)
        func finding() -> RiskFinding? {
            RiskScanner.scan(sshDirectory: dir, vaultPayload: payload).findings.first { $0.category == .backup }
        }
        XCTAssertNil(finding())
        payload.configurationChangedAt = Date()
        XCTAssertEqual(finding()?.title, "备份已过期")
        XCTAssertEqual(finding()?.severity, .info)
        XCTAssertEqual(finding()?.action, .exportBackup)
    }
}
