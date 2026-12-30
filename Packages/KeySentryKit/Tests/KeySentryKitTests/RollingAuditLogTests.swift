import Foundation
import KeySentryCore
import XCTest

final class RollingAuditLogTests: XCTestCase {
    private func makeTempDir(_ label: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("keysentry-\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func makeEntry(
        index: Int,
        timestamp: Date,
        eventKind: AuditEventKind = .sshSigning,
        targetHost: String? = "git@github.com"
    ) -> SigningAuditEntry {
        SigningAuditEntry(
            timestamp: timestamp,
            eventKind: eventKind,
            keyID: nil,
            keyName: "key-\(index)",
            keyFingerprint: "SHA256:fp-\(index)",
            callerProcess: eventKind == .secretBroker ? "ks-mcp" : "ssh",
            callerPath: eventKind == .secretBroker ? "broker_http_request GET /repos/acme/app" : "/usr/bin/ssh",
            callerChain: "caller-\(index)",
            callerPID: Int32(100 + index),
            decision: .approvedOnce,
            targetHost: targetHost,
            purpose: eventKind == .sshSigning ? .sshLogin : nil
        )
    }

    func testAppendAuditEntriesDoesNotRewriteVaultFile() async throws {
        let dir = try makeTempDir("rolling-decoupled")
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        let vaultBytesBefore = try Data(contentsOf: vaultURL)

        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let first = makeEntry(index: 1, timestamp: base)
        let second = makeEntry(index: 2, timestamp: base.addingTimeInterval(5), eventKind: .secretBroker, targetHost: "api.github.com")

        let merged = try await store.appendAuditEntries([first, second])
        XCTAssertEqual(merged.map(\.id), [second.id, first.id])
        XCTAssertEqual(merged.first?.eventKind, .secretBroker)
        XCTAssertEqual(merged.first?.resolvedTargetHost, "api.github.com")

        // Writing audit events must not touch or re-encrypt `vault.ks`.
        let vaultBytesAfter = try Data(contentsOf: vaultURL)
        XCTAssertEqual(vaultBytesAfter, vaultBytesBefore)
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.auditLogDirectoryURL.path))

        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let reloaded = try await store.readAuditLog()
        XCTAssertEqual(reloaded.map(\.id), [second.id, first.id])
    }

    func testRollingAuditLogCapsAtMaxEntriesAndPreservesNewest() async throws {
        let dir = try makeTempDir("rolling-cap")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")

        let total = VaultStore.maxAuditLogEntries + 35
        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let entries = (0 ..< total).map { i in
            makeEntry(index: i, timestamp: base.addingTimeInterval(TimeInterval(i)))
        }
        let persisted = try await store.appendAuditEntries(entries)
        XCTAssertEqual(persisted.count, VaultStore.maxAuditLogEntries)
        XCTAssertEqual(persisted.first?.id, entries.last?.id)
        XCTAssertEqual(persisted.last?.id, entries[35].id)

        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let reloaded = try await store.readAuditLog()
        XCTAssertEqual(reloaded.count, VaultStore.maxAuditLogEntries)
        XCTAssertEqual(reloaded.first?.id, entries.last?.id)
    }

    func testLoadAndMigrateMovesLegacyVaultAndJournalEntriesIntoRollingLog() async throws {
        let dir = try makeTempDir("rolling-migrate")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests, now: { Date(timeIntervalSince1970: 1_750_000_000) })
        _ = try await store.createNew(masterPassword: "Master#Password2026")

        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let legacyEntry = makeEntry(index: 1, timestamp: base)
        let journalEntry = makeEntry(index: 2, timestamp: base.addingTimeInterval(10))

        _ = try await store.update { payload in
            payload.auditLog = [legacyEntry]
        }
        try await store.writeAuditJournal([legacyEntry, journalEntry])

        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let migrated = try await store.loadAndMigrateAuditLog()

        XCTAssertEqual(migrated.entries.map(\.id), [journalEntry.id, legacyEntry.id])
        XCTAssertEqual(migrated.recoveredEntries.map(\.id), [journalEntry.id])
        let currentPayload = try await store.currentPayload()
        XCTAssertTrue(currentPayload.auditLog.isEmpty)
        let remainingJournal = try await store.readAuditJournal()
        XCTAssertTrue(remainingJournal.isEmpty)

        // Subsequent unlock sees the migrated entries from the daily log with no recovery needed.
        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let secondLoad = try await store.loadAndMigrateAuditLog()
        XCTAssertEqual(secondLoad.entries.map(\.id), [journalEntry.id, legacyEntry.id])
        XCTAssertTrue(secondLoad.recoveredEntries.isEmpty)
    }

    /// When the log cannot be written for long, the journal must cover everything the log would keep.
    func testJournalRecoversAsManyEntriesAsTheLogKeeps() async throws {
        let dir = try makeTempDir("rolling-journal-cap")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let entries = (0 ..< VaultStore.maxAuditLogEntries + 35).map { i in
            makeEntry(index: i, timestamp: base.addingTimeInterval(TimeInterval(i)))
        }
        try await store.writeAuditJournal(entries)

        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let recovered = try await store.loadAndMigrateAuditLog()
        XCTAssertEqual(recovered.entries.map(\.id), entries.suffix(VaultStore.maxAuditLogEntries).reversed().map(\.id))
        let report = try await store.verifyAuditChain()
        XCTAssertTrue(report.isValid)
    }

    func testChangeMasterPasswordReencryptsRollingAuditLog() async throws {
        let dir = try makeTempDir("rolling-rekey")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Old#Password2026")

        let entry = makeEntry(index: 7, timestamp: Date(timeIntervalSince1970: 1_750_000_000), eventKind: .sshCertificate)
        _ = try await store.appendAuditEntries([entry])

        try await store.changeMasterPassword(currentPassword: "Old#Password2026", newPassword: "New#Password2026")
        await store.lock()
        _ = try await store.unlock(masterPassword: "New#Password2026")

        let reloaded = try await store.readAuditLog()
        XCTAssertEqual(reloaded.map(\.id), [entry.id])
        XCTAssertEqual(reloaded.first?.eventKind, .sshCertificate)
    }

    func testFullBackupIncludesDecoupledAuditLogAndRestorePopulatesRollingStore() async throws {
        let dir = try makeTempDir("rolling-backup")
        let sourceStore = VaultStore(vaultURL: dir.appendingPathComponent("source.ks"), kdfParameters: .fastForTests)
        _ = try await sourceStore.createNew(masterPassword: "Source#Password2026")

        let entry = makeEntry(index: 9, timestamp: Date(timeIntervalSince1970: 1_750_000_000), eventKind: .remotePasskey, targetHost: "github.com")
        _ = try await sourceStore.appendAuditEntries([entry])

        let backupURL = dir.appendingPathComponent("backup.keysentry")
        try await sourceStore.exportEncryptedBundle(to: backupURL, exportPassword: "Export#Password2026")

        let restoredStore = VaultStore(vaultURL: dir.appendingPathComponent("restored.ks"), kdfParameters: .fastForTests, now: { Date(timeIntervalSince1970: 1_750_000_000) })
        let (restoredPayload, _) = try await restoredStore.restoreNewVaultWithReport(
            from: backupURL,
            exportPassword: "Export#Password2026",
            newMasterPassword: "Restored#Password2026"
        )
        XCTAssertTrue(restoredPayload.auditLog.isEmpty)

        let restoredAudit = try await restoredStore.readAuditLog()
        XCTAssertEqual(restoredAudit.map(\.id), [entry.id])
        XCTAssertEqual(restoredAudit.first?.eventKind, .remotePasskey)

        // Export must refuse overwriting internal audit files.
        XCTAssertThrowsError(try sourceStore.validateExportDestination(sourceStore.auditLogDirectoryURL)) { error in
            XCTAssertEqual(error as? VaultError, .protectedDestination)
        }
    }

    func testSigningAuditEntryDecodingHandlesMissingAndUnknownEventKinds() throws {
        let legacyJSON = """
        {
          "id": "11111111-2222-3333-4444-555555555555",
          "timestamp": "2026-01-01T00:00:00Z",
          "keyName": "prod",
          "keyFingerprint": "SHA256:abc",
          "callerProcess": "ssh",
          "callerPath": "/usr/bin/ssh",
          "callerChain": "ssh ← zsh",
          "callerPID": 42,
          "decision": "approvedOnce"
        }
        """
        let futureJSON = """
        {
          "id": "11111111-2222-3333-4444-555555555556",
          "timestamp": "2026-01-01T00:00:00Z",
          "eventKind": "futureHardwareToken",
          "keyName": "prod",
          "keyFingerprint": "SHA256:abc",
          "callerProcess": "ssh",
          "callerPath": "/usr/bin/ssh",
          "callerChain": "ssh ← zsh",
          "callerPID": 42,
          "decision": "approvedOnce"
        }
        """
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let legacy = try decoder.decode(SigningAuditEntry.self, from: Data(legacyJSON.utf8))
        let future = try decoder.decode(SigningAuditEntry.self, from: Data(futureJSON.utf8))
        XCTAssertEqual(legacy.eventKind, .sshSigning)
        XCTAssertEqual(future.eventKind, .sshSigning)

        let broker = makeEntry(index: 3, timestamp: Date(timeIntervalSince1970: 1_750_000_000), eventKind: .secretBroker, targetHost: "api.github.com")
        let csv = try String(decoding: SigningAuditExport.csv.encode([broker]), as: UTF8.self)
        XCTAssertTrue(csv.contains("\"凭据代发\""))
        XCTAssertTrue(csv.contains("\"api.github.com\""))
    }
}
