import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import XCTest

/// Session invariants of `AppState`. The sources are compiled into this bundle instead of hosting the tests in
/// KeySentry.app: launching the app would take over the real vault lease and agent sockets.
@MainActor
final class AppStateSessionTests: XCTestCase {
    private nonisolated(unsafe) var home: URL!
    private var state: AppState!

    override func setUp() async throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("ks-app-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        self.home = home
        setenv("CFFIXED_USER_HOME", home.path, 1)
        // Unlocking may rewrite ~/.ssh/config.d and create ~/.keysentry. Crash rather than run against the real home.
        precondition(KeySentryPaths.homeDirectory.standardizedFileURL.path == home.standardizedFileURL.path,
                     "Test home redirection failed")
        state = AppState(startServices: false)
        await state.createVault(masterPassword: "test-password")
        XCTAssertTrue(state.isUnlocked, state.gateError ?? "")
        XCTAssertEqual(state.store.vaultURL.lastPathComponent, "vault.ks")
    }

    override func tearDown() async throws {
        if state.isUnlocked { await state.lockVault() }
        state = nil
        try FileManager.default.removeItem(at: home)
    }

    // MARK: - Locking

    func testUpdateFinishingAfterLockIsDiscarded() async throws {
        let state = try XCTUnwrap(state)
        let gate = StoreGate()
        let update = Task {
            try await state.updateVault { payload in
                gate.block()
                payload.hosts.append(ManagedHost(alias: "late", hostName: "late.example"))
            }
        }
        await gate.waitUntilBlocked()
        let session = state.vaultSessionGeneration
        let lock = Task { await state.lockVault() }
        try await waitUntil("lock ends the session") { state.vaultSessionGeneration != session }
        gate.open()
        await lock.value

        do {
            try await update.value
            XCTFail("An update that outlives its session must fail")
        } catch VaultError.locked {}
        XCTAssertFalse(state.isUnlocked)
        XCTAssertTrue(state.payload.hosts.isEmpty, "Decrypted data must not return to a locked app")
    }

    func testLockDeniesEveryQueuedApproval() async throws {
        let state = try XCTUnwrap(state)
        let first = Task { await state.enqueueApproval(.sshSigning(Self.approvalRequest())) }
        let second = Task { await state.enqueueApproval(.sshSigning(Self.approvalRequest())) }
        try await waitUntil("both requests are queued") { state.queuedApprovalCount == 2 }

        await state.lockVault()

        let decisions = await [first.value, second.value]
        XCTAssertEqual(decisions, [.deny, .deny])
        XCTAssertNil(state.pendingApproval)
        let afterLock = await state.enqueueApproval(.sshSigning(Self.approvalRequest()))
        XCTAssertEqual(afterLock, .deny)
    }

    func testStaleApprovalClickDoesNotAnswerTheNextRequest() async throws {
        let state = try XCTUnwrap(state)
        let firstRequest = Self.approvalRequest(), secondRequest = Self.approvalRequest()
        let first = Task { await state.enqueueApproval(.sshSigning(firstRequest)) }
        try await waitUntil("first request is shown") { state.pendingApproval?.id == firstRequest.id }
        let second = Task { await state.enqueueApproval(.sshSigning(secondRequest)) }
        try await waitUntil("second request is queued") { state.queuedApprovalCount == 2 }

        state.resolvePendingApproval(.approveOnce, requestID: firstRequest.id)
        // A double click lands after the panel already moved on to the second request.
        state.resolvePendingApproval(.approveOnce, requestID: firstRequest.id)
        XCTAssertEqual(state.pendingApproval?.id, secondRequest.id)
        state.resolvePendingApproval(.deny, requestID: secondRequest.id)

        let decisions = await [first.value, second.value]
        XCTAssertEqual(decisions, [.approveOnce, .deny])
    }

    // MARK: - Signing log

    func testEntryRecordedDuringFlushStaysVisibleAndJournaled() async throws {
        let state = try XCTUnwrap(state)
        let earlier = Self.auditEntry("earlier"), during = Self.auditEntry("during")
        await state.recordAudit(earlier)

        let gate = StoreGate()
        let blocker = Task { try await state.updateVault { _ in gate.block() } }
        await gate.waitUntilBlocked()
        let flush = Task { await state.flushPendingAuditNow() }
        try await waitUntil("flush took its batch") { state.pendingAuditEntries.isEmpty }
        let record = Task { await state.recordAudit(during) }
        try await waitUntil("entry is pending") { !state.pendingAuditEntries.isEmpty }
        gate.open()
        try await blocker.value
        let flushed = await flush.value
        await record.value

        XCTAssertTrue(flushed)
        XCTAssertEqual(state.auditEntries.map(\.id), [during.id, earlier.id])
        // Until the next flush the journal is the only copy that survives a crash.
        let journal = try await state.store.readAuditJournal()
        XCTAssertEqual(journal.map(\.id), [during.id])
    }

    func testBurstIsFlushedWithoutWaitingForTheTimer() async throws {
        let state = try XCTUnwrap(state)
        for index in 0 ..< AppState.auditFlushBatchLimit {
            await state.recordAudit(Self.auditEntry("burst \(index)"))
        }
        try await waitUntil("the batch is saved") { state.pendingAuditEntries.isEmpty && state.auditWrite == nil }
        let saved = try await state.store.readAuditLog()
        XCTAssertEqual(saved.count, AppState.auditFlushBatchLimit)
        let journal = try await state.store.readAuditJournal()
        XCTAssertTrue(journal.isEmpty)
    }

    func testConcurrentBurstIsFlushedWithoutWaitingForTheTimer() async throws {
        let state = try XCTUnwrap(state)
        await state.recordAudit(Self.auditEntry("starts the timer"))
        let gate = StoreGate()
        let blocker = Task { try await state.updateVault { _ in gate.block() } }
        await gate.waitUntilBlocked()
        // Every call is waiting for its journal write when the count passes the limit.
        let total = AppState.auditFlushBatchLimit + 20
        let records = (1 ..< total).map { index in Task { await state.recordAudit(Self.auditEntry("burst \(index)")) } }
        try await waitUntil("all entries are pending") { state.pendingAuditEntries.count == total }
        gate.open()
        try await blocker.value
        for record in records { await record.value }

        try await waitUntil("the batch is saved") { state.pendingAuditEntries.isEmpty && state.auditWrite == nil }
        let saved = try await state.store.readAuditLog()
        XCTAssertEqual(saved.count, total)
    }

    func testLargeEntriesAreFlushedWithoutWaitingForTheTimer() async throws {
        let state = try XCTUnwrap(state)
        let names = (0 ..< 4).map { "large \($0)" }
        for name in names {
            var entry = Self.auditEntry(name)
            entry.callerPath = String(repeating: "x", count: AppState.auditFlushJournalBytes)
            await state.recordAudit(entry)
        }
        try await waitUntil("the entries are saved") { state.pendingAuditEntries.isEmpty && state.auditWrite == nil }
        let saved = try await state.store.readAuditLog(), journal = try await state.store.readAuditJournal()
        XCTAssertEqual(saved.reversed().map(\.keyName), names)
        XCTAssertTrue(journal.isEmpty)
    }

    func testFailedFlushKeepsTheWholeBatchJournaled() async throws {
        let state = try XCTUnwrap(state)
        let earlier = Self.auditEntry("earlier"), during = Self.auditEntry("during")
        await state.recordAudit(earlier)
        let unblockLog = try blockAuditLogWrites()

        let gate = StoreGate()
        let blocker = Task { try await state.updateVault { _ in gate.block() } }
        await gate.waitUntilBlocked()
        let flush = Task { await state.flushPendingAuditNow() }
        try await waitUntil("flush took its batch") { state.pendingAuditEntries.isEmpty }
        let record = Task { await state.recordAudit(during) }
        try await waitUntil("entry is pending") { !state.pendingAuditEntries.isEmpty }
        gate.open()
        try await blocker.value
        let flushed = await flush.value
        await record.value

        XCTAssertFalse(flushed)
        // A crash at this point must lose neither entry.
        let journal = try await state.store.readAuditJournal()
        XCTAssertEqual(journal.map(\.id), [earlier.id, during.id])

        try unblockLog()
        let retried = await state.flushPendingAuditNow()
        XCTAssertTrue(retried)
        XCTAssertEqual(state.auditEntries.map(\.id), [during.id, earlier.id])
        let remaining = try await state.store.readAuditJournal()
        XCTAssertTrue(remaining.isEmpty)
    }

    func testFailedFlushIsRetriedALimitedNumberOfTimes() async throws {
        let state = try XCTUnwrap(state)
        state.auditFlushDelay = .milliseconds(20)
        let unblockLog = try blockAuditLogWrites()
        await state.recordAudit(Self.auditEntry("first"))
        try await waitUntil("retries stop") {
            state.auditFlushFailures == AppState.auditFlushAttemptLimit && state.auditWrite == nil
        }
        XCTAssertNil(state.auditFlushTask)
        XCTAssertEqual(state.pendingAuditEntries.count, 1)

        // The next entry starts over, and a retry succeeds once the disk is writable again.
        await state.recordAudit(Self.auditEntry("second"))
        try unblockLog()
        try await waitUntil("both entries are saved") { state.pendingAuditEntries.isEmpty && state.auditWrite == nil }
        XCTAssertEqual(state.auditFlushFailures, 0)
        let saved = try await state.store.readAuditLog()
        XCTAssertEqual(saved.map(\.keyName), ["second", "first"])
    }

    func testFailedFlushSavesItselfWithoutAnotherEntry() async throws {
        let state = try XCTUnwrap(state)
        let unblockLog = try blockAuditLogWrites()
        await state.recordAudit(Self.auditEntry("only"))
        state.auditFlushDelay = .milliseconds(200)
        let flushed = await state.flushPendingAuditNow()
        XCTAssertFalse(flushed)
        try unblockLog()
        try await waitUntil("the retry saves the entry") { state.pendingAuditEntries.isEmpty && state.auditWrite == nil }
        let saved = try await state.store.readAuditLog()
        XCTAssertEqual(saved.map(\.keyName), ["only"])
    }

    func testRefreshDropsExpiredEntriesButKeepsUnsavedOnes() async throws {
        let state = try XCTUnwrap(state)
        await state.recordAudit(Self.auditEntry("expired"))
        await state.flushPendingAuditNow()
        let unsaved = Self.auditEntry("unsaved")
        await state.recordAudit(unsaved)
        try await state.store.clearAuditLog()
        await state.refreshAuditEntries()
        XCTAssertEqual(state.auditEntries.map(\.id), [unsaved.id])

        await state.lockVault()
        await state.refreshAuditEntries()
        XCTAssertTrue(state.auditEntries.isEmpty)
    }

    /// After a failed save, memory holds the whole batch but the journal only what the log has room for.
    func testUnlockAfterAFailedSaveDoesNotBringBackTrimmedEntries() async throws {
        let state = try XCTUnwrap(state)
        let unblockLog = try blockAuditLogWrites()
        state.pendingAuditEntries = (10 ..< 50).map { index in
            var entry = Self.auditEntry("\(index)")
            entry.callerPath = String(repeating: "x", count: 1 << 20)
            return entry
        }
        await state.lockVault()
        XCTAssertEqual(state.pendingAuditEntries.count, 40)
        try unblockLog()
        state.lockedGitAudit = [Self.auditEntry("while locked")]

        await state.unlockVault(masterPassword: "test-password")
        XCTAssertTrue(state.isUnlocked, state.gateError ?? "")
        let names = state.auditEntries.map(\.keyName)
        XCTAssertGreaterThan(names.count, 25)
        XCTAssertEqual(names, ["while locked"] + (10 ..< 50).reversed().prefix(names.count - 1).map(String.init))
        XCTAssertTrue(state.pendingAuditEntries.isEmpty)
        let report = try await state.store.verifyAuditChain()
        XCTAssertTrue(report.isValid, "\(report.issues)")
    }

    func testLockSavesPendingEntries() async throws {
        let state = try XCTUnwrap(state)
        let entry = Self.auditEntry("before lock")
        await state.recordAudit(entry)
        await state.lockVault()
        XCTAssertTrue(state.auditEntries.isEmpty)

        await state.unlockVault(masterPassword: "test-password")
        XCTAssertEqual(state.auditEntries.map(\.id), [entry.id])
        XCTAssertNotNil(state.auditEntries.first?.chainLink)
    }

    // MARK: - Backup reminder

    func testRiskScanKnowsAboutTheBackup() async throws {
        let state = try XCTUnwrap(state)
        let identity = try ManagedAgeIdentity.generate(name: "age")
        try await state.updateVault { $0.ageIdentities = [identity] }
        await state.refreshScan()
        XCTAssertEqual(backupFindings.map(\.title), ["保险库从未导出备份"])

        try await state.updateVault { $0.recordBackup(of: $0.allKeyIDs, at: Date()) }
        await state.refreshScan()
        XCTAssertEqual(backupFindings.map(\.title), [])
    }

    func testKeyAddedDuringExportIsNotMarkedAsBackedUp() async throws {
        let state = try XCTUnwrap(state)
        let exported = try ManagedAgeIdentity.generate(name: "exported"), late = try ManagedAgeIdentity.generate(name: "late")
        try await state.updateVault { $0.ageIdentities = [exported] }

        let gate = StoreGate()
        let blocker = Task { try await state.updateVault { _ in gate.block() } }
        await gate.waitUntilBlocked()
        let bundle = try XCTUnwrap(home).appendingPathComponent("backup.keysentry")
        let export = Task { await state.exportEncryptedVault(to: bundle, password: "export-password") }
        try await waitUntil("export waits for the store") { state.isBusy }
        // Queued behind the export, so it lands between the snapshot and the backup record.
        let add = Task { try await state.updateVault { $0.ageIdentities.append(late) } }
        await Task.yield()
        gate.open()
        try await blocker.value
        try await add.value
        await export.value

        XCTAssertNil(state.errorBanner)
        XCTAssertNotNil(state.payload.lastBackupAt)
        XCTAssertEqual(state.payload.namesMissingFromBackup, ["late"])
    }

    private var backupFindings: [RiskFinding] { state.scanReport.findings.filter { $0.category == .backup } }

    // MARK: - Helpers

    private func waitUntil(_ what: String, _ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(10)
        while !condition() {
            guard ContinuousClock.now < deadline else { throw TimedOut(what: what) }
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    /// Puts a file where the folder of the signing log belongs: saving the log fails while the journal stays writable.
    private func blockAuditLogWrites() throws -> () throws -> Void {
        let log = state.store.auditLogDirectoryURL
        XCTAssertFalse(FileManager.default.fileExists(atPath: log.path))
        try Data().write(to: log)
        return { try FileManager.default.removeItem(at: log) }
    }

    private struct TimedOut: Error { let what: String }

    private static func approvalRequest() -> SigningApprovalRequest {
        SigningApprovalRequest(
            keyID: UUID(), keyName: "fixture", keyAlgorithm: "Ed25519", keyFingerprint: "SHA256:fixture",
            caller: AgentCallerInfo(pid: 1, processName: "ssh", executablePath: "/usr/bin/ssh", parentChain: ["ssh"]),
            policy: .alwaysAsk
        )
    }

    private static func auditEntry(_ name: String) -> SigningAuditEntry {
        SigningAuditEntry(keyID: nil, keyName: name, keyFingerprint: "SHA256:fixture", callerProcess: "ssh",
                          callerPath: "/usr/bin/ssh", callerChain: "ssh", callerPID: 1, decision: .approvedOnce)
    }
}

/// Holds the `VaultStore` actor inside an update, so a test can interleave main-actor work with a store call that
/// has not returned yet.
private final class StoreGate: Sendable {
    private let entered = DispatchSemaphore(value: 0)
    private let release = DispatchSemaphore(value: 0)

    func block() {
        entered.signal()
        _ = release.wait(timeout: .now() + 20)
    }

    func open() { release.signal() }

    func waitUntilBlocked() async {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async { [entered] in
                _ = entered.wait(timeout: .now() + 10)
                continuation.resume()
            }
        }
    }
}
