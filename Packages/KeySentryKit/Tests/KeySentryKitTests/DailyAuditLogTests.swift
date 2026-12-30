import CryptoKit
@testable import KeySentryCore
import XCTest

/// The signing log on disk: one encrypted file per day, kept for `VaultStore.auditLogRetentionDays`.
final class DailyAuditLogTests: XCTestCase {
    private static let password = "Master#Password2026"

    private final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var date: Date
        init(_ date: Date) { self.date = date }
        var now: Date { lock.withLock { date } }
        func set(_ new: Date) { lock.withLock { date = new } }
    }

    private struct Fixture {
        let store: VaultStore
        let vaultURL: URL
        let clock: Clock

        var directory: URL { store.auditLogDirectoryURL }
        var undivided: URL { vaultURL.appendingPathExtension("audit-log") }
        func file(_ day: Date) -> URL { directory.appendingPathComponent("\(DailyAuditLog.dayName(day)).log") }
        func files() throws -> [String] { try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() }

        func reopen() async throws -> (entries: [SigningAuditEntry], recoveredEntries: [SigningAuditEntry]) {
            await store.lock()
            _ = try await store.unlock(masterPassword: DailyAuditLogTests.password)
            return try await store.loadAndMigrateAuditLog()
        }
    }

    /// Noon, so adding whole days never crosses midnight through a daylight-saving change.
    private let start: Date = Calendar(identifier: .gregorian)
        .date(from: DateComponents(year: 2026, month: 3, day: 1, hour: 12)) ?? Date()

    private func day(_ offset: Int) -> Date { start.addingTimeInterval(TimeInterval(offset) * 86400) }

    private func makeFixture() async throws -> Fixture {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("daily-audit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let clock = Clock(start), vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests, now: { clock.now })
        _ = try await store.createNew(masterPassword: Self.password)
        return Fixture(store: store, vaultURL: vaultURL, clock: clock)
    }

    private func entry(_ name: String, at date: Date) -> SigningAuditEntry {
        SigningAuditEntry(timestamp: date, keyID: nil, keyName: name, keyFingerprint: "SHA256:fixture", callerProcess: "ssh",
                          callerPath: "/usr/bin/ssh", callerChain: "ssh", callerPID: 1, decision: .approvedOnce)
    }

    private func assertChainIsValid(_ store: VaultStore, first: UInt64, last: UInt64, line: UInt = #line) async throws {
        let report = try await store.verifyAuditChain()
        XCTAssertTrue(report.isValid, "\(report.issues)", line: line)
        XCTAssertEqual(report.firstSequence, first, line: line)
        XCTAssertEqual(report.lastSequence, last, line: line)
    }

    // MARK: - Daily files

    func testSavingRewritesOnlyTodaysFileAndKeepsFifteenDays() async throws {
        let fixture = try await makeFixture()
        for offset in 0 ..< 20 {
            fixture.clock.set(day(offset))
            let yesterday = fixture.file(day(offset - 1))
            let before = try? Data(contentsOf: yesterday)
            _ = try await fixture.store.appendAuditEntries([entry("\(offset)a", at: day(offset))])
            _ = try await fixture.store.appendAuditEntries([entry("\(offset)b", at: day(offset))])
            XCTAssertEqual(try? Data(contentsOf: yesterday), before, "earlier days are not rewritten")
        }
        XCTAssertEqual(VaultStore.auditLogRetentionDays, 15)
        XCTAssertEqual(try fixture.files(), (5 ..< 20).map { fixture.file(day($0)).lastPathComponent })

        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), (5 ..< 20).reversed().flatMap { ["\($0)b", "\($0)a"] })
        try await assertChainIsValid(fixture.store, first: 11, last: 40)
    }

    func testExpiredDaysAreHiddenOnUnlockAndDeletedByTheNextSave() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("old", at: day(0))])
        fixture.clock.set(day(10))
        _ = try await fixture.store.appendAuditEntries([entry("recent", at: day(10))])
        fixture.clock.set(day(15))
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), ["recent"])
        _ = try await fixture.store.appendAuditEntries([entry("new", at: day(15))])
        XCTAssertEqual(try fixture.files(), [day(10), day(15)].map { fixture.file($0).lastPathComponent })
        try await assertChainIsValid(fixture.store, first: 2, last: 3)
    }

    func testAppendSkipsOnlyTheEntriesAlreadySaved() async throws {
        let fixture = try await makeFixture()
        let a = entry("a", at: day(0)), b = entry("b", at: day(0)), c = entry("c", at: day(0))
        _ = try await fixture.store.appendAuditEntries([b])
        let log = try await fixture.store.appendAuditEntries([a, b, c])
        XCTAssertEqual(log.map(\.keyName), ["c", "a", "b"])
        try await assertChainIsValid(fixture.store, first: 1, last: 3)
    }

    func testDaysExpireWhileTheVaultStaysUnlocked() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("old", at: day(0))])
        fixture.clock.set(day(10))
        _ = try await fixture.store.appendAuditEntries([entry("recent", at: day(10))])
        fixture.clock.set(day(15))
        let log = try await fixture.store.readAuditLog()
        XCTAssertEqual(log.map(\.keyName), ["recent"])
        fixture.clock.set(day(30))
        let later = try await fixture.store.readAuditLog()
        XCTAssertTrue(later.isEmpty)
        _ = try await fixture.store.appendAuditEntries([entry("new", at: day(30))])
        try await assertChainIsValid(fixture.store, first: 3, last: 3)
    }

    /// The app stopped after saving the log and before clearing the journal, and is opened again after the retention.
    func testExpiredEntriesLeftInTheJournalAreNotRecovered() async throws {
        let fixture = try await makeFixture()
        let saved = [entry("saved 1", at: day(0)), entry("saved 2", at: day(0))], pending = entry("pending", at: day(0))
        _ = try await fixture.store.appendAuditEntries(saved)
        try await fixture.store.writeAuditJournal(saved + [pending])
        fixture.clock.set(day(16))
        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.recoveredEntries.map(\.keyName), ["pending"])
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
        XCTAssertEqual(try fixture.files(), [fixture.file(day(16)).lastPathComponent])

        // The same without anything left to save.
        try await fixture.store.writeAuditJournal([pending])
        fixture.clock.set(day(32))
        let empty = try await fixture.reopen()
        XCTAssertTrue(empty.entries.isEmpty)
        let journal = try await fixture.store.readAuditJournal()
        XCTAssertTrue(journal.isEmpty)
    }

    /// Without the expired file there is no telling what was saved: better twice than lost.
    func testUnreadableExpiredFileDoesNotBlockRecovery() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("saved", at: day(0))])
        try await fixture.store.writeAuditJournal([entry("pending", at: day(0))])
        try Data("damaged".utf8).write(to: fixture.file(day(0)))
        fixture.clock.set(day(16))
        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
    }

    func testMissingDayIsReportedAsTampering() async throws {
        let fixture = try await makeFixture()
        for offset in 0 ..< 3 {
            fixture.clock.set(day(offset))
            _ = try await fixture.store.appendAuditEntries([entry("\(offset)", at: day(offset))])
        }
        try FileManager.default.removeItem(at: fixture.file(day(1)))
        _ = try await fixture.reopen()
        let report = try await fixture.store.verifyAuditChain()
        XCTAssertFalse(report.isValid)
    }

    func testClockSetBackKeepsOneConsistentLog() async throws {
        let fixture = try await makeFixture()
        fixture.clock.set(day(3))
        _ = try await fixture.store.appendAuditEntries([entry("ahead", at: day(3))])
        fixture.clock.set(day(1))
        _ = try await fixture.store.appendAuditEntries([entry("back", at: day(1))])
        XCTAssertEqual(try fixture.files(), [fixture.file(day(1)).lastPathComponent])
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), ["back", "ahead"])
        try await assertChainIsValid(fixture.store, first: 1, last: 2)
    }

    func testCrashBeforeTheFoldedDayIsDeletedKeepsTheChain() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("1", at: day(0))])
        fixture.clock.set(day(1))
        _ = try await fixture.store.appendAuditEntries([entry("2", at: day(1))])
        let leftover = try Data(contentsOf: fixture.file(day(1)))
        fixture.clock.set(day(0))
        _ = try await fixture.store.appendAuditEntries([entry("3", at: day(0))])
        // As if the app had stopped after writing the merged file, before deleting the later one.
        try leftover.write(to: fixture.file(day(1)))

        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), ["3", "2", "1"])
        try await assertChainIsValid(fixture.store, first: 1, last: 3)
        _ = try await fixture.store.appendAuditEntries([entry("4", at: day(0))])
        XCTAssertEqual(try fixture.files(), [fixture.file(day(0)).lastPathComponent])
        try await assertChainIsValid(fixture.store, first: 1, last: 4)
    }

    func testEntryLimitDropsWholeOldestDays() async throws {
        let fixture = try await makeFixture()
        let half = VaultStore.maxAuditLogEntries / 2
        for offset in 0 ..< 3 {
            fixture.clock.set(day(offset))
            _ = try await fixture.store.appendAuditEntries((0 ..< half).map { entry("\(offset)-\($0)", at: day(offset)) })
        }
        XCTAssertEqual(try fixture.files(), [day(1), day(2)].map { fixture.file($0).lastPathComponent })
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.count, VaultStore.maxAuditLogEntries)
        try await assertChainIsValid(fixture.store, first: UInt64(half + 1), last: UInt64(3 * half))
    }

    func testPasswordChangeWithOnlyExpiredDaysSurvivesClockRollback() async throws {
        let fixture = try await makeFixture()
        try await fixture.store.appendAuditEntries([entry("old", at: day(0))])
        fixture.clock.set(day(16))
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        XCTAssertTrue(try fixture.files().isEmpty)
        await fixture.store.lock()
        fixture.clock.set(day(13))
        _ = try await fixture.store.unlock(masterPassword: Self.newPassword)
        let loaded = try await fixture.store.loadAndMigrateAuditLog()
        XCTAssertTrue(loaded.entries.isEmpty)
    }

    func testSecondPasswordChangeResealsEmptyJournal() async throws {
        let fixture = try await makeFixture()
        let saved = entry("saved", at: day(0))
        try await fixture.store.appendAuditEntries([saved])
        try await fixture.store.writeAuditJournal([saved])
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        let journal = try await fixture.store.readAuditJournal()
        XCTAssertTrue(journal.isEmpty)
        try await fixture.store.changeMasterPassword(currentPassword: Self.newPassword, newPassword: Self.password)
        let loaded = try await fixture.reopen()
        XCTAssertEqual(loaded.entries.map(\.id), [saved.id])
        XCTAssertTrue(loaded.recoveredEntries.isEmpty)
        try await assertChainIsValid(fixture.store, first: 1, last: 1)
    }

    func testPasswordChangeCoversEveryDay() async throws {
        let fixture = try await makeFixture()
        for offset in 0 ..< 3 {
            fixture.clock.set(day(offset))
            _ = try await fixture.store.appendAuditEntries([entry("\(offset)", at: day(offset))])
        }
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: "New#Password2026")
        await fixture.store.lock()
        _ = try await fixture.store.unlock(masterPassword: "New#Password2026")
        let log = try await fixture.store.readAuditLog()
        XCTAssertEqual(log.map(\.keyName), ["2", "1", "0"])
        XCTAssertEqual(try fixture.files().count, 3)
        XCTAssertThrowsError(try fixture.store.validateExportDestination(fixture.file(day(0))))
        XCTAssertThrowsError(try fixture.store.validateExportDestination(fixture.directory.appendingPathComponent("new.keysentry")))
    }

    // MARK: - Interrupted password change

    private static let newPassword = "New#Password2026"

    /// Three days of log, a signer and a journal entry.
    private func fillEverySidecar(_ fixture: Fixture) async throws -> Data {
        for offset in 0 ..< 3 {
            fixture.clock.set(day(offset))
            _ = try await fixture.store.appendAuditEntries([entry("\(offset)", at: day(offset))])
        }
        let signer = try await fixture.store.attestationPublicKey(provider: .software(P256.Signing.PrivateKey()))
        try await fixture.store.writeAuditJournal([entry("journaled", at: day(2))])
        return signer.publicKeyX963
    }

    private func assertEverySidecarIsReadable(_ fixture: Fixture, password: String, signer: Data, _ message: String = "",
                                              line: UInt = #line) async throws
    {
        await fixture.store.lock()
        _ = try await fixture.store.unlock(masterPassword: password)
        let current = try await fixture.store.attestationPublicKey(provider: .software(P256.Signing.PrivateKey()))
        XCTAssertEqual(current.publicKeyX963, signer, message, line: line)
        let log = try await fixture.store.loadAndMigrateAuditLog()
        XCTAssertEqual(log.entries.map(\.keyName), ["journaled", "2", "1", "0"], message, line: line)
        try await assertChainIsValid(fixture.store, first: 1, last: 4, line: line)
    }

    func testPasswordChangeFinishesLaterWhenTheLogCannotBeWritten() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: fixture.directory.path)
        try? await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        do {
            // Must not succeed: finishing the change later would overwrite it.
            _ = try await fixture.store.appendAuditEntries([entry("too early", at: day(2))])
            XCTFail("expected the write to fail")
        } catch {}
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.directory.path)
        try await assertEverySidecarIsReadable(fixture, password: Self.newPassword, signer: signer)
    }

    func testPasswordChangeSurvivesACrashAtEveryStep() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        await fixture.store.lock()
        let folder = fixture.vaultURL.deletingLastPathComponent()
        let sidecars = [fixture.file(day(0)), fixture.file(day(1)), fixture.file(day(2)),
                        fixture.vaultURL.appendingPathExtension("attestation-key"),
                        fixture.vaultURL.appendingPathExtension("audit-journal")]
        let files = sidecars + [fixture.vaultURL]
        func contents() throws -> [Data] { try files.map { try Data(contentsOf: $0) } }
        let before = try contents()
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        await fixture.store.lock()
        let after = try contents()
        let staging = fixture.vaultURL.appendingPathExtension("key-change")
        XCTAssertFalse(FileManager.default.fileExists(atPath: staging.path))

        // Puts the vault folder in the state a crash would leave behind.
        func simulateCrash(staged: Int, committed: Bool, installed: Int) throws {
            for item in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
                where item.lastPathComponent != fixture.directory.lastPathComponent
            {
                try FileManager.default.removeItem(at: item)
            }
            for name in try fixture.files() { try FileManager.default.removeItem(at: fixture.directory.appendingPathComponent(name)) }
            for (index, url) in sidecars.enumerated() { try (index < installed ? after : before)[index].write(to: url) }
            try (committed ? after : before)[sidecars.count].write(to: fixture.vaultURL)
            try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: false)
            for (index, url) in sidecars.prefix(staged).enumerated() {
                try after[index].write(to: staging.appendingPathComponent(url.lastPathComponent))
            }
            try Data("partial".utf8).write(to: staging.appendingPathComponent(".2026-03-01.log.tmp-1"))
        }

        for staged in 0 ... sidecars.count {
            try simulateCrash(staged: staged, committed: false, installed: 0)
            try await assertEverySidecarIsReadable(fixture, password: Self.password, signer: signer, "staged \(staged)")
            XCTAssertFalse(FileManager.default.fileExists(atPath: staging.path))
        }
        for installed in 0 ... sidecars.count {
            try simulateCrash(staged: sidecars.count, committed: true, installed: installed)
            try await assertEverySidecarIsReadable(fixture, password: Self.newPassword, signer: signer, "installed \(installed)")
            XCTAssertFalse(FileManager.default.fileExists(atPath: staging.path))
        }
    }

    func testPasswordChangeThatCannotBePreparedChangesNothing() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        // The folder for the staged files cannot be created.
        let folder = fixture.vaultURL.deletingLastPathComponent().path
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder)
        do {
            try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
            XCTFail("expected the change to fail")
        } catch {}
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder)
        try await assertEverySidecarIsReadable(fixture, password: Self.password, signer: signer)
    }

    func testPasswordChangeLeavesForeignFilesAlone() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        let staging = fixture.vaultURL.appendingPathExtension("key-change")
        let foreign = staging.appendingPathComponent("notes.txt")
        XCTAssertThrowsError(try fixture.store.validateExportDestination(staging))
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: false)
        try Data("mine".utf8).write(to: foreign)
        XCTAssertThrowsError(try fixture.store.validateExportDestination(staging))

        await fixture.store.lock()
        _ = try await fixture.store.unlock(masterPassword: Self.password)
        _ = try await fixture.store.readAuditLog()
        XCTAssertEqual(try Data(contentsOf: foreign), Data("mine".utf8), "no password change is in progress")

        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: staging.path), ["notes.txt"])
        try await assertEverySidecarIsReadable(fixture, password: Self.newPassword, signer: signer)
        XCTAssertEqual(try Data(contentsOf: foreign), Data("mine".utf8))
    }

    /// Following the link would treat the log itself as staged files and delete it.
    func testLinkInPlaceOfTheStagingFolderIsRefused() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        let staging = fixture.vaultURL.appendingPathExtension("key-change")
        let files = try fixture.files()
        let contents = try files.map { try Data(contentsOf: fixture.directory.appendingPathComponent($0)) }
        try FileManager.default.createSymbolicLink(at: staging, withDestinationURL: fixture.directory)

        await fixture.store.lock()
        _ = try await fixture.store.unlock(masterPassword: Self.password)
        await assertThrows { _ = try await fixture.store.readAuditLog() }
        await assertThrows { try await fixture.store.writeAuditJournal([]) }
        await assertThrows {
            try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        }
        XCTAssertEqual(try fixture.files(), files)
        XCTAssertEqual(try files.map { try Data(contentsOf: fixture.directory.appendingPathComponent($0)) }, contents)

        try FileManager.default.removeItem(at: staging)
        try await assertEverySidecarIsReadable(fixture, password: Self.password, signer: signer)
    }

    func testLinkInPlaceOfTheLogFolderIsRefused() async throws {
        let fixture = try await makeFixture()
        let elsewhere = fixture.vaultURL.deletingLastPathComponent().appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: false)
        let foreign = elsewhere.appendingPathComponent("2020-01-01.log")
        try Data("mine".utf8).write(to: foreign)
        try FileManager.default.createSymbolicLink(at: fixture.directory, withDestinationURL: elsewhere)

        await assertThrows { _ = try await fixture.store.appendAuditEntries([entry("1", at: day(0))]) }
        await assertThrows { try await fixture.store.clearAuditLog() }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere.path), ["2020-01-01.log"])
        XCTAssertEqual(try Data(contentsOf: foreign), Data("mine".utf8))
    }

    func testInterruptedPasswordChangeDoesNotFollowALinkToTheLogFolder() async throws {
        let fixture = try await makeFixture()
        let signer = try await fillEverySidecar(fixture)
        // Committed, but the staged files cannot be moved into place yet.
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: fixture.directory.path)
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        await fixture.store.lock()
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.directory.path)
        let elsewhere = fixture.vaultURL.deletingLastPathComponent().appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: false)
        try FileManager.default.removeItem(at: fixture.directory)
        try FileManager.default.createSymbolicLink(at: fixture.directory, withDestinationURL: elsewhere)

        _ = try await fixture.store.unlock(masterPassword: Self.newPassword)
        await assertThrows { _ = try await fixture.store.readAuditLog() }
        await assertThrows { _ = try await fixture.store.readAuditJournal() }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere.path), [])

        // The staged files are still there, enough to restore even a folder that is gone.
        try FileManager.default.removeItem(at: fixture.directory)
        try await assertEverySidecarIsReadable(fixture, password: Self.newPassword, signer: signer)
    }

    private func assertThrows(line: UInt = #line, _ work: () async throws -> Void) async {
        do {
            try await work()
            XCTFail("expected an error", line: line)
        } catch {}
    }

    // MARK: - File size

    /// A command line can be about 1 MB long, the system limit for arguments.
    private func largeEntry(_ name: String, at date: Date) -> SigningAuditEntry {
        var item = entry(name, at: date)
        item.callerPath = String(repeating: "x", count: 1 << 20)
        return item
    }

    func testLargeEntriesInOneDayStayReadable() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries((0 ..< 70).map { largeEntry("\($0)", at: day(0)) })
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.first?.keyName, "69")
        XCTAssertGreaterThan(reloaded.entries.count, 25)
        try await assertChainIsValid(fixture.store, first: UInt64(71 - reloaded.entries.count), last: 70)

        _ = try await fixture.store.appendAuditEntries([entry("small", at: day(0))])
        let again = try await fixture.reopen()
        XCTAssertEqual(again.entries.first?.keyName, "small")
    }

    func testLargeJournalKeepsTheNewestEntries() async throws {
        let fixture = try await makeFixture()
        try await fixture.store.writeAuditJournal((0 ..< 70).map { largeEntry("\($0)", at: day(0)) })
        let recovered = try await fixture.reopen()
        XCTAssertGreaterThan(recovered.entries.count, 25)
        XCTAssertEqual(recovered.entries.map(\.keyName), (0 ..< 70).reversed().prefix(recovered.entries.count).map(String.init))
        try await assertChainIsValid(fixture.store, first: 1, last: UInt64(recovered.entries.count))
    }

    /// The log needs more room per entry than the journal, for the chain links, so it can keep fewer of them.
    func testCrashBeforeTheJournalIsClearedDoesNotBringBackTrimmedEntries() async throws {
        let fixture = try await makeFixture()
        // 32 of these fit into the limit without links, 31 with them.
        let entries = try (10 ..< 50).map { index in
            var item = entry("\(index)", at: day(0))
            let base = try DailyAuditLog.encode([item]).count - item.callerPath.utf8.count
            item.callerPath = String(repeating: "x", count: VaultStore.maxAuditLogBytes / 32 - base - 50)
            return item
        }
        let saved = try await fixture.store.appendAuditEntries(entries)
        try await fixture.store.writeAuditJournal(entries + [entry("unsaved", at: day(0))])
        let journal = try await fixture.store.readAuditJournal()
        XCTAssertGreaterThan(journal.count - 1, saved.count, "the journal must hold entries the log dropped")

        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.recoveredEntries.map(\.keyName), ["unsaved"])
        XCTAssertEqual(reopened.entries.map(\.keyName), ["unsaved"] + saved.map(\.keyName).prefix(reopened.entries.count - 1))
        XCTAssertGreaterThanOrEqual(reopened.entries.count, saved.count)
        try await assertChainIsValid(fixture.store, first: UInt64(42 - reopened.entries.count), last: 41)
    }

    func testLargeDaysAreDroppedOldestFirstAndFitIntoABackup() async throws {
        let fixture = try await makeFixture()
        for offset in 0 ..< 5 {
            fixture.clock.set(day(offset))
            _ = try await fixture.store.appendAuditEntries((0 ..< 14).map { largeEntry("\(offset)-\($0)", at: day(offset)) })
        }
        XCTAssertEqual(try fixture.files(), [day(3), day(4)].map { fixture.file($0).lastPathComponent })
        let log = try await fixture.reopen().entries
        XCTAssertEqual(log.count, 28)

        let folder = fixture.vaultURL.deletingLastPathComponent(), clock = fixture.clock
        let backup = folder.appendingPathComponent("backup.keysentry")
        try await fixture.store.exportEncryptedBundle(to: backup, exportPassword: "export-password")
        let other = VaultStore(vaultURL: folder.appendingPathComponent("other.ks"), kdfParameters: .fastForTests, now: { clock.now })
        _ = try await other.restoreNewVaultWithReport(from: backup, exportPassword: "export-password", newMasterPassword: Self.password)
        let restored = try await other.readAuditLog()
        XCTAssertEqual(restored.map(\.id), log.map(\.id))
    }

    func testFileThatCouldNotBeReadBackIsNotWritten() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.update { $0.hosts = [ManagedHost(alias: "kept", hostName: "kept.example")] }
        do {
            _ = try await fixture.store.update { $0.hosts[0].alias = String(repeating: "x", count: VaultCrypto.maxEnvelopeBytes) }
            XCTFail("expected the write to be refused")
        } catch {}
        await fixture.store.lock()
        let reopened = try await fixture.store.unlock(masterPassword: Self.password)
        XCTAssertEqual(reopened.hosts.map(\.alias), ["kept"])
    }

    // MARK: - Upgrade from the single-file log

    /// Writes `vault.ks.audit-log` the way releases before the daily files did.
    private func writeUndividedLog(_ newestFirst: [SigningAuditEntry], for fixture: Fixture) throws {
        struct Payload: Encodable {
            let version = 1
            let vaultID: UUID
            let entries: [SigningAuditEntry]
            let lastSequence: UInt64?
            let headHash: String?
        }
        let header = try VaultEnvelopeV3.parse(Data(contentsOf: fixture.vaultURL)).header
        let key = try VaultEnvelopeV3.deriveMasterKey(password: Self.password, salt: header.salt, kdf: header.kdf)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        let head = newestFirst.first?.chainLink
        let payload = Payload(vaultID: header.vaultID, entries: newestFirst, lastSequence: head?.sequence, headHash: head?.entryHash)
        try VaultEnvelopeV3.seal(encoder.encode(payload), masterKey: key, salt: header.salt, kdf: header.kdf,
                                 vaultID: header.vaultID, purpose: "audit-log").write(to: fixture.undivided)
    }

    /// One entry per day, chained; newest first.
    private func chainedEntries(_ prefix: String, days: Range<Int>, for fixture: Fixture) throws -> [SigningAuditEntry] {
        let vaultID = try VaultEnvelopeV3.parse(Data(contentsOf: fixture.vaultURL)).header.vaultID
        var previousHash = AuditChainLink.genesisHash
        var result: [SigningAuditEntry] = []
        for (index, offset) in days.enumerated() {
            var item = entry("\(prefix)\(offset)", at: day(offset))
            let link = try AuditChainHasher.makeLink(for: item, vaultID: vaultID, sequence: UInt64(index + 1), previousHash: previousHash)
            item.chainLink = link
            previousHash = link.entryHash
            result.insert(item, at: 0)
        }
        return result
    }

    func testUpgradeSplitsTheOldFileByDay() async throws {
        let fixture = try await makeFixture()
        fixture.clock.set(day(19))
        try writeUndividedLog(chainedEntries("", days: 0 ..< 20, for: fixture), for: fixture)

        let upgraded = try await fixture.reopen()
        XCTAssertEqual(upgraded.entries.map(\.keyName), (5 ..< 20).reversed().map(String.init))
        XCTAssertTrue(upgraded.recoveredEntries.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.undivided.path))
        XCTAssertEqual(try fixture.files(), (5 ..< 20).map { fixture.file(day($0)).lastPathComponent })
        try await assertChainIsValid(fixture.store, first: 6, last: 20)

        _ = try await fixture.store.appendAuditEntries([entry("after", at: day(19))])
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.count, 16)
        try await assertChainIsValid(fixture.store, first: 6, last: 21)
    }

    func testUpgradeAfterTheRetentionRecoversOnlyUnsavedEntries() async throws {
        let fixture = try await makeFixture()
        let old = try chainedEntries("saved ", days: 0 ..< 2, for: fixture)
        try writeUndividedLog(old, for: fixture)
        try await fixture.store.writeAuditJournal(old.reversed() + [entry("pending", at: day(1))])
        fixture.clock.set(day(17))
        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.recoveredEntries.map(\.keyName), ["pending"])
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
    }

    /// The first releases kept the log inside `vault.ks`.
    func testUpgradeFromTheVaultPayloadRecoversOnlyUnsavedEntries() async throws {
        let fixture = try await makeFixture()
        let saved = entry("saved", at: day(0))
        _ = try await fixture.store.update { $0.auditLog = [saved] }
        try await fixture.store.writeAuditJournal([saved, entry("pending", at: day(0))])
        fixture.clock.set(day(16))
        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
    }

    /// Unlocking may re-encrypt every file, and so drop expired days, before the journal is recovered.
    func testKeyChangeBeforeTheRecoveryRecoversOnlyUnsavedEntries() async throws {
        let fixture = try await makeFixture()
        let saved = entry("saved", at: day(0))
        _ = try await fixture.store.appendAuditEntries([saved])
        try await fixture.store.writeAuditJournal([saved, entry("pending", at: day(0))])
        await fixture.store.lock()
        fixture.clock.set(day(16))
        try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        let recovered = try await fixture.store.loadAndMigrateAuditLog()
        XCTAssertEqual(recovered.entries.map(\.keyName), ["pending"])
    }

    func testUpgradeInterruptedBeforeTheJournalIsRecovered() async throws {
        let fixture = try await makeFixture()
        let old = try chainedEntries("saved ", days: 0 ..< 2, for: fixture), pending = entry("pending", at: day(1))
        try writeUndividedLog(old, for: fixture)
        try await fixture.store.writeAuditJournal(old.reversed() + [pending])
        let undivided = try Data(contentsOf: fixture.undivided)
        let journalURL = fixture.vaultURL.appendingPathExtension("audit-journal"), journal = try Data(contentsOf: journalURL)
        fixture.clock.set(day(17))
        // Splits the old file; then the app stops.
        await fixture.store.lock()
        _ = try await fixture.store.unlock(masterPassword: Self.password)
        _ = try await fixture.store.readAuditLog()

        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.undivided.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))

        // Stops once more, after the recovered entry was saved but before the old files are deleted.
        try undivided.write(to: fixture.undivided)
        try journal.write(to: journalURL)
        let again = try await fixture.reopen()
        XCTAssertEqual(again.entries.map(\.keyName), ["pending"])
        XCTAssertTrue(again.recoveredEntries.isEmpty)
        try await assertChainIsValid(fixture.store, first: 3, last: 3)
    }

    /// The old file stays until the journal is recovered, but cannot be read with the new key.
    func testKeyChangeDuringTheUpgradeRecoversOnlyTheUnsaved() async throws {
        for hasPending in [true, false] {
            let fixture = try await makeFixture()
            let old = try chainedEntries("saved ", days: 0 ..< 2, for: fixture)
            try writeUndividedLog(old, for: fixture)
            try await fixture.store.writeAuditJournal(old.reversed() + (hasPending ? [entry("pending", at: day(1))] : []))
            await fixture.store.lock()
            fixture.clock.set(day(17))
            try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
            await fixture.store.lock()
            _ = try await fixture.store.unlock(masterPassword: Self.newPassword)
            let recovered = try await fixture.store.loadAndMigrateAuditLog()
            XCTAssertEqual(recovered.entries.map(\.keyName), hasPending ? ["pending"] : [])
            XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.undivided.path))
        }
    }

    func testFailedKeyChangeKeepsWhatTheRecoveryNeeds() async throws {
        let fixture = try await makeFixture()
        let saved = entry("saved", at: day(0)), folder = fixture.vaultURL.deletingLastPathComponent().path
        _ = try await fixture.store.appendAuditEntries([saved])
        try await fixture.store.writeAuditJournal([saved, entry("pending", at: day(0))])
        await fixture.store.lock()
        fixture.clock.set(day(16))
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder)
        await assertThrows {
            try await fixture.store.changeMasterPassword(currentPassword: Self.password, newPassword: Self.newPassword)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder)
        let reopened = try await fixture.reopen()
        XCTAssertEqual(reopened.entries.map(\.keyName), ["pending"])
    }

    func testInterruptedUpgradeLosesNothing() async throws {
        let fixture = try await makeFixture()
        fixture.clock.set(day(4))
        let old = try chainedEntries("", days: 0 ..< 5, for: fixture)
        try writeUndividedLog(old, for: fixture)
        _ = try await fixture.reopen()
        // As if the app had stopped after three of five days, with the old file still there.
        try FileManager.default.removeItem(at: fixture.file(day(3)))
        try FileManager.default.removeItem(at: fixture.file(day(4)))
        try writeUndividedLog(old, for: fixture)

        let resumed = try await fixture.reopen()
        XCTAssertEqual(resumed.entries.map(\.id), old.map(\.id))
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.undivided.path))
        try await assertChainIsValid(fixture.store, first: 1, last: 5)
    }

    func testDowngradedLogWithSomeEntriesAlreadyAddedLosesNothing() async throws {
        let fixture = try await makeFixture()
        fixture.clock.set(day(4))
        let old = try chainedEntries("downgraded ", days: 1 ..< 4, for: fixture)
        _ = try await fixture.store.appendAuditEntries([entry("first", at: day(0)), entry("again", at: day(2))])
        var known = old[1]
        known.chainLink = nil
        _ = try await fixture.store.appendAuditEntries([known])
        try writeUndividedLog(old, for: fixture)
        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), ["downgraded 3", "downgraded 1", "downgraded 2", "again", "first"])
        try await assertChainIsValid(fixture.store, first: 1, last: 5)
    }

    /// An older release ignores the daily files and starts a new chain in the single file.
    func testEntriesFromATemporaryDowngradeAreAdded() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("first", at: day(0)), entry("second", at: day(0))])
        fixture.clock.set(day(3))
        try writeUndividedLog(chainedEntries("downgraded ", days: 1 ..< 3, for: fixture), for: fixture)

        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName), ["downgraded 2", "downgraded 1", "second", "first"])
        try await assertChainIsValid(fixture.store, first: 1, last: 4)
    }

    func testLongerChainFromATemporaryDowngradeIsRelinked() async throws {
        let fixture = try await makeFixture()
        _ = try await fixture.store.appendAuditEntries([entry("first", at: day(0)), entry("second", at: day(0))])
        fixture.clock.set(day(6))
        try writeUndividedLog(chainedEntries("downgraded ", days: 1 ..< 6, for: fixture), for: fixture)

        let reloaded = try await fixture.reopen()
        XCTAssertEqual(reloaded.entries.map(\.keyName),
                       (1 ..< 6).reversed().map { "downgraded \($0)" } + ["second", "first"])
        try await assertChainIsValid(fixture.store, first: 1, last: 7)
    }

    /// Entries from before the hash chain have no links and must stay without them.
    func testInterruptedUpgradeKeepsUnchainedEntriesFirst() async throws {
        let fixture = try await makeFixture()
        fixture.clock.set(day(4))
        let old = try chainedEntries("", days: 2 ..< 5, for: fixture) + [entry("1", at: day(1)), entry("0", at: day(0))]
        try writeUndividedLog(old, for: fixture)
        _ = try await fixture.reopen()
        for offset in 1 ..< 5 { try FileManager.default.removeItem(at: fixture.file(day(offset))) }
        try writeUndividedLog(old, for: fixture)

        let resumed = try await fixture.reopen()
        XCTAssertEqual(resumed.entries.map(\.id), old.map(\.id))
        let report = try await fixture.store.verifyAuditChain()
        XCTAssertTrue(report.isValid, "\(report.issues)")
        XCTAssertEqual(report.legacyUnchainedEntries, 2)
    }
}
