import Foundation
@testable import KeySentryCore
import XCTest

/// Millisecond ISO 8601 dates (`KeySentryDateCoding`) and recovery of audit entries stored with whole seconds.
final class DateCodingTests: XCTestCase {
    private func date(millis: Int64) -> Date {
        Date(timeIntervalSince1970: TimeInterval(millis) / 1000)
    }

    // MARK: - Format

    /// Expected strings are JavaScript's `new Date(ms).toISOString()`.
    func testFormatMatchesJavaScriptToISOString() {
        let cases: [(Int64, String)] = [
            (1_767_225_600_123, "2026-01-01T00:00:00.123Z"),
            (1_767_225_600_000, "2026-01-01T00:00:00.000Z"),
            (1_767_225_600_999, "2026-01-01T00:00:00.999Z"),
            (-1, "1969-12-31T23:59:59.999Z"),
            (0, "1970-01-01T00:00:00.000Z"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
        ]
        for (millis, expected) in cases {
            XCTAssertEqual(KeySentryDateCoding.string(from: date(millis: millis)), expected, "\(millis)")
        }
    }

    /// The stored milliseconds must be the value the audit chain hashes (rounded), not a truncation.
    func testStoredMillisecondsEqualTheChainHashValue() {
        let original = Date(timeIntervalSince1970: 1_767_225_600.1236)
        XCTAssertEqual(AuditChainHasher.timestampMillis(for: original), 1_767_225_600_124)
        XCTAssertEqual(KeySentryDateCoding.string(from: original), "2026-01-01T00:00:00.124Z")
    }

    func testDecodingAcceptsMillisecondsWholeSecondsAndOffsets() throws {
        XCTAssertEqual(KeySentryDateCoding.date(from: "2026-01-01T00:00:00.123Z").map(AuditChainHasher.timestampMillis),
                       1_767_225_600_123)
        XCTAssertEqual(KeySentryDateCoding.date(from: "2026-01-01T00:00:00Z")?.timeIntervalSince1970, 1_767_225_600)
        XCTAssertEqual(KeySentryDateCoding.date(from: "2026-01-01T08:00:00+08:00")?.timeIntervalSince1970, 1_767_225_600)
        XCTAssertNil(KeySentryDateCoding.date(from: "not a date"))

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        XCTAssertThrowsError(try decoder.decode([Date].self, from: Data(#"["2026-13-01T00:00:00Z"]"#.utf8)))
    }

    func testJSONRoundTripPreservesTheHashedMilliseconds() throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        var generator = SystemRandomNumberGenerator()
        for _ in 0 ..< 1000 {
            let original = Date(timeIntervalSince1970: Double.random(in: 0 ..< 4_102_444_800, using: &generator))
            let decoded = try decoder.decode([Date].self, from: encoder.encode([original]))[0]
            XCTAssertEqual(AuditChainHasher.timestampMillis(for: decoded), AuditChainHasher.timestampMillis(for: original))
        }
    }

    // MARK: - Audit chain

    private func makeEntry(timestamp: Date, name: String = "key") -> SigningAuditEntry {
        SigningAuditEntry(timestamp: timestamp, keyID: nil, keyName: name, keyFingerprint: "SHA256:\(name)",
                          callerProcess: "ssh", callerPath: "/usr/bin/ssh", callerChain: "ssh", callerPID: 7,
                          decision: .approvedOnce, targetHost: "git@github.com")
    }

    /// The original bug: a sub-second entry failed verification after the audit log was reloaded from disk.
    func testSubSecondEntryVerifiesAfterReload() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("keysentry-ms-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        _ = try await store.appendAuditEntries([makeEntry(timestamp: Date(timeIntervalSince1970: 1_767_225_600.6789))])
        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let report = try await store.verifyAuditChain()
        XCTAssertTrue(report.isValid, "\(report.issues)")
        XCTAssertEqual(report.recoveredPrecisionEntries, 0, "new entries keep their milliseconds")
    }

    /// Simulates entries written before the fix: hashed with milliseconds, stored truncated to the second.
    private func legacyChain(originalTimes: [TimeInterval], vaultID: UUID) throws -> [SigningAuditEntry] {
        var previousHash = AuditChainLink.genesisHash
        var chronological: [SigningAuditEntry] = []
        for (index, time) in originalTimes.enumerated() {
            var entry = makeEntry(timestamp: Date(timeIntervalSince1970: time), name: "key-\(index)")
            let link = try AuditChainHasher.makeLink(for: entry, vaultID: vaultID, sequence: UInt64(index + 1),
                                                     previousHash: previousHash)
            entry.chainLink = link
            entry.timestamp = Date(timeIntervalSince1970: time.rounded(.down)) // what `.iso8601` kept on disk
            previousHash = link.entryHash
            chronological.append(entry)
        }
        return chronological.reversed()
    }

    func testLegacyWholeSecondEntriesAreRecovered() throws {
        let vaultID = UUID()
        // .9996 s rounds up to the next second's millisecond: the top of the candidate range must be searched too.
        let entries = try legacyChain(originalTimes: [1_767_225_600.6789, 1_767_225_601.0004, 1_767_225_602.9996],
                                      vaultID: vaultID)
        let report = AuditChainHasher.verify(entries: entries, vaultID: vaultID)
        XCTAssertTrue(report.isValid, "\(report.issues)")
        XCTAssertEqual(report.recoveredPrecisionEntries, 2, "the .0004 entry already matches at .000")
    }

    func testRecoveryDoesNotHideOtherEdits() throws {
        let vaultID = UUID()
        var entries = try legacyChain(originalTimes: [1_767_225_600.6789, 1_767_225_601.25], vaultID: vaultID)
        entries[0].keyName = "tampered"
        let edited = AuditChainHasher.verify(entries: entries, vaultID: vaultID)
        XCTAssertFalse(edited.isValid)
        XCTAssertEqual(edited.issues, [.entryHashMismatch(entryID: entries[0].id, sequence: 2)])

        // Moving a legacy entry to another second is also caught: only the sub-second part is searched.
        var moved = try legacyChain(originalTimes: [1_767_225_600.6789], vaultID: vaultID)
        moved[0].timestamp = Date(timeIntervalSince1970: 1_767_225_605)
        XCTAssertFalse(AuditChainHasher.verify(entries: moved, vaultID: vaultID).isValid)

        // A non-whole-second timestamp is never searched.
        var subSecond = try legacyChain(originalTimes: [1_767_225_600.6789], vaultID: vaultID)
        subSecond[0].timestamp = Date(timeIntervalSince1970: 1_767_225_600.5)
        XCTAssertFalse(AuditChainHasher.verify(entries: subSecond, vaultID: vaultID).isValid)
    }

    /// Worst case for a real user: a full rolling log (2,000 entries) written entirely before the fix.
    func testRecoveringAFullLegacyLogIsFastEnough() throws {
        let vaultID = UUID()
        let times = (0 ..< VaultStore.maxAuditLogEntries).map { 1_767_225_600 + Double($0) + 0.999 }
        let entries = try legacyChain(originalTimes: times, vaultID: vaultID)
        let start = Date()
        let report = AuditChainHasher.verify(entries: entries, vaultID: vaultID)
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertTrue(report.isValid)
        XCTAssertEqual(report.recoveredPrecisionEntries, VaultStore.maxAuditLogEntries)
        print("full legacy log recovery: \(String(format: "%.2f", elapsed)) s")
        XCTAssertLessThan(elapsed, 30, "verification runs on demand; keep the worst case bounded")
    }
}
