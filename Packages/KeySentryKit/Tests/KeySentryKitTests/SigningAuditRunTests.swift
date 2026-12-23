import Foundation
import KeySentryCore
import XCTest

final class SigningAuditRunTests: XCTestCase {
    private let keyID = UUID()
    private let noon = Calendar.current.date(bySettingHour: 12, minute: 0, second: 0, of: Date())!

    private func entry(_ minutesAgo: Double, decision: SigningDecision = .approvedAuto, repo: String = "team/app.git",
                       app: String = "Android Studio", forwarded: Bool = false, caller: SigningCallerIdentity? = nil,
                       hostKey: String? = nil, pid: Int32 = 1) -> SigningAuditEntry
    {
        SigningAuditEntry(timestamp: noon.addingTimeInterval(-minutesAgo * 60), keyID: keyID, keyName: "k", keyFingerprint: "SHA256:k",
                          callerProcess: "ssh", callerPath: "ssh git@h", callerChain: "", callerPID: pid, decision: decision,
                          targetHost: "git@h", purpose: .sshLogin, verifiedCaller: caller, sourceApplication: app,
                          context: SigningAuditContext(isForwarded: forwarded, actionKind: .gitFetch, intentSummary: "", repository: repo,
                                                       operationDetail: nil, hostKeyFingerprint: hostKey, processChain: ["ssh", "git", app]))
    }

    private func counts(_ entries: [SigningAuditEntry]) -> [Int] { SigningAuditRun.runs(from: entries).map(\.entries.count) }

    func testRepeatedAutomaticEntriesMergeAcrossProcessIDs() {
        let entries = [entry(0, pid: 3), entry(15, pid: 2), entry(30, pid: 1)]
        let runs = SigningAuditRun.runs(from: entries)
        XCTAssertEqual(runs.map(\.entries.count), [3])
        XCTAssertEqual(runs[0].latest.id, entries[0].id)
        XCTAssertEqual(runs[0].id, entries[2].id)
        // A new entry at the front must not change the identity, or an expanded row would collapse.
        XCTAssertEqual(SigningAuditRun.runs(from: [entry(-1)] + entries)[0].id, runs[0].id)
    }

    func testEventsWorthSeeingStaySeparate() {
        for decision in [SigningDecision.deniedByUser, .timedOut, .deniedLocked, .failed, .approvedOnce] {
            XCTAssertEqual(counts([entry(0, decision: decision), entry(1, decision: decision)]), [1, 1], decision.rawValue)
        }
        XCTAssertEqual(counts([entry(0, forwarded: true), entry(1, forwarded: true)]), [1, 1])
        // A refusal in between splits the run instead of being skipped over.
        XCTAssertEqual(counts([entry(0), entry(1, decision: .deniedByUser), entry(2)]), [1, 1, 1])
    }

    func testAnyDifferenceInTheRequestSplitsTheRun() {
        let signed = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
        for other in [entry(1, repo: "team/other.git"), entry(1, app: "Code"), entry(1, caller: signed),
                      entry(1, hostKey: "SHA256:h"), entry(1, decision: .approvedCached)]
        {
            XCTAssertEqual(counts([entry(0), other]), [1, 1])
        }
    }

    func testRunsStopAtMidnightAndAtTheLimit() {
        XCTAssertEqual(counts([entry(0), entry(24 * 60)]), [1, 1])
        let mixed = [entry(0), entry(1), entry(2, repo: "b"), entry(3, repo: "c")]
        XCTAssertEqual(SigningAuditRun.runs(from: mixed, limit: 2).map(\.entries.count), [2, 1])
        XCTAssertTrue(SigningAuditRun.runs(from: [SigningAuditEntry]()).isEmpty)
    }
}
