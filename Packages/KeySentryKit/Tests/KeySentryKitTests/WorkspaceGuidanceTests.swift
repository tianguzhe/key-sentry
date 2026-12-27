import KeySentryCore
import XCTest

final class WorkspaceGuidanceTests: XCTestCase {
    func testSSHConnectionModeResolution() {
        XCTAssertEqual(SSHConnectionMode.current(isSSHConnected: false, isGlobalAgentEnabled: false), .disconnected)
        // A stale global-agent preference must not read as active while ~/.ssh/config does not load the managed file.
        XCTAssertEqual(SSHConnectionMode.current(isSSHConnected: false, isGlobalAgentEnabled: true), .disconnected)
        XCTAssertEqual(SSHConnectionMode.current(isSSHConnected: true, isGlobalAgentEnabled: false), .managedOnly)
        XCTAssertEqual(SSHConnectionMode.current(isSSHConnected: true, isGlobalAgentEnabled: true), .allConnections)

        let titles = Set(SSHConnectionMode.allCases.map(\.title))
        XCTAssertEqual(titles.count, SSHConnectionMode.allCases.count)
        for mode in SSHConnectionMode.allCases {
            XCTAssertFalse(mode.title.isEmpty)
            XCTAssertFalse(mode.detail.isEmpty)
        }
    }

    func testHostTestStrategyPrioritizesConfiguredMigrationVerificationWhenConnected() {
        XCTAssertEqual(
            HostTestStrategy.recommended(isSSHConnected: true, hasBoundKey: true),
            .configuredWithMigrationCheck
        )
        XCTAssertEqual(
            HostTestStrategy.recommended(isSSHConnected: true, hasBoundKey: false),
            .configuredWithMigrationCheck
        )
        XCTAssertEqual(
            HostTestStrategy.recommended(isSSHConnected: false, hasBoundKey: true),
            .directKeyAuth
        )
        XCTAssertEqual(
            HostTestStrategy.recommended(isSSHConnected: false, hasBoundKey: false),
            .configuredLoginOnly
        )
    }

    func testSecurityCenterSummaryAttentionAndClamping() {
        let clean = SecurityCenterSummary(
            criticalCount: 0,
            warningCount: 0,
            pendingLocalKeyCount: 0,
            unbackedKeyCount: 0
        )
        XCTAssertFalse(clean.needsAttention)

        let localOnly = SecurityCenterSummary(
            criticalCount: 0,
            warningCount: 0,
            pendingLocalKeyCount: 2,
            unbackedKeyCount: 0
        )
        XCTAssertTrue(localOnly.needsAttention)
        XCTAssertEqual(localOnly.riskIssueCount, 0)

        let mixed = SecurityCenterSummary(
            criticalCount: 1,
            warningCount: 3,
            pendingLocalKeyCount: -1,
            unbackedKeyCount: 2
        )
        XCTAssertTrue(mixed.needsAttention)
        XCTAssertEqual(mixed.riskIssueCount, 4)
        XCTAssertEqual(mixed.pendingLocalKeyCount, 0)
    }
}
