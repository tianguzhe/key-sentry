import Darwin
import Foundation
import KeySentryAgent
import KeySentryCore
import XCTest

final class LocalProcessInspectorTests: XCTestCase {
    func testInspectCurrentProcessCapturesMetadataAndStartTime() {
        let selfPID = getpid()
        let snapshot = LocalProcessInspector.inspect(pid: selfPID)

        XCTAssertEqual(snapshot.pid, selfPID)
        XCTAssertFalse(snapshot.processName.isEmpty)
        XCTAssertFalse(snapshot.executablePath.isEmpty)
        XCTAssertNotNil(snapshot.startTimeSeconds)
        XCTAssertGreaterThan(snapshot.startTimeSeconds ?? 0, 0)
        XCTAssertFalse(snapshot.parentChain.isEmpty)
        XCTAssertEqual(snapshot.parentChain.first, snapshot.processName)
        XCTAssertLessThanOrEqual(snapshot.classificationCount, snapshot.parentChain.count)
    }

    func testInspectUnixSocketResolvesLocalPeerPID() {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        defer {
            close(fds[0])
            close(fds[1])
        }

        let snapshot = LocalProcessInspector.inspect(socketFD: fds[0])
        XCTAssertEqual(snapshot.pid, getpid())
        XCTAssertFalse(snapshot.executablePath.isEmpty)
        XCTAssertNotNil(snapshot.startTimeSeconds)
    }

    func testInspectInvalidSocketReturnsUnknownFallback() {
        let snapshot = LocalProcessInspector.inspect(socketFD: -1)
        XCTAssertEqual(snapshot.pid, -1)
        XCTAssertEqual(snapshot.processName, "未知进程")
        XCTAssertEqual(snapshot.parentChain, ["未知进程"])
        XCTAssertNil(snapshot.verifiedIdentity)
    }

    func testProcessInspectorRespectsSnapshotClassificationCountAndIdentity() {
        let identity = SigningCallerIdentity(identifier: "com.apple.openssh", teamIdentifier: nil, codeHash: Data([1, 2, 3, 4]))
        let snapshot = LocalProcessSnapshot(
            pid: 999,
            startTimeSeconds: 1_700_000_000,
            processName: "ssh",
            executablePath: "/usr/bin/ssh",
            arguments: ["/usr/bin/ssh", "alice@prod.example"],
            // "rsync" sits outside `classificationCount` (3), so it must not reclassify this login as a transfer.
            parentChain: ["ssh", "zsh", "login", "rsync", "Ghostty"],
            classificationCount: 3,
            sourceApplication: "Ghostty",
            verifiedIdentity: identity
        )

        let caller = ProcessInspector.inspect(snapshot: snapshot)
        XCTAssertEqual(caller.pid, 999)
        XCTAssertEqual(caller.requestKind, .login)
        XCTAssertEqual(caller.sourceApplication, "Ghostty")
        XCTAssertEqual(caller.verifiedIdentity, identity)
        XCTAssertEqual(caller.parentChain, ["ssh", "zsh", "login", "rsync", "Ghostty"])
        XCTAssertEqual(caller.targetHost, "alice@prod.example")
    }
}
