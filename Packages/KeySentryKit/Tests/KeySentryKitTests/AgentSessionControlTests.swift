import Foundation
import KeySentryAgent
import KeySentryCore
import XCTest

/// Controls shown in the menu bar: paused unlock prompts and unattended Git signing.
final class AgentSessionControlTests: XCTestCase {
    private func makeKey(_ name: String, backgroundGit: Bool) throws -> ManagedSSHKey {
        let generated = try OpenSSHKeyCodec.generateEd25519()
        let key = ManagedSSHKey(name: name, algorithm: generated.algorithm, fingerprintSHA256: generated.fingerprintSHA256,
                                publicKeyLine: generated.publicKeyLine, publicKeyBlob: generated.publicKeyBlob,
                                privateKeyOpenSSH: generated.normalizedOpenSSHPEM, approvalPolicy: .alwaysAsk)
        var session = BackgroundGitSession()
        session.setEnabled(backgroundGit, for: key)
        return session.applying(to: key)
    }

    private func fetchCaller() -> AgentCallerInfo {
        var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example", "git-upload-pack 'org/repo.git'"],
                                              parentChain: ["ssh", "git"])
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
        return caller
    }

    func testRevokingBackgroundGitTakesEffectInBothVaultStates() async throws {
        let git = try makeKey("git", backgroundGit: true)
        let other = try makeKey("other", backgroundGit: false)
        let binding = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data([2]), isForwarding: false)
        for unlocked in [true, false] {
            let coordinator = SSHAgentCoordinator()
            await coordinator.updateKeys([git, other], unlocked: unlocked)
            let before = await coordinator.backgroundGitKeys()
            XCTAssertEqual(before.map(\.name), ["git"])

            await coordinator.revokeBackgroundGit()
            let after = await coordinator.backgroundGitKeys()
            XCTAssertTrue(after.isEmpty)
            let lockedKeys = await coordinator.hasLockedGitKeys
            XCTAssertFalse(lockedKeys, "the locked agent must not keep the private key")
            let offered = await coordinator.advertisedIdentities(for: fetchCaller(), bindings: [binding])
            XCTAssertEqual(offered.count, unlocked ? 2 : 0, "unlocked keys stay available, subject to approval")
        }
    }

    func testRevokedKeyAsksForApprovalAgainWhileUnlocked() async throws {
        let key = try makeKey("git", backgroundGit: true)
        let coordinator = SSHAgentCoordinator()
        let asked = expectation(description: "approval requested")
        await coordinator.setHandlers(approval: { _ in asked.fulfill(); return .deny }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        await coordinator.revokeBackgroundGit()

        var request = SSHWireWriter()
        request.writeData(Data("session".utf8))
        request.writeByte(50)
        for value in ["git", "ssh-connection", "publickey"] { request.writeString(value) }
        request.writeByte(1)
        request.writeString("ssh-ed25519")
        request.writeData(key.publicKeyBlob)
        let binding = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        let signature = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: request.data, flags: 0,
                                                            caller: fetchCaller(), bindings: [binding])
        XCTAssertNil(signature)
        await fulfillment(of: [asked], timeout: 5)
    }

    func testDeclinedSourceIsListedAndCanBeResumed() async throws {
        let coordinator = SSHAgentCoordinator(unlockWaitTimeout: .seconds(5))
        let prompts = AsyncStream<AgentUnlockRequest?>.makeStream()
        await coordinator.setHandlers(approval: nil, audit: nil, unlockRequest: { prompts.continuation.yield($0) })
        var events = prompts.stream.makeAsyncIterator()
        let editor = ProcessInspector.inspect(argv: ["ssh", "git@github.com"], parentChain: ["ssh", "git", "Code"])

        async let declined = coordinator.awaitUnlock(for: editor, bindings: [])
        let event = await events.next()
        let first = try XCTUnwrap(event ?? nil)
        await coordinator.declineUnlock(first.id)
        let declinedResult = await declined
        XCTAssertFalse(declinedResult)
        _ = await events.next()

        let paused = await coordinator.pausedUnlockSources()
        XCTAssertEqual(paused.map(\.source), ["Code"])
        let remaining = try XCTUnwrap(paused.first).resumesAt.timeIntervalSinceNow
        XCTAssertEqual(remaining, SSHAgentCoordinator.defaultUnlockDeclineQuietPeriod.components.seconds.seconds, accuracy: 5)

        await coordinator.resumeUnlockPrompts(for: "Code")
        let cleared = await coordinator.pausedUnlockSources()
        XCTAssertTrue(cleared.isEmpty)
        async let second = coordinator.awaitUnlock(for: editor, bindings: [])
        let again = await events.next()
        let prompt = try XCTUnwrap(again ?? nil)
        XCTAssertEqual(prompt.source, "Code")
        await coordinator.declineUnlock(prompt.id)
        _ = await second
    }
}

private extension Int64 {
    var seconds: TimeInterval { TimeInterval(self) }
}
