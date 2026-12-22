import CryptoKit
@testable import KeySentryAgent
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

/// Records what the coordinator asked and audited.
private actor AgentLog {
    var prompts: [AgeDecryptApprovalRequest] = []
    var audits: [SigningAuditEntry] = []
    var unlockRequests = 0
    func add(_ prompt: AgeDecryptApprovalRequest) { prompts.append(prompt) }
    func add(_ audit: SigningAuditEntry) { audits.append(audit) }
    func addUnlock() { unlockRequests += 1 }
}

final class AgeAgentTests: XCTestCase {
    // MARK: - Fixtures

    /// The `hybrid` CCTV vector: a real stanza, the identity it is addressed to and the expected file key.
    private struct Vector {
        let identity: ManagedAgeIdentity
        let stanza: AgeStanza
        let fileKey: Data

        init(policy: ApprovalPolicy = .alwaysAsk) throws {
            let dir = try XCTUnwrap(Bundle.module.url(forResource: "age-cctv", withExtension: nil, subdirectory: "Fixtures"))
            let vector = try CCTVVector(Data(contentsOf: dir.appendingPathComponent("hybrid")))
            identity = try ManagedAgeIdentity(name: "工作文档",
                                              seed: AgeKeyEncoding.decodePQSecretKey(XCTUnwrap(vector.identities.first)),
                                              approvalPolicy: policy, origin: .generated)
            stanza = try XCTUnwrap(AgeHeader.parse(vector.file).stanzas.first)
            fileKey = try vector.hex("file key")
        }

        func file(_ index: Int = 0, stanzaIndex: Int = 0) -> AgeDecryptRequest.File {
            .init(index: index, stanzas: [.init(index: stanzaIndex, args: stanza.arguments, body: stanza.body)])
        }

        func request(files: [AgeDecryptRequest.File]? = nil) -> AgeDecryptRequest {
            AgeDecryptRequest(identities: [identity.pluginHandle], files: files ?? [file()])
        }
    }

    private func caller(verified: Bool = false, app: String = "Ghostty") -> AgentCallerInfo {
        var caller = AgentCallerInfo(pid: 42, processName: "age-plugin-keysentry", executablePath: "/x/age-plugin-keysentry",
                                     parentChain: ["age-plugin-keysentry", "age", "zsh", app], commandLine: "age -d -i h.txt f.age")
        caller.sourceApplication = app
        if verified { caller.verifiedIdentity = SigningCallerIdentity(identifier: "plugin", teamIdentifier: "T", codeHash: Data([1])) }
        return caller
    }

    private func coordinator(_ log: AgentLog, timeout: Duration = .seconds(60),
                             approve: @escaping @Sendable (AgeDecryptApprovalRequest) async -> SigningApprovalOutcome) async -> AgeAgentCoordinator
    {
        let coordinator = AgeAgentCoordinator(approvalTimeout: timeout)
        await coordinator.setHandlers(
            approval: { await log.add($0); return await approve($0) },
            audit: { await log.add($0) },
            awaitUnlock: { _ in await log.addUnlock(); return false }
        )
        return coordinator
    }

    private func internalError(_ response: AgeDecryptResponse) -> String? {
        guard response.fileKeys.isEmpty, response.errors.count == 1,
              case let .internal(message) = response.errors[0] else { return nil }
        return message
    }

    // MARK: - Decisions

    func testApprovedRequestReturnsKeyAndAuditsWithoutSecrets() async throws {
        let vector = try Vector()
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveOnce }
        await agent.updateIdentities([vector.identity], unlocked: true)

        let response = await agent.handle(vector.request(files: [vector.file(0), vector.file(3)]), caller: caller())
        XCTAssertEqual(response, AgeDecryptResponse(fileKeys: [.init(index: 0, key: vector.fileKey),
                                                               .init(index: 3, key: vector.fileKey)]))
        let prompts = await log.prompts
        XCTAssertEqual(prompts.map(\.fileCount), [2], "one request asks once, however many files it opens")
        XCTAssertEqual(prompts.first?.identityName, "工作文档")

        let audits = await log.audits
        let entry = try XCTUnwrap(audits.first)
        XCTAssertEqual(audits.count, 1)
        XCTAssertEqual(entry.eventKind, .ageDecrypt)
        XCTAssertEqual(entry.decision, .approvedOnce)
        XCTAssertEqual(entry.keyID, vector.identity.id)
        XCTAssertEqual(entry.parsedDetail.actionKind, .ageDecrypt)
        XCTAssertEqual(entry.parsedDetail.primaryTarget, "2 个文件")
        XCTAssertEqual(entry.parsedDetail.originApp, "Ghostty")
        let json = try String(decoding: JSONEncoder().encode(entry), as: UTF8.self)
        for secret in [vector.fileKey, vector.identity.seed, vector.stanza.body] {
            XCTAssertFalse(json.contains(secret.base64EncodedString()))
        }
    }

    func testDenyAndTimeoutReturnNoKey() async throws {
        let vector = try Vector()
        let log = AgentLog()
        let denying = await coordinator(log) { _ in .deny }
        await denying.updateIdentities([vector.identity], unlocked: true)
        let denied = await denying.handle(vector.request(), caller: caller())
        XCTAssertEqual(internalError(denied), "已在 KeySentry 中拒绝解密请求")

        let stalled = await coordinator(log, timeout: .milliseconds(50)) { _ in
            try? await Task.sleep(for: .seconds(30))
            return .approveOnce
        }
        await stalled.updateIdentities([vector.identity], unlocked: true)
        let expired = await stalled.handle(vector.request(), caller: caller())
        XCTAssertEqual(internalError(expired), "KeySentry 审批超时，已自动拒绝")
        let decisions = await log.audits.map(\.decision)
        XCTAssertEqual(decisions, [.deniedByUser, .timedOut])
    }

    func testRequestsThatCannotBeOpenedNeverPrompt() async throws {
        let vector = try Vector()
        let other = try ManagedAgeIdentity.generate(name: "其他")
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveOnce }
        await agent.updateIdentities([vector.identity, other], unlocked: true)

        let noMatch = await agent.handle(AgeDecryptRequest(identities: [other.pluginHandle], files: [vector.file()]), caller: caller())
        XCTAssertEqual(noMatch, AgeDecryptResponse())

        // A missing or malformed handle is an error, and the valid identity next to it must not be used.
        let unknown = AgeKeyEncoding.encodePluginHandle(id: UUID())
        for bad in [unknown, "AGE-PLUGIN-KEYSENTRY-1BROKEN"] {
            let response = await agent.handle(
                AgeDecryptRequest(identities: [vector.identity.pluginHandle, bad], files: [vector.file()]), caller: caller()
            )
            XCTAssertTrue(response.fileKeys.isEmpty)
            guard response.errors.count == 1, case .identity(index: 1, _) = response.errors[0] else {
                return XCTFail("\(response)")
            }
        }
        let prompts = await log.prompts
        XCTAssertTrue(prompts.isEmpty)
        let audits = await log.audits
        XCTAssertTrue(audits.isEmpty)
    }

    func testDefaultHandleTriesEveryIdentityButPromptsOnlyForTheMatch() async throws {
        let vector = try Vector()
        let other = try ManagedAgeIdentity.generate(name: "其他")
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveOnce }
        // The exact text age 1.4 sends for `-j keysentry`.
        let request = AgeDecryptRequest(identities: ["AGE-PLUGIN-KEYSENTRY-1V8JZE3"], files: [vector.file()])
        await agent.updateIdentities([], unlocked: true)
        let empty = await agent.handle(request, caller: caller())
        XCTAssertEqual(internalError(empty), "KeySentry 保险库中还没有 age 密钥")

        await agent.updateIdentities([other, vector.identity], unlocked: true)
        let response = await agent.handle(request, caller: caller())
        XCTAssertEqual(response.fileKeys.map(\.key), [vector.fileKey])
        let names = await log.prompts.map(\.identityName)
        XCTAssertEqual(names, ["工作文档"])

        await agent.updateIdentities([other], unlocked: true)
        let noMatch = await agent.handle(request, caller: caller())
        XCTAssertEqual(noMatch, AgeDecryptResponse())
    }

    func testMalformedStanzaBlocksItsFileOnly() async throws {
        let vector = try Vector()
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveOnce }
        await agent.updateIdentities([vector.identity], unlocked: true)
        var broken = vector.file(0)
        broken.stanzas.append(.init(index: 4, args: vector.stanza.arguments, body: Data(count: 31)))

        let response = await agent.handle(vector.request(files: [broken, vector.file(1)]), caller: caller())
        XCTAssertEqual(response.fileKeys, [.init(index: 1, key: vector.fileKey)])
        guard response.errors.count == 1, case .stanza(file: 0, index: 4, _) = response.errors[0] else {
            return XCTFail("\(response.errors)")
        }
    }

    func testLockedVaultAsksToUnlockThenContinues() async throws {
        let vector = try Vector()
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveOnce }
        let refused = await agent.handle(vector.request(), caller: caller())
        XCTAssertEqual(internalError(refused), "KeySentry 保险库已锁定")
        let unlockRequests = await log.unlockRequests
        XCTAssertEqual(unlockRequests, 1)

        await agent.setHandlers(approval: { _ in .approveOnce }, audit: nil, awaitUnlock: { [identity = vector.identity] _ in
            await agent.updateIdentities([identity], unlocked: true)
            return true
        })
        let response = await agent.handle(vector.request(), caller: caller())
        XCTAssertEqual(response.fileKeys.map(\.key), [vector.fileKey])
    }

    /// The actor is re-entrant while the prompt is up: an approval must not outlive what the user was looking at.
    func testApprovalIsVoidAfterLockOrPolicyChange() async throws {
        let vector = try Vector()
        let changes: [(String, @Sendable (AgeAgentCoordinator) async -> Void, SigningDecision)] = [
            ("locked", { await $0.updateIdentities([], unlocked: false) }, .deniedLocked),
            ("relocked", { [identity = vector.identity] in
                await $0.updateIdentities([], unlocked: false)
                await $0.updateIdentities([identity], unlocked: true)
            }, .deniedPolicyChanged),
            ("deleted", { await $0.updateIdentities([], unlocked: true) }, .deniedPolicyChanged),
        ]
        for (name, change, expected) in changes {
            let log = AgentLog()
            let agent = AgeAgentCoordinator()
            await agent.setHandlers(approval: { _ in await change(agent); return .approveOnce },
                                    audit: { await log.add($0) }, awaitUnlock: nil)
            await agent.updateIdentities([vector.identity], unlocked: true)
            let response = await agent.handle(vector.request(), caller: caller())
            XCTAssertTrue(response.fileKeys.isEmpty, name)
            let decisions = await log.audits.map(\.decision)
            XCTAssertEqual(decisions, [expected], name)
        }
    }

    func testTimedGrantIsScopedAndRevocable() async throws {
        let vector = try Vector(policy: .approveForMinutes(5))
        let log = AgentLog()
        let agent = await coordinator(log) { _ in .approveForMinutes(30) }
        await agent.updateIdentities([vector.identity], unlocked: true)

        func ask(_ caller: AgentCallerInfo) async -> Int {
            let response = await agent.handle(vector.request(), caller: caller)
            XCTAssertEqual(response.fileKeys.count, 1)
            return await log.prompts.count
        }
        // An unverified caller is offered no grant and leaves none behind.
        var count = await ask(caller())
        XCTAssertEqual(count, 1)
        let unverifiedPolicy = await log.prompts.last?.policy
        XCTAssertEqual(unverifiedPolicy, .alwaysAsk)
        var grants = await agent.activeGrants()
        XCTAssertTrue(grants.isEmpty)

        count = await ask(caller(verified: true))
        XCTAssertEqual(count, 2)
        count = await ask(caller(verified: true))
        XCTAssertEqual(count, 2, "covered by the grant")
        count = await ask(caller(verified: true, app: "Other"))
        XCTAssertEqual(count, 3, "another app is not covered")

        grants = await agent.activeGrants()
        XCTAssertEqual(grants.count, 2)
        XCTAssertLessThanOrEqual(try XCTUnwrap(grants.last).expiresAt.timeIntervalSinceNow, 300, "capped by the policy")
        await agent.revokeGrants(Set(grants.map(\.id)))
        count = await ask(caller(verified: true))
        XCTAssertEqual(count, 4)

        await agent.updateIdentities([], unlocked: false)
        await agent.updateIdentities([vector.identity], unlocked: true)
        grants = await agent.activeGrants()
        XCTAssertTrue(grants.isEmpty, "locking clears every grant")
    }

    // MARK: - Socket

    func testClientDisconnectWithdrawsPrompt() async throws {
        let vector = try Vector()
        let server = try AgeAgentServer(socketURL: shortTempDir().appendingPathComponent("age.sock"))
        try server.start()
        defer { server.stop() }
        let prompted = expectation(description: "prompted"), audited = expectation(description: "audited")
        await server.coordinator.setHandlers(approval: { _ in
            prompted.fulfill()
            try? await Task.sleep(for: .seconds(30))
            return .deny
        }, audit: { entry in
            XCTAssertEqual(entry.decision, .clientDisconnected)
            audited.fulfill()
        }, awaitUnlock: nil)
        await server.coordinator.updateIdentities([vector.identity], unlocked: true)

        // The plugin notices age's exit through its stdin; a closed pipe stands in for that here.
        let stdin = Pipe()
        let request = vector.request(), url = server.socketURL, fd = stdin.fileHandleForReading.fileDescriptor
        let client = Task.detached { try AgeAgentClient.send(request, to: url, cancelFD: fd) }
        await fulfillment(of: [prompted], timeout: 5)
        try stdin.fileHandleForWriting.close()
        do {
            _ = try await client.value
            XCTFail("the client must give up")
        } catch { XCTAssertEqual(error as? AgeAgentClient.Failure, .cancelled) }
        await fulfillment(of: [audited], timeout: 5)
    }

    /// A program that connects without going through the plugin must be shown as itself, not as whoever launched it.
    func testDirectConnectionIsAttributedToTheConnectingProcess() async throws {
        let vector = try Vector()
        let log = AgentLog()
        let server = try AgeAgentServer(socketURL: shortTempDir().appendingPathComponent("age.sock"))
        try server.start()
        defer { server.stop() }
        await server.coordinator.setHandlers(approval: { await log.add($0); return .deny }, audit: nil, awaitUnlock: nil)
        await server.coordinator.updateIdentities([vector.identity], unlocked: true)
        let request = vector.request(), url = server.socketURL
        _ = try await Task.detached { try AgeAgentClient.send(request, to: url) }.value

        let prompts = await log.prompts
        let caller = try XCTUnwrap(prompts.first?.caller)
        let own = LocalProcessInspector.inspect(pid: getpid())
        XCTAssertEqual(caller.commandLine, own.commandLine)
        XCTAssertEqual(caller.sourceApplication, own.sourceApplication)
        XCTAssertEqual(caller.parentChain, own.parentChain)
    }

    func testClientReportsStoppedServerAndVersionMismatch() throws {
        let url = try shortTempDir().appendingPathComponent("age.sock")
        let request = AgeDecryptRequest(version: 99, identities: [], files: [])
        XCTAssertThrowsError(try AgeAgentClient.send(request, to: url)) {
            XCTAssertEqual($0 as? AgeAgentClient.Failure, .notRunning)
        }
        let server = AgeAgentServer(socketURL: url)
        try server.start()
        defer { server.stop() }
        XCTAssertEqual(try posixPermissions(url), 0o600)
        XCTAssertTrue(try XCTUnwrap(internalError(AgeAgentClient.send(request, to: url))).contains("版本不一致"))
    }

    // MARK: - Plugin protocol

    private func runPlugin(_ input: String, respond: @escaping (AgeDecryptRequest) throws -> AgeDecryptResponse) throws -> String {
        var lines = input.split(separator: "\n", omittingEmptySubsequences: false).dropLast().map { Array($0.utf8) }[...]
        var output = ""
        try AgePluginIdentitySession(readLine: { lines.popFirst() }, write: { output += $0 }, decrypt: respond).run()
        return output
    }

    func testPluginSessionFiltersStanzasButKeepsAgeNumbering() throws {
        let ok = "-> ok\n\n"
        var received: AgeDecryptRequest?
        let output = try runPlugin("""
        -> grease-x y
        AAAA
        -> add-identity AGE-PLUGIN-KEYSENTRY-1XYZ

        -> recipient-stanza 0 X25519 abc
        AAAA
        -> recipient-stanza 0 mlkem768x25519 enc
        AAAA
        -> recipient-stanza 1 scrypt abc 18
        AAAA
        -> done


        """ + ok + ok) { request in
            received = request
            return AgeDecryptResponse(fileKeys: [.init(index: 0, key: Data(count: 3))], errors: [.stanza(file: 0, index: 1, message: "x")])
        }
        XCTAssertEqual(received, AgeDecryptRequest(identities: ["AGE-PLUGIN-KEYSENTRY-1XYZ"], files: [
            .init(index: 0, stanzas: [.init(index: 1, args: ["mlkem768x25519", "enc"], body: Data(count: 3))]),
        ]))
        XCTAssertEqual(output, "-> file-key 0\nAAAA\n-> error stanza 0 1\neA\n-> done\n\n")
    }

    func testPluginSessionSkipsKeySentryWithoutPQStanzasAndReportsFailures() throws {
        let head = "-> add-identity AGE-PLUGIN-KEYSENTRY-1XYZ\n\n"
        XCTAssertEqual(try runPlugin(head + "-> recipient-stanza 0 X25519 abc\nAAAA\n-> done\n\n") { _ in
            XCTFail("nothing here concerns KeySentry")
            return AgeDecryptResponse()
        }, "-> done\n\n")

        let output = try runPlugin(head + "-> recipient-stanza 0 mlkem768x25519 e\nAAAA\n-> done\n\n-> ok\n\n") { _ in
            throw AgeAgentClient.Failure.notRunning
        }
        let message = AgeStanza(arguments: ["error", "internal"], body: Data("KeySentry 未运行，请先启动 KeySentry".utf8))
        XCTAssertEqual(output, message.encoded + "-> done\n\n")
    }

    // MARK: - End to end with the real age CLI

    func testAgeCLIDecryptsThroughPluginAndSocket() async throws {
        let cli = try AgeCLI()
        let home = try shortTempDir()
        let server = AgeAgentServer(socketURL: home.appendingPathComponent(".keysentry/age.sock"))
        let log = AgentLog()
        await server.coordinator.setHandlers(approval: { await log.add($0); return .approveOnce },
                                             audit: { await log.add($0) }, awaitUnlock: nil)
        let identity = try ManagedAgeIdentity.generate(name: "端到端")
        await server.coordinator.updateIdentities([identity], unlocked: true)

        // age finds plugins by name on PATH.
        let bin = home.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let products = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
        try FileManager.default.createSymbolicLink(at: bin.appendingPathComponent("age-plugin-keysentry"),
                                                   withDestinationURL: products.appendingPathComponent("AgePluginKeySentry"))
        let plain = home.appendingPathComponent("plain"), encrypted = home.appendingPathComponent("file.age")
        let handle = home.appendingPathComponent("handle.txt"), output = home.appendingPathComponent("out")
        let content = Data("后量子 age 端到端\n".utf8)
        try content.write(to: plain)
        try Data(AgeIdentityFile.handleFileText(identity).utf8).write(to: handle)
        try cli.run(["-r", identity.recipient, "-o", encrypted.path, plain.path])

        func decrypt(_ identity: [String]? = nil) throws -> (status: Int32, log: String) {
            let process = Process()
            process.executableURL = cli.age
            process.arguments = ["-d"] + (identity ?? ["-i", handle.path]) + ["-o", output.path, encrypted.path]
            // CFFIXED_USER_HOME redirects Foundation's home directory, so the user's real KeySentry is never contacted.
            process.environment = ["PATH": bin.path, "HOME": home.path, "CFFIXED_USER_HOME": home.path]
            let pipe = Pipe()
            process.standardError = pipe
            process.standardOutput = pipe
            try process.run()
            let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            return (process.terminationStatus, text)
        }

        // Before the service listens, the user must learn that KeySentry is not running.
        let offline = try decrypt()
        XCTAssertNotEqual(offline.status, 0)
        XCTAssertTrue(offline.log.contains("KeySentry 未运行"), offline.log)

        try server.start()
        defer { server.stop() }
        let result = try decrypt()
        XCTAssertEqual(result.status, 0, result.log)
        XCTAssertEqual(try Data(contentsOf: output), content)
        let prompts = await log.prompts
        let caller = try XCTUnwrap(prompts.first?.caller)
        XCTAssertEqual(prompts.count, 1)
        XCTAssertEqual(caller.parentChain.dropFirst().first, "age")
        XCTAssertTrue(caller.commandLine.contains(encrypted.path), "the prompt can show which file is being opened")

        // Without any identity file, like SSH.
        try FileManager.default.removeItem(at: output)
        let automatic = try decrypt(["-j", "keysentry"])
        XCTAssertEqual(automatic.status, 0, automatic.log)
        XCTAssertEqual(try Data(contentsOf: output), content)

        await server.coordinator.setHandlers(approval: { _ in .deny }, audit: nil, awaitUnlock: nil)
        let denied = try decrypt()
        XCTAssertNotEqual(denied.status, 0)
        XCTAssertTrue(denied.log.contains("拒绝解密请求"), denied.log)
    }

    // MARK: - Source file removal

    func testImportedFileIsRemovedOnlyWhileUnchanged() throws {
        let url = try shortTempDir().appendingPathComponent("key.txt")
        try Data("original".utf8).write(to: url)
        let snapshot = try KeyFileSnapshot.read(at: url).snapshot
        try Data("replaced".utf8).write(to: url)
        XCTAssertThrowsError(try snapshot.removeUnchanged(at: url))
        XCTAssertEqual(try Data(contentsOf: url), Data("replaced".utf8))
        try KeyFileSnapshot.read(at: url).snapshot.removeUnchanged(at: url)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    // MARK: - Helpers

    /// Unix socket paths are limited to 104 bytes, which the default per-user temporary directory nearly exhausts.
    private func shortTempDir() throws -> URL {
        let dir = URL(fileURLWithPath: "/tmp/ks-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    private func posixPermissions(_ url: URL) throws -> Int {
        try XCTUnwrap(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int)
    }
}
