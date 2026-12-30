import CryptoKit
import Foundation
import KeySentryAgent
@testable import KeySentryAudit
import KeySentryCore
import XCTest

final class KeySentryKitTests: XCTestCase {
    private func makeTempDir(_ label: String = "ks-test") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: dir)
        }
        return dir
    }

    // MARK: - 1. Argon2id + AES-256-GCM Vault & Dual-Mode Export

    func testPasswordStrengthFlagsGuessablePasswordsAndAcceptsPassphrases() {
        // Below the 8-character minimum the vault refuses the password; the hint must not call it acceptable.
        XCTAssertEqual(PasswordStrength.evaluate("abc12").level, .tooShort)
        // Meets the minimum but is trivially guessable.
        for weak in ["12345678", "password", "aaaaaaaaaa", "qwertyuiop", "abcdefgh1", "11112222", "Password1"] {
            XCTAssertEqual(PasswordStrength.evaluate(weak).level, .weak, weak)
        }
        // Mixed classes but short: acceptable, not strong.
        XCTAssertEqual(PasswordStrength.evaluate("k7#Rw2pQ").level, .fair)
        // Long or multi-word passphrases are strong even with a single character class.
        for strong in ["Master#Password2026", "correct horse battery staple", "柜子里的钥匙要锁好别弄丢", "tR4!vq9#Lm2@xZ"] {
            XCTAssertEqual(PasswordStrength.evaluate(strong).level, .strong, strong)
        }
        XCTAssertFalse(PasswordStrength.evaluate("12345678").hint.isEmpty)
    }

    func testVaultCreateUnlockLockAndBundleMigration() async throws {
        let dir = try makeTempDir("vault")
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)

        let empty = try await store.createNew(masterPassword: "Master#Password2026")
        XCTAssertTrue(empty.keys.isEmpty)

        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "mac-vps")
        let key = ManagedSSHKey(
            name: "VPS 主力密钥",
            comment: "mac-vps",
            category: .vps,
            algorithm: ed.algorithm,
            fingerprintSHA256: ed.fingerprintSHA256,
            publicKeyLine: ed.publicKeyLine,
            publicKeyBlob: ed.publicKeyBlob,
            privateKeyOpenSSH: ed.normalizedOpenSSHPEM,
            approvalPolicy: .alwaysAsk
        )
        let host = ManagedHost(alias: "rn", hostName: "104.223.115.118", user: "root", port: 22, keyID: key.id)

        _ = try await store.update { payload in
            payload.keys.append(key)
            payload.hosts.append(host)
        }

        // Export high-strength .keysentry bundle
        let bundleURL = dir.appendingPathComponent("migration.keysentry")
        try await store.exportEncryptedBundle(to: bundleURL, exportPassword: "Export#StrongPass99")

        // Lock clears memory
        await store.lock()
        let isUnlocked = await store.isUnlocked
        XCTAssertFalse(isUnlocked)
        do {
            _ = try await store.currentPayload()
            XCTFail("Locked vault must throw")
        } catch VaultError.locked {
            // Expected
        }

        // Wrong password rejected
        do {
            _ = try await store.unlock(masterPassword: "WrongPassword")
            XCTFail("Wrong password must fail")
        } catch VaultError.invalidPasswordOrCorrupted {
            // Expected
        }

        // Restore onto a brand new Mac vault from .keysentry bundle
        let newMacVaultURL = dir.appendingPathComponent("new-mac-vault.ks")
        let newStore = VaultStore(vaultURL: newMacVaultURL, kdfParameters: .fastForTests)

        // Wrong-file and wrong-password mistakes name the actual problem; the backup password is not the master one.
        let notKeySentry = dir.appendingPathComponent("notes.txt")
        try Data("hello".utf8).write(to: notKeySentry)
        let mistakes: [(URL, String, VaultError)] = [
            (bundleURL, "WrongBackupPassword", .wrongBackupPassword),
            (vaultURL, "Export#StrongPass99", .notABackup(.vaultFile)),
            (notKeySentry, "Export#StrongPass99", .notABackup(.foreignFile)),
            (dir.appendingPathComponent("missing.keysentry"), "Export#StrongPass99", .notABackup(.missing)),
        ]
        for (url, password, expected) in mistakes {
            do {
                _ = try await newStore.restoreNewVaultWithReport(from: url, exportPassword: password, newMasterPassword: "x")
                XCTFail("\(url.lastPathComponent) must not restore")
            } catch let error as VaultError {
                XCTAssertEqual(error, expected, url.lastPathComponent)
                XCTAssertFalse(error.localizedDescription.contains("主密码"), error.localizedDescription)
                XCTAssertNil(error.localizedDescription.range(of: "(?i)\\bthe\\b|couldn|isn.t|format", options: .regularExpression),
                             "no raw system English: \(error.localizedDescription)")
            }
        }
        let isRestored = await newStore.isInitialized
        XCTAssertFalse(isRestored, "a failed restore must not create a vault")
        let restored = try await newStore.restoreNewVaultWithReport(
            from: bundleURL,
            exportPassword: "Export#StrongPass99",
            newMasterPassword: "NewMac#MasterPass"
        )
        XCTAssertEqual(restored.payload.keys.count, 1)
        XCTAssertEqual(restored.payload.keys[0].fingerprintSHA256, ed.fingerprintSHA256)
        // Restored keys came from that backup, so they count as backed up as of its export time.
        XCTAssertTrue(restored.payload.keysMissingFromBackup.isEmpty)
        XCTAssertNotNil(restored.payload.lastBackupAt)
        XCTAssertEqual(restored.payload.hosts.count, 1)
        XCTAssertEqual(restored.payload.hosts[0].alias, "rn")
    }

    func testAuditJournalRecoversAcrossLockAndClearsAfterPersistence() async throws {
        let dir = try makeTempDir("audit-journal")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        let entry = SigningAuditEntry(
            keyID: nil,
            keyName: "journal-key",
            keyFingerprint: "SHA256:journal",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh",
            callerChain: "ssh ← shell",
            callerPID: 42,
            decision: .approvedOnce,
            purpose: .sshLogin
        )

        try await store.writeAuditJournal([entry])
        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let recovered = try await store.readAuditJournal()
        XCTAssertEqual(recovered.map(\.id), [entry.id])
        try await store.clearAuditJournal()
        let cleared = try await store.readAuditJournal()
        XCTAssertTrue(cleared.isEmpty)
    }

    // MARK: - 2. Ed25519 / ECDSA / RSA In-Memory Signing & High-Strength OpenSSH bcrypt Export

    func testInMemorySigningAndHighStrengthOpenSSHExport() throws {
        // Ed25519
        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "test-ed")
        XCTAssertEqual(ed.algorithm, .ed25519)
        XCTAssertEqual(ed.algorithm.securityLevel, .safe)
        let msg = Data("keysentry-ssh-challenge-payload".utf8)
        let edSigBlob = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: ed.normalizedOpenSSHPEM, dataToSign: msg, flags: 0)
        var sr = SSHWireReader(edSigBlob)
        XCTAssertEqual(try sr.readString(), "ssh-ed25519")
        let rawSig = try sr.readData()
        XCTAssertEqual(rawSig.count, 64)

        // Verify with CryptoKit directly using public key blob
        var pr = SSHWireReader(ed.publicKeyBlob)
        _ = try pr.readString()
        let pubBytes = try pr.readData()
        let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubBytes)
        XCTAssertTrue(pubKey.isValidSignature(rawSig, for: msg))

        // ECDSA P-256
        let ec = try OpenSSHKeyCodec.generateECDSAP256(comment: "test-ec")
        XCTAssertEqual(ec.algorithm, .ecdsaP256)
        XCTAssertEqual(ec.algorithm.securityLevel, .safe)
        let ecSigBlob = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: ec.normalizedOpenSSHPEM, dataToSign: msg, flags: 0)
        var ecr = SSHWireReader(ecSigBlob)
        XCTAssertEqual(try ecr.readString(), "ecdsa-sha2-nistp256")
        XCTAssertGreaterThan(try ecr.readData().count, 60)

        // ECDSA P-384 (recommended default)
        let ec384 = try OpenSSHKeyCodec.generateECDSAP384(comment: "test-ec384")
        XCTAssertEqual(ec384.algorithm, .ecdsaP384)
        XCTAssertEqual(ec384.algorithm.securityLevel, .safe)
        let ec384SigBlob = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: ec384.normalizedOpenSSHPEM, dataToSign: msg, flags: 0)
        var ecr384 = SSHWireReader(ec384SigBlob)
        XCTAssertEqual(try ecr384.readString(), "ecdsa-sha2-nistp384")
        XCTAssertGreaterThan(try ecr384.readData().count, 90)

        // RSA-2048 in-memory signing (rsa-sha2-256 & rsa-sha2-512)
        let rsa = try OpenSSHKeyCodec.generateRSA(bits: 2048, comment: "test-rsa")
        XCTAssertEqual(rsa.algorithm, .rsa(bits: 2048))
        XCTAssertEqual(rsa.algorithm.securityLevel, .warning)
        let rsaSig256 = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: rsa.normalizedOpenSSHPEM, dataToSign: msg, flags: 0x02)
        var rr256 = SSHWireReader(rsaSig256)
        XCTAssertEqual(try rr256.readString(), "rsa-sha2-256")
        XCTAssertEqual(try rr256.readData().count, 256)

        // High-strength bcrypt OpenSSH export & verify with real /usr/bin/ssh-keygen -y!
        let exported = try OpenSSHKeyCodec.exportHighStrengthOpenSSHPrivateKey(
            unencryptedOpenSSHPEM: ed.normalizedOpenSSHPEM,
            passphrase: "SuperStrong#Export2026",
            bcryptRounds: 64
        )
        let meta = try OpenSSHKeyCodec.inspectPrivateKeyData(exported)
        XCTAssertTrue(meta.isEncrypted)
        XCTAssertTrue(meta.formatDescription.contains("aes256-gcm"))

        // Re-import with passphrase succeeds and matches exact fingerprint
        let reimported = try OpenSSHKeyCodec.importPrivateKey(exported, passphrase: "SuperStrong#Export2026")
        XCTAssertEqual(reimported.fingerprintSHA256, ed.fingerprintSHA256)
    }

    // MARK: - 3. Real Unix Domain Socket SSH Agent + Real `ssh-add -L` Verification

    func testSSHAgentServerWithRealSSHAddAndApprovalPolicy() async throws {
        let dir = try makeTempDir("agent")
        let sockURL = dir.appendingPathComponent("agent.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }

        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "keysentry-live-test")
        let managed = ManagedSSHKey(
            name: "LiveTestKey",
            comment: "keysentry-live-test",
            algorithm: ed.algorithm,
            fingerprintSHA256: ed.fingerprintSHA256,
            publicKeyLine: ed.publicKeyLine,
            publicKeyBlob: ed.publicKeyBlob,
            privateKeyOpenSSH: ed.normalizedOpenSSHPEM,
            approvalPolicy: .alwaysAsk
        )

        final class ApprovalCounter: @unchecked Sendable {
            var count = 0
            var lastCallerProcess = ""
        }
        let counter = ApprovalCounter()

        await server.coordinator.setHandlers(
            approval: { req in
                counter.count += 1
                counter.lastCallerProcess = req.caller.processName
                return .approveOnce
            },
            audit: { _ in }
        )
        await server.coordinator.updateKeys([managed], unlocked: true)

        // Run real macOS /usr/bin/ssh-add -L against our Unix socket!
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
        proc.arguments = ["-L"]
        var env = ProcessInfo.processInfo.environment
        env["SSH_AUTH_SOCK"] = sockURL.path
        proc.environment = env
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        try proc.run()
        proc.waitUntilExit()

        XCTAssertEqual(proc.terminationStatus, 0)
        let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertTrue(outStr.contains("keysentry-live-test"), "ssh-add -L output was: \(outStr)")

        // Test signing request approval through coordinator
        let sig = await server.coordinator.handleSignRequest(
            keyBlob: managed.publicKeyBlob,
            dataToSign: Data("challenge".utf8),
            flags: 0,
            caller: AgentCallerInfo(pid: 999, processName: "ssh", executablePath: "/usr/bin/ssh", parentChain: ["ssh", "zsh"])
        )
        XCTAssertNotNil(sig)
        XCTAssertEqual(counter.count, 1)
        XCTAssertEqual(counter.lastCallerProcess, "ssh")

        // Real ssh-keygen uses the agent when only the public key is available.
        let signingPrompts = ApprovalRecorder()
        await server.coordinator.setHandlers(approval: { request in
            signingPrompts.record(request)
            return .approveOnce
        }, audit: nil)
        let pub = dir.appendingPathComponent("identity.pub")
        let document = dir.appendingPathComponent("document.txt")
        try Data((managed.publicKeyLine + "\n").utf8).write(to: pub)
        try Data("fixture".utf8).write(to: document)
        let signed = try ProcessRunner.run("/usr/bin/ssh-keygen",
                                           arguments: ["-Y", "sign", "-f", pub.path, "-n", "git", document.path],
                                           environment: env, timeout: 10)
        XCTAssertEqual(signed.exitCode, 0, signed.stderr)
        XCTAssertEqual(signingPrompts.last?.caller.signingPurpose, .gitSignature)
        XCTAssertNotNil(signingPrompts.last?.caller.verifiedIdentity)

        // Locking vault immediately clears advertised identities & rejects signing
        await server.coordinator.updateKeys([], unlocked: false)
        let emptyIdentities = await server.coordinator.advertisedIdentities()
        XCTAssertTrue(emptyIdentities.isEmpty)
        let deniedSig = await server.coordinator.handleSignRequest(
            keyBlob: managed.publicKeyBlob,
            dataToSign: Data("challenge".utf8),
            flags: 0,
            caller: AgentCallerInfo(pid: 999, processName: "ssh", executablePath: "/usr/bin/ssh", parentChain: ["ssh"])
        )
        XCTAssertNil(deniedSig)

        // Test SSH intent parser (git push vs git pull vs VPS login)
        let pushIntent = ProcessInspector.inspect(
            argv: ["ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@codeup.aliyun.com", "git-receive-pack 'org/NovelNow.git'"],
            parentChain: ["ssh", "git", "studio"]
        )
        XCTAssertTrue(pushIntent.intentSummary.contains("推送代码"))
        XCTAssertEqual(pushIntent.targetHost, "git@codeup.aliyun.com")
        XCTAssertTrue(pushIntent.targetDetail.contains("NovelNow.git"))

        let pullIntent = ProcessInspector.inspect(
            argv: ["ssh", "git@github.com", "git-upload-pack 'tianguzhe/Aegis.git'"],
            parentChain: ["ssh", "git", "zsh"]
        )
        XCTAssertTrue(pullIntent.intentSummary.contains("拉取代码"))
        XCTAssertEqual(pullIntent.targetHost, "git@github.com")

        let vpsIntent = ProcessInspector.inspect(
            argv: ["ssh", "-p", "2222", "root@104.223.115.118"],
            parentChain: ["ssh", "zsh", "Terminal"]
        )
        XCTAssertTrue(vpsIntent.intentSummary.contains("连接服务器"))
        XCTAssertEqual(vpsIntent.targetHost, "root@104.223.115.118:2222")
    }

    // MARK: - 4. Risk Scanner (Weak RSA < 2048, Loose 0644, Plaintext Key, Weak Config, Remote sshd)

    func testRiskScannerDetectsWeakRSAAndPlaintextAndLoosePermissions() throws {
        let dir = try makeTempDir("scan")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])

        // 1. Weak RSA-1024 plaintext key with 0644 permissions
        let weakKeyPath = sshDir.appendingPathComponent("id_weak_rsa")
        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        gen.arguments = ["-t", "rsa", "-b", "1024", "-N", "", "-f", weakKeyPath.path, "-q"]
        try gen.run()
        gen.waitUntilExit()
        XCTAssertEqual(gen.terminationStatus, 0)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: weakKeyPath.path)

        // 2. Weak ~/.ssh/config directive
        let cfgURL = sshDir.appendingPathComponent("config")
        try Data("Host legacy\n  HostKeyAlgorithms +ssh-rsa\n".utf8).write(to: cfgURL)

        let report = RiskScanner.scan(sshDirectory: sshDir, vaultPayload: nil)
        XCTAssertFalse(report.isZeroPlaintextAchieved)
        XCTAssertEqual(report.localPrivateKeys.count, 1)
        XCTAssertEqual(report.localPrivateKeys[0].metadata.algorithm, .rsa(bits: 1024))
        XCTAssertTrue(report.findings.contains { $0.category == .weakAlgorithm && $0.severity == .critical })
        // Rotation needs a vault key, so a weak key still on disk offers the migration step first.
        let weakLocal = try XCTUnwrap(report.findings.first {
            $0.category == .weakAlgorithm && $0.targetPath?.hasSuffix("/id_weak_rsa") == true
        })
        XCTAssertEqual(weakLocal.action, weakLocal.targetPath.map { .migrateToVault(path: $0) })
        XCTAssertTrue(report.findings.contains { $0.category == .loosePermissions && $0.severity == .critical })
        XCTAssertTrue(report.findings.contains { $0.category == .noPassphrase && $0.severity == .critical })
        XCTAssertTrue(report.findings.contains { $0.category == .weakSSHConfig && $0.severity == .critical })

        // Test RSA-128 synthetic public key check
        XCTAssertEqual(KeyAlgorithm.rsa(bits: 128).securityLevel, .critical)
        XCTAssertEqual(KeyAlgorithm.dsa(bits: 1024).securityLevel, .critical)

        // Test remote sshd -T parser
        let sshdSample = """
        passwordauthentication yes
        permitrootlogin yes
        pubkeyauthentication yes
        maxauthtries 6
        ciphers 3des-cbc,aes256-gcm@openssh.com
        """
        let remoteReport = RemoteSSHTools.parseSSHDOutput(hostAlias: "vps-198", output: sshdSample)
        XCTAssertEqual(remoteReport.passwordAuthentication, "yes")
        XCTAssertTrue(remoteReport.findings.contains { $0.severity == .critical && $0.title.contains("密码登录") })
        XCTAssertTrue(remoteReport.findings.contains { $0.severity == .critical && $0.title.contains("弱加密算法") })

        // Test Git hosting SSH auth banner evaluator (GitHub exits 1 on success!)
        let ghOk = RemoteSSHTools.evaluateConnectivityOutput(
            target: "git@github.com:22",
            keyName: "GitHub-Key",
            exitCode: 1,
            stdout: "",
            stderr: "Hi tianguzhe! You've successfully authenticated, but GitHub does not provide shell access.",
            isGitService: true
        )
        XCTAssertTrue(ghOk.succeeded)

        let glOk = RemoteSSHTools.evaluateConnectivityOutput(
            target: "git@gitlab.com:22",
            keyName: "GitLab-Key",
            exitCode: 0,
            stdout: "Welcome to GitLab, @tianguzhe!",
            stderr: "",
            isGitService: true
        )
        XCTAssertTrue(glOk.succeeded)

        let ghDenied = RemoteSSHTools.evaluateConnectivityOutput(
            target: "git@github.com:22",
            keyName: "Wrong-Key",
            exitCode: 255,
            stdout: "",
            stderr: "git@github.com: Permission denied (publickey).",
            isGitService: true
        )
        XCTAssertFalse(ghDenied.succeeded)

        // Test known_hosts parser & accepted-key fingerprint extractor
        let knownDir = try makeTempDir("known")
        let khURL = knownDir.appendingPathComponent("known_hosts")
        let khContent = """
        github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
        [ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
        104.223.115.118 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
        |1|hashedSalt=|hashedHost= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHashed
        """
        try Data(khContent.utf8).write(to: khURL)
        let discovered = RemoteSSHTools.discoverKnownHostTargets(sshDirectory: knownDir)
        XCTAssertEqual(discovered.count, 3)
        XCTAssertTrue(discovered.contains { $0.host == "github.com" && $0.user == "git" && $0.isGitService })
        XCTAssertTrue(discovered.contains { $0.host == "ssh.github.com" && $0.port == 443 && $0.isGitService })
        XCTAssertTrue(discovered.contains { $0.host == "104.223.115.118" && $0.user == "root" })

        let verboseSample = "debug1: Server accepts key: /Users/mac/.keysentry/pub/abc.pub ED25519 SHA256:TestFingerprint123 explicit"
        XCTAssertEqual(RemoteSSHTools.extractAcceptedKeyFingerprint(from: verboseSample), "SHA256:TestFingerprint123")

        // Aliyun Codeup: publickey auth succeeds, server returns "invalid action" with exit 1
        let codeupOk = RemoteSSHTools.evaluateConnectivityOutput(
            target: "git@codeup.aliyun.com:22",
            keyName: "Codeup-Key",
            exitCode: 1,
            stdout: "",
            stderr: "invalid action",
            rawVerboseStderr: "debug1: Authenticated to codeup.aliyun.com ([1.2.3.4]:22) using \"publickey\".\ninvalid action",
            isGitService: true
        )
        XCTAssertTrue(codeupOk.succeeded)
    }

    // MARK: - 5. Non-Intrusive ~/.ssh/config.d Takeover & Zero-Plaintext Verification

    func testNonIntrusiveSSHConfigTakeoverAndRevert() throws {
        let dir = try makeTempDir("config")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        let pubDir = dir.appendingPathComponent("pub", isDirectory: true)
        let sockURL = dir.appendingPathComponent("agent.sock")
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)

        let mainConfig = sshDir.appendingPathComponent("config")
        let original = Data("Host custom-manual\n    HostName 1.2.3.4\n".utf8)
        try original.write(to: mainConfig)

        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "rn-key")
        let key = ManagedSSHKey(
            name: "RN Key",
            algorithm: ed.algorithm,
            fingerprintSHA256: ed.fingerprintSHA256,
            publicKeyLine: ed.publicKeyLine,
            publicKeyBlob: ed.publicKeyBlob,
            privateKeyOpenSSH: ed.normalizedOpenSSHPEM
        )
        let host = ManagedHost(alias: "rn", hostName: "104.223.115.118", user: "root", port: 22, keyID: key.id)

        try SSHConfigManager.syncManagedConfig(
            keys: [key],
            hosts: [host],
            sshDirectory: sshDir,
            pubDirectory: pubDir,
            agentSocketURL: sockURL
        )

        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))
        XCTAssertTrue(SSHConfigManager.managedConfigStatus(sshDirectory: sshDir).available)
        XCTAssertEqual(try Data(contentsOf: mainConfig), original)
        let include = SSHConfigManager.managedIncludeDirective(sshDirectory: sshDir)
        let userInstalled = Data((include + "\n").utf8) + original
        try userInstalled.write(to: mainConfig)
        XCTAssertTrue(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))

        let managedConf = try String(contentsOf: sshDir.appendingPathComponent("config.d/keysentry.conf"), encoding: .utf8)
        XCTAssertTrue(managedConf.contains("IdentityAgent "))
        XCTAssertTrue(managedConf.contains("IdentitiesOnly yes"))
        XCTAssertTrue(managedConf.contains(".pub"))

        // Verify pubDir contains ONLY .pub (never private keys!)
        let pubFiles = try FileManager.default.contentsOfDirectory(at: pubDir, includingPropertiesForKeys: nil)
        XCTAssertEqual(pubFiles.count, 1)
        XCTAssertTrue(pubFiles[0].lastPathComponent.hasSuffix(".pub"))
        let pubText = try String(contentsOf: pubFiles[0], encoding: .utf8)
        XCTAssertFalse(pubText.contains("PRIVATE KEY"))

        // Disabling removes only the managed file. The user owns the Include.
        try SSHConfigManager.disableTakeover(sshDirectory: sshDir)
        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))
        XCTAssertEqual(try Data(contentsOf: mainConfig), userInstalled)
    }

    // MARK: - 6. Hardening Regressions

    /// Idle clients (ControlMaster / ForwardAgent / stuck sockets) must not starve the agent.
    /// Deliberately synchronous so the test itself never occupies a cooperative-pool thread.
    func testAgentRestartRecreatesExternallyRemovedSocket() throws {
        let dir = try makeTempDir("ar")
        let sockURL = dir.appendingPathComponent("a.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }

        // start() is a no-op while listening, so a socket deleted out from under the agent stays gone.
        try FileManager.default.removeItem(at: sockURL)
        try server.start()
        XCTAssertThrowsError(try Self.connectUnixSocket(sockURL.path))

        server.stop()
        try server.start()
        XCTAssertTrue(server.isRunning)
        let fd = try Self.connectUnixSocket(sockURL.path)
        close(fd)

        // Restarting a healthy agent keeps it reachable too.
        server.stop()
        try server.start()
        let again = try Self.connectUnixSocket(sockURL.path)
        close(again)
    }

    func testAgentStaysResponsiveWithManyIdleClients() throws {
        let dir = try makeTempDir("agent-idle")
        let sockURL = dir.appendingPathComponent("a.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }

        var idleClients: [Int32] = []
        defer { idleClients.forEach { close($0) } }
        for _ in 0 ..< (ProcessInfo.processInfo.activeProcessorCount * 2 + 4) {
            try idleClients.append(Self.connectUnixSocket(sockURL.path))
        }
        Thread.sleep(forTimeInterval: 0.3) // let the server accept all idle clients first

        let fd = try Self.connectUnixSocket(sockURL.path)
        defer { close(fd) }
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let request: [UInt8] = [0, 0, 0, 1, 11] // SSH_AGENTC_REQUEST_IDENTITIES
        XCTAssertEqual(request.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }, request.count)
        var reply = [UInt8](repeating: 0, count: 9)
        let n = reply.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, MSG_WAITALL) }
        XCTAssertEqual(n, 9, "agent did not answer while idle clients were connected")
        XCTAssertEqual(reply[4], 12) // SSH_AGENT_IDENTITIES_ANSWER
    }

    func testHostValidationBlocksSSHConfigInjection() throws {
        let valid = ManagedHost(alias: "prod-web", hostName: "10.0.0.1", user: "deploy", extraOptions: "ProxyJump bastion\nForwardAgent no")
        XCTAssertNoThrow(try valid.validate())

        let malicious: [ManagedHost] = [
            ManagedHost(alias: "x\n    ProxyCommand touch /tmp/pwn", hostName: "h"),
            ManagedHost(alias: "x", hostName: "h\nHost *"),
            ManagedHost(alias: "x", hostName: "h", user: "-oProxyCommand=sh"),
            ManagedHost(alias: "-x", hostName: "h"),
            ManagedHost(alias: "x", hostName: "h", port: 70000),
            ManagedHost(alias: "x", hostName: "h", extraOptions: "ProxyCommand nc %h %p"),
            ManagedHost(alias: "x", hostName: "h", extraOptions: "  localcommand=open -a Calculator"),
            ManagedHost(alias: "x", hostName: "h", extraOptions: "PKCS11Provider /tmp/evil.dylib"),
            ManagedHost(alias: "x", hostName: "h", extraOptions: "Match exec \"sh -c id\""),
            ManagedHost(alias: "x", hostName: "h", extraOptions: "Include /tmp/evil.conf"),
        ]
        for host in malicious {
            XCTAssertThrowsError(try host.validate(), "should reject: \(host)")
        }

        // The config writer refuses to render an unsafe host even if validation was bypassed upstream.
        let dir = try makeTempDir("config-inject")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(
            keys: [],
            hosts: [malicious[0]],
            sshDirectory: sshDir,
            pubDirectory: dir.appendingPathComponent("pub", isDirectory: true),
            agentSocketURL: dir.appendingPathComponent("agent.sock")
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: sshDir.appendingPathComponent("config.d/keysentry.conf").path))
    }

    func testImportedBundleDropsUnsafeHosts() async throws {
        let dir = try makeTempDir("bundle-inject")
        let source = VaultStore(vaultURL: dir.appendingPathComponent("src.ks"), kdfParameters: .fastForTests)
        _ = try await source.createNew(masterPassword: "Master#Password2026")
        // Simulate a crafted bundle: hosts are written directly, bypassing UI validation.
        _ = try await source.update { p in
            p.hosts = [
                ManagedHost(alias: "good", hostName: "10.0.0.1"),
                ManagedHost(alias: "evil", hostName: "10.0.0.2", extraOptions: "ProxyCommand touch /tmp/pwn"),
            ]
        }
        let bundleURL = dir.appendingPathComponent("b.keysentry")
        try await source.exportEncryptedBundle(to: bundleURL, exportPassword: "Export#StrongPass99")

        let target = VaultStore(vaultURL: dir.appendingPathComponent("dst.ks"), kdfParameters: .fastForTests)
        _ = try await target.createNew(masterPassword: "Master#Password2026")
        let result = try await target.importEncryptedBundleWithReport(from: bundleURL, exportPassword: "Export#StrongPass99")
        XCTAssertEqual(result.addedHosts, 1)
        XCTAssertEqual(result.failedHosts.count, 1)
        let merged = try await target.currentPayload()
        XCTAssertEqual(merged.hosts.map(\.alias), ["good"])

        let restoreStore = VaultStore(vaultURL: dir.appendingPathComponent("restored.ks"), kdfParameters: .fastForTests)
        let restored = try await restoreStore.restoreNewVaultWithReport(
            from: bundleURL,
            exportPassword: "Export#StrongPass99",
            newMasterPassword: "NewMac#MasterPass"
        )
        XCTAssertEqual(restored.payload.hosts.map(\.alias), ["good"])
        XCTAssertEqual(restored.report.failedHosts.count, 1)
    }

    /// A destination that looks like an option must never be parsed as one by /usr/bin/ssh.
    func testRemoteSSHDestinationCannotInjectOptions() async throws {
        let dir = try makeTempDir("ssh-argv")
        let marker = dir.appendingPathComponent("pwned")
        let evil = "-oProxyCommand=/usr/bin/touch \(marker.path)"

        _ = try? await RemoteSSHTools.verifyHostConnectivity(alias: evil, agentSocketURL: dir.appendingPathComponent("none.sock"))
        _ = try? await RemoteSSHTools.deployPublicKey(
            publicKeyLine: "ssh-ed25519 AAAA test",
            user: evil,
            host: "127.0.0.1",
            agentSocketURL: dir.appendingPathComponent("none.sock")
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), "ssh executed an injected ProxyCommand")

        let snippet = RemoteSSHTools.deployCommandSnippet(publicKeyLine: "ssh-ed25519 AAAA c", user: "u;id", host: "h", port: 22)
        XCTAssertTrue(snippet.hasPrefix("ssh -- 'u;id@h' "), snippet)
    }

    /// Output larger than the pipe buffer must not deadlock, and a hung child must be killed at the deadline.
    func testProcessRunnerDrainsLargeOutputAndEnforcesTimeout() throws {
        let big = try ProcessRunner.run(
            "/bin/sh",
            arguments: ["-c", "head -c 300000 /dev/zero | tr '\\0' a; head -c 300000 /dev/zero | tr '\\0' b >&2"],
            timeout: 10
        )
        XCTAssertEqual(big.exitCode, 0)
        XCTAssertEqual(big.stdout.count, 300_000)
        XCTAssertEqual(big.stderr.count, 300_000)

        let start = Date()
        XCTAssertThrowsError(try ProcessRunner.run("/bin/sleep", arguments: ["30"], timeout: 0.5)) { error in
            XCTAssertEqual(error as? ProcessRunnerError, .timedOut(seconds: 0.5))
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)

        XCTAssertThrowsError(try ProcessRunner.run(
            "/bin/sh",
            arguments: ["-c", "head -c 4096 /dev/zero"],
            timeout: 10,
            maxOutputBytes: 1024
        )) { error in
            XCTAssertEqual(error as? ProcessRunnerError, .outputLimitExceeded(bytes: 1024))
        }
    }

    /// Passphrases must never appear in any process's argv or environment (both readable by same-user processes).
    func testKeyPassphraseNeverVisibleInProcessTable() throws {
        let dir = try makeTempDir("pass-leak")
        let secret = "Leak#\(UUID().uuidString.prefix(12))"
        let keyURL = dir.appendingPathComponent("enc")
        // High bcrypt rounds so ssh-keygen runs long enough for the process-table watcher to observe it.
        let gen = try ProcessRunner.run(
            "/usr/bin/ssh-keygen",
            arguments: ["-q", "-t", "ed25519", "-a", "100", "-N", secret, "-C", "enc", "-f", keyURL.path],
            timeout: 60
        )
        XCTAssertEqual(gen.exitCode, 0)
        let keyData = try Data(contentsOf: keyURL)

        final class Flag: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            var isDone: Bool { lock.withLock { done } }
            func finish() { lock.withLock { done = true } }
        }
        let importDone = Flag()
        let imported = expectation(description: "import")
        DispatchQueue.global().async {
            defer { importDone.finish(); imported.fulfill() }
            let comment = (try? OpenSSHKeyCodec.importPrivateKey(keyData, passphrase: secret))?.comment
            XCTAssertEqual(comment, "enc")
            do {
                _ = try OpenSSHKeyCodec.importPrivateKey(keyData, passphrase: "wrong-pass")
                XCTFail("wrong passphrase must fail")
            } catch SSHKeyCodecError.wrongPassphrase {
                // Expected
            } catch {
                XCTFail("expected wrongPassphrase, got \(error)")
            }
        }
        var snapshots = 0
        while !importDone.isDone {
            let ps = try ProcessRunner.run("/bin/ps", arguments: ["-axwwE", "-o", "args"], timeout: 10)
            XCTAssertFalse(ps.stdout.contains(secret), "passphrase leaked into the process table")
            snapshots += 1
        }
        wait(for: [imported], timeout: 60)
        XCTAssertGreaterThan(snapshots, 1)
    }

    func testUnlockRoundTripDerivesKeyOnce() async throws {
        let dir = try makeTempDir("unlock")
        // Standard (64 MiB) parameters so a second Argon2 derivation would be clearly measurable.
        let store = VaultStore(vaultURL: dir.appendingPathComponent("v.ks"), kdfParameters: .standard)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        _ = try await store.update { $0.hosts.append(ManagedHost(alias: "h", hostName: "10.0.0.1")) }
        await store.lock()

        let kdfStart = Date()
        _ = try VaultCrypto.deriveKey(password: "x", salt: VaultCrypto.randomBytes(16), params: .standard)
        let oneDerivation = Date().timeIntervalSince(kdfStart)

        let unlockStart = Date()
        let opened = try await store.unlock(masterPassword: "Master#Password2026")
        let unlockTime = Date().timeIntervalSince(unlockStart)
        XCTAssertEqual(opened.hosts.map(\.alias), ["h"])
        XCTAssertLessThan(unlockTime, oneDerivation * 1.6, "unlock should run Argon2id once, not twice")

        // The cached key must still re-seal correctly after unlock.
        _ = try await store.update { $0.hosts.append(ManagedHost(alias: "h2", hostName: "10.0.0.2")) }
        await store.lock()
        let reopened = try await store.unlock(masterPassword: "Master#Password2026")
        XCTAssertEqual(reopened.hosts.map(\.alias), ["h", "h2"])
    }

    func testSSHConfigSymlinkPreservedAndDefaultUserIsLocal() throws {
        let dir = try makeTempDir("symlink")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        let dotfiles = dir.appendingPathComponent("dotfiles", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: dotfiles, withIntermediateDirectories: true)
        let realConfig = dotfiles.appendingPathComponent("ssh_config")
        let original = Data("Host nouser\n    HostName 1.2.3.4\n".utf8)
        try original.write(to: realConfig)
        let linkURL = sshDir.appendingPathComponent("config")
        try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: realConfig)

        // ssh's default login user is the local user, not root.
        XCTAssertEqual(SSHConfigManager.parseExistingHosts(from: linkURL).first?.user, NSUserName())

        let args = (sshDirectory: sshDir, pubDirectory: dir.appendingPathComponent("pub"), agentSocketURL: dir.appendingPathComponent("a.sock"))
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: args.sshDirectory, pubDirectory: args.pubDirectory, agentSocketURL: args.agentSocketURL)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: linkURL.path), realConfig.path, "symlink replaced by a regular file")
        XCTAssertEqual(try Data(contentsOf: realConfig), original)

        try SSHConfigManager.disableTakeover(sshDirectory: sshDir)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: linkURL.path), realConfig.path)
        XCTAssertEqual(try Data(contentsOf: realConfig), original)
    }

    // MARK: - Native (zero-temp-file) private key formats, cross-checked against real ssh-keygen / openssl

    /// Fixtures are produced by the real tools; KeySentry must import them natively with the exact same public key.
    func testNativeImportMatchesSSHKeygenForEveryCipherAndFormat() throws {
        let dir = try makeTempDir("native-import")
        let pass = "Fixture#Pass-\(UUID().uuidString.prefix(6))"
        var cases: [(label: String, args: [String], encrypted: Bool)] = []
        for cipher in ["aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes192-cbc", "aes256-cbc",
                       "3des-cbc", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
        {
            cases.append(("ed25519 \(cipher)", ["-t", "ed25519", "-Z", cipher, "-N", pass], true))
        }
        cases += [
            ("ecdsa-256 openssh", ["-t", "ecdsa", "-b", "256", "-N", pass], true),
            ("ecdsa-384 openssh", ["-t", "ecdsa", "-b", "384", "-N", pass], true),
            ("ecdsa-521 openssh", ["-t", "ecdsa", "-b", "521", "-N", pass], true),
            ("rsa-2048 openssh", ["-t", "rsa", "-b", "2048", "-N", pass], true),
            ("rsa PEM plain", ["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""], false),
            ("rsa PEM encrypted", ["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", pass], true),
            ("ecdsa-384 PEM encrypted", ["-t", "ecdsa", "-b", "384", "-m", "PEM", "-N", pass], true),
            ("ecdsa-521 PEM plain", ["-t", "ecdsa", "-b", "521", "-m", "PEM", "-N", ""], false),
            ("rsa PKCS8 encrypted", ["-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", pass], true),
            ("ecdsa-256 PKCS8 plain", ["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", ""], false),
            ("ecdsa-256 PKCS8 encrypted", ["-t", "ecdsa", "-b", "256", "-m", "PKCS8", "-N", pass], true),
        ]

        for (index, c) in cases.enumerated() {
            let keyURL = dir.appendingPathComponent("k\(index)")
            let gen = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-C", "fx"] + c.args + ["-f", keyURL.path], timeout: 60)
            XCTAssertEqual(gen.exitCode, 0, "\(c.label): \(gen.stderr)")
            let keyData = try Data(contentsOf: keyURL)
            let expectedBlob = try OpenSSHKeyCodec.parsePublicKeyLine(String(contentsOf: URL(fileURLWithPath: keyURL.path + ".pub"), encoding: .utf8)).blob

            do {
                let imported = try OpenSSHKeyCodec.importPrivateKey(keyData, passphrase: c.encrypted ? pass : nil)
                XCTAssertEqual(imported.publicKeyBlob, expectedBlob, c.label)
            } catch {
                XCTFail("\(c.label): \(error)")
            }
            if c.encrypted {
                assertImportFails(keyData, passphrase: "definitely-wrong", expecting: .wrongPassphrase, c.label)
                assertImportFails(keyData, passphrase: nil, expecting: .passphraseRequired, c.label)
            }
        }

        // chacha20-poly1305 is rejected with guidance instead of silently falling back to ssh-keygen.
        let chachaURL = dir.appendingPathComponent("chacha")
        _ = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-t", "ed25519", "-Z", "chacha20-poly1305@openssh.com", "-N", pass, "-f", chachaURL.path], timeout: 30)
        XCTAssertThrowsError(try OpenSSHKeyCodec.importPrivateKey(Data(contentsOf: chachaURL), passphrase: pass)) { error in
            guard case let SSHKeyCodecError.unsupportedKeyType(msg)? = error as? SSHKeyCodecError else { return XCTFail("\(error)") }
            XCTAssertTrue(msg.contains("aes256-ctr"), msg)
        }
    }

    /// Formats only OpenSSL produces: traditional DES-EDE3 PEM, PBES2 with HMAC-SHA256, and Ed25519 PKCS#8.
    func testNativeImportOfOpenSSLFixtures() throws {
        let dir = try makeTempDir("openssl")
        let pass = "OpenSSL#Pass42"
        func openssl(_ args: [String]) throws -> ProcessRunner.Output {
            try ProcessRunner.run("/usr/bin/env", arguments: ["openssl"] + args, timeout: 60)
        }
        guard (try? openssl(["version"]))?.exitCode == 0 else { throw XCTSkip("openssl not available") }

        let rsa = dir.appendingPathComponent("rsa.pem")
        XCTAssertEqual(try openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsa.path]).exitCode, 0)
        let ed = dir.appendingPathComponent("ed.pem")
        XCTAssertEqual(try openssl(["genpkey", "-algorithm", "ed25519", "-out", ed.path]).exitCode, 0)

        // Named-curve (OID) EC parameters, as written by OpenSSL; the expected key is read back from the output.
        let ec384 = dir.appendingPathComponent("ec384.pem")
        let fixtures: [(label: String, args: [String], source: URL, encrypted: Bool)] = [
            ("traditional DES-EDE3", ["rsa", "-in", rsa.path, "-traditional", "-des3", "-passout", "pass:\(pass)"], rsa, true),
            ("traditional AES-256", ["rsa", "-in", rsa.path, "-traditional", "-aes256", "-passout", "pass:\(pass)"], rsa, true),
            ("PKCS8 PBES2 SHA256", ["pkcs8", "-topk8", "-in", rsa.path, "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256", "-passout", "pass:\(pass)"], rsa, true),
            ("Ed25519 PKCS8 plain", ["pkey", "-in", ed.path], ed, false),
            ("EC P-384 named-curve PKCS8", ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], ec384, false),
            ("Ed25519 PKCS8 encrypted", ["pkcs8", "-topk8", "-in", ed.path, "-v2", "aes-128-cbc", "-passout", "pass:\(pass)"], ed, true),
        ]
        for f in fixtures {
            let out = try openssl(f.args)
            XCTAssertEqual(out.exitCode, 0, "\(f.label): \(out.stderr)")
            if f.source == ec384 {
                // ssh-keygen refuses private key files readable by others.
                FileManager.default.createFile(atPath: ec384.path, contents: Data(out.stdout.utf8), attributes: [.posixPermissions: 0o600])
            }
            // Expected public key: ssh-keygen for RSA; for Ed25519 (which macOS ssh-keygen can't read as PKCS#8)
            // the last 32 bytes of openssl's SubjectPublicKeyInfo DER are the raw public key.
            let expectedBlob: Data
            if f.source == ed {
                let spki = try ProcessRunner.run("/bin/sh", arguments: ["-c", "openssl pkey -in '\(ed.path)' -pubout -outform DER | base64"], timeout: 30)
                var w = SSHWireWriter()
                w.writeString("ssh-ed25519")
                try w.writeData(XCTUnwrap(Data(base64Encoded: spki.stdout.trimmingCharacters(in: .whitespacesAndNewlines))?.suffix(32)))
                expectedBlob = w.data
            } else {
                let expected = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-y", "-f", f.source.path], timeout: 30)
                XCTAssertEqual(expected.exitCode, 0, f.label)
                expectedBlob = try OpenSSHKeyCodec.parsePublicKeyLine(expected.stdout).blob
            }
            do {
                let imported = try OpenSSHKeyCodec.importPrivateKey(Data(out.stdout.utf8), passphrase: f.encrypted ? pass : nil)
                XCTAssertEqual(imported.publicKeyBlob, expectedBlob, f.label)
            } catch {
                XCTFail("\(f.label): \(error)")
            }
            if f.encrypted {
                assertImportFails(Data(out.stdout.utf8), passphrase: "wrong-pass", expecting: .wrongPassphrase, f.label)
            }
        }
    }

    /// Native export must be readable by real ssh-keygen; native RSA generation must be a valid OpenSSH key.
    func testNativeExportAndRSAGenerationInteroperateWithSSHKeygen() throws {
        let dir = try makeTempDir("native-export")
        let pass = "Export#Native99"
        for material in try [
            OpenSSHKeyCodec.generateEd25519(comment: "x-ed"),
            OpenSSHKeyCodec.generateECDSAP256(comment: "x-ec"),
            OpenSSHKeyCodec.generateRSA(bits: 2048, comment: "x-rsa"),
        ] {
            let exported = try OpenSSHKeyCodec.exportHighStrengthOpenSSHPrivateKey(unencryptedOpenSSHPEM: material.normalizedOpenSSHPEM, passphrase: pass)
            let url = dir.appendingPathComponent(material.comment)
            FileManager.default.createFile(atPath: url.path, contents: exported, attributes: [.posixPermissions: 0o600])

            let meta = try OpenSSHKeyCodec.inspectPrivateKeyData(exported)
            XCTAssertTrue(meta.formatDescription.contains("aes256-gcm@openssh.com/bcrypt"), meta.formatDescription)
            let derived = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-y", "-P", pass, "-f", url.path], timeout: 30)
            XCTAssertEqual(derived.exitCode, 0, "\(material.comment): \(derived.stderr)")
            XCTAssertEqual(try OpenSSHKeyCodec.parsePublicKeyLine(derived.stdout).blob, material.publicKeyBlob, material.comment)
            XCTAssertEqual(try OpenSSHKeyCodec.importPrivateKey(exported, passphrase: pass).publicKeyBlob, material.publicKeyBlob)

            // The vault's unencrypted form must itself be a valid OpenSSH key.
            let plainURL = dir.appendingPathComponent("\(material.comment).plain")
            FileManager.default.createFile(atPath: plainURL.path, contents: material.normalizedOpenSSHPEM, attributes: [.posixPermissions: 0o600])
            let plain = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-y", "-f", plainURL.path], timeout: 30)
            XCTAssertEqual(try OpenSSHKeyCodec.parsePublicKeyLine(plain.stdout).blob, material.publicKeyBlob, material.comment)
        }
    }

    /// Unencrypted legacy PEM keys must be identified exactly (curve + fingerprint) so the scanner can tell they
    /// are already in the vault; previously every "EC PRIVATE KEY" was reported as P-256 without a fingerprint.
    func testRiskScannerIdentifiesLegacyPEMKeysPrecisely() throws {
        let dir = try makeTempDir("scan-legacy")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let ecURL = sshDir.appendingPathComponent("id_ecdsa_legacy")
        let rsaURL = sshDir.appendingPathComponent("id_rsa_legacy")
        for (url, args) in [(ecURL, ["-t", "ecdsa", "-b", "384"]), (rsaURL, ["-t", "rsa", "-b", "3072"])] {
            let gen = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-m", "PEM", "-N", ""] + args + ["-f", url.path], timeout: 60)
            XCTAssertEqual(gen.exitCode, 0, gen.stderr)
        }

        let ec = try OpenSSHKeyCodec.importPrivateKey(Data(contentsOf: ecURL))
        let vault = VaultPayload(keys: [ManagedSSHKey(
            name: "legacy-ec",
            algorithm: ec.algorithm,
            fingerprintSHA256: ec.fingerprintSHA256,
            publicKeyLine: ec.publicKeyLine,
            publicKeyBlob: ec.publicKeyBlob,
            privateKeyOpenSSH: ec.normalizedOpenSSHPEM
        )])
        let report = RiskScanner.scan(sshDirectory: sshDir, vaultPayload: vault)

        let ecFound = try XCTUnwrap(report.localPrivateKeys.first { $0.fileName == "id_ecdsa_legacy" })
        XCTAssertEqual(ecFound.metadata.algorithm, .ecdsaP384)
        XCTAssertEqual(ecFound.metadata.fingerprintSHA256, ec.fingerprintSHA256)
        XCTAssertTrue(ecFound.alreadyInVault)
        // /var is a symlink to /private/var; the directory listing returns the resolved form.
        let resolvedECPath = ecURL.resolvingSymlinksInPath().path
        XCTAssertTrue(report.findings.contains {
            if case let .shredPlaintextFile(item) = $0.action { return item.fileURL.resolvingSymlinksInPath().path == resolvedECPath }
            return false
        })

        let rsaFound = try XCTUnwrap(report.localPrivateKeys.first { $0.fileName == "id_rsa_legacy" })
        XCTAssertEqual(rsaFound.metadata.algorithm, .rsa(bits: 3072))
        XCTAssertNotNil(rsaFound.metadata.fingerprintSHA256)
        XCTAssertFalse(rsaFound.alreadyInVault)
    }

    func testGlobalIdentityAgentIsOptIn() throws {
        let dir = try makeTempDir("global-agent")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        let host = ManagedHost(alias: "rn", hostName: "10.0.0.1")
        let confURL = sshDir.appendingPathComponent("config.d/keysentry.conf")
        func sync(_ global: Bool?) throws -> String {
            if let global {
                try SSHConfigManager.syncManagedConfig(keys: [], hosts: [host], sshDirectory: sshDir, pubDirectory: dir.appendingPathComponent("pub"),
                                                       agentSocketURL: dir.appendingPathComponent("a.sock"), enableGlobalIdentityAgent: global)
            } else {
                try SSHConfigManager.syncManagedConfig(keys: [], hosts: [host], sshDirectory: sshDir, pubDirectory: dir.appendingPathComponent("pub"),
                                                       agentSocketURL: dir.appendingPathComponent("a.sock"))
            }
            return try String(contentsOf: confURL, encoding: .utf8)
        }
        let byDefault = try sync(nil)
        XCTAssertFalse(byDefault.contains("Match final"), "global takeover must be opt-in")
        XCTAssertTrue(byDefault.contains("Host rn"))
        XCTAssertTrue(byDefault.contains("IdentityAgent "), "managed hosts still use the KeySentry agent")
        XCTAssertTrue(try sync(true).contains("Match final"))
        XCTAssertFalse(try sync(false).contains("Match final"))
    }

    func testScopedTakeoverMatchesAliasAndAddressInOpenSSH() throws {
        let dir = try makeTempDir("scoped-agent")
        let sshDir = dir.appendingPathComponent(".ssh")
        let main = sshDir.appendingPathComponent("config")
        let socket = dir.appendingPathComponent("a.sock")
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        try Data("Host repo.example\n    Port 443\n    User git\n".utf8).write(to: main)
        let material = try OpenSSHKeyCodec.generateEd25519(comment: "scoped")
        let key = ManagedSSHKey(name: "Scoped", algorithm: material.algorithm,
                                fingerprintSHA256: material.fingerprintSHA256, publicKeyLine: material.publicKeyLine,
                                publicKeyBlob: material.publicKeyBlob, privateKeyOpenSSH: material.normalizedOpenSSHPEM)
        let managed = ManagedHost(alias: "work", hostName: "repo.example", user: "deploy", port: 2222, keyID: key.id)
        let shared = [
            ManagedHost(alias: "one", hostName: "shared.example", user: "one"),
            ManagedHost(alias: "two", hostName: "shared.example", user: "two"),
        ]
        try SSHConfigManager.syncManagedConfig(keys: [key], hosts: [managed] + shared, sshDirectory: sshDir,
                                               pubDirectory: dir.appendingPathComponent("pub"), agentSocketURL: socket)
        let original = try Data(contentsOf: main)
        try (Data((SSHConfigManager.managedIncludeDirective(sshDirectory: sshDir) + "\n").utf8) + original).write(to: main)
        func effectiveOptions(for host: String) throws -> String {
            let result = try ProcessRunner.run("/usr/bin/ssh", arguments: ["-G", "-F", main.path, "--", host], timeout: 5)
            XCTAssertEqual(result.exitCode, 0, result.stderr)
            return result.stdout
        }

        let alias = try effectiveOptions(for: "work")
        XCTAssertTrue(alias.contains("hostname repo.example"))
        XCTAssertTrue(alias.contains("user deploy"))
        XCTAssertTrue(alias.contains("port 2222"))
        let address = try effectiveOptions(for: "repo.example")
        XCTAssertTrue(address.contains("user git"))
        XCTAssertTrue(address.contains("port 443"))
        for effective in [alias, address] {
            XCTAssertTrue(effective.contains("identityagent \(socket.path)"))
            XCTAssertTrue(effective.contains("identityfile \(dir.path)/pub/\(key.id.uuidString).pub"))
        }
        for host in ["other.example", "shared.example"] {
            XCTAssertFalse(try effectiveOptions(for: host).contains("identityagent \(socket.path)"))
        }
    }

    func testKnownHostsRemovalKeepsSymlinkAndDiscoverySkipsTrustMarkers() throws {
        let dir = try makeTempDir("known-removal")
        let backups = try makeTempDir("known-removal-backups")
        let realFile = dir.appendingPathComponent("trust.txt")
        let knownHosts = dir.appendingPathComponent("known_hosts")
        let key = try OpenSSHKeyCodec.generateEd25519().publicKeyLine
        // Only real host-key lines name servers to offer; markers, hashes and malformed lines must be skipped.
        let untouched = """
        [repo.example]:443 \(key)
        @cert-authority ca.example \(key)
        @revoked revoked.example \(key)
        @unknown-marker marker.example \(key)
        malformed.example ssh-ed25519 not-a-key
        |1|hash|hash \(key)
        """
        let original = "# comment\r\nREPO.EXAMPLE,keep.example \(key)\r\nold.example \(key)\r\n" + untouched
        try Data(original.utf8).write(to: realFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: realFile.path)
        try FileManager.default.createSymbolicLink(at: knownHosts, withDestinationURL: realFile)

        let old = try XCTUnwrap(KnownHostEndpoint(host: "old.example"))
        let snapshot = try KnownHostsFile.load(from: knownHosts)
        XCTAssertThrowsError(try snapshot.removeHost(old, fromRecords: [2], backupTo: backups), "line 2 does not name old.example")
        XCTAssertThrowsError(try snapshot.removeHost(old, fromRecords: [99], backupTo: backups))
        try snapshot.removeHost(old, fromRecords: [3], backupTo: backups)
        XCTAssertThrowsError(try snapshot.removeHost(old, fromRecords: [3], backupTo: backups), "a stale snapshot must not write again")
        XCTAssertEqual(try String(contentsOf: realFile, encoding: .utf8),
                       "# comment\r\nREPO.EXAMPLE,keep.example \(key)\r\n" + untouched)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: knownHosts.path), realFile.path)
        let attributes = try FileManager.default.attributesOfItem(atPath: realFile.path)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o600)
        // The write lock belongs to KeySentry's backup directory; nothing extra may appear next to known_hosts.
        XCTAssertEqual(try Set(FileManager.default.contentsOfDirectory(atPath: dir.path)), ["known_hosts", "trust.txt"])

        let remaining = RemoteSSHTools.discoverKnownHostTargets(sshDirectory: dir, includeConfigOnlyTargets: false)
        XCTAssertEqual(Set(remaining.map(\.address)), ["repo.example", "keep.example", "[repo.example]:443"])
    }

    func testKnownHostRemovalDropsOnlyTheEndpointsPatternsAndBacksUpExactBytes() throws {
        let dir = try makeTempDir("known-host-scoped")
        let url = dir.appendingPathComponent("known_hosts")
        let backups = dir.appendingPathComponent("backups")
        let firstKey = try OpenSSHKeyCodec.generateEd25519().publicKeyLine
        let secondKey = try OpenSSHKeyCodec.generateEd25519().publicKeyLine
        let endpoint = try XCTUnwrap(KnownHostEndpoint(host: "private.example", port: 2222))
        let salt = Data(repeating: 0x2B, count: 20)
        let hash = HMAC<Insecure.SHA1>.authenticationCode(for: Data(endpoint.address.utf8), using: SymmetricKey(data: salt))
        let hashed = "|1|\(salt.base64EncodedString())|\(Data(hash).base64EncodedString())"
        let shared = "[PRIVATE.example]:2222,alias.example \(firstKey) shared-comment\r\n"
        let hashedLine = "\(hashed) \(secondKey)\r\n"
        let protected = "@revoked [private.example]:2222 \(secondKey)\r\n@cert-authority *.example \(secondKey)"
        let original = Data(("# keep\r\n" + shared + hashedLine + protected).utf8)
        try original.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)

        let snapshot = try KnownHostsFile.load(from: url)
        XCTAssertEqual(snapshot.records.map(\.kind), [.hostKey, .hostKey, .revoked, .authority])
        XCTAssertThrowsError(try snapshot.removeHost(endpoint, fromRecords: [4], backupTo: backups),
                             "a revocation must never be removable through this path")
        let backup = try snapshot.removeHost(endpoint, fromRecords: [2, 3], backupTo: backups)
        XCTAssertEqual(try Data(contentsOf: backup), original)
        // Other hosts and the comment on a shared line keep their trust; a line left without patterns is dropped.
        let updated = Data(("# keep\r\nalias.example \(firstKey) shared-comment\r\n" + protected).utf8)
        XCTAssertEqual(try Data(contentsOf: url), updated)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, 0o600)
    }

    /// Choosing the wrong file is the most common import mistake; each kind gets a specific next step.
    func testImportNamesCommonWrongFiles() throws {
        let dir = try makeTempDir("wrong-import")
        let key = dir.appendingPathComponent("id_test")
        let ca = dir.appendingPathComponent("ca")
        for path in [key, ca] {
            let result = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-t", "ed25519", "-N", "", "-f", path.path], timeout: 10)
            XCTAssertEqual(result.exitCode, 0, result.stderr)
        }
        let signed = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-s", ca.path, "-I", "fixture", key.path + ".pub"], timeout: 10)
        XCTAssertEqual(signed.exitCode, 0, signed.stderr)
        // ssh-keygen cannot write Ed25519 public keys as PKCS#8, so that fixture uses ECDSA.
        let ecdsa = dir.appendingPathComponent("id_ecdsa")
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-t", "ecdsa", "-N", "", "-f", ecdsa.path], timeout: 10).exitCode, 0)
        func exported(_ format: String, from source: URL) throws -> Data {
            let result = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-e", "-m", format, "-f", source.path + ".pub"], timeout: 10)
            XCTAssertEqual(result.exitCode, 0, result.stderr)
            return Data(result.stdout.utf8)
        }
        let cases: [(String, Data, String)] = try [
            ("public key", Data(contentsOf: URL(fileURLWithPath: key.path + ".pub")), "公钥"),
            ("authorized_keys line", Data("command=\"true\" \(String(contentsOfFile: key.path + ".pub", encoding: .utf8))".utf8), "公钥"),
            ("RFC 4716 public key", exported("RFC4716", from: key), "公钥"),
            ("PEM public key", exported("PKCS8", from: ecdsa), "公钥"),
            ("certificate", Data(contentsOf: URL(fileURLWithPath: key.path + "-cert.pub")), "-cert.pub"),
            ("PuTTY key", Data("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n".utf8), "PuTTYgen"),
            ("binary file", Data([0x30, 0x82, 0xFF, 0xFE, 0x00, 0x01]), "PEM"),
        ]
        for (label, data, hint) in cases {
            XCTAssertThrowsError(try OpenSSHKeyCodec.importPrivateKey(data), label) { error in
                guard case SSHKeyCodecError.notAPrivateKey = error else { return XCTFail("\(label): \(error)") }
                XCTAssertTrue(error.localizedDescription.contains(hint), "\(label): \(error.localizedDescription)")
            }
        }
        // The real private key still imports, and unknown text keeps the generic message.
        XCTAssertNoThrow(try OpenSSHKeyCodec.importPrivateKey(Data(contentsOf: key)))
        XCTAssertThrowsError(try OpenSSHKeyCodec.importPrivateKey(Data("just some notes".utf8))) { error in
            XCTAssertEqual(error as? SSHKeyCodecError, .invalidPEM)
        }
    }

    /// Retiring a rotated key must also revoke it on servers. The generated command is executed for real by
    /// /bin/sh against a temporary HOME: it removes every line carrying the old key and nothing else.
    func testRevokeCommandRemovesOnlyTheOldKeyAndKeepsABackup() throws {
        let home = try makeTempDir("revoke-home")
        let sshDir = home.appendingPathComponent(".ssh")
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let old = try OpenSSHKeyCodec.generateEd25519(comment: "old")
        let kept = try OpenSSHKeyCodec.generateEd25519(comment: "kept")
        let authorized = sshDir.appendingPathComponent("authorized_keys")
        let original = """
        # team keys
        \(old.publicKeyLine)
        \(kept.publicKeyLine)
        no-port-forwarding,command="true" \(old.publicKeyLine)
        """ + "\n"
        try Data(original.utf8).write(to: authorized)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: authorized.path)

        let command = RemoteSSHTools.revokeRemoteCommand(publicKeyLine: old.publicKeyLine)
        var environment = ProcessInfo.processInfo.environment
        environment["HOME"] = home.path
        let result = try ProcessRunner.run("/bin/sh", arguments: ["-c", command], environment: environment, timeout: 10)
        XCTAssertEqual(result.exitCode, 0, result.stderr)
        XCTAssertTrue(result.stdout.contains("2"), result.stdout)
        XCTAssertEqual(try String(contentsOf: authorized, encoding: .utf8), "# team keys\n\(kept.publicKeyLine)\n")
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: authorized.path)[.posixPermissions] as? Int, 0o600)
        XCTAssertEqual(try String(contentsOf: sshDir.appendingPathComponent("authorized_keys.keysentry-bak"), encoding: .utf8), original)

        // Running it again is harmless, and a server without authorized_keys is left alone.
        XCTAssertEqual(try ProcessRunner.run("/bin/sh", arguments: ["-c", command], environment: environment, timeout: 10).exitCode, 0)
        try FileManager.default.removeItem(at: authorized)
        XCTAssertEqual(try ProcessRunner.run("/bin/sh", arguments: ["-c", command], environment: environment, timeout: 10).exitCode, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: authorized.path))

        let snippet = RemoteSSHTools.revokeCommandSnippet(publicKeyLine: old.publicKeyLine, user: "deploy", host: "srv.example", port: 2222)
        XCTAssertTrue(snippet.hasPrefix("ssh -p 2222 -- 'deploy@srv.example' "), snippet)
        // The quoted remote part must reach the remote shell intact: run it locally in place of ssh.
        try Data("\(old.publicKeyLine)\n\(kept.publicKeyLine)\n".utf8).write(to: authorized)
        let local = "sh -c " + snippet.dropFirst("ssh -p 2222 -- 'deploy@srv.example' ".count)
        XCTAssertEqual(try ProcessRunner.run("/bin/sh", arguments: ["-c", local], environment: environment, timeout: 10).exitCode, 0)
        XCTAssertEqual(try String(contentsOf: authorized, encoding: .utf8), "\(kept.publicKeyLine)\n")
        XCTAssertEqual(GitHostCatalog.sshKeySettings(forHost: "github.com")?.url?.absoluteString, "https://github.com/settings/keys")
        XCTAssertNil(GitHostCatalog.sshKeySettings(forHost: "gitlab.com")?.url, "unverified URL must not be linked")
        XCTAssertNotNil(GitHostCatalog.sshKeySettings(forHost: "gitlab.com")?.instruction)
        XCTAssertNil(GitHostCatalog.sshKeySettings(forHost: "srv.example"))
    }

    /// People paste whole destinations into the host field; split them instead of saving a broken HostName.
    func testPastedDestinationIsSplitAndUserInHostNameIsRejected() throws {
        let cases: [(String, String?, String, Int?)] = [
            ("root@1.2.3.4", "root", "1.2.3.4", nil),
            ("root@1.2.3.4:2222", "root", "1.2.3.4", 2222),
            ("ssh://deploy@srv.example:2200", "deploy", "srv.example", 2200),
            ("ssh -p 2222 root@1.2.3.4", "root", "1.2.3.4", 2222),
            ("  ssh -l admin -p 8022 box.example  ", "admin", "box.example", 8022),
            ("git@[2001:db8::1]:22", "git", "2001:db8::1", 22),
        ]
        for (input, user, host, port) in cases {
            let parsed = try XCTUnwrap(ProcessInspector.parseDestinationInput(input), input)
            XCTAssertEqual(parsed.user, user, input)
            XCTAssertEqual(parsed.host, host, input)
            XCTAssertEqual(parsed.port, port, input)
        }
        // Plain hosts (including bare IPv6) are left for the user to keep typing.
        for plain in ["1.2.3.4", "srv.example", "2001:db8::1", "ssh"] {
            XCTAssertNil(ProcessInspector.parseDestinationInput(plain), plain)
        }

        XCTAssertThrowsError(try ManagedHost(alias: "web", hostName: "root@1.2.3.4", user: "root").validate()) { error in
            XCTAssertEqual(error as? HostValidationError, .userInHostName("root@1.2.3.4"))
            XCTAssertTrue(error.localizedDescription.contains("用户名"))
        }
        // A user name itself may contain @ (directory accounts such as user@corp).
        XCTAssertNoThrow(try ManagedHost(alias: "web", hostName: "srv.example", user: "user@corp").validate())
        XCTAssertThrowsError(try ManagedHost(alias: "web", hostName: "-oProxyCommand", user: "root").validate()) { error in
            XCTAssertTrue(error.localizedDescription.contains("主机地址"), error.localizedDescription)
        }
    }

    func testKnownHostsClassifiesHostCertificates() throws {
        let dir = try makeTempDir("known-host-cert")
        let ca = dir.appendingPathComponent("ca")
        let host = dir.appendingPathComponent("host")
        for key in [ca, host] {
            let result = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-t", "ed25519", "-N", "", "-f", key.path], timeout: 10)
            XCTAssertEqual(result.exitCode, 0, result.stderr)
        }
        let result = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: [
            "-q", "-s", ca.path, "-I", "known-host-fixture", "-h", "-n", "repo.example", host.path + ".pub",
        ], timeout: 10)
        XCTAssertEqual(result.exitCode, 0, result.stderr)
        let cert = try String(contentsOf: dir.appendingPathComponent("host-cert.pub"), encoding: .utf8)
        XCTAssertThrowsError(try OpenSSHKeyCodec.parseCertificateLine(cert), "only user certificates are imported as keys")
        let url = dir.appendingPathComponent("known_hosts")
        try Data(("repo.example " + cert).utf8).write(to: url)
        let record = try XCTUnwrap(KnownHostsFile.load(from: url).records.first)
        XCTAssertEqual(record.kind, .certificate)
        XCTAssertNotNil(record.fingerprint)
    }

    func testKnownHostComparisonSeparatesDifferentKeysFromAlgorithmsNotObserved() throws {
        let endpoint = try XCTUnwrap(KnownHostEndpoint(recordHost: "[host.example]:2222"))
        XCTAssertNil(KnownHostEndpoint(host: "host.example,other.example"))
        XCTAssertNil(KnownHostEndpoint(host: "-option"))
        XCTAssertEqual(KnownHostEndpoint(host: "2001:0db8::1")?.host, "2001:db8::1")
        let current = try OpenSSHKeyCodec.generateEd25519()
        let previous = try OpenSSHKeyCodec.generateEd25519()
        let other = try OpenSSHKeyCodec.generateECDSAP256()
        let salt = Data(repeating: 0x37, count: 20)
        let digest = HMAC<Insecure.SHA1>.authenticationCode(for: Data(endpoint.address.utf8), using: SymmetricKey(data: salt))
        let hashed = "|1|\(salt.base64EncodedString())|\(Data(digest).base64EncodedString())"
        let local = KnownHostsFile.parse(Data("""
        \(hashed) \(current.publicKeyLine)
        \(endpoint.address) \(previous.publicKeyLine)
        \(endpoint.address) \(other.publicKeyLine)
        @revoked host.example \(current.publicKeyLine)
        @revoked [*.example]:2222,![host.example]:2222 \(current.publicKeyLine)
        """.utf8))
        let output = "\(endpoint.address) \(current.publicKeyLine)\n"
        let comparison = RemoteSSHTools.compareKnownHostKeys(at: endpoint, local: local, scanOutput: output)
        XCTAssertEqual(comparison.remoteKeys.map(\.status), [.matches])
        XCTAssertEqual(comparison.localKeys.map(\.status), [.matches, .different, .notObserved])
        XCTAssertEqual(comparison.staleRecordIDs, [2], "only the exact, disagreeing host-key line is offered for removal")
        let wildcard = KnownHostsFile.parse(Data("[*.example]:2222 \(previous.publicKeyLine)\n".utf8))
        let viaWildcard = RemoteSSHTools.compareKnownHostKeys(at: endpoint, local: wildcard, scanOutput: output)
        XCTAssertEqual(viaWildcard.localKeys.map(\.status), [.different])
        XCTAssertTrue(viaWildcard.staleRecordIDs.isEmpty, "a wildcard also covers other hosts, so it is left to the user")
        let revoked = KnownHostsFile.parse(Data("@revoked [*.example]:2222 \(current.publicKeyLine)\n".utf8))
        let afterRevocation = RemoteSSHTools.compareKnownHostKeys(at: endpoint, local: local + revoked, scanOutput: output)
        XCTAssertEqual(afterRevocation.remoteKeys.map(\.status), [.revoked])
        XCTAssertTrue(afterRevocation.staleRecordIDs.isEmpty, "a revoked key must not unlock record removal")

        // Trust is per host *and* port: records for the same host on another port explain a first-connection failure.
        let portSalt = Data(repeating: 0x41, count: 20)
        let portDigest = HMAC<Insecure.SHA1>.authenticationCode(for: Data("host.example".utf8), using: SymmetricKey(data: portSalt))
        let hashedDefaultPort = "|1|\(portSalt.base64EncodedString())|\(Data(portDigest).base64EncodedString())"
        let otherPorts = KnownHostsFile.parse(Data("""
        HOST.example,unrelated.example \(previous.publicKeyLine)
        [host.example]:443 \(previous.publicKeyLine)
        \(hashedDefaultPort) \(other.publicKeyLine)
        @revoked [host.example]:8022 \(previous.publicKeyLine)
        """.utf8))
        let firstContact = RemoteSSHTools.compareKnownHostKeys(at: endpoint, local: otherPorts, scanOutput: output)
        XCTAssertTrue(firstContact.localKeys.isEmpty)
        XCTAssertEqual(firstContact.otherPortAddresses, ["[host.example]:443", "host.example"])
        XCTAssertTrue(comparison.otherPortAddresses.isEmpty)
        let empty = RemoteSSHTools.compareKnownHostKeys(at: endpoint, local: local, scanOutput: "")
        XCTAssertTrue(empty.remoteKeys.isEmpty)
        XCTAssertTrue(empty.localKeys.allSatisfy { $0.status == .notObserved })
    }

    func testDetectsConflictingAgentConfiguration() throws {
        let home = try makeTempDir("conflicts")
        let sshDir = home.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir.appendingPathComponent("config.d"), withIntermediateDirectories: true)
        let ourSocket = home.appendingPathComponent(".keysentry/agent.sock")
        let opSocket = home.appendingPathComponent("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
        try FileManager.default.createDirectory(at: opSocket.deletingLastPathComponent(), withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: opSocket.path, contents: Data())

        try Data("""
        Include \(sshDir.path)/config.d/keysentry.conf
        Include extra.conf

        Host work-*
            HostName 10.0.0.1
            IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"

        Host *
          # IdentityAgent commented-out lines are ignored
          ServerAliveInterval 30
        """.utf8).write(to: sshDir.appendingPathComponent("config"))
        try Data("Host *\n    IdentityAgent \(ourSocket.path)\n".utf8).write(to: sshDir.appendingPathComponent("config.d/keysentry.conf"))
        try Data("Match host gpg-*\n    IdentityAgent=~/.gnupg/S.gpg-agent.ssh\n".utf8).write(to: sshDir.appendingPathComponent("extra.conf"))
        try Data("export PATH=/bin\nexport SSH_AUTH_SOCK=~/Library/Group\\ Containers/x/agent.sock\n".utf8).write(to: home.appendingPathComponent(".zshrc"))

        let conflicts = SSHConfigManager.detectAgentConflicts(homeDirectory: home, sshDirectory: sshDir, agentSocketURL: ourSocket)
        let rendered = conflicts.map { "\($0.location) | \($0.detail)" }.joined(separator: "\n")

        XCTAssertTrue(conflicts.contains { $0.location.hasSuffix("config:6") && $0.detail.contains("Host work-*") && $0.detail.contains("1password") }, rendered)
        XCTAssertTrue(conflicts.contains { $0.location.hasSuffix("extra.conf:2") && $0.detail.contains("Match host gpg-*") }, rendered)
        XCTAssertTrue(conflicts.contains { $0.location.hasSuffix(".zshrc:2") && $0.detail.contains("SSH_AUTH_SOCK") }, rendered)
        XCTAssertTrue(conflicts.contains { $0.detail.contains("1Password") && $0.location.contains("agent.sock") }, rendered)
        XCTAssertFalse(conflicts.contains { $0.location.contains("keysentry.conf") }, "our own managed file is not a conflict:\n\(rendered)")
        XCTAssertFalse(rendered.contains("commented-out"))
    }

    private func assertImportFails(_ data: Data, passphrase: String?, expecting expected: SSHKeyCodecError, _ label: String, line: UInt = #line) {
        do {
            _ = try OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase)
            XCTFail("\(label): import should fail with \(expected)", line: line)
        } catch let error as SSHKeyCodecError {
            XCTAssertEqual(String(describing: error), String(describing: expected), label, line: line)
        } catch {
            XCTFail("\(label): unexpected \(error)", line: line)
        }
    }

    // MARK: - 7. Signature Verification & session-bind@openssh.com

    func testInMemorySignaturesVerifyForEveryAlgorithm() throws {
        let message = Data("session-identifier".utf8)
        let materials = try [
            OpenSSHKeyCodec.generateEd25519(comment: "ed"),
            OpenSSHKeyCodec.generateECDSAP256(comment: "ec"),
            OpenSSHKeyCodec.generateRSA(bits: 2048, comment: "rsa"),
        ]
        for material in materials {
            // RSA: 0x04 = rsa-sha2-512; ignored for other algorithms.
            let sig = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: material.normalizedOpenSSHPEM, dataToSign: message, flags: 0x04)
            XCTAssertTrue(SSHSignatureVerifier.verify(signatureBlob: sig, for: message, publicKeyBlob: material.publicKeyBlob), "\(material.algorithm)")
            XCTAssertFalse(SSHSignatureVerifier.verify(signatureBlob: sig, for: Data("tampered".utf8), publicKeyBlob: material.publicKeyBlob), "\(material.algorithm)")
        }
        // A signature from one key must not verify under another.
        let other = try OpenSSHKeyCodec.generateEd25519()
        let sig = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: materials[0].normalizedOpenSSHPEM, dataToSign: message, flags: 0)
        XCTAssertFalse(SSHSignatureVerifier.verify(signatureBlob: sig, for: message, publicKeyBlob: other.publicKeyBlob))
    }

    func testSessionBoundApprovalScopingAndForwardingDetection() async throws {
        let dir = try makeTempDir("bind")
        let sockURL = dir.appendingPathComponent("a.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }

        let userKey = try OpenSSHKeyCodec.generateEd25519(comment: "user")
        var managed = ManagedSSHKey(
            name: "Scoped",
            algorithm: userKey.algorithm,
            fingerprintSHA256: userKey.fingerprintSHA256,
            publicKeyLine: userKey.publicKeyLine,
            publicKeyBlob: userKey.publicKeyBlob,
            privateKeyOpenSSH: userKey.normalizedOpenSSHPEM,
            approvalPolicy: .approveForMinutes(5)
        )
        let prompts = ApprovalRecorder()
        await server.coordinator.setHandlers(
            approval: { req in
                prompts.record(req)
                try? await Task.sleep(for: .milliseconds(200)) // keep the prompt open so parallel requests overlap
                return .approveForMinutes(5)
            },
            audit: { _ in }
        )
        await server.coordinator.updateKeys([managed], unlocked: true)

        let hostA = try OpenSSHKeyCodec.generateEd25519()
        let hostB = try OpenSSHKeyCodec.generateECDSAP256()

        // 1. Only a verified caller can share the in-flight approval for host A.
        async let first = Self.signOverBoundConnection(sockURL, host: hostA, userKey: userKey)
        async let second = Self.signOverBoundConnection(sockURL, host: hostA, userKey: userKey)
        let (r1, r2) = try await (first, second)
        XCTAssertEqual(r1, 14)
        XCTAssertEqual(r2, 14)
        let hostAPrompts = prompts.last?.caller.verifiedIdentity == nil ? 2 : 1
        XCTAssertEqual(prompts.count, hostAPrompts)
        XCTAssertEqual(prompts.last?.caller.boundHostKeyFingerprint, hostA.fingerprintSHA256)
        XCTAssertFalse(prompts.last?.caller.isForwarded ?? true)

        // 2. The approval for host A must not cover host B.
        let reply1 = try await Self.signOverBoundConnection(sockURL, host: hostB, userKey: userKey)
        XCTAssertEqual(reply1, 14)
        XCTAssertEqual(prompts.count, hostAPrompts + 1)

        // 3. Forwarded agent (bind hop1 forwarding, then hop2): always prompts, even with a cached approval
        //    and even under "auto while unlocked".
        managed.approvalPolicy = .autoWhileUnlocked
        await server.coordinator.updateKeys([managed], unlocked: true)
        let reply2 = try await Self.signOverBoundConnection(sockURL, host: hostA, userKey: userKey, forwardedVia: hostB)
        XCTAssertEqual(reply2, 14)
        XCTAssertEqual(prompts.count, hostAPrompts + 2)
        XCTAssertTrue(prompts.last?.caller.isForwarded ?? false)
        XCTAssertEqual(prompts.last?.policy, .alwaysAsk, "forwarded requests must not offer a cached approval")

        // 4. Signing on the forwarding hop's own session is refused outright (no prompt).
        let reply3 = try await Self.signOverBoundConnection(sockURL, host: hostB, userKey: userKey, bindAsForwarding: true)
        XCTAssertEqual(reply3, 5)
        // 5. Session-ID mismatch with the bound session is refused.
        let reply4 = try await Self.signOverBoundConnection(sockURL, host: hostA, userKey: userKey, signedSessionID: Data("other".utf8))
        XCTAssertEqual(reply4, 5)
        // 6. A bind whose host-key signature does not verify is rejected.
        let reply5 = try await Self.signOverBoundConnection(sockURL, host: hostA, userKey: userKey, corruptBind: true)
        XCTAssertEqual(reply5, 5)
        XCTAssertEqual(prompts.count, hostAPrompts + 2)
    }

    func testBackgroundGitIsLimitedToOneLaunch() throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        var launch = BackgroundGitSession()
        launch.setEnabled(true, for: key)
        let encoded = try JSONEncoder().encode(launch.applying(to: key))
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertNil(fields["allowsBackgroundGit"])
        let reopened = try JSONDecoder().decode(ManagedSSHKey.self, from: encoded)
        XCTAssertFalse(reopened.allowsBackgroundGit)
        XCTAssertTrue(launch.applying(to: reopened).allowsBackgroundGit)
        let restarted = BackgroundGitSession().applying(to: reopened)
        XCTAssertFalse(restarted.allowsBackgroundGit)
        XCTAssertEqual(restarted.approvalPolicy, .approveForMinutes(5))
        var replacement = try approvalTestKey(policy: .alwaysAsk)
        replacement.id = key.id
        XCTAssertFalse(launch.contains(replacement))
        launch.revoke(key.id)
        XCTAssertFalse(launch.contains(reopened))

        for policy in [ApprovalPolicy.autoWhileUnlocked, .approveForMinutes(30), .alwaysAsk] {
            fields["approvalPolicy"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(policy))
            fields["allowsBackgroundGit"] = true
            let migrated = try JSONDecoder().decode(ManagedSSHKey.self, from: JSONSerialization.data(withJSONObject: fields))
            XCTAssertFalse(migrated.allowsBackgroundGit)
            XCTAssertEqual(migrated.approvalPolicy, policy == .alwaysAsk ? .alwaysAsk : .approveForMinutes(5))
        }
    }

    func testBackgroundGitWhileLocked() async throws {
        var key = try approvalTestKey(policy: .alwaysAsk)
        var launch = BackgroundGitSession()
        launch.setEnabled(true, for: key)
        key = launch.applying(to: key)
        let other = try approvalTestKey(policy: .autoWhileUnlocked)
        let coordinator = SSHAgentCoordinator(unlockWaitTimeout: .milliseconds(100))
        await coordinator.setHandlers(approval: { _ in XCTFail("unexpected approval"); return .deny }, audit: nil, unlockRequest: { _ in XCTFail("unexpected unlock") })
        let binding = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        let hop = SessionBinding(hostKeyBlob: Data([2]), sessionID: Data([3]), isForwarding: true)
        func caller(_ command: String, options: [String] = []) -> AgentCallerInfo {
            var value = ProcessInspector.inspect(argv: ["/usr/bin/ssh"] + options + ["git@host.example", command], parentChain: ["ssh", "git"])
            value.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
            return value
        }
        let fetch = caller("git-upload-pack 'org/repo.git'", options: ["-o", "SendEnv=GIT_PROTOCOL", "-p", "2222"])
        let push = caller("git-receive-pack 'org/repo.git'")
        let auth = Self.userAuthPayload(key.publicKeyBlob)
        for unlocked in [true, false] {
            await coordinator.updateKeys([key, other], unlocked: unlocked)
            for source in [fetch, push] {
                _ = await coordinator.awaitUnlock(for: source, bindings: [binding])
                let signed = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: source, bindings: [binding])
                XCTAssertNotNil(signed)
            }
        }
        let listed = await coordinator.advertisedIdentities(for: fetch, bindings: [binding])
        XCTAssertEqual(listed.map(\.blob), [key.publicKeyBlob])
        var unknown = fetch
        unknown.verifiedIdentity = nil
        var shell = fetch
        shell.parentChain = ["ssh", "zsh"]
        var custom = fetch
        custom.executablePath = "/opt/ssh"
        for invalid in [unknown, shell, custom, caller(""), caller("uptime"), caller("git-upload-archive 'org/repo.git'"),
                        caller("echo git-upload-pack 'org/repo.git'"), caller("git-upload-pack 'org/repo.git'; whoami"),
                        caller("git-upload-pack 'org/repo.git'", options: ["-L", "8080:localhost:80"])]
        {
            let hidden = await coordinator.advertisedIdentities(for: invalid, bindings: [binding])
            XCTAssertTrue(hidden.isEmpty)
            let denied = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: invalid, bindings: [binding])
            XCTAssertNil(denied)
        }
        for bindings in [[], [hop, binding], [hop], [SessionBinding(hostKeyBlob: Data([1]), sessionID: Data([4]), isForwarding: false)]] {
            let denied = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: fetch, bindings: bindings)
            XCTAssertNil(denied)
        }
        let raw = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Data("SSHSIG".utf8), flags: 0, caller: push, bindings: [binding])
        XCTAssertNil(raw)
        let routes = [GitIdentityRoute(host: "host.example", keyID: key.id), GitIdentityRoute(host: "host.example", pathPrefix: "org", keyID: other.id)]
        await coordinator.updateKeys([key, other], unlocked: false, gitRoutes: routes)
        let routed = await coordinator.advertisedIdentities(for: fetch, bindings: [binding])
        XCTAssertTrue(routed.isEmpty)
        let wrong = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: fetch, bindings: [binding])
        XCTAssertNil(wrong)
        launch.setEnabled(false, for: key)
        key = launch.applying(to: key)
        await coordinator.updateKeys([key], unlocked: false)
        let disabled = await coordinator.advertisedIdentities(for: push, bindings: [binding])
        XCTAssertTrue(disabled.isEmpty)
    }

    func testBackgroundGitDoesNotGrantOrdinarySSHOrPreserveItsCache() async throws {
        var key = try approvalTestKey(policy: .approveForMinutes(5))
        var launch = BackgroundGitSession()
        launch.setEnabled(true, for: key)
        key = launch.applying(to: key)
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return .approveForMinutes(5)
        }, audit: nil)
        let binding = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example", "git-receive-pack 'org/repo.git'"], parentChain: ["ssh", "git"])
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
        await coordinator.updateKeys([key], unlocked: true)
        let auth = Self.userAuthPayload(key.publicKeyBlob)
        let git = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller, bindings: [binding])
        XCTAssertNotNil(git)
        XCTAssertEqual(prompts.count, 0)
        var login = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example"], parentChain: ["ssh", "zsh"])
        login.verifiedIdentity = caller.verifiedIdentity
        for _ in 0 ..< 2 {
            let signature = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: login, bindings: [binding])
            XCTAssertNotNil(signature)
        }
        XCTAssertEqual(prompts.count, 1)
        XCTAssertEqual(prompts.last?.policy, .approveForMinutes(5))
        await coordinator.updateKeys([key], unlocked: false)
        let grants = await coordinator.activeSigningGrants()
        XCTAssertTrue(grants.isEmpty)
        let locked = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: login, bindings: [binding])
        XCTAssertNil(locked)
        let otherUser = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Self.userAuthPayload(key.publicKeyBlob, user: "root"), flags: 0, caller: caller, bindings: [binding])
        XCTAssertNil(otherUser)
    }

    func testPendingApprovalCannotSurvivePolicyChange() async throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        let coordinator = SSHAgentCoordinator(approvalTimeout: .seconds(3))
        let prompts = AsyncStream<SigningApprovalRequest>.makeStream()
        let answers = AsyncStream<SigningApprovalOutcome>.makeStream()
        await coordinator.setHandlers(approval: { request in
            prompts.continuation.yield(request)
            var iterator = answers.stream.makeAsyncIterator()
            return await iterator.next() ?? .deny
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example"], parentChain: ["ssh"])
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "fixture.ssh", teamIdentifier: nil, codeHash: Data([1]))
        let verified = caller
        let auth = Self.userAuthPayload(key.publicKeyBlob)
        async let signature = coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: verified)
        var iterator = prompts.stream.makeAsyncIterator()
        let firstPrompt = await iterator.next()
        XCTAssertEqual(firstPrompt?.policy, .approveForMinutes(5))
        // The prompt carries the moment the agent will give up, so the UI can show a countdown.
        let prompted = try XCTUnwrap(firstPrompt)
        XCTAssertEqual(try XCTUnwrap(prompted.expiresAt).timeIntervalSince(prompted.requestedAt), 3, accuracy: 0.5)
        var changed = key
        changed.approvalPolicy = .alwaysAsk
        await coordinator.updateKeys([changed], unlocked: true)
        await coordinator.updateKeys([key], unlocked: true)
        answers.continuation.yield(.approveForMinutes(5))
        let result = await signature
        XCTAssertNil(result)
        answers.continuation.finish()
        prompts.continuation.finish()
    }

    func testBoundGrantRequiresSameLoginAndEndpoint() async throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return .approveForMinutes(5)
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        let server = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        for (user, host, port, expected) in [("deploy", "vps.example", 22, 1), ("root", "vps.example", 22, 2),
                                             ("root", "vps.example", 2222, 3), ("root", "other.example", 2222, 4),
                                             ("root", "other.example", 2222, 4)]
        {
            var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "-p", String(port), host], parentChain: ["ssh", "zsh"])
            caller.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
            let signature = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Self.userAuthPayload(key.publicKeyBlob, user: user), flags: 0, caller: caller, bindings: [server])
            XCTAssertNotNil(signature)
            XCTAssertEqual(prompts.count, expected)
        }
    }

    func testLockedGitDoesNotFallBackFromMissingRouteKey() async throws {
        let key = try approvalTestKey(policy: .alwaysAsk)
        var launch = BackgroundGitSession()
        launch.setEnabled(true, for: key)
        let coordinator = SSHAgentCoordinator()
        let routes = [GitIdentityRoute(host: "git.example", keyID: key.id),
                      GitIdentityRoute(host: "git.example", pathPrefix: "org", keyID: UUID())]
        let server = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@git.example", "git-upload-pack 'org/project.git'"], parentChain: ["ssh", "git"])
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
        await coordinator.updateKeys([launch.applying(to: key)], unlocked: false, gitRoutes: routes)
        let identities = await coordinator.advertisedIdentities(for: caller, bindings: [server])
        XCTAssertTrue(identities.isEmpty)
        let signature = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Self.userAuthPayload(key.publicKeyBlob), flags: 0, caller: caller, bindings: [server])
        XCTAssertNil(signature)
    }

    func testVPSCommandsReuseOnlyExplicitTimedApproval() async throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return prompts.count == 1 ? .approveOnce : .approveForMinutes(5)
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        let auth = Self.userAuthPayload(key.publicKeyBlob, user: "deploy")
        let server = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data("session".utf8), isForwarding: false)
        for (index, command) in ["uptime", "df -h", "whoami"].enumerated() {
            var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "deploy@vps.example", command], parentChain: ["ssh", "zsh"])
            caller.verifiedIdentity = SigningCallerIdentity(identifier: "com.apple.ssh", teamIdentifier: nil, codeHash: Data([1]))
            let signature = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller, bindings: [server])
            XCTAssertNotNil(signature)
            XCTAssertEqual(prompts.count, index == 0 ? 1 : 2)
            let grants = await coordinator.activeSigningGrants()
            XCTAssertEqual(grants.count, index == 0 ? 0 : 1)
        }
    }

    func testVerifiedApprovalsStayScopedToCodeAndHost() async throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return .approveForMinutes(5)
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        let auth = Self.userAuthPayload(key.publicKeyBlob)
        var caller = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example"], parentChain: ["ssh"])
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "fixture.ssh", teamIdentifier: nil, codeHash: Data([1]))
        for _ in 0 ..< 2 {
            let signed = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller)
            XCTAssertNotNil(signed)
        }
        XCTAssertEqual(prompts.count, 1)
        caller.targetHost = "git@other.example"
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller)
        XCTAssertEqual(prompts.count, 2)
        caller.verifiedIdentity = SigningCallerIdentity(identifier: "fixture.ssh", teamIdentifier: nil, codeHash: Data([2]))
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller)
        XCTAssertEqual(prompts.count, 3)
        caller.verifiedIdentity = nil
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: caller)
        XCTAssertEqual(prompts.count, 4)
        XCTAssertEqual(prompts.last?.policy, .alwaysAsk)
    }

    func testActiveSigningGrantsAreListedAndRevocable() async throws {
        let key = try approvalTestKey(policy: .approveForMinutes(5))
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return .approveForMinutes(5)
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        let auth = Self.userAuthPayload(key.publicKeyBlob)
        var first = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@host.example"], parentChain: ["ssh"])
        first.verifiedIdentity = SigningCallerIdentity(identifier: "fixture.ssh", teamIdentifier: nil, codeHash: Data([1]))
        var second = ProcessInspector.inspect(argv: ["/usr/bin/ssh", "git@other.example"], parentChain: ["ssh"])
        second.verifiedIdentity = first.verifiedIdentity
        let initialGrants = await coordinator.activeSigningGrants()
        XCTAssertTrue(initialGrants.isEmpty)

        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: first)
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: second)
        let grants = await coordinator.activeSigningGrants()
        XCTAssertEqual(grants.count, 2)
        XCTAssertEqual(Set(grants.map(\.keyID)), [key.id])
        XCTAssertTrue(grants.allSatisfy { $0.expiresAt > Date().addingTimeInterval(4 * 60) })
        let revoked = try XCTUnwrap(grants.first { $0.target.contains("other.example") })

        // Revoking one grant only re-prompts for that destination.
        await coordinator.revokeSigningGrants([revoked.id])
        let remaining = await coordinator.activeSigningGrants()
        XCTAssertEqual(remaining.map(\.id), grants.filter { $0.id != revoked.id }.map(\.id))
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: first)
        XCTAssertEqual(prompts.count, 2)
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: second)
        XCTAssertEqual(prompts.count, 3)

        await coordinator.revokeSigningGrants()
        let afterRevokeAll = await coordinator.activeSigningGrants()
        XCTAssertTrue(afterRevokeAll.isEmpty)
        _ = await coordinator.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth, flags: 0, caller: first)
        XCTAssertEqual(prompts.count, 4)
    }

    func testApprovalExpiresAndDisconnectCancelsPrompt() async throws {
        let dir = try makeTempDir("approval")
        let key = try approvalTestKey(policy: .alwaysAsk)
        let coordinator = SSHAgentCoordinator(approvalTimeout: .seconds(2))
        let server = SSHAgentServer(socketURL: dir.appendingPathComponent("a.sock"), coordinator: coordinator)
        try server.start()
        defer { server.stop() }
        let started = expectation(description: "received signing prompt")
        started.expectedFulfillmentCount = 2
        let disconnected = expectation(description: "audited disconnection")
        let expired = expectation(description: "audited timeout")
        await coordinator.setHandlers(approval: { _ in
            started.fulfill()
            try? await Task.sleep(for: .seconds(10))
            return .deny
        }, audit: { entry in
            if entry.decision == .clientDisconnected { disconnected.fulfill() }
            if entry.decision == .timedOut { expired.fulfill() }
        })
        await coordinator.updateKeys([key], unlocked: true)

        var request = SSHWireWriter()
        request.writeByte(13)
        request.writeData(key.publicKeyBlob)
        request.writeData(Self.userAuthPayload(key.publicKeyBlob))
        request.writeUInt32(0)
        let fd = try Self.connectUnixSocket(server.socketURL.path)
        defer { close(fd) }
        var framed = SSHWireWriter()
        framed.writeData(request.data)
        let bytes = framed.data
        XCTAssertEqual(bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }, bytes.count)

        let localRequest = Task {
            await coordinator.handleSignRequest(
                keyBlob: key.publicKeyBlob, dataToSign: Data(), flags: 0,
                caller: AgentCallerInfo(pid: 0, processName: "fixture", executablePath: "", parentChain: [])
            )
        }
        await fulfillment(of: [started], timeout: 1)
        XCTAssertEqual(shutdown(fd, SHUT_RDWR), 0)
        await fulfillment(of: [disconnected, expired], timeout: 4)
        let result = await localRequest.value
        XCTAssertNil(result)
    }

    func testSSHSignaturePurposeAndAuditExport() async throws {
        let key = try approvalTestKey(policy: .alwaysAsk)
        let coordinator = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coordinator.setHandlers(approval: { request in
            prompts.record(request)
            return .approveOnce
        }, audit: nil)
        await coordinator.updateKeys([key], unlocked: true)
        let caller = AgentCallerInfo(pid: 0, processName: "fixture", executablePath: "", parentChain: [])
        for (namespace, purpose): (String, SigningPurpose) in [("git", .gitSignature), ("file", .fileSignature)] {
            var payload = SSHWireWriter()
            payload.writeString(namespace)
            payload.writeData(Data())
            payload.writeString("sha512")
            payload.writeData(Data(repeating: 1, count: 64))
            let signed = await coordinator.handleSignRequest(
                keyBlob: key.publicKeyBlob, dataToSign: Data("SSHSIG".utf8) + payload.data, flags: 0, caller: caller
            )
            XCTAssertNotNil(signed)
            XCTAssertEqual(prompts.last?.caller.signingPurpose, purpose)
        }
        _ = await coordinator.handleSignRequest(
            keyBlob: key.publicKeyBlob, dataToSign: Data("SSHSIG".utf8), flags: 0, caller: caller
        )
        XCTAssertEqual(prompts.last?.caller.signingPurpose, .other)

        let entry = SigningAuditEntry(keyID: key.id, keyName: " =name", keyFingerprint: "fp", callerProcess: "ssh",
                                      callerPath: "ssh \"host\"", callerChain: "ssh ← shell", callerPID: 1,
                                      decision: .approvedOnce, purpose: .gitSignature)
        let csv = try String(decoding: SigningAuditExport.csv.encode([entry]), as: UTF8.self)
        XCTAssertTrue(csv.contains("\"' =name\""))
        XCTAssertTrue(csv.contains("\"ssh \"\"host\"\"\""))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let exported = try decoder.decode([SigningAuditEntry].self, from: SigningAuditExport.json.encode([entry]))
        XCTAssertEqual(exported.map(\.id), [entry.id])
        XCTAssertEqual(exported.first?.purpose, .gitSignature)
    }

    func testAgentDiagnosticRespectsFirstMatchAndLabelsDynamicConfig() throws {
        let dir = try makeTempDir("agent-diagnostic")
        let config = dir.appendingPathComponent("config")
        let configD = dir.appendingPathComponent("config.d")
        let managed = configD.appendingPathComponent("keysentry.conf")
        let socket = dir.appendingPathComponent("a.sock")
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: dir.appendingPathComponent("pub"))
        let header = try XCTUnwrap(String(contentsOf: managed, encoding: .utf8).split(whereSeparator: \.isNewline).first)
        try Data("\(header)\nHost target\n IdentityAgent \(socket.path)\n IdentityFile ~/.ssh/key.pub\n".utf8).write(to: managed)
        try Data("Include config.d/keysentry.conf\nHost *\n IdentityAgent none\n".utf8).write(to: config)
        let target = try SSHConfigManager.agentConfiguration(for: "target", configURL: config, systemConfig: nil, socketURL: socket)
        XCTAssertEqual(target.selection, .keySentry)
        XCTAssertTrue(target.managedConfigExists)
        XCTAssertTrue(target.includesManagedConfig)
        XCTAssertTrue(target.identityFiles.first?.hasSuffix("/.ssh/key.pub") ?? false)
        let other = try SSHConfigManager.agentConfiguration(for: "other", configURL: config, systemConfig: nil, socketURL: socket)
        XCTAssertEqual(other.selection, .disabled)

        try Data("Match exec false\n IdentityAgent /tmp/other.sock\nHost *\n IdentityAgent SSH_AUTH_SOCK\n".utf8).write(to: config)
        let dynamic = try SSHConfigManager.agentConfiguration(for: "target", configURL: config, systemConfig: nil, socketURL: socket)
        XCTAssertEqual(dynamic.selection, .dynamic)
        XCTAssertTrue(dynamic.managedConfigExists)
        XCTAssertFalse(dynamic.includesManagedConfig)

        try Data("\(header)\n".utf8).write(to: managed)
        try Data("Include config.d/keysentry.conf\n".utf8).write(to: config)
        let empty = try SSHConfigManager.agentConfiguration(for: "target", configURL: config, systemConfig: nil, socketURL: socket)
        XCTAssertTrue(empty.managedConfigExists)
        XCTAssertTrue(empty.includesManagedConfig)
        try FileManager.default.removeItem(at: managed)
        let missing = try SSHConfigManager.agentConfiguration(for: "target", configURL: config, systemConfig: nil, socketURL: socket)
        XCTAssertFalse(missing.managedConfigExists)
        XCTAssertFalse(missing.includesManagedConfig)
    }

    @MainActor
    func testIdleLockReschedulesAndCancels() async throws {
        let idleLock = VaultIdleLock()
        var locks = [String]()
        idleLock.schedule(after: .milliseconds(30)) { locks.append("stale") }
        idleLock.schedule(after: .milliseconds(50)) { locks.append("cancelled") }
        idleLock.cancel()
        idleLock.schedule(after: .milliseconds(10)) { locks.append("active") }
        try await Task.sleep(for: .milliseconds(160))
        XCTAssertEqual(locks, ["active"])
        idleLock.schedule(after: nil) { locks.append("disabled") }
        try await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(locks, ["active"])
    }

    @MainActor
    func testIdleLockWarnsBeforeLockingAndRescheduleCancelsWarning() async throws {
        let idleLock = VaultIdleLock()
        var events = [String]()
        // Checkpoints sit >= 200ms away from every deadline: shared CI runners routinely overshoot sleeps by 50ms+.
        idleLock.schedule(after: .milliseconds(600), warnBefore: .milliseconds(400), warn: { events.append("warn") }) {
            events.append("lock")
        }
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(events, ["warn"])
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(events, ["warn", "lock"])

        // Activity after the warning pushes the deadline out; neither the old lock nor a second warning fires early.
        events.removeAll()
        idleLock.schedule(after: .milliseconds(600), warnBefore: .milliseconds(400), warn: { events.append("warn1") }) {
            events.append("lock1")
        }
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(events, ["warn1"])
        idleLock.schedule(after: .seconds(3), warnBefore: .milliseconds(100), warn: { events.append("warn2") }) {
            events.append("lock2")
        }
        try await Task.sleep(for: .milliseconds(500))
        XCTAssertEqual(events, ["warn1"])
        idleLock.cancel()

        // A lead time longer than the delay warns immediately rather than never.
        events.removeAll()
        idleLock.schedule(after: .milliseconds(30), warnBefore: .seconds(60), warn: { events.append("warn") }) {
            events.append("lock")
        }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(events, ["warn", "lock"])
    }

    func testAuditHostDraftUsesLoginEndpointAndRejectsOtherResults() throws {
        let key = try approvalTestKey(policy: .alwaysAsk)
        var payload = VaultPayload(keys: [key])
        var entry = SigningAuditEntry(
            keyID: key.id, keyName: key.name, keyFingerprint: key.fingerprintSHA256, callerProcess: "ssh",
            callerPath: "", callerChain: "连接服务器 · git@[2001:db8::42]:2222 · ssh",
            callerPID: 1, decision: .approvedOnce, targetHost: "git@[2001:db8::42]:2222", purpose: .sshLogin
        )
        let draft = try XCTUnwrap(payload.hostDraft(from: entry, defaultUser: "fixture"))
        XCTAssertEqual(draft.originalHost, "2001:db8::42")
        XCTAssertTrue(draft.hostName.isEmpty)
        XCTAssertEqual(draft.user, "git")
        XCTAssertEqual(draft.port, 2222)
        XCTAssertEqual(draft.keyID, key.id)
        payload.hosts = [ManagedHost(alias: draft.alias, hostName: draft.originalHost, user: draft.user, port: 2222, keyID: draft.keyID)]
        XCTAssertNil(payload.hostDraft(from: entry, defaultUser: "fixture"))
        payload.hosts = []
        entry.targetHost = "git@example.invalid"
        XCTAssertNil(try XCTUnwrap(payload.hostDraft(from: entry, defaultUser: "fixture")).port)
        entry.decision = .deniedByUser
        XCTAssertNil(payload.hostDraft(from: entry, defaultUser: "fixture"))
        entry.decision = .approvedOnce
        entry.callerChain = "⚠️ 来自 Agent 转发 · \(entry.callerChain)"
        XCTAssertNil(payload.hostDraft(from: entry, defaultUser: "fixture"))
        entry.callerChain = "ssh"
        entry.targetHost = "ssh://git@[2001:db8::42]:65536"
        XCTAssertNil(payload.hostDraft(from: entry, defaultUser: "fixture"))
        entry.targetHost = "git@example.invalid"
        entry.purpose = .gitSignature
        XCTAssertNil(payload.hostDraft(from: entry, defaultUser: "fixture"))
    }

    func testAgentReordersVerifiedHistoryWithinItsScope() async throws {
        let first = try approvalTestKey(policy: .alwaysAsk)
        let preferred = try approvalTestKey(policy: .alwaysAsk)
        let serverKeys = try OpenSSHKeyCodec.generateEd25519()
        let sid = Data("selection-test".utf8)
        let binding = SessionBinding(hostKeyBlob: serverKeys.publicKeyBlob, sessionID: sid, isForwarding: false)
        var payload = VaultPayload(keys: [first, preferred])
        let identity = VerifiedSSHIdentity(host: "SERVER.example", user: "alice", port: 2222,
                                           hostKeyFingerprint: binding.hostKeyFingerprint, keyID: preferred.id)
        payload.rememberVerifiedSSHIdentity(identity)
        payload.rememberVerifiedSSHIdentity(identity)
        let decoded = try JSONDecoder().decode(VaultPayload.self, from: JSONEncoder().encode(payload))
        XCTAssertEqual(decoded.verifiedSSHIdentities, [identity])
        let coordinator = SSHAgentCoordinator()
        await coordinator.updateKeys(decoded.keys, unlocked: true, verifiedSSHIdentities: decoded.verifiedSSHIdentities)
        let caller = ProcessInspector.inspect(argv: ["ssh", "-p", "2222", "-l", "alice", "server.example"], parentChain: ["ssh"])
        let expected = [first.publicKeyBlob, preferred.publicKeyBlob]
        let ordered = await coordinator.advertisedIdentities(for: caller, bindings: [binding]).map(\.blob)
        XCTAssertEqual(ordered, Array(expected.reversed()))

        let wrongServer = SessionBinding(hostKeyBlob: first.publicKeyBlob, sessionID: sid, isForwarding: false)
        let jump = SessionBinding(hostKeyBlob: first.publicKeyBlob, sessionID: sid, isForwarding: true)
        let wrongAccount = ProcessInspector.inspect(argv: ["ssh", "-p2222", "bob@server.example"], parentChain: ["ssh"])
        let explicit = ProcessInspector.inspect(argv: ["ssh", "-i", "test.pub", "-p2222", "alice@server.example"], parentChain: ["ssh"])
        for (client, evidence) in [(caller, []), (caller, [wrongServer]), (caller, [jump, binding]), (wrongAccount, [binding]), (explicit, [binding])] {
            let actual = await coordinator.advertisedIdentities(for: client, bindings: evidence).map(\.blob)
            XCTAssertEqual(actual, expected)
        }
        let host = ManagedHost(alias: "alias", hostName: "server.example", user: "alice", port: 2222, keyID: first.id)
        await coordinator.updateKeys(decoded.keys, unlocked: true, hosts: [host], verifiedSSHIdentities: decoded.verifiedSSHIdentities)
        let bound = await coordinator.advertisedIdentities(for: caller, bindings: [binding]).map(\.blob)
        XCTAssertEqual(bound, expected)
        let route = GitIdentityRoute(host: "server.example", pathPrefix: "", keyID: first.id)
        await coordinator.updateKeys(decoded.keys, unlocked: true, gitRoutes: [route], verifiedSSHIdentities: decoded.verifiedSSHIdentities)
        let routed = await coordinator.advertisedIdentities(for: caller, bindings: [binding]).map(\.blob)
        XCTAssertEqual(routed, [first.publicKeyBlob])
    }

    private func approvalTestKey(policy: ApprovalPolicy) throws -> ManagedSSHKey {
        let key = try OpenSSHKeyCodec.generateEd25519()
        return ManagedSSHKey(name: "fixture", algorithm: key.algorithm, fingerprintSHA256: key.fingerprintSHA256,
                             publicKeyLine: key.publicKeyLine, publicKeyBlob: key.publicKeyBlob,
                             privateKeyOpenSSH: key.normalizedOpenSSHPEM, approvalPolicy: policy)
    }

    private static func userAuthPayload(_ keyBlob: Data, user: String = "git") -> Data {
        var request = SSHWireWriter()
        request.writeData(Data("session".utf8))
        request.writeByte(50)
        request.writeString(user)
        request.writeString("ssh-connection")
        request.writeString("publickey")
        request.writeByte(1)
        request.writeString("ssh-ed25519")
        request.writeData(keyBlob)
        return request.data
    }

    /// End-to-end with the system OpenSSH: a throwaway non-root sshd on 127.0.0.1 proves that real
    /// session-bind messages verify, and that a hop through a forwarded agent is flagged as forwarded.
    func testRealOpenSSHSessionBindAndForwardingEndToEnd() async throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/sbin/sshd"), "sshd not available")
        let dir = try makeTempDir("e2e")
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let hostKeyURL = dir.appendingPathComponent("hostkey")
        _ = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: ["-q", "-t", "ed25519", "-N", "", "-f", hostKeyURL.path], timeout: 30)
        let hostPub = try String(contentsOf: URL(fileURLWithPath: hostKeyURL.path + ".pub"), encoding: .utf8)
        let hostFingerprint = try SSHFingerprint.sha256(of: OpenSSHKeyCodec.parsePublicKeyLine(hostPub).blob)

        let userKey = try OpenSSHKeyCodec.generateEd25519(comment: "e2e")
        let userPubURL = dir.appendingPathComponent("user.pub")
        try Data((userKey.publicKeyLine + "\n").utf8).write(to: userPubURL)
        try Data((userKey.publicKeyLine + "\n").utf8).write(to: dir.appendingPathComponent("authorized_keys"))

        let port = Int.random(in: 30000 ... 60000)
        let config = """
        Port \(port)
        ListenAddress 127.0.0.1
        HostKey \(hostKeyURL.path)
        AuthorizedKeysFile \(dir.appendingPathComponent("authorized_keys").path)
        PasswordAuthentication no
        KbdInteractiveAuthentication no
        UsePAM no
        StrictModes no
        AllowAgentForwarding yes
        PidFile \(dir.appendingPathComponent("sshd.pid").path)
        """
        let configURL = dir.appendingPathComponent("sshd_config")
        try Data(config.utf8).write(to: configURL)
        let sshd = try ProcessRunner.run("/usr/sbin/sshd", arguments: ["-f", configURL.path, "-E", dir.appendingPathComponent("sshd.log").path], timeout: 10)
        XCTAssertEqual(sshd.exitCode, 0, sshd.stderr)
        defer {
            if let pid = try? String(contentsOf: dir.appendingPathComponent("sshd.pid"), encoding: .utf8),
               let p = Int32(pid.trimmingCharacters(in: .whitespacesAndNewlines))
            {
                kill(p, SIGTERM)
            }
        }
        try await Task.sleep(for: .milliseconds(500))

        let endpoint = try XCTUnwrap(KnownHostEndpoint(host: "127.0.0.1", port: port))
        let knownHosts = dir.appendingPathComponent("known_hosts")
        let recordedKey = Data("\(endpoint.address) \(hostPub)".utf8)
        try recordedKey.write(to: knownHosts)
        let comparison = try RemoteSSHTools.compareKnownHostKeys(at: endpoint, in: KnownHostsFile.load(from: knownHosts))
        XCTAssertEqual(comparison.remoteKeys.map(\.status), [.matches])
        XCTAssertEqual(comparison.remoteKeys.map(\.fingerprint), [hostFingerprint])
        XCTAssertEqual(try Data(contentsOf: knownHosts), recordedKey)

        let sockURL = dir.appendingPathComponent("a.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }
        let prompts = ApprovalRecorder()
        await server.coordinator.setHandlers(
            approval: { req in
                prompts.record(req)
                return .approveOnce
            },
            audit: { _ in }
        )
        await server.coordinator.updateKeys([ManagedSSHKey(
            name: "E2E",
            algorithm: userKey.algorithm,
            fingerprintSHA256: userKey.fingerprintSHA256,
            publicKeyLine: userKey.publicKeyLine,
            publicKeyBlob: userKey.publicKeyBlob,
            privateKeyOpenSSH: userKey.normalizedOpenSSHPEM,
            approvalPolicy: .alwaysAsk
        )], unlocked: true)

        let commonOptions = [
            "-F", "/dev/null",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-i", userPubURL.path,
            "-p", "\(port)",
        ]
        let innerHop = (["/usr/bin/ssh"] + commonOptions + ["--", "127.0.0.1", "echo", "HOP2_OK"]).joined(separator: " ")
        let run = { @Sendable (args: [String]) async throws -> ProcessRunner.Output in
            try await withCheckedThrowingContinuation { cont in
                DispatchQueue.global().async {
                    cont.resume(with: Result { try ProcessRunner.run("/usr/bin/ssh", arguments: args, timeout: 30) })
                }
            }
        }

        // 1. Direct login: the prompt carries the sshd host key proven via session-bind.
        let direct = try await run(commonOptions + ["-v", "-o", "IdentityAgent=\(sockURL.path)", "--", "127.0.0.1", "echo", "HOP1_OK"])
        XCTAssertTrue(direct.stdout.contains("HOP1_OK"), direct.stderr)
        let verification = RemoteSSHTools.evaluateConnectivityOutput(
            target: "127.0.0.1", keyName: "E2E", matchedKeyID: UUID(), exitCode: direct.exitCode,
            stdout: direct.stdout, stderr: "", rawVerboseStderr: direct.stderr, isGitService: false
        )
        XCTAssertEqual(verification.verifiedHostKeyFingerprint, hostFingerprint)
        XCTAssertEqual(prompts.count, 1)
        XCTAssertEqual(prompts.last?.caller.boundHostKeyFingerprint, hostFingerprint)
        XCTAssertFalse(prompts.last?.caller.isForwarded ?? true)

        // 2. ssh -A, then a second hop from the "remote" side through the forwarded agent.
        let forwarded = try await run(commonOptions + ["-A", "-o", "IdentityAgent=\(sockURL.path)", "--", "127.0.0.1", innerHop])
        XCTAssertTrue(forwarded.stdout.contains("HOP2_OK"), forwarded.stdout + forwarded.stderr)
        XCTAssertEqual(prompts.count, 3)
        XCTAssertTrue(prompts.last?.caller.isForwarded ?? false, "second hop must be flagged as forwarded")
        XCTAssertEqual(prompts.last?.caller.boundHostKeyFingerprint, hostFingerprint)
        XCTAssertEqual(prompts.last?.policy, .alwaysAsk)
    }

    // MARK: - Locked agent waits for unlock (1Password-style)

    /// A locked agent holds a local client's identity request, asks once for unlock, and answers every waiter
    /// with the real key list once unlocked — verified with the real /usr/bin/ssh-add over the socket.
    func testLockedAgentHoldsSSHAddUntilUnlocked() async throws {
        let dir = try makeTempDir("au")
        let sockURL = dir.appendingPathComponent("agent.sock")
        let server = SSHAgentServer(socketURL: sockURL)
        try server.start()
        defer { server.stop() }
        let key = try approvalTestKey(policy: .alwaysAsk)
        let prompts = AsyncStream<AgentUnlockRequest?>.makeStream()
        await server.coordinator.setHandlers(approval: nil, audit: nil, unlockRequest: { prompts.continuation.yield($0) })
        // Bounded: if no prompt ever comes, the stream ends and the assertions fail instead of hanging the suite.
        let watchdog = Task { try? await Task.sleep(for: .seconds(20)); prompts.continuation.finish() }
        defer { watchdog.cancel() }

        func sshAddList() throws -> (Process, Pipe) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            proc.arguments = ["-L"]
            var env = ProcessInfo.processInfo.environment
            env["SSH_AUTH_SOCK"] = sockURL.path
            proc.environment = env
            let out = Pipe()
            proc.standardOutput = out
            proc.standardError = Pipe()
            try proc.run()
            return (proc, out)
        }
        let (first, firstOut) = try sshAddList()
        let (second, secondOut) = try sshAddList()
        var events = prompts.stream.makeAsyncIterator()
        let firstEvent = await events.next()
        let prompt = try XCTUnwrap(firstEvent ?? nil, "a locked agent must ask the user to unlock")
        XCTAssertTrue(first.isRunning && second.isRunning, "both clients wait instead of failing immediately")

        await server.coordinator.updateKeys([key], unlocked: true)
        let withdrawal = await events.next()
        XCTAssertNil(withdrawal ?? prompt, "unlocking withdraws the prompt")
        for (proc, out) in [(first, firstOut), (second, secondOut)] {
            proc.waitUntilExit()
            XCTAssertEqual(proc.terminationStatus, 0)
            let listed = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            XCTAssertTrue(listed.contains(key.publicKeyLine.split(separator: " ")[1]), listed)
        }

        // A client that gives up (Ctrl-C) stops waiting at once; the prompt is withdrawn long before the timeout.
        await server.coordinator.updateKeys([], unlocked: false)
        let (aborted, _) = try sshAddList()
        let abortPrompt = await events.next()
        XCTAssertNotNil(abortPrompt ?? nil)
        let abortedAt = ContinuousClock.now
        aborted.interrupt()
        let abortWithdrawal = await events.next()
        XCTAssertTrue(abortWithdrawal != nil, "the stream must deliver a withdrawal")
        XCTAssertNil(abortWithdrawal ?? nil)
        XCTAssertLessThan(ContinuousClock.now - abortedAt, .seconds(5))
        aborted.waitUntilExit()
        prompts.continuation.finish()
    }

    func testLockedAgentUnlockWaitEndsOnTimeoutDeclineOrForwarding() async throws {
        let coordinator = SSHAgentCoordinator(unlockWaitTimeout: .milliseconds(300))
        let prompts = AsyncStream<AgentUnlockRequest?>.makeStream()
        await coordinator.setHandlers(approval: nil, audit: nil, unlockRequest: { prompts.continuation.yield($0) })
        let watchdog = Task { try? await Task.sleep(for: .seconds(20)); prompts.continuation.finish() }
        defer { watchdog.cancel() }
        var events = prompts.stream.makeAsyncIterator()
        let terminal = ProcessInspector.inspect(argv: ["ssh", "host.example"], parentChain: ["ssh", "zsh", "Terminal"])
        let editor = ProcessInspector.inspect(argv: ["ssh", "git@github.com"], parentChain: ["ssh", "git", "Code"])

        // Timeout: the client gets the (empty) locked answer and the prompt is withdrawn.
        let timedOut = await coordinator.awaitUnlock(for: terminal, bindings: [])
        XCTAssertFalse(timedOut)
        let timeoutPrompt = await events.next()
        XCTAssertEqual((timeoutPrompt ?? nil)?.source, "Terminal")
        let timeoutWithdrawal = await events.next()
        XCTAssertTrue(timeoutWithdrawal != nil, "the stream must deliver a withdrawal")
        XCTAssertNil(timeoutWithdrawal ?? nil)

        // Decline: this waiter fails, and the same source stays quiet afterwards (IDE background fetches).
        async let declined = coordinator.awaitUnlock(for: editor, bindings: [])
        let editorEvent = await events.next()
        let editorPrompt = try XCTUnwrap(editorEvent ?? nil)
        XCTAssertEqual(editorPrompt.source, "Code")
        await coordinator.declineUnlock(editorPrompt.id)
        let declinedResult = await declined
        XCTAssertFalse(declinedResult)
        let declineWithdrawal = await events.next()
        XCTAssertTrue(declineWithdrawal != nil, "the stream must deliver a withdrawal")
        XCTAssertNil(declineWithdrawal ?? nil)
        let suppressed = await coordinator.awaitUnlock(for: editor, bindings: [])
        XCTAssertFalse(suppressed, "a declined source is not prompted again right away")

        // A request arriving through agent forwarding comes from a remote host: it must never raise a prompt.
        let hop = SessionBinding(hostKeyBlob: Data([1]), sessionID: Data([2]), isForwarding: true)
        let forwarded = await coordinator.awaitUnlock(for: terminal, bindings: [hop])
        XCTAssertFalse(forwarded)

        // No unlock handler (e.g. headless use) keeps the previous immediate behavior.
        let headless = SSHAgentCoordinator()
        let headlessResult = await headless.awaitUnlock(for: terminal, bindings: [])
        XCTAssertFalse(headlessResult)

        prompts.continuation.finish()
        // Only the two prompts above were raised: suppressed and forwarded requests never reached the user.
        var extra = 0
        while await events.next() != nil { extra += 1 }
        XCTAssertEqual(extra, 0)
    }

    private final class ApprovalRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var requests: [SigningApprovalRequest] = []
        func record(_ r: SigningApprovalRequest) { lock.withLock { requests.append(r) } }
        var count: Int { lock.withLock { requests.count } }
        var last: SigningApprovalRequest? { lock.withLock { requests.last } }
    }

    /// Opens a connection, performs session-bind(s) like OpenSSH 8.9+, sends one sign request and returns the
    /// reply message type (14 = sign response, 5 = failure). If a bind is rejected, returns that failure instead.
    private static func signOverBoundConnection(
        _ sockURL: URL,
        host: ParsedPrivateKeyMaterial,
        userKey: ParsedPrivateKeyMaterial,
        forwardedVia hop: ParsedPrivateKeyMaterial? = nil,
        bindAsForwarding: Bool = false,
        signedSessionID: Data? = nil,
        corruptBind: Bool = false
    ) async throws -> UInt8 {
        let path = sockURL.path
        let sid = try VaultCrypto.randomBytes(32)
        var binds: [Data] = []
        if let hop {
            try binds.append(bindMessage(host: hop, sessionID: VaultCrypto.randomBytes(32), forwarding: true))
        }
        try binds.append(bindMessage(host: host, sessionID: sid, forwarding: bindAsForwarding, corrupt: corruptBind))

        var userauth = SSHWireWriter()
        userauth.writeData(signedSessionID ?? sid)
        userauth.writeByte(50)
        userauth.writeString("git")
        userauth.writeString("ssh-connection")
        userauth.writeString("publickey")
        userauth.writeByte(1)
        userauth.writeString("ssh-ed25519")
        userauth.writeData(userKey.publicKeyBlob)
        var sign = SSHWireWriter()
        sign.writeByte(13)
        sign.writeData(userKey.publicKeyBlob)
        sign.writeData(userauth.data)
        sign.writeUInt32(0)
        let signRequest = sign.data

        let finalBinds = binds
        // Blocking socket I/O runs on a GCD thread, not the cooperative pool.
        return try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global().async {
                do {
                    let fd = try Self.connectUnixSocket(path)
                    defer { close(fd) }
                    var timeout = timeval(tv_sec: 10, tv_usec: 0)
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                    for bind in finalBinds {
                        let reply = try Self.agentRoundTrip(fd, bind)
                        if reply != 6 { return cont.resume(returning: reply) }
                    }
                    try cont.resume(returning: Self.agentRoundTrip(fd, signRequest))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    private static func bindMessage(host: ParsedPrivateKeyMaterial, sessionID: Data, forwarding: Bool, corrupt: Bool = false) throws -> Data {
        let signature = try OpenSSHKeyCodec.signInMemory(
            unencryptedOpenSSHPEM: host.normalizedOpenSSHPEM,
            dataToSign: corrupt ? Data("not-the-session".utf8) : sessionID,
            flags: 0x02
        )
        var w = SSHWireWriter()
        w.writeByte(27) // SSH_AGENTC_EXTENSION
        w.writeString("session-bind@openssh.com")
        w.writeData(host.publicKeyBlob)
        w.writeData(sessionID)
        w.writeData(signature)
        w.writeByte(forwarding ? 1 : 0)
        return w.data
    }

    /// Sends one framed agent message and returns the reply's message type.
    private static func agentRoundTrip(_ fd: Int32, _ payload: Data) throws -> UInt8 {
        var framed = SSHWireWriter()
        framed.writeData(payload)
        let bytes = Array(framed.data)
        guard bytes.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == bytes.count else { throw POSIXError(.EIO) }
        var header = [UInt8](repeating: 0, count: 4)
        guard header.withUnsafeMutableBytes({ recv(fd, $0.baseAddress, 4, MSG_WAITALL) }) == 4 else { throw POSIXError(.ETIMEDOUT) }
        let len = Int(header[0]) << 24 | Int(header[1]) << 16 | Int(header[2]) << 8 | Int(header[3])
        var body = [UInt8](repeating: 0, count: len)
        guard body.withUnsafeMutableBytes({ recv(fd, $0.baseAddress, len, MSG_WAITALL) }) == len else { throw POSIXError(.ETIMEDOUT) }
        return body[0]
    }

    private static func connectUnixSocket(_ path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in path.utf8.enumerated() { raw[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            close(fd)
            throw POSIXError(.ECONNREFUSED)
        }
        return fd
    }

    // MARK: - 8. Deep Audit Security & Correctness Regressions

    /// Updating a vault unlocked with older KDF parameters must keep writing the active key's KDF parameters,
    /// not the store's newer default parameters (otherwise the vault becomes permanently un-unlockable).
    func testVaultPreservesActiveKDFParametersAcrossUpdates() async throws {
        let dir = try makeTempDir("kdf-drift")
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let oldParams = Argon2Parameters(memoryKiB: 8192, iterations: 2, parallelism: 1)
        let newParams = Argon2Parameters(memoryKiB: 16384, iterations: 3, parallelism: 1)

        let creator = VaultStore(vaultURL: vaultURL, kdfParameters: oldParams)
        _ = try await creator.createNew(masterPassword: "Master#Password2026")
        await creator.lock()

        let upgraded = VaultStore(vaultURL: vaultURL, kdfParameters: newParams)
        _ = try await upgraded.unlock(masterPassword: "Master#Password2026")
        _ = try await upgraded.update { $0.hosts.append(ManagedHost(alias: "srv", hostName: "10.0.0.1")) }
        await upgraded.lock()

        let reopened = try await upgraded.unlock(masterPassword: "Master#Password2026")
        XCTAssertEqual(reopened.hosts.map(\.alias), ["srv"])
    }

    /// Crafted vault/bundle envelopes with abusive Argon2 parameters must be rejected before allocation.
    func testVaultRejectsOutOfBoundsArgon2Parameters() throws {
        let bad = Argon2Parameters(memoryKiB: 4_000_000, iterations: 100, parallelism: 1)
        XCTAssertThrowsError(try VaultCrypto.deriveKey(password: "pw", salt: Data(repeating: 1, count: 16), params: bad)) { err in
            guard case VaultError.invalidEnvelope? = err as? VaultError else {
                return XCTFail("expected invalidEnvelope, got \(err)")
            }
        }
        let shortSalt = Argon2Parameters.fastForTests
        XCTAssertThrowsError(try VaultCrypto.deriveKey(password: "pw", salt: Data([1, 2, 3]), params: shortSalt))
    }

    /// Header metadata is authenticated so an attacker cannot rewrite backup timestamps or KDF settings silently.
    func testVaultEnvelopeAuthenticatesHeaderMetadata() throws {
        let vaultID = UUID()
        let envelope = try VaultCrypto.seal(
            payload: VaultPayload(),
            password: "Export#StrongPass99",
            vaultID: vaultID,
            purpose: "export",
            kdf: .fastForTests
        )

        var changedDate = envelope
        changedDate.exportedAt = Date(timeIntervalSince1970: 0)
        XCTAssertThrowsError(try VaultCrypto.open(
            envelope: changedDate,
            password: "Export#StrongPass99",
            expectedPurpose: "export"
        )) { error in
            XCTAssertEqual(error as? VaultError, .invalidPasswordOrCorrupted)
        }

        var changedKDF = envelope
        changedKDF.kdf.iterations += 1
        XCTAssertThrowsError(try VaultCrypto.open(
            envelope: changedKDF,
            password: "Export#StrongPass99",
            expectedPurpose: "export"
        )) { error in
            XCTAssertEqual(error as? VaultError, .invalidPasswordOrCorrupted)
        }
    }

    /// Exporting a `.keysentry` bundle must never chmod the user's chosen destination directory (e.g. ~/Desktop).
    func testExportBundleDoesNotModifyDestinationDirectoryPermissions() async throws {
        let dir = try makeTempDir("export-dir-perms")
        let vaultDir = dir.appendingPathComponent("vault", isDirectory: true)
        let exportDir = dir.appendingPathComponent("desktop", isDirectory: true)
        try FileManager.default.createDirectory(at: exportDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exportDir.path)

        let store = VaultStore(vaultURL: vaultDir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")
        let bundleURL = exportDir.appendingPathComponent("backup.keysentry")
        try await store.exportEncryptedBundle(to: bundleURL, exportPassword: "Export#StrongPass99")

        let attrs = try FileManager.default.attributesOfItem(atPath: exportDir.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(perms, 0o755, "export must not overwrite user export directory permissions")
    }

    /// Untrusted `.keysentry` bundles must not inject forged fingerprints, mismatched keys, or multi-line publicKeyLine.
    func testImportedBundleSanitizesAndVerifiesKeys() async throws {
        let dir = try makeTempDir("bundle-keys")
        let src = VaultStore(vaultURL: dir.appendingPathComponent("src.ks"), kdfParameters: .fastForTests)
        _ = try await src.createNew(masterPassword: "Master#Password2026")

        let realEd = try OpenSSHKeyCodec.generateEd25519(comment: "ok")
        let forgedKey = ManagedSSHKey(
            name: "Forged",
            comment: "evil\nssh-ed25519 AAAA attacker",
            algorithm: .ed25519,
            fingerprintSHA256: "SHA256:FAKEFINGERPRINT",
            publicKeyLine: "ssh-ed25519 AAAA\ncommand=\"id\" ssh-ed25519 AAAA",
            publicKeyBlob: Data([1, 2, 3]),
            privateKeyOpenSSH: realEd.normalizedOpenSSHPEM
        )
        let brokenKey = ManagedSSHKey(
            name: "Broken",
            algorithm: .ed25519,
            fingerprintSHA256: "SHA256:BROKEN",
            publicKeyLine: "ssh-ed25519 AAAA",
            publicKeyBlob: Data([4, 5, 6]),
            privateKeyOpenSSH: Data("not a valid key".utf8)
        )
        _ = try await src.update { p in
            p.keys = [forgedKey, brokenKey]
        }
        let bundleURL = dir.appendingPathComponent("b.keysentry")
        try await src.exportEncryptedBundle(to: bundleURL, exportPassword: "Export#StrongPass99")

        let dst = VaultStore(vaultURL: dir.appendingPathComponent("dst.ks"), kdfParameters: .fastForTests)
        _ = try await dst.createNew(masterPassword: "Master#Password2026")
        let res = try await dst.importEncryptedBundleWithReport(from: bundleURL, exportPassword: "Export#StrongPass99")
        XCTAssertEqual(res.addedKeys, 1, "broken key must be dropped, real key sanitized")
        let currentPayload = try await dst.currentPayload()
        let importedKey = try XCTUnwrap(currentPayload.keys.first)
        XCTAssertEqual(importedKey.fingerprintSHA256, realEd.fingerprintSHA256)
        XCTAssertEqual(importedKey.publicKeyBlob, realEd.publicKeyBlob)
        XCTAssertFalse(importedKey.publicKeyLine.contains("\n"))
        XCTAssertFalse(importedKey.comment.contains("\n"))
    }

    /// `secureDeleteFile` must never follow symlinks and overwrite the symlink target.
    func testSecureDeleteDoesNotFollowSymlink() throws {
        let dir = try makeTempDir("symlink-shred")
        let precious = dir.appendingPathComponent("precious.dat")
        let originalContent = Data("DO-NOT-CORRUPT-ME".utf8)
        try originalContent.write(to: precious)

        let link = dir.appendingPathComponent("id_fake_link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: precious)

        try OpenSSHKeyCodec.secureDeleteFile(at: link)
        XCTAssertFalse(FileManager.default.fileExists(atPath: link.path))
        XCTAssertEqual(try Data(contentsOf: precious), originalContent, "symlink target must remain intact")
    }

    func testOnlyConfirmedVaultBackedFileCanBeRemoved() async throws {
        let dir = try makeTempDir("confirmed-key")
        let url = dir.appendingPathComponent("id_test")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "local-test")
        let ed = try OpenSSHKeyCodec.generateEd25519()
        let key = ManagedSSHKey(name: "test", algorithm: ed.algorithm, fingerprintSHA256: ed.fingerprintSHA256,
                                publicKeyLine: ed.publicKeyLine, publicKeyBlob: ed.publicKeyBlob,
                                privateKeyOpenSSH: ed.normalizedOpenSSHPEM)
        _ = try await store.update { $0.keys = [key] }
        try ed.normalizedOpenSSHPEM.write(to: url)
        let report = try await RiskScanner.scan(sshDirectory: dir, vaultPayload: store.currentPayload())
        let item = try XCTUnwrap(report.localPrivateKeys.first)
        let snapshot = try XCTUnwrap(item.snapshot)
        XCTAssertTrue(item.alreadyInVault)

        let other = try OpenSSHKeyCodec.generateEd25519().normalizedOpenSSHPEM
        try other.write(to: url)
        do {
            try await store.removeMigratedFile(at: url, snapshot: snapshot, fingerprint: key.fingerprintSHA256)
            XCTFail("changed content must survive")
        } catch {}
        XCTAssertEqual(try Data(contentsOf: url), other)
        do {
            let mismatched = try KeyFileSnapshot.read(at: url).snapshot
            try await store.removeMigratedFile(at: url, snapshot: mismatched, fingerprint: key.fingerprintSHA256)
            XCTFail("a vault fingerprint belonging to another key must not authorize deletion")
        } catch {}
        try ed.normalizedOpenSSHPEM.write(to: url, options: .atomic)
        do {
            try await store.removeMigratedFile(at: url, snapshot: snapshot, fingerprint: key.fingerprintSHA256)
            XCTFail("replacement inode must survive")
        } catch {}

        let current = try KeyFileSnapshot.read(at: url).snapshot
        _ = try await store.update { $0.keys.removeAll() }
        do {
            try await store.removeMigratedFile(at: url, snapshot: current, fingerprint: key.fingerprintSHA256)
            XCTFail("the vault copy was removed")
        } catch {}
        XCTAssertEqual(try Data(contentsOf: url), ed.normalizedOpenSSHPEM)
        _ = try await store.update { $0.keys = [key] }
        do {
            try await store.removeMigratedFile(at: url, snapshot: current, fingerprint: key.fingerprintSHA256) {
                throw VaultError.ioFailed("配置已变化")
            }
            XCTFail("a failed configuration check must preserve the original key")
        } catch {}
        XCTAssertEqual(try Data(contentsOf: url), ed.normalizedOpenSSHPEM)
        let link = dir.appendingPathComponent("id_link")
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: url.lastPathComponent)
        try await store.removeMigratedFile(at: link, snapshot: KeyFileSnapshot.read(at: link).snapshot, fingerprint: key.fingerprintSHA256)
        XCTAssertEqual(try Data(contentsOf: url), ed.normalizedOpenSSHPEM)
        let hardLink = dir.appendingPathComponent("id_hard")
        try FileManager.default.linkItem(at: url, to: hardLink)
        try await store.removeMigratedFile(at: url, snapshot: current, fingerprint: key.fingerprintSHA256)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertEqual(try Data(contentsOf: hardLink), ed.normalizedOpenSSHPEM)
    }

    func testTakeoverFailsBeforeWritingWhenConfigCannotBeDecoded() throws {
        let dir = try makeTempDir("config-encoding")
        let config = dir.appendingPathComponent("config")
        let pub = dir.appendingPathComponent("pub")
        let invalid = Data([0x23, 0xFF, 0x0A])
        try invalid.write(to: config)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertEqual(try Data(contentsOf: config), invalid)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pub.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("config.d").path))
    }

    func testSSHConfigReaderRejectsAnIncludedNamedPipe() async throws {
        let dir = try makeTempDir("config-pipe")
        let config = dir.appendingPathComponent("config")
        let pipe = dir.appendingPathComponent("pipe.conf")
        XCTAssertEqual(mkfifo(pipe.path, 0o600), 0)
        try Data("Include pipe.conf\n".utf8).write(to: config)

        let returned = expectation(description: "Named pipe is rejected without waiting for a writer")
        DispatchQueue.global().async {
            defer { returned.fulfill() }
            do {
                _ = try SSHConfigManager.readExistingHosts(from: config)
                XCTFail("A named pipe must not be read as an OpenSSH config")
            } catch {
                XCTAssertTrue(error.localizedDescription.contains("pipe.conf"))
            }
        }
        await fulfillment(of: [returned], timeout: 2)
    }

    func testTakeoverPreservesForeignSnippetsAndSymlinks() throws {
        let dir = try makeTempDir("config tokens")
        let config = dir.appendingPathComponent("config")
        let managed = dir.appendingPathComponent("config.d/keysentry.conf")
        let pub = dir.appendingPathComponent("pub")
        try FileManager.default.createDirectory(at: managed.deletingLastPathComponent(), withIntermediateDirectories: true)
        let manual = Data("# personal config\r\nInclude config.d/*\r\n".utf8)
        try manual.write(to: config)
        let foreign = Data("Host local\n    HostName local.invalid\n".utf8)
        try foreign.write(to: managed)
        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: dir))
        let diagnostic = try SSHConfigManager.agentConfiguration(for: "local", configURL: config, systemConfig: nil)
        XCTAssertEqual(diagnostic.managedFile, .foreign)
        XCTAssertFalse(diagnostic.includesManagedConfig)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertThrowsError(try SSHConfigManager.disableTakeover(sshDirectory: dir))
        XCTAssertEqual(try Data(contentsOf: managed), foreign)
        XCTAssertEqual(try Data(contentsOf: config), manual)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pub.path))

        let source = dir.appendingPathComponent("dotfile")
        try FileManager.default.moveItem(at: managed, to: source)
        try FileManager.default.createSymbolicLink(at: managed, withDestinationURL: source)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertThrowsError(try SSHConfigManager.disableTakeover(sshDirectory: dir))
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: managed.path), source.path)
        XCTAssertEqual(try Data(contentsOf: source), foreign)

        let realDirectory = dir.appendingPathComponent("dotfiles")
        try FileManager.default.moveItem(at: managed.deletingLastPathComponent(), to: realDirectory)
        try FileManager.default.createSymbolicLink(at: managed.deletingLastPathComponent(), withDestinationURL: realDirectory)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertThrowsError(try SSHConfigManager.disableTakeover(sshDirectory: dir))
        XCTAssertEqual(try Data(contentsOf: config), manual)
    }

    func testManagedSnippetDefersToExistingHostSettings() throws {
        let dir = try makeTempDir("config-priority")
        let main = dir.appendingPathComponent("config")
        let owned = dir.appendingPathComponent("config.d/keysentry.conf")
        let original = """
        Include config.d/keysentry.conf
        Host production
            HostName prod.real.invalid
            User ops
            Port 2201
            IdentityAgent /tmp/existing-agent.sock
            IdentityFile ~/.ssh/existing.pub
        """
        try Data(original.utf8).write(to: main)
        let key = try approvalTestKey(policy: .alwaysAsk)
        let duplicate = ManagedHost(alias: "production", hostName: "other.invalid", user: "root", port: 2222, keyID: key.id)
        try SSHConfigManager.syncManagedConfig(keys: [key], hosts: [duplicate], sshDirectory: dir,
                                               pubDirectory: dir.appendingPathComponent("pub"), agentSocketURL: dir.appendingPathComponent("agent.sock"))
        let snippet = try String(contentsOf: owned, encoding: .utf8)
        let productionBlock = try XCTUnwrap(snippet.components(separatedBy: "Host production\n").last)
            .components(separatedBy: "\nHost ").first ?? ""
        for value in ["other.invalid", "User root", "Port 2222", "agent.sock", key.id.uuidString] {
            XCTAssertFalse(productionBlock.contains(value))
        }
        XCTAssertEqual(try String(contentsOf: main, encoding: .utf8), original)
        let settings = try SSHConfigManager.agentConfiguration(for: "production", configURL: main, systemConfig: nil)
        XCTAssertTrue(settings.includesManagedConfig)
        XCTAssertEqual(settings.selection, .other("/tmp/existing-agent.sock"))
    }

    func testConnectivityChecksUseReadOnlyHostTrust() {
        let options = Set(RemoteSSHTools.readOnlyHostTrustOptions)
        XCTAssertTrue(options.contains("StrictHostKeyChecking=yes"))
        XCTAssertTrue(options.contains("UpdateHostKeys=no"))
        XCTAssertTrue(options.contains("CheckHostIP=no"))
        XCTAssertFalse(options.contains("StrictHostKeyChecking=accept-new"))
    }

    /// An Include placed after a Host line only loads the managed snippet for that block — a classic ssh_config
    /// trap. It must be pointed out with its line, while global placements must not be flagged.
    /// Old vaults have no backup record; they decode as "never backed up", and the scanner reminds gently.
    func testBackupRecordDecodesFromOldVaultsAndDrivesReminder() throws {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var payload = try decoder.decode(VaultPayload.self, from: Data(#"{"keys": [], "updatedAt": "2026-12-09T00:00:00Z"}"#.utf8))
        XCTAssertNil(payload.lastBackupAt)
        XCTAssertTrue(payload.backedUpKeyIDs.isEmpty)

        let first = try approvalTestKey(policy: .alwaysAsk)
        let second = try approvalTestKey(policy: .alwaysAsk)
        payload.keys = [first, second]
        let scanDirectory = try makeTempDir("backup-scan")
        func reminder(_ payload: VaultPayload) -> RiskFinding? {
            RiskScanner.scan(sshDirectory: scanDirectory, vaultPayload: payload).findings.first { $0.category == .backup }
        }
        XCTAssertEqual(reminder(payload)?.title, "保险库从未导出备份")
        XCTAssertEqual(reminder(payload)?.severity, .info)
        XCTAssertEqual(reminder(payload)?.action, .exportBackup)

        payload.recordBackup(of: payload.allKeyIDs, at: Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertNil(reminder(payload))
        let third = try approvalTestKey(policy: .alwaysAsk)
        payload.keys.append(third)
        XCTAssertEqual(payload.keysMissingFromBackup.map(\.id), [third.id])
        XCTAssertEqual(reminder(payload)?.title, "1 把密钥不在任何备份中")

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let reopened = try decoder.decode(VaultPayload.self, from: encoder.encode(payload))
        XCTAssertEqual(reopened.lastBackupAt, payload.lastBackupAt)
        XCTAssertEqual(reopened.backedUpKeyIDs, [first.id, second.id])
    }

    func testMisplacedManagedIncludeIsReportedWithItsLine() throws {
        let dir = try makeTempDir("include-placement")
        let config = dir.appendingPathComponent("config")
        try Data().write(to: config)
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: dir.appendingPathComponent("pub"))

        try Data("Host myserver\n    HostName 10.0.0.1\n\nInclude config.d/keysentry.conf\n".utf8).write(to: config)
        XCTAssertFalse(SSHConfigManager.managedConfigStatus(sshDirectory: dir).included)
        let misplaced = SSHConfigManager.misplacedManagedIncludes(sshDirectory: dir)
        XCTAssertEqual(misplaced.count, 1)
        XCTAssertTrue(misplaced.first?.location.hasSuffix("/config:4") == true, misplaced.first?.location ?? "")
        XCTAssertTrue(misplaced.first?.detail.contains("Host myserver") == true, misplaced.first?.detail ?? "")
        XCTAssertEqual(misplaced.first?.sourceURL?.lastPathComponent, "config")

        try Data("Match exec true\nInclude config.d/*.conf\n".utf8).write(to: config)
        XCTAssertEqual(SSHConfigManager.misplacedManagedIncludes(sshDirectory: dir).count, 1, "a conditional Match block is not global")

        for global in ["Include config.d/keysentry.conf\nHost myserver\n", "Host *\nInclude config.d/keysentry.conf\n",
                       "Host myserver\nMatch all\nInclude config.d/keysentry.conf\n"]
        {
            try Data(global.utf8).write(to: config)
            XCTAssertTrue(SSHConfigManager.managedConfigStatus(sshDirectory: dir).included, global)
            XCTAssertTrue(SSHConfigManager.misplacedManagedIncludes(sshDirectory: dir).isEmpty, global)
        }
    }

    func testWildcardIncludeNeedsConfirmationBeforeCreatingSnippet() throws {
        let dir = try makeTempDir("wildcard-activation")
        let config = dir.appendingPathComponent("config")
        let pub = dir.appendingPathComponent("pub")
        let original = Data("Include config.d/*.conf\n".utf8)
        try original.write(to: config)
        XCTAssertTrue(try SSHConfigManager.hasWildcardManagedInclude(sshDirectory: dir))
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertFalse(FileManager.default.fileExists(atPath: pub.path))
        XCTAssertFalse(SSHConfigManager.managedConfigStatus(sshDirectory: dir).available)
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub, allowWildcardActivation: true)
        XCTAssertTrue(SSHConfigManager.managedConfigStatus(sshDirectory: dir).included)
        XCTAssertEqual(try Data(contentsOf: config), original)

        try SSHConfigManager.disableTakeover(sshDirectory: dir)
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent("alias"),
                                                   withDestinationURL: dir.appendingPathComponent("config.d"))
        let indirect = Data("Include alias/*.conf\n".utf8)
        try indirect.write(to: config)
        XCTAssertTrue(try SSHConfigManager.hasWildcardManagedInclude(sshDirectory: dir))
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [], sshDirectory: dir, pubDirectory: pub))
        XCTAssertEqual(try Data(contentsOf: config), indirect)
    }

    func testGitRouteIsSuppressedWhenControlSocketCanBeReused() throws {
        let dir = try makeTempDir("git-control")
        let config = dir.appendingPathComponent("config")
        let socket = dir.appendingPathComponent("agent.sock")
        let original = Data("""
        Include config.d/keysentry.conf
        Host git.example.invalid
            ControlMaster no
            ControlPath ~/.ssh/control-%C
        """.utf8)
        try original.write(to: config)
        let key = try approvalTestKey(policy: .alwaysAsk)
        let route = GitIdentityRoute(host: "git.example.invalid", pathPrefix: "team", keyID: key.id)
        try SSHConfigManager.syncManagedConfig(keys: [key], hosts: [], gitRoutes: [route], sshDirectory: dir,
                                               pubDirectory: dir.appendingPathComponent("pub"), agentSocketURL: socket,
                                               enableGlobalIdentityAgent: true)
        // The conflict names the exact line; `ControlMaster no` on line 3 is harmless and must not be reported.
        let conflicts = try SSHConfigManager.gitRoutingConflicts(hosts: ["git.example.invalid"], configURL: config)
        let conflict = try XCTUnwrap(conflicts["git.example.invalid"]?.first)
        XCTAssertEqual(conflicts["git.example.invalid"]?.count, 1)
        XCTAssertTrue(conflict.location.hasSuffix("/config:4"), conflict.location)
        XCTAssertEqual(conflict.detail, "controlpath ~/.ssh/control-%C")
        XCTAssertEqual(conflict.sourceURL?.lastPathComponent, "config")
        let managed = try String(contentsOf: dir.appendingPathComponent("config.d/keysentry.conf"), encoding: .utf8)
        XCTAssertTrue(managed.contains("路由暂停"))
        XCTAssertFalse(managed.contains("IdentityFile none"))
        XCTAssertTrue(managed.contains("Match final originalhost *,!git.example.invalid"))
        XCTAssertEqual(try Data(contentsOf: config), original)
    }

    func testMigrationVerificationRejectsChangedOrReferencedConfig() throws {
        let dir = try makeTempDir("migration-proof")
        let config = dir.appendingPathComponent("config")
        let included = dir.appendingPathComponent("included.conf")
        let originalKey = dir.appendingPathComponent("id_ed25519")
        try Data("Include included.conf\n".utf8).write(to: config)
        try Data("Host example.invalid\n  IdentityAgent ~/.keysentry/agent.sock\n".utf8).write(to: included)
        let proof = try SSHConfigManager.migrationConfigurationFingerprint(from: config, systemConfig: nil)
        XCTAssertEqual(try SSHConfigManager.migrationConfigurationFingerprint(from: config, systemConfig: nil, preserving: originalKey), proof)
        try Data("Host example.invalid\n  IdentityFile \(originalKey.path)\n".utf8).write(to: included)
        XCTAssertNotEqual(try SSHConfigManager.migrationConfigurationFingerprint(from: config, systemConfig: nil), proof)
        XCTAssertThrowsError(try SSHConfigManager.migrationConfigurationFingerprint(from: config, systemConfig: nil, preserving: originalKey))

        let agentLine = "debug1: Server accepts key: test ED25519 SHA256:fixture explicit agent\n"
        let success = "Authenticated to example.invalid using \"publickey\"."
        XCTAssertEqual(RemoteSSHTools.authenticatedAgentKeyFingerprint(from: agentLine + success), "SHA256:fixture")
        XCTAssertNil(RemoteSSHTools.authenticatedAgentKeyFingerprint(from: agentLine.replacingOccurrences(of: " agent", with: "") + success))
        XCTAssertNil(RemoteSSHTools.authenticatedAgentKeyFingerprint(from: agentLine + "sign_and_send_pubkey: signing failed\n" + success))
    }

    func testIsolatedProbeReadsCustomHostTrustWithoutCopyingCommands() throws {
        let dir = try makeTempDir("custom-trust")
        let config = dir.appendingPathComponent("config")
        try Data("""
        Host primary
            HostName example.invalid
            HostKeyAlias recorded-name
            UserKnownHostsFile "~/trust records/%n" ~/.ssh/other
            ProxyCommand false
        """.utf8).write(to: config)
        let arguments = try SSHConfigManager.hostTrustArguments(for: "primary", configURL: config, systemConfig: nil)
        XCTAssertEqual(arguments, [
            "-o", "userknownhostsfile=\"~/trust records/primary\" \"~/.ssh/other\"",
            "-o", "hostkeyalias=\"recorded-name\"",
        ])
        try Data("Match exec false\n    UserKnownHostsFile ~/.ssh/dynamic\n".utf8).write(to: config)
        XCTAssertThrowsError(try SSHConfigManager.hostTrustArguments(for: "primary", configURL: config, systemConfig: nil))
    }

    func testBoundKeyConnectivityReportsHostIdentityFailureSeparately() throws {
        let key = try approvalTestKey(policy: .alwaysAsk)
        let result = RemoteSSHTools.evaluateBoundKeyAuthentication(key: key, target: "git@host.example:22",
                                                                   exitCode: 255, stdout: "", stderr: "Host key verification failed.", isGitService: true)
        XCTAssertFalse(result.succeeded)
        XCTAssertEqual(result.failureReason, .hostUnknown)
    }

    /// stderr captured from OpenSSH 10 against a throwaway local sshd (and a proxy with Fake-IP DNS).
    func testFailureReasonClassifiesRealOpenSSHOutput() {
        let cases: [(String, SSHFailureReason)] = [
            ("No ED25519 host key is known for [127.0.0.1]:23601 and you have requested strict checking.\nHost key verification failed.",
             .hostUnknown),
            ("""
            @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
            Offending ED25519 key in /tmp/kh:1
            Host key for [127.0.0.1]:23601 has changed and you have requested strict checking.
            Host key verification failed.
            """, .hostKeyChanged),
            ("Unable to negotiate with 127.0.0.1 port 23601: no matching host key type found. Their offer: ssh-ed25519",
             .hostKeyAlgorithmMismatch(serverOffers: "ssh-ed25519")),
            ("ssh: Could not resolve hostname nohost.invalid: nodename nor servname provided, or not known", .nameResolution),
            ("ssh: connect to host 127.0.0.1 port 1: Connection refused", .connectionRefused),
            ("ssh: connect to host 10.255.255.1 port 22: Operation timed out", .timedOut),
            ("Connection closed by 198.18.42.47 port 22", .connectionClosed(viaProxyFakeIP: true)),
            // With -v, ssh names the peer only after a "closed by remote host" line.
            ("""
            debug1: Connecting to nohost.invalid [198.18.42.47] port 22.
            debug1: Connection established.
            kex_exchange_identification: Connection closed by remote host
            Connection closed by 198.18.42.47 port 22
            """, .connectionClosed(viaProxyFakeIP: true)),
            ("kex_exchange_identification: Connection closed by remote host\nConnection closed by 203.0.113.9 port 22",
             .connectionClosed(viaProxyFakeIP: false)),
            ("u@127.0.0.1: Permission denied (publickey).", .publicKeyRejected),
            ("git@github.com: Permission denied (publickey,password).", .publicKeyRejected),
        ]
        for (stderr, expected) in cases {
            XCTAssertEqual(RemoteSSHTools.failureReason(in: stderr), expected, stderr)
        }
        XCTAssertNil(RemoteSSHTools.failureReason(in: "Authenticated to host ([1.2.3.4]:22) using \"publickey\"."))
        XCTAssertTrue(SSHFailureReason.hostUnknown.involvesHostIdentity)
        XCTAssertFalse(SSHFailureReason.publicKeyRejected.precedesAuthentication)
        XCTAssertFalse(SSHFailureReason.connectionClosed(viaProxyFakeIP: false).involvesHostIdentity)

        let rejected = RemoteSSHTools.evaluateConnectivityOutput(target: "u@h:22", keyName: "k", exitCode: 255, stdout: "",
                                                                 stderr: "u@h: Permission denied (publickey).", isGitService: false)
        XCTAssertEqual(rejected.failureReason, .publicKeyRejected)
        XCTAssertEqual(rejected.summary, SSHFailureReason.publicKeyRejected.message)
    }

    func testScanSkipsOversizedKeyFilesBeforeParsing() throws {
        let dir = try makeTempDir("bounded-scan")
        let key = try OpenSSHKeyCodec.generateEd25519()
        let url = dir.appendingPathComponent("id_large")
        try key.normalizedOpenSSHPEM.write(to: url)
        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: 32 * 1024 * 1024)
        try handle.close()
        XCTAssertThrowsError(try KeyFileSnapshot.read(at: url, limit: 256_000))
        XCTAssertTrue(RiskScanner.scan(sshDirectory: dir).localPrivateKeys.isEmpty)
    }

    func testFingerprintBelongsToCompletedPublicKeyAuthentication() {
        let acceptA = "debug1: Server accepts key: /a ED25519 SHA256:first explicit"
        let acceptB = "debug1: Server accepts key: /b ED25519 SHA256:second explicit"
        let complete = "Authenticated to example ([127.0.0.1]:22) using \"publickey\"."
        XCTAssertNil(RemoteSSHTools.authenticatedKeyFingerprint(from: acceptA))
        XCTAssertNil(RemoteSSHTools.authenticatedKeyFingerprint(from: [acceptA, "sign_and_send_pubkey: signing failed", complete].joined(separator: "\n")))
        XCTAssertEqual(RemoteSSHTools.authenticatedKeyFingerprint(from: [acceptA, "sign_and_send_pubkey: signing failed", acceptB, complete, acceptA].joined(separator: "\n")), "SHA256:second")
    }

    /// Malformed PKCS#8 EncryptedPrivateKeyInfo with a short IV must throw corruptedKey, never over-read memory.
    func testPKCS8RejectsShortIV() throws {
        // Minimal valid DER for EncryptedPrivateKeyInfo with PBES2 + PBKDF2 + AES-128-CBC and a 2-byte IV.
        func tlv(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag, UInt8(body.count)] + body }
        let pbes2OID: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D]
        let pbkdf2OID: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C]
        let aes128OID: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02]
        let kdfParams = tlv(0x30, tlv(0x04, [1, 2, 3, 4, 5, 6, 7, 8]) + tlv(0x02, [0x01]))
        let kdfAlg = tlv(0x30, pbkdf2OID + kdfParams)
        let encAlg = tlv(0x30, aes128OID + tlv(0x04, [0xAA, 0xBB])) // 2-byte IV instead of 16
        let pbes2Params = tlv(0x30, kdfAlg + encAlg)
        let algId = tlv(0x30, pbes2OID + pbes2Params)
        let outer = tlv(0x30, algId + tlv(0x04, [UInt8](repeating: 0x11, count: 16)))
        let pem = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\(Data(outer).base64EncodedString())\n-----END ENCRYPTED PRIVATE KEY-----\n"

        XCTAssertThrowsError(try OpenSSHKeyCodec.importPrivateKey(Data(pem.utf8), passphrase: "pw")) { err in
            guard case let SSHKeyCodecError.corruptedKey(msg)? = err as? SSHKeyCodecError else {
                return XCTFail("expected corruptedKey, got \(err)")
            }
            XCTAssertTrue(msg.contains("IV"), msg)
        }
    }

    /// Shell snippet must remain safely quoted even when a key comment contains single quotes and shell metacharacters,
    /// and sshd hardening must group the reload alternatives under `sshd -t && (...)`.
    func testDeploySnippetShellQuotingAndHardeningPrecedence() throws {
        let evilComment = "'; touch /tmp/should-not-run; echo '"
        let pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest \(evilComment)"
        let snippet = RemoteSSHTools.deployCommandSnippet(publicKeyLine: pub, user: "root", host: "10.0.0.1", port: 22)
        XCTAssertTrue(snippet.contains("&& (grep -Fqx "), snippet)

        // Parse the snippet with /bin/sh -n to confirm valid syntax, and execute with a stub `ssh` that only prints argv.
        let dir = try makeTempDir("snippet-sh")
        let marker = dir.appendingPathComponent("pwned")
        let pubWithMarker = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest '; touch \(marker.path); #"
        let testSnippet = RemoteSSHTools.deployCommandSnippet(publicKeyLine: pubWithMarker, user: "root", host: "10.0.0.1", port: 22)
        let stubScript = """
        ssh() { printf '%s\\n' "$@"; }
        \(testSnippet)
        """
        let run = try ProcessRunner.run("/bin/sh", arguments: ["-c", stubScript], timeout: 10)
        XCTAssertEqual(run.exitCode, 0, run.stderr)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), "comment single-quote escaped local shell")
        XCTAssertTrue(run.stdout.contains("root@10.0.0.1"), run.stdout)

        let report = RemoteSSHTools.parseSSHDOutput(hostAlias: "vps", output: "passwordauthentication yes\n")
        XCTAssertTrue(report.hardeningSnippet.contains("sudo sshd -t && (sudo systemctl reload ssh || sudo systemctl reload sshd)"))
    }

    /// Expanded host option deny-list blocks agent hijacking, tunneling, and host-key bypass while allowing `ForwardAgent no`.
    func testExpandedHostValidationBlocksTunnelingAndAgentHijack() {
        XCTAssertNoThrow(try ManagedHost(alias: "ok", hostName: "10.0.0.1", extraOptions: "ForwardAgent no\nStrictHostKeyChecking accept-new\nProxyJump bastion").validate())
        let blockedOptions = [
            "IdentityAgent /tmp/evil.sock",
            "ForwardAgent yes",
            "RemoteForward 8080 127.0.0.1:80",
            "LocalForward 9000 127.0.0.1:9000",
            "DynamicForward 1080",
            "ControlPath /tmp/mux",
            "StrictHostKeyChecking no",
            "UserKnownHostsFile /dev/null",
            "RemoteCommand id",
        ]
        for opt in blockedOptions {
            XCTAssertThrowsError(try ManagedHost(alias: "h", hostName: "10.0.0.1", extraOptions: opt).validate(), "must block \(opt)")
        }
    }

    /// Commented-out Include lines, stale detached certificates, Match blocks, and non-assignment shell lines must be handled accurately.
    func testSSHConfigEdgeCasesAndRiskScannerAccuracy() throws {
        let home = try makeTempDir("cfg-edge")
        let sshDir = home.appendingPathComponent(".ssh", isDirectory: true)
        let pubDir = home.appendingPathComponent("pub", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)

        // 1. Commented-out Include must NOT count as takeover enabled.
        let managedPath = sshDir.appendingPathComponent("config.d/keysentry.conf").path
        let configURL = sshDir.appendingPathComponent("config")
        try Data("# Include \(managedPath)\n\nHost app\n    HostName 10.0.0.1\n    IdentityFile \"~/.ssh/id_app\"\nMatch host other\n    HostName 10.0.0.9\n    User matchuser\n# HostKeyAlgorithms +ssh-rsa\n".utf8).write(to: configURL)
        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))

        // 2. Match block must not bleed into previous Host, and quoted IdentityFile must be unquoted.
        let parsed = SSHConfigManager.parseExistingHosts(from: configURL)
        XCTAssertEqual(parsed.count, 1)
        XCTAssertEqual(parsed[0].alias, "app")
        XCTAssertEqual(parsed[0].hostName, "10.0.0.1")
        XCTAssertEqual(parsed[0].user, NSUserName())
        XCTAssertFalse(parsed[0].identityFile?.contains("\"") ?? true)

        // 3. Stale -cert.pub must be deleted when a key no longer carries an active certificate.
        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "k")
        let key = ManagedSSHKey(
            name: "K",
            algorithm: ed.algorithm,
            fingerprintSHA256: ed.fingerprintSHA256,
            publicKeyLine: ed.publicKeyLine,
            publicKeyBlob: ed.publicKeyBlob,
            privateKeyOpenSSH: ed.normalizedOpenSSHPEM
        )
        try FileManager.default.createDirectory(at: pubDir, withIntermediateDirectories: true)
        let staleCert = pubDir.appendingPathComponent("\(key.id.uuidString)-cert.pub")
        try Data("stale".utf8).write(to: staleCert)
        try SSHConfigManager.syncManagedConfig(keys: [key], hosts: [], sshDirectory: sshDir, pubDirectory: pubDir, agentSocketURL: home.appendingPathComponent("a.sock"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: staleCert.path), "stale cert file must be removed")
        XCTAssertTrue(SSHConfigManager.managedConfigStatus(sshDirectory: sshDir).available)
        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))

        // 4. RiskScanner ignores commented-out weak algorithms and recursively scans subdirectories.
        let subDir = sshDir.appendingPathComponent("work", isDirectory: true)
        try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
        let nestedKey = subDir.appendingPathComponent("id_nested")
        try ed.normalizedOpenSSHPEM.write(to: nestedKey)
        let scan = RiskScanner.scan(sshDirectory: sshDir, vaultPayload: nil)
        XCTAssertFalse(scan.findings.contains { $0.category == .weakSSHConfig }, "commented +ssh-rsa must not trigger weakSSHConfig")
        XCTAssertFalse(scan.isZeroPlaintextAchieved)
        XCTAssertTrue(scan.localPrivateKeys.contains { $0.fileName == "work/id_nested" })

        // 5. Conflict detection ignores `IdentityAgent none` and read-only `$SSH_AUTH_SOCK` checks in shell rc.
        try Data("Host isolated\n    IdentityAgent none\n".utf8).write(to: sshDir.appendingPathComponent("config"))
        try Data("if [ -n \"$SSH_AUTH_SOCK\" ]; then echo ok; fi\n".utf8).write(to: home.appendingPathComponent(".zshrc"))
        let conflicts = SSHConfigManager.detectAgentConflicts(homeDirectory: home, sshDirectory: sshDir, agentSocketURL: home.appendingPathComponent("a.sock"))
        XCTAssertTrue(conflicts.isEmpty, "unexpected conflicts: \(conflicts)")
    }

    /// Coordinator must reject signing with expired certificates, never cache unknown destinations,
    /// and ProcessInspector must handle glued short flags without misreading `-oSendEnv=TERM` as `-T`.
    func testExpiredCertRejectedAndProcessInspectorGluedFlags() async throws {
        let ed = try OpenSSHKeyCodec.generateEd25519(comment: "cert-test")
        let expiredCert = CertificateInfo(
            certType: "ssh-ed25519-cert-v01@openssh.com",
            serial: 1,
            keyID: "expired",
            validPrincipals: ["root"],
            validAfter: Date(timeIntervalSinceNow: -7200),
            validBefore: Date(timeIntervalSinceNow: -3600),
            extensions: [],
            caFingerprintSHA256: "SHA256:ca",
            rawCertLine: "ssh-ed25519-cert-v01@openssh.com AAAA",
            rawCertBlob: Data("expired-cert-blob".utf8)
        )
        let key = ManagedSSHKey(
            name: "CertKey",
            algorithm: ed.algorithm,
            fingerprintSHA256: ed.fingerprintSHA256,
            publicKeyLine: ed.publicKeyLine,
            publicKeyBlob: ed.publicKeyBlob,
            privateKeyOpenSSH: ed.normalizedOpenSSHPEM,
            certificate: expiredCert,
            approvalPolicy: .approveForMinutes(5)
        )
        let coord = SSHAgentCoordinator()
        let prompts = ApprovalRecorder()
        await coord.setHandlers(approval: { req in
            prompts.record(req)
            return .approveForMinutes(5)
        }, audit: { _ in })
        await coord.updateKeys([key], unlocked: true)

        // Direct sign request for expired cert blob must be rejected without prompting.
        let sig = await coord.handleSignRequest(
            keyBlob: expiredCert.rawCertBlob,
            dataToSign: Data("payload".utf8),
            flags: 0,
            caller: AgentCallerInfo(pid: 100, processName: "ssh", executablePath: "/usr/bin/ssh", parentChain: ["ssh"])
        )
        XCTAssertNil(sig)
        XCTAssertEqual(prompts.count, 0)

        // Unknown destination (empty targetHost and no session-bind) must not be cached across calls.
        let emptyCaller = AgentCallerInfo(pid: 101, processName: "custom", executablePath: "/tmp/custom", parentChain: ["custom"])
        _ = await coord.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Data("a".utf8), flags: 0, caller: emptyCaller)
        _ = await coord.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: Data("b".utf8), flags: 0, caller: emptyCaller)
        XCTAssertEqual(prompts.count, 2, "empty destination must not share approval cache")

        var auth = SSHWireWriter()
        auth.writeData(Data("session".utf8))
        auth.writeByte(50)
        auth.writeString("git")
        auth.writeString("ssh-connection")
        auth.writeString("publickey")
        auth.writeByte(1)
        auth.writeString("ssh-ed25519")
        auth.writeData(key.publicKeyBlob)
        for _ in 0 ..< 2 {
            let signature = await coord.handleSignRequest(keyBlob: key.publicKeyBlob, dataToSign: auth.data, flags: 0, caller: emptyCaller)
            XCTAssertNotNil(signature)
            XCTAssertEqual(prompts.last?.policy, .alwaysAsk)
        }
        XCTAssertEqual(prompts.count, 4)

        // ProcessInspector glued options: `-4lroot -p2222 -oSendEnv=TERM`
        let glued = ProcessInspector.inspect(
            argv: ["ssh", "-4lroot", "-p2222", "-oSendEnv=TERM", "10.0.0.5"],
            parentChain: ["ssh", "zsh"]
        )
        XCTAssertEqual(glued.targetHost, "root@10.0.0.5:2222")
        XCTAssertTrue(glued.intentSummary.contains("连接服务器"))
    }

    func testSecondVaultWriterCannotOverwriteTheFirst() async throws {
        let dir = try makeTempDir("one-writer")
        let url = dir.appendingPathComponent("vault.ks")
        let a = VaultStore(vaultURL: url, kdfParameters: .fastForTests)
        let b = VaultStore(vaultURL: url, kdfParameters: .fastForTests)
        _ = try await a.createNew(masterPassword: "test")
        do {
            _ = try await b.unlock(masterPassword: "test")
            XCTFail("second writer acquired the live vault")
        } catch VaultError.inUse {}
        _ = try await a.update { $0.hosts.append(ManagedHost(alias: "one", hostName: "one.invalid")) }
        await a.lock()
        let reopened = try await b.unlock(masterPassword: "test")
        XCTAssertEqual(reopened.hosts.map(\.alias), ["one"])
    }

    func testAgentOwnsOnlyItsSocket() throws {
        let dir = try makeTempDir("one-agent")
        let url = dir.appendingPathComponent("a.sock")
        let first = SSHAgentServer(socketURL: url), second = SSHAgentServer(socketURL: url)
        try first.start()
        XCTAssertThrowsError(try second.start())
        second.stop()
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        first.stop()
        try second.start()
        first.stop()
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        try FileManager.default.removeItem(at: url)
        try Data("replacement".utf8).write(to: url)
        second.stop()
        XCTAssertEqual(try Data(contentsOf: url), Data("replacement".utf8))
    }

    func testProtectedExportLocationsKeepVaultUsable() async throws {
        let dir = try makeTempDir("export-location")
        let url = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: url, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "test")
        let link = dir.appendingPathComponent("shortcut"), hard = dir.appendingPathComponent("copy")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: url)
        try FileManager.default.linkItem(at: url, to: hard)
        for target in [url, link, hard, url.appendingPathExtension("lock")] {
            XCTAssertThrowsError(try store.validateExportDestination(target))
            do {
                try await store.exportEncryptedBundle(to: target, exportPassword: "backup")
                XCTFail("protected file overwritten")
            } catch VaultError.protectedDestination {}
        }
        await store.lock()
        _ = try await store.unlock(masterPassword: "test")
    }

    func testTakeoverPreservesChosenAliasAndRequiresDisambiguation() throws {
        let work = ManagedHost(alias: "git-work", hostName: "git.invalid", user: "git")
        let personal = ManagedHost(alias: "git-private", hostName: work.hostName, user: work.user)
        let target = ManagedHost(alias: work.hostName, hostName: work.hostName, user: work.user)
        let vault = VaultPayload(hosts: [work, personal])
        XCTAssertEqual(try vault.takeoverHost(for: target, selectedAlias: personal.alias).id, personal.id)
        XCTAssertThrowsError(try vault.takeoverHost(for: target, selectedAlias: nil))
        XCTAssertEqual(try vault.takeoverHost(for: target, selectedAlias: "third").alias, "third")
    }

    func testRemoteCommandFlagsArePreservedAsCommandArguments() {
        let result = ProcessInspector.inspect(argv: ["ssh", "-p", "2222", "fixture", "report-tool", "-p", "8443"], parentChain: ["ssh"])
        XCTAssertEqual(result.targetHost, "fixture:2222")
        XCTAssertTrue(result.targetDetail.contains("report-tool -p 8443"))
        let defaultPort = ProcessInspector.inspect(argv: ["ssh", "fixture", "report-tool", "-p", "8443"], parentChain: ["ssh"])
        XCTAssertEqual(defaultPort.targetHost, "fixture")
    }

    func testIncompleteScanAndAlgorithmExclusions() throws {
        let dir = try makeTempDir("scan-coverage")
        let config = dir.appendingPathComponent("config")
        let excluded = "Host fixture\n KexAlgorithms -diffie-hellman-group1-sha1\n IdentityFile token # +ssh-rsa\n"
        try Data(excluded.utf8).write(to: config)
        let key = dir.appendingPathComponent("id_unreadable")
        try Data("fixture".utf8).write(to: key)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: key.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: key.path) }
        let report = RiskScanner.scan(sshDirectory: dir)
        XCTAssertTrue(report.findings.contains { $0.category == .uncheckedFile && $0.targetPath?.hasSuffix("/id_unreadable") == true })
        XCTAssertNil(report.score)
        XCTAssertFalse(report.isZeroPlaintextAchieved)
        XCTAssertFalse(report.findings.contains { $0.category == .weakSSHConfig })
        try Data((excluded + " HostKeyAlgorithms=^ssh-rsa\n").utf8).write(to: config)
        XCTAssertTrue(RiskScanner.scan(sshDirectory: dir).findings.contains { $0.category == .weakSSHConfig && $0.detail.contains("ssh-rsa") })
    }

    func testApprovalReadsCurrentEndpointAndDeclinesDynamicRules() throws {
        let dir = try makeTempDir("approval-address")
        let config = dir.appendingPathComponent("config")
        try Data("Host team\n HostName first.invalid\n User alice\n Port 2222\n".utf8).write(to: config)
        XCTAssertEqual(SSHConfigManager.approvalHost(for: "team", from: config, systemConfig: nil)?.hostName, "first.invalid")
        let updated = "Host team\n HostName second.invalid\n User alice\n Port 2200\n"
        try Data(updated.utf8).write(to: config)
        let entry = try XCTUnwrap(SSHConfigManager.approvalHost(for: "team", from: config, systemConfig: nil))
        XCTAssertEqual(entry.hostName, "second.invalid")
        XCTAssertEqual(entry.port, 2200)
        try Data(("Match final\n HostName runtime.invalid\n" + updated).utf8).write(to: config)
        XCTAssertNil(SSHConfigManager.approvalHost(for: "team", from: config, systemConfig: nil))
    }

    func testSavingMetadataPreservesConcurrentFieldsAndSigningHistory() {
        var key = ManagedSSHKey(name: "original", algorithm: .ed25519, fingerprintSHA256: "fixture",
                                publicKeyLine: "", publicKeyBlob: Data(), privateKeyOpenSSH: Data())
        let baseline = KeyMetadata(key)
        var edited = baseline
        edited.notes = "new note"
        let used = Date()
        key.lastUsedAt = used
        key.approvalPolicy = .alwaysAsk
        key.name = "renamed elsewhere"
        key.tags = ["new"]
        edited.applyChanges(since: baseline, to: &key)
        XCTAssertEqual(key.notes, "new note")
        XCTAssertEqual(key.name, "renamed elsewhere")
        XCTAssertEqual(key.tags, ["new"])
        XCTAssertEqual(key.lastUsedAt, used)
        XCTAssertEqual(key.approvalPolicy, .alwaysAsk)
    }

    func testCertificateStatesAtValidityBoundaries() {
        let start = Date(timeIntervalSince1970: 10000)
        let end = start.addingTimeInterval(30 * 86400)
        let cert = CertificateInfo(certType: "test", serial: 1, keyID: "future", validPrincipals: [],
                                   validAfter: start, validBefore: end, extensions: [], caFingerprintSHA256: "",
                                   rawCertLine: "", rawCertBlob: Data())
        XCTAssertEqual(cert.validity(at: start.addingTimeInterval(-1)), .pending)
        XCTAssertEqual(cert.validity(at: start), .valid)
        XCTAssertEqual(cert.validity(at: end.addingTimeInterval(-1)), .expiring)
        XCTAssertEqual(cert.validity(at: end), .expired)
    }

    func testInheritedTakeoverKeepsEffectiveConnectionAndPublicIdentity() throws {
        let root = try makeTempDir("inherit")
        let ssh = root.appendingPathComponent("ssh")
        try FileManager.default.createDirectory(at: ssh, withIntermediateDirectories: true)
        let config = ssh.appendingPathComponent("config")
        let key = try OpenSSHKeyCodec.generateEd25519()
        let pub = ssh.appendingPathComponent("token.pub")
        try Data(key.publicKeyLine.utf8).write(to: pub)
        try Data("Host build\n  HostName build.invalid\n  IdentityFile \"\(pub.path)\"\n".utf8)
            .write(to: ssh.appendingPathComponent("team.conf"))
        try Data("Include team.conf\nHost *\n  User ops\n  Port 2222\n  ServerAliveInterval 28\n".utf8).write(to: config)
        let entry = try XCTUnwrap(SSHConfigManager.readExistingHosts(from: config, includeManaged: false).first)
        XCTAssertEqual(entry.user, "ops")
        XCTAssertEqual(entry.port, 2222)
        let arguments = ["-G", "-F", config.path, "build"]
        let before = try ProcessRunner.run("/usr/bin/ssh", arguments: arguments, timeout: 5).stdout
        var host = ManagedHost(alias: entry.alias, hostName: entry.hostName, user: "stale", port: 22)
        host.inheritsSSHConfig = true
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [host], sshDirectory: ssh,
                                               pubDirectory: root.appendingPathComponent("pub"), agentSocketURL: root.appendingPathComponent("sock"))
        XCTAssertEqual(try ProcessRunner.run("/usr/bin/ssh", arguments: arguments, timeout: 5).stdout, before)
        let report = RiskScanner.scan(sshDirectory: ssh)
        XCTAssertTrue(report.findings.contains { $0.category == .publicIdentity && $0.detail.contains("build") && $0.action == .none })
    }

    func testKnownHostTrustRecordRetainsBothConfiguredAccounts() throws {
        let dir = try makeTempDir("accounts")
        try Data("Host work\n HostName shared.invalid\n User alice\n Port 2222\nHost personal\n HostName shared.invalid\n User bob\n Port 2222".utf8).write(to: dir.appendingPathComponent("config"))
        let key = try OpenSSHKeyCodec.generateEd25519().publicKeyLine
        try Data("[shared.invalid]:2222 \(key)\n".utf8).write(to: dir.appendingPathComponent("known_hosts"))
        let accounts = RemoteSSHTools.discoverKnownHostTargets(sshDirectory: dir, includeConfigOnlyTargets: false)
        XCTAssertEqual(Set(accounts.map(\.user)), ["alice", "bob"])
        XCTAssertEqual(Set(accounts.compactMap(\.alias)), ["work", "personal"])
    }

    func testStaticSSHDReportDoesNotInventEffectiveSettings() {
        let report = RemoteSSHTools.parseSSHDOutput(hostAlias: "test", output: "Port 2222\nMatch User special\n PasswordAuthentication yes", fromConfigFile: true)
        XCTAssertTrue(report.fromConfigFile && report.incomplete)
        XCTAssertEqual(report.pubkeyAuthentication, "未能确认")
        XCTAssertEqual(report.maxAuthTries, "未能确认")
        XCTAssertTrue(report.findings.isEmpty)
    }

    func testBackupReportsRejectedAndDuplicateKeysOnRestoreAndMerge() async throws {
        let dir = try makeTempDir("partial-report")
        let material = try OpenSSHKeyCodec.generateEd25519()
        let good = ManagedSSHKey(name: "one", algorithm: material.algorithm, fingerprintSHA256: material.fingerprintSHA256,
                                 publicKeyLine: material.publicKeyLine, publicKeyBlob: material.publicKeyBlob, privateKeyOpenSSH: material.normalizedOpenSSHPEM)
        var duplicate = good
        duplicate.id = UUID()
        duplicate.name = "copy"
        var bad = good
        bad.id = UUID()
        bad.name = "unreadable"
        bad.privateKeyOpenSSH = Data("invalid".utf8)
        let host = ManagedHost(alias: "service", hostName: "service.invalid", keyID: duplicate.id)
        let source = VaultPayload(keys: [good, duplicate, bad], hosts: [host])
        let bundle = dir.appendingPathComponent("test.keysentry")
        let envelope = try VaultCrypto.seal(payload: source, password: "backup", vaultID: UUID(), purpose: "export", kdf: .fastForTests)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(envelope).write(to: bundle)
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        let restored = try await store.restoreNewVaultWithReport(from: bundle, exportPassword: "backup", newMasterPassword: "master")
        XCTAssertEqual(restored.report.addedKeys, 1)
        XCTAssertEqual(restored.report.duplicateKeys, ["copy"])
        XCTAssertEqual(restored.report.failedKeys.count, 1)
        XCTAssertTrue(restored.report.failedKeys[0].contains("unreadable"))
        XCTAssertEqual(restored.payload.hosts.first?.keyID, good.id)
        let merge = try await store.importEncryptedBundleWithReport(from: bundle, exportPassword: "backup")
        XCTAssertEqual(merge.addedKeys, 0)
        XCTAssertEqual(merge.duplicateKeys.count, 2)
        XCTAssertEqual(merge.failedKeys.count, 1)
        XCTAssertEqual(merge.duplicateHosts, ["service"])
    }

    func testModernCurvesDoNotTriggerAlgorithmWarnings() throws {
        let dir = try makeTempDir("p384-policy")
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let edMat = try OpenSSHKeyCodec.generateEd25519(comment: "old-ed")
        let p256Mat = try OpenSSHKeyCodec.generateECDSAP256(comment: "old-p256")
        let p384Mat = try OpenSSHKeyCodec.generateECDSAP384(comment: "new-p384")
        let rsa4096Mat = try OpenSSHKeyCodec.generateRSA(bits: 4096, comment: "compat-rsa4096")

        let edKey = ManagedSSHKey(name: "OldEd", algorithm: edMat.algorithm, fingerprintSHA256: edMat.fingerprintSHA256, publicKeyLine: edMat.publicKeyLine, publicKeyBlob: edMat.publicKeyBlob, privateKeyOpenSSH: edMat.normalizedOpenSSHPEM)
        let p256Key = ManagedSSHKey(name: "OldP256", algorithm: p256Mat.algorithm, fingerprintSHA256: p256Mat.fingerprintSHA256, publicKeyLine: p256Mat.publicKeyLine, publicKeyBlob: p256Mat.publicKeyBlob, privateKeyOpenSSH: p256Mat.normalizedOpenSSHPEM)
        let p384Key = ManagedSSHKey(name: "NewP384", algorithm: p384Mat.algorithm, fingerprintSHA256: p384Mat.fingerprintSHA256, publicKeyLine: p384Mat.publicKeyLine, publicKeyBlob: p384Mat.publicKeyBlob, privateKeyOpenSSH: p384Mat.normalizedOpenSSHPEM)
        let rsa4096Key = ManagedSSHKey(name: "CompatRSA", algorithm: rsa4096Mat.algorithm, fingerprintSHA256: rsa4096Mat.fingerprintSHA256, publicKeyLine: rsa4096Mat.publicKeyLine, publicKeyBlob: rsa4096Mat.publicKeyBlob, privateKeyOpenSSH: rsa4096Mat.normalizedOpenSSHPEM)

        let vault = VaultPayload(keys: [edKey, p256Key, p384Key, rsa4096Key])
        let report = RiskScanner.scan(sshDirectory: sshDir, vaultPayload: vault)

        let algFindings = report.findings.filter { $0.category == .weakAlgorithm }
        XCTAssertTrue(algFindings.isEmpty)
        XCTAssertFalse(algFindings.contains { $0.keyID == p384Key.id })
        XCTAssertFalse(algFindings.contains { $0.keyID == rsa4096Key.id })
    }

    func testRotationIsScopedToOneHostAccountAndRetirementRequiresEvidence() throws {
        let old = UUID(), new = UUID()
        var alice = ManagedHost(alias: "alice", hostName: "example.invalid", user: "alice", keyID: old)
        let bob = ManagedHost(alias: "bob", hostName: "example.invalid", user: "bob", keyID: old)
        let targets = [alice, bob].map { host in
            RotationTarget(label: host.alias, kind: .managedHost, hostID: host.id, testHost: host.hostName, testUser: host.user)
        }
        var p = VaultPayload(hosts: [alice, bob], rotationPlans: [KeyRotationPlan(oldKeyID: old, newKeyID: new, targets: targets)])
        alice.keyID = new
        try p.saveHost(alice)
        XCTAssertEqual(p.rotationPlans[0].completedCount, 1)
        XCTAssertFalse(p.rotationPlans[0].targets[1].isCompleted)
        XCTAssertTrue(p.rotationPlans[0].retirementNotes(hosts: p.hosts, gitRoutes: p.gitRoutes).contains("1 个主机账号仍绑定旧密钥"))
        var switchedBob = bob
        switchedBob.keyID = new
        try p.saveHost(switchedBob)
        XCTAssertTrue(p.rotationPlans[0].isAllCompleted)
        XCTAssertFalse(p.rotationPlans[0].retirementNotes(hosts: p.hosts, gitRoutes: p.gitRoutes).isEmpty)
        for i in targets.indices { p.rotationPlans[0].targets[i].verifiedWithNewKey = true }
        XCTAssertTrue(p.rotationPlans[0].retirementNotes(hosts: p.hosts, gitRoutes: p.gitRoutes).isEmpty)
        alice.port = 2222
        try p.saveHost(alice)
        XCTAssertFalse(p.rotationPlans[0].targets[0].verifiedWithNewKey)
        XCTAssertEqual(p.rotationPlans[0].targets[0].testPort, 2222)
    }

    func testCaseInsensitiveHostAliasIsCheckedBeforeWriting() throws {
        let first = ManagedHost(alias: "Office", hostName: "one.invalid")
        let other = ManagedHost(alias: "office", hostName: "two.invalid")
        var p = VaultPayload(hosts: [first])
        XCTAssertNoThrow(try p.saveHost(first))
        XCTAssertThrowsError(try p.saveHost(other))
        XCTAssertEqual(p.hosts, [first])
        let dir = try makeTempDir("alias-collision")
        let ssh = dir.appendingPathComponent("ssh")
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(keys: [], hosts: [first, other], sshDirectory: ssh,
                                                                    pubDirectory: dir.appendingPathComponent("pub")))
        XCTAssertFalse(FileManager.default.fileExists(atPath: ssh.path))
    }

    func testBoundHostVerificationChecksCompletedAuthenticationAndKey() {
        let key = ManagedSSHKey(name: "bound", algorithm: .ed25519, fingerprintSHA256: "SHA256:bound",
                                publicKeyLine: "", publicKeyBlob: Data(), privateKeyOpenSSH: Data())
        func evaluate(_ stderr: String) -> SSHConnectivityResult {
            RemoteSSHTools.evaluateBoundKeyAuthentication(key: key, target: "alice@example.invalid:22", exitCode: 0,
                                                          stdout: "hostname", stderr: stderr, isGitService: false)
        }
        let complete = "Authenticated to example.invalid ([127.0.0.1]:22) using \"publickey\"."
        let offer = "debug1: Server accepts key: /id ED25519 SHA256:bound explicit"
        XCTAssertFalse(evaluate("").succeeded)
        XCTAssertFalse(evaluate(offer).succeeded)
        XCTAssertFalse(evaluate(offer.replacingOccurrences(of: "SHA256:bound", with: "SHA256:other") + "\n" + complete).succeeded)
        XCTAssertEqual(evaluate(offer + "\n" + complete).matchedKeyID, key.id)
        XCTAssertTrue(evaluate(offer + "\n" + complete).succeeded)
    }

    func testDeploymentPortRequiresAnExplicitValidNumber() throws {
        for bad in ["", "22O2", "0", "-1", "65536"] { XCTAssertThrowsError(try ManagedHost.parsePort(bad)) }
        XCTAssertEqual(try ManagedHost.parsePort(" 2222 "), 2222)
        XCTAssertEqual(try ManagedHost.parsePort("22"), 22)
    }

    func testRotationPlanProgressAndBackwardCompatibleVaultDecode() throws {
        // 1. Legacy VaultPayload JSON without `rotationPlans` decodes cleanly.
        let legacyJSON = Data("""
        {
          "version": 1,
          "keys": [],
          "hosts": [],
          "auditLog": [],
          "updatedAt": "2026-12-09T00:00:00Z"
        }
        """.utf8)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decodedLegacy = try decoder.decode(VaultPayload.self, from: legacyJSON)
        XCTAssertTrue(decodedLegacy.rotationPlans.isEmpty)

        let futureJSON = Data(
            String(decoding: legacyJSON, as: UTF8.self)
                .replacingOccurrences(of: "\"version\": 1", with: "\"version\": 999")
                .utf8
        )
        XCTAssertThrowsError(try decoder.decode(VaultPayload.self, from: futureJSON))

        // 2. KeyRotationPlan progress tracking round-trips through JSON.
        let oldID = UUID()
        let newID = UUID()
        var plan = KeyRotationPlan(
            oldKeyID: oldID,
            newKeyID: newID,
            targets: [
                RotationTarget(label: "rn_us_198", kind: .managedHost, testHost: "198.84.116.41", testUser: "root", testPort: 22222, isCompleted: true),
                RotationTarget(label: "GitHub (github.com)", kind: .gitService, testHost: "github.com", testUser: "git", testPort: 22, isCompleted: false),
            ],
            createdAt: Date(timeIntervalSince1970: 1_765_354_436)
        )
        XCTAssertEqual(plan.completedCount, 1)
        XCTAssertEqual(plan.totalCount, 2)
        XCTAssertEqual(plan.progressText, "1/2")
        XCTAssertFalse(plan.isAllCompleted)
        XCTAssertEqual(plan.progressFraction, 0.5, accuracy: 0.001)

        plan.targets[1].isCompleted = true
        plan.targets[1].verifiedWithNewKey = true
        XCTAssertTrue(plan.isAllCompleted)
        XCTAssertEqual(plan.progressText, "2/2")

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let payload = VaultPayload(rotationPlans: [plan])
        let encoded = try encoder.encode(payload)
        let roundTripped = try decoder.decode(VaultPayload.self, from: encoded)
        XCTAssertEqual(roundTripped.rotationPlans, [plan])

        // 3. SigningAuditEntry resolves both structured targetHost and legacy callerChain entries.
        let structured = SigningAuditEntry(
            keyID: newID,
            keyName: "RackNerd-VPS",
            keyFingerprint: "SHA256:test",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh",
            callerChain: "连接服务器 · root@198.84.116.41:22222 · ssh ← zsh",
            callerPID: 100,
            decision: .approvedOnce,
            targetHost: "root@198.84.116.41:22222"
        )
        XCTAssertEqual(structured.resolvedTargetHost, "root@198.84.116.41:22222")

        let legacyEntry = SigningAuditEntry(
            keyID: oldID,
            keyName: "codeup_rongyi",
            keyFingerprint: "SHA256:test2",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh",
            callerChain: "⬆️ 推送代码 (git push) · git@codeup.aliyun.com · NovelNow.git · ssh ← git ← studio",
            callerPID: 101,
            decision: .approvedCached,
            targetHost: nil
        )
        XCTAssertEqual(legacyEntry.resolvedTargetHost, "git@codeup.aliyun.com")

        // 4. Shared GitHostCatalog inference and alias generation.
        XCTAssertTrue(GitHostCatalog.isGitService(host: "github.com"))
        XCTAssertTrue(GitHostCatalog.isGitService(host: "codeup.aliyun.com"))
        XCTAssertTrue(GitHostCatalog.isGitService(host: "10.0.0.1", user: "git"))
        XCTAssertFalse(GitHostCatalog.isGitService(host: "198.84.116.41", user: "root"))
        XCTAssertEqual(GitHostCatalog.suggestedAlias(forHost: "github.com"), "github")
        XCTAssertEqual(GitHostCatalog.suggestedAlias(forHost: "codeup.aliyun.com"), "codeup")
        XCTAssertEqual(GitHostCatalog.inferredPresets(matching: "gh_tianguzhe").map(\.host), ["github.com"])
        XCTAssertEqual(GitHostCatalog.inferredPresets(matching: "codeup_rongyi").map(\.host), ["codeup.aliyun.com"])
    }

    func testPartialBundleExportAndRestoreSanitizeRotationPlans() async throws {
        let dir = try makeTempDir("rotation-export")
        let vaultURL = dir.appendingPathComponent("vault.ks")
        let store = VaultStore(vaultURL: vaultURL, kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Pass2026")

        let k1 = try OpenSSHKeyCodec.generateECDSAP384(comment: "k1")
        let k2 = try OpenSSHKeyCodec.generateECDSAP384(comment: "k2")
        let k3 = try OpenSSHKeyCodec.generateECDSAP384(comment: "k3")
        let mk1 = ManagedSSHKey(name: "K1", algorithm: k1.algorithm, fingerprintSHA256: k1.fingerprintSHA256, publicKeyLine: k1.publicKeyLine, publicKeyBlob: k1.publicKeyBlob, privateKeyOpenSSH: k1.normalizedOpenSSHPEM)
        let mk2 = ManagedSSHKey(name: "K2", algorithm: k2.algorithm, fingerprintSHA256: k2.fingerprintSHA256, publicKeyLine: k2.publicKeyLine, publicKeyBlob: k2.publicKeyBlob, privateKeyOpenSSH: k2.normalizedOpenSSHPEM)
        let mk3 = ManagedSSHKey(name: "K3", algorithm: k3.algorithm, fingerprintSHA256: k3.fingerprintSHA256, publicKeyLine: k3.publicKeyLine, publicKeyBlob: k3.publicKeyBlob, privateKeyOpenSSH: k3.normalizedOpenSSHPEM)
        let planIncluded = KeyRotationPlan(oldKeyID: mk1.id, newKeyID: mk2.id)
        let planExcluded = KeyRotationPlan(oldKeyID: mk1.id, newKeyID: mk3.id)

        _ = try await store.update { p in
            p.keys = [mk1, mk2, mk3]
            p.rotationPlans = [planIncluded, planExcluded]
        }

        let partialBundle = dir.appendingPathComponent("partial.keysentry")
        try await store.exportEncryptedBundle(
            to: partialBundle,
            exportPassword: "Export#Pass2026",
            selectedKeyIDs: [mk1.id, mk2.id]
        )

        let restoredStore = VaultStore(vaultURL: dir.appendingPathComponent("restored.ks"), kdfParameters: .fastForTests)
        let (restored, _) = try await restoredStore.restoreNewVaultWithReport(
            from: partialBundle,
            exportPassword: "Export#Pass2026",
            newMasterPassword: "NewMaster#2026"
        )
        XCTAssertEqual(restored.keys.count, 2)
        XCTAssertEqual(restored.rotationPlans.count, 1)
        XCTAssertEqual(restored.rotationPlans[0].id, planIncluded.id)
    }

    func testSigningAuditEntryParsedDetail() {
        let gitPull = SigningAuditEntry(
            keyID: UUID(),
            keyName: "gh_tianguzhe",
            keyFingerprint: "SHA256:keyfp123",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh -o SendEnv=GIT_PROTOCOL git@github.com git-upload-pack 'tianguzhe/key-sentry.git'",
            callerChain: "拉取代码 (git pull / fetch) · git@github.com · 仓库: tianguzhe/key-sentry.git · 主机密钥 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU · ssh ← git ← Codex (Aperitif) ← ChatGPT",
            callerPID: 50561,
            decision: .approvedOnce,
            targetHost: "git@github.com"
        )
        let d1 = gitPull.parsedDetail
        XCTAssertEqual(d1.actionKind, .gitFetch)
        XCTAssertFalse(d1.isForwarded)
        XCTAssertEqual(d1.targetHost, "git@github.com")
        XCTAssertEqual(d1.repository, "tianguzhe/key-sentry.git")
        XCTAssertEqual(d1.primaryTarget, "tianguzhe/key-sentry.git")
        XCTAssertEqual(d1.hostKeyFingerprint, "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
        XCTAssertEqual(d1.processChain, ["ssh", "git", "Codex (Aperitif)", "ChatGPT"])
        XCTAssertEqual(d1.originApp, "ChatGPT")
        XCTAssertEqual(d1.sourceDisplayName, "ChatGPT")
        XCTAssertEqual(d1.commandLine, gitPull.callerPath)

        let forwardedLogin = SigningAuditEntry(
            keyID: nil,
            keyName: "RackNerd-VPS",
            keyFingerprint: "SHA256:vpsfp",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh root@198.84.116.41 -p 22222",
            callerChain: "⚠️ 来自 Agent 转发 · 连接服务器（SSH 登录） · root@198.84.116.41:22222 · ssh ← zsh ← Terminal",
            callerPID: 9001,
            decision: .deniedByUser,
            targetHost: "root@198.84.116.41:22222"
        )
        let d2 = forwardedLogin.parsedDetail
        XCTAssertEqual(d2.actionKind, .login)
        XCTAssertTrue(d2.isForwarded)
        XCTAssertEqual(d2.primaryTarget, "root@198.84.116.41:22222")
        XCTAssertEqual(d2.originApp, "Terminal")

        let legacyPush = SigningAuditEntry(
            keyID: nil,
            keyName: "codeup_rongyi",
            keyFingerprint: "SHA256:codeup",
            callerProcess: "ssh",
            callerPath: "/usr/bin/ssh",
            callerChain: "⬆️ 推送代码 (git push) · git@codeup.aliyun.com · NovelNow.git · ssh ← git ← studio",
            callerPID: 101,
            decision: .approvedCached,
            targetHost: nil
        )
        let d3 = legacyPush.parsedDetail
        XCTAssertEqual(d3.actionKind, .gitPush)
        XCTAssertEqual(d3.targetHost, "git@codeup.aliyun.com")
        XCTAssertEqual(d3.operationDetail, "NovelNow.git")
        XCTAssertEqual(d3.processChain, ["ssh", "git", "studio"])
        XCTAssertEqual(d3.originApp, "studio")
        XCTAssertEqual(d3.sourceDisplayName, "Android Studio")
    }

    func testSigningAuditPrefersRecordedAppOverProcessChain() throws {
        let entry = SigningAuditEntry(
            keyID: nil, keyName: "test", keyFingerprint: "test", callerProcess: "ssh",
            callerPath: "/usr/bin/ssh", callerChain: "ssh ← git ← studio ← zsh",
            callerPID: 1, decision: .approvedOnce, sourceApplication: "Android Studio"
        )
        let encoded = try JSONEncoder().encode(entry)
        let reopened = try JSONDecoder().decode(SigningAuditEntry.self, from: encoded)
        XCTAssertEqual(reopened.parsedDetail.sourceDisplayName, "Android Studio")
        XCTAssertEqual(reopened.parsedDetail.processChain, ["ssh", "git", "studio", "zsh"])
    }

    /// New entries carry structured context; they must render exactly like the same request did when only the
    /// display string was stored, and the context must survive a vault round-trip.
    func testStructuredAuditContextMatchesLegacyChainParsing() throws {
        func caller(_ argv: [String], chain: [String], purpose: SigningPurpose = .sshLogin,
                    configure: (inout AgentCallerInfo) -> Void = { _ in }) -> AgentCallerInfo
        {
            var info = ProcessInspector.inspect(argv: argv, parentChain: chain)
            info.processName = chain.first ?? "ssh"
            info.commandLine = argv.joined(separator: " ")
            info.signingPurpose = purpose
            configure(&info)
            return info
        }
        let callers = [
            caller(["ssh", "git@github.com", "git-receive-pack 'acme/app.git'"], chain: ["ssh", "git", "zsh"]),
            caller(["ssh", "git@github.com", "git-upload-pack 'acme/app.git'"], chain: ["ssh", "git", "Codex"]) {
                $0.matchedGitRoute = "github.com/acme"
            },
            caller(["ssh", "-p", "2222", "root@10.0.0.5"], chain: ["ssh", "zsh", "Terminal"]) {
                $0.boundHostKeyFingerprint = "SHA256:fixture"
            },
            caller(["ssh", "root@10.0.0.5", "uptime"], chain: ["ssh", "zsh"]),
            caller(["ssh", "jump"], chain: ["ssh"]) { $0.isForwarded = true },
            caller(["ssh-keygen", "-Y", "sign"], chain: ["ssh-keygen", "git"], purpose: .gitSignature),
            caller(["ssh", "host"], chain: []),
        ]
        for info in callers {
            let entry = SigningAuditEntry(caller: info, keyID: nil, keyName: "k", keyFingerprint: "SHA256:k",
                                          decision: .approvedOnce, timestamp: Date(timeIntervalSince1970: 0))
            XCTAssertNotNil(entry.context)
            var legacy = entry
            legacy.context = nil
            XCTAssertEqual(entry.parsedDetail, legacy.parsedDetail, info.commandLine)
            let reopened = try JSONDecoder().decode(SigningAuditEntry.self, from: JSONEncoder().encode(entry))
            XCTAssertEqual(reopened, entry)
        }
        let push = SigningAuditEntry(caller: callers[0], keyID: nil, keyName: "k", keyFingerprint: "k", decision: .approvedOnce)
        XCTAssertEqual(push.parsedDetail.actionKind, .gitPush)
        XCTAssertEqual(push.parsedDetail.repository, "acme/app.git")

        // A kind written by a newer version degrades to `.unknown` instead of failing the whole audit log.
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(push)) as? [String: Any])
        var context = try XCTUnwrap(json["context"] as? [String: Any])
        context["actionKind"] = "kindFromTheFuture"
        json["context"] = context
        let downgraded = try JSONDecoder().decode(SigningAuditEntry.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertEqual(downgraded.context?.actionKind, .unknown)
        XCTAssertEqual(downgraded.parsedDetail.actionKind, .gitPush, "falls back to classifying the command line")
    }

    func testBackupHostConflictSkipsBindingOnRestoreAndMerge() async throws {
        let dir = try makeTempDir("backup-host-conflict")
        let ssh = dir.appendingPathComponent("ssh")
        try FileManager.default.createDirectory(at: ssh, withIntermediateDirectories: true)
        let config = ssh.appendingPathComponent("config")
        try Data("Host prod\n HostName new.invalid\n User bob\n Port 2200\n".utf8).write(to: config)
        let local = try SSHConfigManager.readExistingHosts(from: config, includeManaged: false).map {
            ManagedHost(alias: $0.alias, hostName: $0.hostName, user: $0.user, port: $0.port)
        }
        let material = try OpenSSHKeyCodec.generateEd25519()
        let key = ManagedSSHKey(name: "work", algorithm: material.algorithm, fingerprintSHA256: material.fingerprintSHA256,
                                publicKeyLine: material.publicKeyLine, publicKeyBlob: material.publicKeyBlob, privateKeyOpenSSH: material.normalizedOpenSSHPEM)
        var conflict = ManagedHost(alias: "PROD", hostName: "old.invalid", user: "alice", port: 2222, keyID: key.id)
        conflict.inheritsSSHConfig = true
        let valid = ManagedHost(alias: "other", hostName: "other.invalid", keyID: key.id)
        let route = GitIdentityRoute(host: "prod", pathPrefix: "org", keyID: key.id)
        let source = VaultStore(vaultURL: dir.appendingPathComponent("src.ks"), kdfParameters: .fastForTests)
        _ = try await source.createNew(masterPassword: "local")
        let hosts = [conflict, valid]
        _ = try await source.update { $0.keys = [key]; $0.hosts = hosts; $0.gitRoutes = [route] }
        let bundle = dir.appendingPathComponent("backup.keysentry")
        try await source.exportEncryptedBundle(to: bundle, exportPassword: "backup")
        let target = VaultStore(vaultURL: dir.appendingPathComponent("restored.ks"), kdfParameters: .fastForTests)
        let (restored, report) = try await target.restoreNewVaultWithReport(from: bundle, exportPassword: "backup", newMasterPassword: "new", localSSHHosts: local)
        XCTAssertEqual(restored.keys.count, 1)
        XCTAssertEqual(restored.hosts.map(\.alias), ["other"])
        XCTAssertTrue(restored.gitRoutes.isEmpty)
        XCTAssertEqual(report.failedHosts.count, 1)
        XCTAssertTrue(report.failedHosts[0].contains("alice@old.invalid:2222"))
        XCTAssertTrue(report.failedHosts[0].contains("bob@new.invalid:2200"))
        try SSHConfigManager.syncManagedConfig(keys: restored.keys, hosts: restored.hosts, gitRoutes: restored.gitRoutes,
                                               sshDirectory: ssh, pubDirectory: dir.appendingPathComponent("pub"), agentSocketURL: dir.appendingPathComponent("agent.sock"))
        let actual = try ProcessRunner.run("/usr/bin/ssh", arguments: ["-G", "-F", config.path, "prod"], timeout: 5)
        XCTAssertTrue(actual.stdout.contains("hostname new.invalid"))
        XCTAssertFalse(actual.stdout.contains(key.id.uuidString))
        let merged = try await target.importEncryptedBundleWithReport(from: bundle, exportPassword: "backup", localSSHHosts: local)
        XCTAssertEqual(merged.failedHosts.count, 1)
        XCTAssertEqual(merged.addedHosts, 0)
    }

    func testAuthAndRemoteCommandReportSeparateOutcomes() {
        let auth = "Authenticated to host ([127.0.0.1]:22) using \"publickey\"."
        func evaluate(_ code: Int32, _ out: String, _ err: String, proof: String) -> SSHConnectivityResult {
            RemoteSSHTools.evaluateConnectivityOutput(target: "alice@host:22", keyName: "work", exitCode: code,
                                                      stdout: out, stderr: err, rawVerboseStderr: proof, isGitService: false)
        }
        let ok = evaluate(0, "my-server", "", proof: auth)
        XCTAssertTrue(ok.succeeded)
        XCTAssertTrue(ok.summary.contains("远端主机名 my-server"))
        let denied = evaluate(1, "", "hostname: Permission denied", proof: auth)
        XCTAssertTrue(denied.succeeded)
        XCTAssertTrue(denied.summary.contains("退出码 1"))
        XCTAssertEqual(denied.rawOutput, "hostname: Permission denied")
        XCTAssertFalse(evaluate(255, "", "Permission denied (publickey)", proof: "").succeeded)
    }

    func testDuplicateKeyWithRenewedCertificateReportsExistingCertificate() async throws {
        let dir = try makeTempDir("certificate-merge")
        func keygen(_ args: [String]) throws {
            let run = try ProcessRunner.run("/usr/bin/ssh-keygen", arguments: args, timeout: 10)
            XCTAssertEqual(run.exitCode, 0, run.stderr)
        }
        let ca = dir.appendingPathComponent("ca")
        let file = dir.appendingPathComponent("user")
        for url in [ca, file] { try keygen(["-q", "-t", "ed25519", "-N", "", "-f", url.path]) }
        let material = try OpenSSHKeyCodec.importPrivateKey(Data(contentsOf: file), passphrase: nil)
        func signed(_ name: String) throws -> ManagedSSHKey {
            try keygen(["-q", "-s", ca.path, "-I", name, "-n", "alice", "-V", "+1d", file.path + ".pub"])
            let line = try String(contentsOfFile: file.path + "-cert.pub", encoding: .utf8)
            let cert = try OpenSSHKeyCodec.parseCertificateLine(line).info
            return ManagedSSHKey(name: name, algorithm: material.algorithm, fingerprintSHA256: material.fingerprintSHA256,
                                 publicKeyLine: material.publicKeyLine, publicKeyBlob: material.publicKeyBlob,
                                 privateKeyOpenSSH: material.normalizedOpenSSHPEM, certificate: cert)
        }
        let existing = try signed("existing"), renewed = try signed("renewed")
        let source = VaultStore(vaultURL: dir.appendingPathComponent("source.ks"), kdfParameters: .fastForTests)
        let target = VaultStore(vaultURL: dir.appendingPathComponent("target.ks"), kdfParameters: .fastForTests)
        _ = try await source.createNew(masterPassword: "fixture")
        _ = try await target.createNew(masterPassword: "fixture")
        _ = try await source.update { $0.keys = [renewed] }
        _ = try await target.update { $0.keys = [existing] }
        let bundle = dir.appendingPathComponent("renewed.keysentry")
        try await source.exportEncryptedBundle(to: bundle, exportPassword: "backup")
        let report = try await target.importEncryptedBundleWithReport(from: bundle, exportPassword: "backup")
        XCTAssertEqual(report.duplicateKeys, ["renewed"])
        XCTAssertTrue(report.notes.contains { $0.contains("证书") && $0.contains("更新") })
        let final = try await target.currentPayload()
        XCTAssertEqual(final.keys.first?.certificate?.rawCertBlob, existing.certificate?.rawCertBlob)
    }

    func testHostReorderingPersistsAndKeepsHiddenRowsInPlace() async throws {
        let dir = try makeTempDir("host-order")
        let vault = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await vault.createNew(masterPassword: "fixture")
        let hosts = ["edge", "hidden", "lab", "git"].map { ManagedHost(alias: $0, hostName: $0 + ".invalid") }
        let all = Set(hosts.map(\.id))
        let visible = all.subtracting([hosts[1].id])
        _ = try await vault.update { p in
            p.hosts = hosts
            p.moveHost(hosts[3].id, relativeTo: hosts[0].id, after: false, visibleIDs: visible)
        }
        await vault.lock()
        let reopened = try await vault.unlock(masterPassword: "fixture")
        XCTAssertEqual(reopened.hosts.map(\.alias), ["git", "hidden", "edge", "lab"])
        var list = reopened
        list.moveHost(hosts[3].id, relativeTo: hosts[2].id, after: true, visibleIDs: all)
        XCTAssertEqual(list.hosts.map(\.alias), ["hidden", "edge", "lab", "git"])
        let saved = list.hosts
        list.moveHost(UUID(), relativeTo: hosts[0].id, after: true, visibleIDs: all)
        list.moveHost(hosts[0].id, relativeTo: hosts[0].id, after: true, visibleIDs: all)
        XCTAssertEqual(list.hosts, saved)
    }

    func testGitRuleCollisionPreservesBothIdentities() throws {
        func key(_ name: String) -> ManagedSSHKey {
            ManagedSSHKey(name: name, algorithm: .ed25519, fingerprintSHA256: name, publicKeyLine: "", publicKeyBlob: Data(), privateKeyOpenSSH: Data())
        }
        let work = key("work"), personal = key("personal")
        let team = GitIdentityRoute(host: "git.example", pathPrefix: "team", keyID: work.id)
        let home = GitIdentityRoute(host: team.host, pathPrefix: "home", keyID: personal.id)
        var vault = VaultPayload(keys: [work, personal], gitRoutes: [team, home])
        var edited = team
        edited.pathPrefix = "HOME.git"
        XCTAssertThrowsError(try vault.saveGitRoute(edited, editing: true))
        XCTAssertThrowsError(try vault.saveGitRoute(GitIdentityRoute(host: "GIT.EXAMPLE", pathPrefix: "Home", keyID: work.id), editing: false))
        XCTAssertEqual(vault.gitRoutes, [team, home])
        XCTAssertTrue(vault.gitRouteConflict(for: edited)?.contains(personal.name) == true)
        edited.pathPrefix = "another"
        try vault.saveGitRoute(edited, editing: true)
        XCTAssertEqual(vault.gitRoutes, [edited, home])
    }

    func testGitRuleBlocksRetirementUntilReassigned() {
        let old = UUID(), new = UUID()
        let plan = KeyRotationPlan(oldKeyID: old, newKeyID: new, targets: [
            RotationTarget(label: "work", kind: .gitService, isCompleted: true, verifiedWithNewKey: true),
        ])
        var rule = GitIdentityRoute(host: "git.example", pathPrefix: "team", keyID: old)
        XCTAssertTrue(plan.retirementNotes(hosts: [], gitRoutes: [rule]).contains { $0.contains(rule.displayPattern) })
        rule.keyID = new
        XCTAssertTrue(plan.retirementNotes(hosts: [], gitRoutes: [rule]).isEmpty)
    }

    func testGitPreviewIdentifiesAnExplicitURLPort() {
        XCTAssertEqual(GitIdentityRoute.explicitPort(in: "ssh://git@host.example:2222/team/app.git"), 2222)
        XCTAssertEqual(GitIdentityRoute.explicitPort(in: "ssh://git@host.example:22/team/app.git"), 22)
        XCTAssertNil(GitIdentityRoute.explicitPort(in: "git@host.example:team/app.git"))
        XCTAssertNil(GitIdentityRoute.explicitPort(in: "https://host.example/team/app"))
    }

    func testGitIdentityRouteParsingValidationAndSpecificityMatching() throws {
        // 1. Input parsing across shorthand, SCP, HTTPS, and ssh:// formats
        let p1 = GitIdentityRoute.parseRuleInput("acme", fallbackHost: "github.com")
        XCTAssertEqual(p1.host, "github.com")
        XCTAssertEqual(p1.pathPrefix, "acme")

        let p2 = GitIdentityRoute.parseRuleInput("github.com/Acme/App.git", fallbackHost: "gitlab.com")
        XCTAssertEqual(p2.host, "github.com")
        XCTAssertEqual(p2.pathPrefix, "acme/app")

        let p3 = GitIdentityRoute.parseRuleInput("git@gitlab.com:Company/Team/Repo.git", fallbackHost: "github.com")
        XCTAssertEqual(p3.host, "gitlab.com")
        XCTAssertEqual(p3.pathPrefix, "company/team/repo")

        let p4 = GitIdentityRoute.parseRuleInput("https://github.com/MyOrg/Project.git", fallbackHost: "gitlab.com")
        XCTAssertEqual(p4.host, "github.com")
        XCTAssertEqual(p4.pathPrefix, "myorg/project")

        let p5 = GitIdentityRoute.parseRuleInput("ssh://git@github.com:22/OrgX/RepoY.git", fallbackHost: "gitlab.com")
        XCTAssertEqual(p5.host, "github.com")
        XCTAssertEqual(p5.pathPrefix, "orgx/repoy")

        let p6 = GitIdentityRoute.parseRuleInput("https://github.com/MyOrg?tab=repositories#top", fallbackHost: "gitlab.com")
        XCTAssertEqual(p6.host, "github.com")
        XCTAssertEqual(p6.pathPrefix, "myorg")

        let p7 = GitIdentityRoute.parseRuleInput("https://github.com", fallbackHost: "gitlab.com")
        XCTAssertEqual(p7.host, "github.com")
        XCTAssertEqual(p7.pathPrefix, "")

        // 2. Validation rejects ssh_config injection on host and traversal/whitespace on path
        let badHost = GitIdentityRoute(host: "github.com\nProxyCommand sh", pathPrefix: "acme", keyID: UUID())
        XCTAssertThrowsError(try badHost.validate())

        let wildcardHost = GitIdentityRoute(host: "*.github.com", pathPrefix: "acme", keyID: UUID())
        XCTAssertThrowsError(try wildcardHost.validate())

        let traversalPath = GitIdentityRoute(host: "github.com", pathPrefix: "acme/../other", keyID: UUID())
        XCTAssertThrowsError(try traversalPath.validate())

        let validDefault = GitIdentityRoute(host: "github.com", pathPrefix: "", keyID: UUID())
        XCTAssertNoThrow(try validDefault.validate())

        // 3. Specificity matching and segment-boundary safety
        let keyDefault = UUID()
        let keyOrg = UUID()
        let keySub = UUID()
        let keyExact = UUID()
        let routes = [
            GitIdentityRoute(host: "github.com", pathPrefix: "", keyID: keyDefault),
            GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: keyOrg),
            GitIdentityRoute(host: "github.com", pathPrefix: "acme/team", keyID: keySub),
            GitIdentityRoute(host: "github.com", pathPrefix: "acme/team/secret", keyID: keyExact),
        ]

        XCTAssertEqual(
            GitIdentityRoute.match(host: "GitHub.com", repoPath: "'/Acme/Team/Secret.git'", in: routes)?.keyID,
            keyExact
        )
        XCTAssertEqual(
            GitIdentityRoute.match(host: "github.com", repoPath: "acme/team/other.git", in: routes)?.keyID,
            keySub
        )
        XCTAssertEqual(
            GitIdentityRoute.match(host: "github.com", repoPath: "acme/web.git", in: routes)?.keyID,
            keyOrg
        )
        // Segment boundary: `acme` must NOT match `acme-corp/web`
        XCTAssertEqual(
            GitIdentityRoute.match(host: "github.com", repoPath: "acme-corp/web.git", in: routes)?.keyID,
            keyDefault
        )
        // Empty repoPath (e.g. `ssh -T git@github.com`) falls back to host default
        XCTAssertEqual(
            GitIdentityRoute.match(host: "github.com", repoPath: "", in: routes)?.keyID,
            keyDefault
        )
        // Unrelated host returns nil
        XCTAssertNil(GitIdentityRoute.match(host: "gitlab.com", repoPath: "acme/web.git", in: routes))
    }

    func testProcessInspectorExtractsGitRepoPathLFSAndExplicitIdentityFlag() {
        let upload = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-upload-pack 'Acme/Web.git'"],
            parentChain: ["ssh", "git", "zsh"]
        )
        XCTAssertEqual(upload.requestKind, .gitFetch)
        XCTAssertEqual(upload.originalHost, "github.com")
        XCTAssertEqual(upload.gitRepoPath, "acme/web")
        XCTAssertFalse(upload.hasExplicitIdentityFlag)

        let sshURLPush = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "ssh://git@github.com:22", "git-receive-pack '/Company/Core.git'"],
            parentChain: ["ssh", "git"]
        )
        XCTAssertEqual(sshURLPush.requestKind, .gitPush)
        XCTAssertEqual(sshURLPush.originalHost, "github.com")
        XCTAssertEqual(sshURLPush.requestedPort, 22)
        XCTAssertEqual(sshURLPush.gitRepoPath, "company/core")
        XCTAssertFalse(sshURLPush.hasExplicitIdentityFlag)

        let lfs = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git-lfs-authenticate", "'Acme/Assets.git'", "download"],
            parentChain: ["ssh", "git-lfs"]
        )
        XCTAssertEqual(lfs.originalHost, "github.com")
        XCTAssertEqual(lfs.gitRepoPath, "acme/assets")
        XCTAssertFalse(lfs.hasExplicitIdentityFlag)

        let explicitI = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", "/tmp/k.pub", "--", "git@github.com"],
            parentChain: ["ssh", "KeySentry"]
        )
        XCTAssertTrue(explicitI.hasExplicitIdentityFlag)

        let explicitIdentityNone = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "-o", "IdentityFile=none", "git@github.com", "git-upload-pack 'acme/app.git'"],
            parentChain: ["ssh", "git"]
        )
        XCTAssertFalse(explicitIdentityNone.hasExplicitIdentityFlag)

        // Remote command flags (after destination) must NEVER spoof local `-i` / `-p` ssh options
        let remoteFlag = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "root@10.0.0.1", "grep", "-i", "pattern", "/var/log/auth.log"],
            parentChain: ["ssh", "zsh"]
        )
        XCTAssertFalse(remoteFlag.hasExplicitIdentityFlag)
        XCTAssertEqual(remoteFlag.originalHost, "10.0.0.1")

        // git-upload-archive, spaced `git upload-pack`, and flags before repo path
        let archive = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git-upload-archive 'Org/Lib.git'"],
            parentChain: ["ssh", "git"]
        )
        XCTAssertEqual(archive.gitRepoPath, "org/lib")

        let spacedPack = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git upload-pack --stateless-rpc 'Org/Spaced.git'"],
            parentChain: ["ssh", "git"]
        )
        XCTAssertEqual(spacedPack.gitRepoPath, "org/spaced")
    }

    func testAgentCoordinatorDynamicGitPathRoutingAndEnforcement() async throws {
        let workMat = try OpenSSHKeyCodec.generateEd25519(comment: "work@acme")
        let personalMat = try OpenSSHKeyCodec.generateEd25519(comment: "me@personal")
        let specialMat = try OpenSSHKeyCodec.generateEd25519(comment: "special@acme")

        let workKey = ManagedSSHKey(
            name: "Work",
            comment: "work@acme",
            category: .git,
            algorithm: workMat.algorithm,
            fingerprintSHA256: workMat.fingerprintSHA256,
            publicKeyLine: workMat.publicKeyLine,
            publicKeyBlob: workMat.publicKeyBlob,
            privateKeyOpenSSH: workMat.normalizedOpenSSHPEM,
            approvalPolicy: .autoWhileUnlocked
        )
        let personalKey = ManagedSSHKey(
            name: "Personal",
            comment: "me@personal",
            category: .git,
            algorithm: personalMat.algorithm,
            fingerprintSHA256: personalMat.fingerprintSHA256,
            publicKeyLine: personalMat.publicKeyLine,
            publicKeyBlob: personalMat.publicKeyBlob,
            privateKeyOpenSSH: personalMat.normalizedOpenSSHPEM,
            approvalPolicy: .autoWhileUnlocked
        )
        let specialKey = ManagedSSHKey(
            name: "Special",
            comment: "special@acme",
            category: .git,
            algorithm: specialMat.algorithm,
            fingerprintSHA256: specialMat.fingerprintSHA256,
            publicKeyLine: specialMat.publicKeyLine,
            publicKeyBlob: specialMat.publicKeyBlob,
            privateKeyOpenSSH: specialMat.normalizedOpenSSHPEM,
            approvalPolicy: .autoWhileUnlocked
        )

        let routes = [
            GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: workKey.id),
            GitIdentityRoute(host: "github.com", pathPrefix: "acme/secret", keyID: specialKey.id),
            GitIdentityRoute(host: "github.com", pathPrefix: "", keyID: personalKey.id),
        ]

        let coordinator = SSHAgentCoordinator()
        actor AuditBox {
            var entries: [SigningAuditEntry] = []
            func append(_ e: SigningAuditEntry) { entries.append(e) }
            func all() -> [SigningAuditEntry] { entries }
        }
        let auditBox = AuditBox()
        await coordinator.setHandlers(approval: { _ in .approveOnce }, audit: { entry in
            await auditBox.append(entry)
        })
        await coordinator.updateKeys([workKey, personalKey, specialKey], unlocked: true, gitRoutes: routes)

        // 1. Org match -> only WorkKey advertised
        let acmeCaller = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git-upload-pack 'acme/frontend.git'"],
            parentChain: ["ssh", "git"]
        )
        let acmeIDs = await coordinator.advertisedIdentities(for: acmeCaller)
        XCTAssertEqual(acmeIDs.map(\.blob), [workKey.publicKeyBlob])

        // 2. Exact repo match -> only SpecialKey advertised
        let secretCaller = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git-receive-pack 'acme/secret.git'"],
            parentChain: ["ssh", "git"]
        )
        let secretIDs = await coordinator.advertisedIdentities(for: secretCaller)
        XCTAssertEqual(secretIDs.map(\.blob), [specialKey.publicKeyBlob])

        // 3. Unmatched org on github.com -> host default PersonalKey advertised
        let otherCaller = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "git@github.com", "git-upload-pack 'apple/swift.git'"],
            parentChain: ["ssh", "git"]
        )
        let otherIDs = await coordinator.advertisedIdentities(for: otherCaller)
        XCTAssertEqual(otherIDs.map(\.blob), [personalKey.publicKeyBlob])

        // 4. `ssh -T git@github.com` -> host default PersonalKey advertised
        let testCaller = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "-T", "git@github.com"],
            parentChain: ["ssh", "zsh"]
        )
        let testIDs = await coordinator.advertisedIdentities(for: testCaller)
        XCTAssertEqual(testIDs.map(\.blob), [personalKey.publicKeyBlob])

        // 5. Explicit `-i` bypasses dynamic filtering so key connectivity testing works
        let explicitCaller = ProcessInspector.inspect(
            argv: ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", "/tmp/work.pub", "--", "git@github.com"],
            parentChain: ["ssh", "KeySentry"]
        )
        let explicitIDs = await coordinator.advertisedIdentities(for: explicitCaller)
        XCTAssertEqual(explicitIDs.count, 3)

        // 6. Generic caller (ssh-add -L) sees all keys
        let allIDs = await coordinator.advertisedIdentities(for: nil)
        XCTAssertEqual(allIDs.count, 3)

        // 7. Signing with routed key succeeds & audits route; signing with wrong key for matched path route is refused
        let okSig = await coordinator.handleSignRequest(
            keyBlob: workKey.publicKeyBlob,
            dataToSign: Data("payload".utf8),
            flags: 0,
            caller: acmeCaller
        )
        XCTAssertNotNil(okSig)

        let wrongSig = await coordinator.handleSignRequest(
            keyBlob: personalKey.publicKeyBlob,
            dataToSign: Data("payload".utf8),
            flags: 0,
            caller: acmeCaller
        )
        XCTAssertNil(wrongSig)

        let entries = await auditBox.all()
        XCTAssertEqual(entries.count, 2)
        XCTAssertTrue(entries[0].callerChain.contains("路由：github.com/acme"))
        XCTAssertEqual(entries[1].decision, .failed)

        // 8. Routed host WITHOUT a default rule must NOT leak unrelated VPS keys on unmatched repos
        let vpsMat = try OpenSSHKeyCodec.generateEd25519(comment: "vps-only")
        let vpsKey = ManagedSSHKey(
            name: "VPS-Only",
            algorithm: vpsMat.algorithm,
            fingerprintSHA256: vpsMat.fingerprintSHA256,
            publicKeyLine: vpsMat.publicKeyLine,
            publicKeyBlob: vpsMat.publicKeyBlob,
            privateKeyOpenSSH: vpsMat.normalizedOpenSSHPEM,
            approvalPolicy: .autoWhileUnlocked
        )
        let routesWithoutDefault = [
            GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: workKey.id),
            GitIdentityRoute(host: "github.com", pathPrefix: "me", keyID: personalKey.id),
        ]
        await coordinator.updateKeys([vpsKey, workKey, personalKey], unlocked: true, gitRoutes: routesWithoutDefault)
        let unmatchedIDs = await coordinator.advertisedIdentities(for: otherCaller)
        XCTAssertEqual(unmatchedIDs.map(\.blob), [workKey.publicKeyBlob, personalKey.publicKeyBlob])
        XCTAssertFalse(unmatchedIDs.map(\.blob).contains(vpsKey.publicKeyBlob))
    }

    func testSSHConfigManagerRendersAliasFreeGitRouteAndOpenSSHResolvesIt() throws {
        let dir = try makeTempDir("git-route-config")
        defer { try? FileManager.default.removeItem(at: dir) }

        let sshDir = dir.appendingPathComponent("ssh", isDirectory: true)
        let pubDir = dir.appendingPathComponent("pub", isDirectory: true)
        let sockURL = dir.appendingPathComponent("agent.sock")

        let workMat = try OpenSSHKeyCodec.generateEd25519(comment: "work")
        let personalMat = try OpenSSHKeyCodec.generateEd25519(comment: "personal")
        let workKey = ManagedSSHKey(
            name: "Work",
            algorithm: workMat.algorithm,
            fingerprintSHA256: workMat.fingerprintSHA256,
            publicKeyLine: workMat.publicKeyLine,
            publicKeyBlob: workMat.publicKeyBlob,
            privateKeyOpenSSH: workMat.normalizedOpenSSHPEM
        )
        let personalKey = ManagedSSHKey(
            name: "Personal",
            algorithm: personalMat.algorithm,
            fingerprintSHA256: personalMat.fingerprintSHA256,
            publicKeyLine: personalMat.publicKeyLine,
            publicKeyBlob: personalMat.publicKeyBlob,
            privateKeyOpenSSH: personalMat.normalizedOpenSSHPEM
        )

        // Keep an explicit alias alongside dynamic routes on github.com to verify both coexist cleanly.
        let legacyAlias = ManagedHost(alias: "github-work", hostName: "github.com", user: "git", port: 22, keyID: workKey.id)
        let routes = [
            GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: workKey.id),
            GitIdentityRoute(host: "github.com", pathPrefix: "me", keyID: personalKey.id),
        ]

        try SSHConfigManager.syncManagedConfig(
            keys: [workKey, personalKey],
            hosts: [legacyAlias],
            gitRoutes: routes,
            sshDirectory: sshDir,
            pubDirectory: pubDir,
            agentSocketURL: sockURL
        )

        let mainConfig = sshDir.appendingPathComponent("config")
        try Data((SSHConfigManager.managedIncludeDirective(sshDirectory: sshDir) + "\n").utf8).write(to: mainConfig)
        let ghResolved = try ProcessRunner.run("/usr/bin/ssh", arguments: ["-G", "-F", mainConfig.path, "git@github.com"], timeout: 10)
        XCTAssertEqual(ghResolved.exitCode, 0)
        let ghLines = Set(ghResolved.stdout.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) })
        XCTAssertTrue(ghLines.contains("identityagent \(sockURL.path)"))
        XCTAssertTrue(ghLines.contains("identityfile none"))
        XCTAssertTrue(ghLines.contains("identitiesonly no"))
        XCTAssertTrue(ghLines.contains("controlmaster false"))

        // Explicit alias still pins Work key directly
        let aliasResolved = try ProcessRunner.run("/usr/bin/ssh", arguments: ["-G", "-F", mainConfig.path, "github-work"], timeout: 10)
        XCTAssertEqual(aliasResolved.exitCode, 0)
        let aliasLines = Set(aliasResolved.stdout.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) })
        XCTAssertTrue(aliasLines.contains("identitiesonly yes"))
        XCTAssertTrue(aliasLines.contains("identityfile \(pubDir.appendingPathComponent("\(workKey.id.uuidString).pub").path)"))

        // Injection in route host must be refused before touching disk
        let badRoute = GitIdentityRoute(host: "github.com\nLocalCommand id", pathPrefix: "acme", keyID: workKey.id)
        XCTAssertThrowsError(try SSHConfigManager.syncManagedConfig(
            keys: [workKey],
            hosts: [],
            gitRoutes: [badRoute],
            sshDirectory: sshDir,
            pubDirectory: pubDir,
            agentSocketURL: sockURL
        ))
    }

    func testVaultBundlePreservesAndSanitizesGitRoutes() async throws {
        let dir = try makeTempDir("git-route-bundle")
        defer { try? FileManager.default.removeItem(at: dir) }

        let storeA = VaultStore(vaultURL: dir.appendingPathComponent("a.ks"), kdfParameters: .fastForTests)
        _ = try await storeA.createNew(masterPassword: "pw-a")
        let mat = try OpenSSHKeyCodec.generateEd25519(comment: "route-key")
        let key = ManagedSSHKey(
            name: "RouteKey",
            algorithm: mat.algorithm,
            fingerprintSHA256: mat.fingerprintSHA256,
            publicKeyLine: mat.publicKeyLine,
            publicKeyBlob: mat.publicKeyBlob,
            privateKeyOpenSSH: mat.normalizedOpenSSHPEM
        )
        let route = GitIdentityRoute(host: "github.com", pathPrefix: "acme", keyID: key.id, notes: "Acme Org")
        _ = try await storeA.update { p in
            p.keys.append(key)
            p.gitRoutes.append(route)
        }

        let bundleURL = dir.appendingPathComponent("export.keysentry")
        try await storeA.exportEncryptedBundle(to: bundleURL, exportPassword: "exp", selectedKeyIDs: [key.id])

        let storeB = VaultStore(vaultURL: dir.appendingPathComponent("b.ks"), kdfParameters: .fastForTests)
        let (restored, _) = try await storeB.restoreNewVaultWithReport(from: bundleURL, exportPassword: "exp", newMasterPassword: "pw-b")
        XCTAssertEqual(restored.gitRoutes.count, 1)
        XCTAssertEqual(restored.gitRoutes[0].host, "github.com")
        XCTAssertEqual(restored.gitRoutes[0].pathPrefix, "acme")
        XCTAssertEqual(restored.gitRoutes[0].keyID, key.id)
    }
}
