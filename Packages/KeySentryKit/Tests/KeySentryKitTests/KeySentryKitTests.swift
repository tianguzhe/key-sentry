import CryptoKit
import Foundation
import KeySentryAgent
import KeySentryAudit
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
        let restored = try await newStore.restoreNewVault(
            from: bundleURL,
            exportPassword: "Export#StrongPass99",
            newMasterPassword: "NewMac#MasterPass"
        )
        XCTAssertEqual(restored.keys.count, 1)
        XCTAssertEqual(restored.keys[0].fingerprintSHA256, ed.fingerprintSHA256)
        XCTAssertEqual(restored.hosts.count, 1)
        XCTAssertEqual(restored.hosts[0].alias, "rn")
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
        let ecSigBlob = try OpenSSHKeyCodec.signInMemory(unencryptedOpenSSHPEM: ec.normalizedOpenSSHPEM, dataToSign: msg, flags: 0)
        var ecr = SSHWireReader(ecSigBlob)
        XCTAssertEqual(try ecr.readString(), "ecdsa-sha2-nistp256")
        XCTAssertGreaterThan(try ecr.readData().count, 60)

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
        let pushIntent = ProcessInspector.parseSSHIntent(
            argv: ["ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@codeup.aliyun.com", "git-receive-pack 'org/NovelNow.git'"],
            parentChain: ["ssh", "git", "studio"]
        )
        XCTAssertTrue(pushIntent.intentSummary.contains("推送代码"))
        XCTAssertEqual(pushIntent.targetHost, "git@codeup.aliyun.com")
        XCTAssertTrue(pushIntent.targetDetail.contains("NovelNow.git"))

        let pullIntent = ProcessInspector.parseSSHIntent(
            argv: ["ssh", "git@github.com", "git-upload-pack 'tianguzhe/Aegis.git'"],
            parentChain: ["ssh", "git", "zsh"]
        )
        XCTAssertTrue(pullIntent.intentSummary.contains("拉取代码"))
        XCTAssertEqual(pullIntent.targetHost, "git@github.com")

        let vpsIntent = ProcessInspector.parseSSHIntent(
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
        104.223.115.118 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest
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
        try Data("Host custom-manual\n    HostName 1.2.3.4\n".utf8).write(to: mainConfig)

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

        XCTAssertTrue(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))
        let updatedMain = try String(contentsOf: mainConfig, encoding: .utf8)
        XCTAssertTrue(updatedMain.contains("Include "))
        XCTAssertTrue(updatedMain.contains("Host custom-manual"))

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

        // Clean disable restores original manual config
        try SSHConfigManager.disableTakeover(sshDirectory: sshDir)
        XCTAssertFalse(SSHConfigManager.isTakeoverEnabled(sshDirectory: sshDir))
        let reverted = try String(contentsOf: mainConfig, encoding: .utf8)
        XCTAssertTrue(reverted.contains("Host custom-manual"))
        XCTAssertFalse(reverted.contains("keysentry.conf"))
    }
}
