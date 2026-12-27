import Foundation
import KeySentryAudit
import KeySentryCore

@MainActor
public extension AppState {
    // MARK: - Remote Deploy & Audit

    func deployPublicKey(
        key: ManagedSSHKey,
        user: String,
        host: String,
        port: Int,
        saveAlias: String?
    ) async {
        clearBanners()
        await withBusy {
            do {
                let msg = try await RemoteSSHTools.deployPublicKey(
                    publicKeyLine: key.publicKeyLine,
                    user: user,
                    host: host,
                    port: port
                )
                if let alias = saveAlias?.trimmingCharacters(in: .whitespacesAndNewlines), !alias.isEmpty {
                    let newHost = ManagedHost(alias: alias, hostName: host, user: user, port: port, keyID: key.id)
                    await upsertHost(newHost)
                }
                if errorBanner == nil {
                    statusBanner = "\(msg)（\(user)@\(host):\(port)）。可在「连接」中点「测试连接」确认生效。"
                }
            } catch RemoteSSHError.connectionFailed(.publicKeyRejected, _, _) {
                // Pushing rides on an existing key-based login; without one the password command is the only way in.
                errorBanner = "无法直接推送：当前没有可免密登录 \(user)@\(host) 的密钥。请在部署窗口复制命令，在终端用服务器密码完成部署。"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    internal func hostCheckLabel(_ check: HostCheck, kind: HostCheckKind) -> String {
        if let result = check.result { return result }
        if let pid = check.pid, approvalQueue.contains(where: { $0.request.callerPID == pid }) { return "等待签名批准…" }
        return kind == .audit ? "正在巡检 sshd…" : "正在连接…"
    }

    internal func runHostCheck(_ host: ManagedHost, kind: HostCheckKind,
                               work: (@escaping @Sendable (Int32) -> Void) async throws -> String) async
    {
        guard acceptsWorkspaceResult, hostChecks[host.id]?[kind]?.running != true else { return }
        let check = HostCheck(host: host)
        hostChecks[host.id, default: [:]][kind] = check
        do {
            let result = try await work { pid in
                Task { @MainActor in if check.running { check.pid = pid } }
            }
            check.result = result
        } catch {
            check.failed = true
            if let refusal = signingRefusal(pid: check.pid, since: check.startedAt) {
                check.result = Self.signingRefusalMessage(refusal)
                return
            }
            if let error = error as? RemoteSSHError, case let .connectionFailed(reason, _, endpoint) = error {
                check.failureReason = reason
                check.hostKeyEndpoint = endpoint
            }
            check.result = error.localizedDescription
        }
    }

    /// ssh reports a signature this app refused as `Permission denied`, which reads like the server rejecting the
    /// key. The agent records its decision before replying, so a refusal for this ssh process is already logged.
    internal func signingRefusal(pid: Int32?, since start: Date) -> SigningDecision? {
        guard let pid else { return nil }
        return auditEntries.first { $0.callerPID == pid && $0.timestamp >= start && !$0.decision.wasAllowed }?.decision
    }

    internal static func signingRefusalMessage(_ decision: SigningDecision) -> String {
        "KeySentry 未放行这次签名（\(decision.label)），并非服务器拒绝了密钥"
    }

    /// Runs the recommended connectivity check for a host. Once SSH integration is active, this exercises the
    /// live `~/.ssh/config` with public-key diagnostics so a passing check also unlocks zero-plaintext shredding.
    func testHostConnection(_ host: ManagedHost) async {
        guard acceptsWorkspaceResult else { return }
        // One button, but the check behind it depends on SSH integration: drop finished results of the other checks
        // so an old failure is not listed next to the new outcome. A migration verification stays, because deleting
        // the original key file depends on it.
        hostChecks[host.id] = hostChecks[host.id]?.filter { kind, check in
            kind == .audit || check.running || check.migrationVerification != nil
        }
        switch HostTestStrategy.recommended(isSSHConnected: isTakeoverEnabled, hasBoundKey: host.keyID != nil) {
        case .configuredWithMigrationCheck:
            await testConfiguredLogin(host, diagnosePublicKey: true)
        case .directKeyAuth:
            await verifyHost(host)
        case .configuredLoginOnly:
            await testConfiguredLogin(host, diagnosePublicKey: false)
        }
    }

    func verifyHost(_ host: ManagedHost) async {
        guard let keyID = host.keyID else { await testConfiguredLogin(host); return }
        await runHostCheck(host, kind: .key) { launched in
            guard let key = payload.keys.first(where: { $0.id == keyID }) else {
                throw VaultError.ioFailed("原绑定密钥已不存在，请重新选择密钥")
            }
            let result = try await RemoteSSHTools.testKeyAuthentication(key: key, user: host.user, host: host.hostName,
                                                                        port: host.port, isGitService: GitHostCatalog.isGitService(host: host.hostName, user: host.user),
                                                                        configurationAlias: host.alias, onLaunch: launched)
            if let reason = result.failureReason {
                throw RemoteSSHError.connectionFailed(reason, details: result.rawOutput,
                                                      endpoint: reason.involvesHostIdentity ? KnownHostEndpoint(host: host.hostName, port: host.port) : nil)
            }
            guard result.succeeded else { throw RemoteSSHError.commandFailed(result.summary + " " + result.rawOutput) }
            await recordVerifiedIdentity(result, host: host.hostName, user: host.user, port: host.port)
            return "「\(key.name)」 · \(result.target) · \(result.summary)"
        }
    }

    func testConfiguredLogin(_ host: ManagedHost, diagnosePublicKey: Bool = false) async {
        await runHostCheck(host, kind: diagnosePublicKey ? .publicKeyDiagnostic : .login) { launched in
            let start = Date()
            let check = hostChecks[host.id]?[.publicKeyDiagnostic]
            let key = diagnosePublicKey ? payload.keys.first { $0.id == host.keyID } : nil
            let canVerify = key != nil && (try? SSHConfigManager.agentConfiguration(for: host.alias).selection) == .keySentry
            let configuration = canVerify ? try? SSHConfigManager.migrationConfigurationFingerprint() : nil
            let remote = try await RemoteSSHTools.verifyHostConnectivity(
                alias: host.alias, diagnosePublicKey: diagnosePublicKey,
                expectedAgentFingerprint: configuration == nil ? nil : key?.fingerprintSHA256, onLaunch: launched
            )
            if acceptsWorkspaceResult, let configuration, let key, let check, let pid = check.pid,
               hostChecks[host.id]?[.publicKeyDiagnostic] === check,
               (try? SSHConfigManager.migrationConfigurationFingerprint()) == configuration,
               (pendingAuditEntries + auditEntries).contains(where: {
                   $0.callerPID == pid && $0.timestamp >= start && $0.keyID == key.id && $0.purpose == .sshLogin
                       && [.approvedOnce, .approvedCached, .approvedAuto].contains($0.decision)
               })
            {
                check.migrationVerification = (key.fingerprintSHA256, configuration)
            }
            let result = diagnosePublicKey ? "公钥认证成功" : "SSH 登录成功"
            return "\(result) · \(host.alias)（\(remote)）"
        }
    }

    func testKeyConnectivity(
        key: ManagedSSHKey?,
        user: String,
        host: String,
        port: Int,
        isGitService: Bool,
        configurationAlias: String? = nil
    ) async -> SSHConnectivityResult {
        clearBanners()
        let started = Date()
        let launched = LaunchedProcess()
        return await withBusy {
            do {
                var result: SSHConnectivityResult = if let key {
                    try await RemoteSSHTools.testKeyAuthentication(
                        key: key,
                        user: user,
                        host: host,
                        port: port,
                        isGitService: isGitService,
                        configurationAlias: configurationAlias,
                        onLaunch: { pid in Task { @MainActor in launched.pid = pid } }
                    )
                } else {
                    try await RemoteSSHTools.autoMatchKeyAuthentication(
                        keys: payload.keys,
                        user: user,
                        host: host,
                        port: port,
                        isGitService: isGitService,
                        configurationAlias: configurationAlias
                    )
                }
                if !result.succeeded, let refusal = signingRefusal(pid: launched.pid, since: started) {
                    result.summary = Self.signingRefusalMessage(refusal)
                    result.failureReason = nil
                }
                if result.succeeded {
                    await recordVerifiedIdentity(result, host: host, user: user, port: port)
                    statusBanner = result.matchedKeyID == nil ? result.summary : "密钥「\(result.keyName)」已通过 \(result.target) 的公钥认证"
                } else {
                    errorBanner = "\(result.summary)：\(result.rawOutput)"
                }
                return result
            } catch {
                let fail = SSHConnectivityResult(
                    succeeded: false,
                    target: "\(user)@\(host):\(port)",
                    keyName: key?.name ?? "自动匹配",
                    summary: "测试执行失败",
                    rawOutput: error.localizedDescription
                )
                errorBanner = error.localizedDescription
                return fail
            }
        }
    }

    internal func recordVerifiedIdentity(_ result: SSHConnectivityResult, host: String, user: String, port: Int) async {
        guard acceptsWorkspaceResult, let keyID = result.matchedKeyID,
              let hostKey = result.verifiedHostKeyFingerprint else { return }
        let identity = VerifiedSSHIdentity(host: host, user: user, port: port, hostKeyFingerprint: hostKey, keyID: keyID)
        guard payload.verifiedSSHIdentities.first != identity else { return }
        do {
            try await updateVault { $0.rememberVerifiedSSHIdentity(identity) }
            await syncAgentIdentities()
        } catch {
            errorBanner = "公钥认证成功，选键记录保存失败：\(error.localizedDescription)"
        }
    }

    func auditRemoteHost(_ host: ManagedHost) async {
        await runHostCheck(host, kind: .audit) { launched in
            let session = vaultSessionGeneration
            let check = hostChecks[host.id]?[.audit]
            let report = try await RemoteSSHTools.auditRemoteSSHD(hostAlias: host.alias, onLaunch: launched)
            if isCurrent(session), hostChecks[host.id]?[.audit] === check {
                remoteAuditReports[host.id] = report
            }
            return "巡检完成 · \(report.findings.count) 项建议"
        }
    }
}
