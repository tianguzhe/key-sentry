import AppKit
import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import Observation
import ServiceManagement
import SwiftUI

public enum SidebarSection: String, CaseIterable, Identifiable {
    case keys
    case hosts
    case migration
    case audit
    case logs
    case backup

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .keys: return "密钥与证书"
        case .hosts: return "SSH 主机"
        case .migration: return "零明文迁移"
        case .audit: return "风险扫描"
        case .logs: return "签名记录"
        case .backup: return "备份与导出"
        }
    }

    public var icon: String {
        switch self {
        case .keys: return "key"
        case .hosts: return "server.rack"
        case .migration: return "arrow.right.doc.on.clipboard"
        case .audit: return "shield.lefthalf.filled"
        case .logs: return "list.bullet.rectangle"
        case .backup: return "lock.doc"
        }
    }
}

public struct KeyObservedService: Identifiable, Equatable, Sendable {
    public var id: String { "\(user)@\(host.lowercased()):\(port)" }
    public var rawTarget: String
    public var user: String
    public var host: String
    public var port: Int
    public var isGitService: Bool
    public var useCount: Int
    public var lastUsedAt: Date

    public var displayAddress: String {
        let portSuffix = port == 22 ? "" : ":\(port)"
        return "\(user)@\(host)\(portSuffix)"
    }
}

public enum HostsSubTab: String, CaseIterable, Identifiable {
    case hosts
    case gitRoutes

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .hosts: return "受管主机"
        case .gitRoutes: return "Git 路径路由"
        }
    }
}

@MainActor
@Observable
public final class AppState {
    public let store = VaultStore()
    public let agentServer = SSHAgentServer()

    public var isInitialized: Bool = false
    public var isUnlocked: Bool = false
    public var isAgentRunning: Bool = false
    public var isTakeoverEnabled: Bool = false
    /// Opt-in `Host * IdentityAgent` (see SSHConfigManager.syncManagedConfig). Persisted; off by default.
    public var isGlobalAgentEnabled: Bool = UserDefaults.standard.bool(forKey: AppState.globalAgentDefaultsKey)
    public var agentConflicts: [AgentConflict] = []
    public var launchAtLoginStatus: SMAppService.Status = SMAppService.mainApp.status
    private static let globalAgentDefaultsKey = "KeySentry.globalIdentityAgentEnabled"

    public var payload = VaultPayload()
    public var scanReport: SecurityScanReport = SecurityScanReport(findings: [], localPrivateKeys: [])
    public var remoteAuditReports: [String: RemoteSSHAuditReport] = [:]

    public var selectedSection: SidebarSection = .keys
    public var selectedKeyID: UUID?
    public var selectedHostID: UUID?
    public var selectedHostsTab: HostsSubTab = .hosts

    /// The request currently shown to the user (head of `approvalQueue`).
    public var pendingApproval: SigningApprovalRequest?
    public var onPendingApprovalChanged: (@MainActor (SigningApprovalRequest?) -> Void)?
    /// FIFO of requests waiting for the user. Concurrent ssh/git operations each get their own answer instead of
    /// a new request silently denying the one on screen.
    private var approvalQueue: [(request: SigningApprovalRequest, continuation: CheckedContinuation<SigningApprovalOutcome, Never>)] = []
    public var queuedApprovalCount: Int { approvalQueue.count }

    public var statusBanner: String?
    public var errorBanner: String?
    private var busyCount: Int = 0
    public var isBusy: Bool { busyCount > 0 }

    /// Monotonic token incremented on every unlock/lock boundary so an in-flight `store.update` that
    /// resolves after `lockVault()` can never write decrypted keys back into `self.payload`.
    private var vaultSessionGeneration: UInt64 = 0
    private var pendingAuditEntries: [SigningAuditEntry] = []
    private var auditFlushTask: Task<Void, Never>?

    private var sleepObservers: [NSObjectProtocol] = []

    public init() {
        Task {
            await bootstrap()
        }
        setupSleepObservers()
    }

    private func setupSleepObservers() {
        let nc = NSWorkspace.shared.notificationCenter
        let obs1 = nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                await self?.lockVault(reason: "系统休眠已自动锁定保险库")
            }
        }
        let obs2 = nc.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                await self?.lockVault(reason: "屏幕休眠已自动锁定保险库")
            }
        }
        sleepObservers = [obs1, obs2]
    }

    public func bootstrap() async {
        isInitialized = await store.isInitialized
        isTakeoverEnabled = SSHConfigManager.isTakeoverEnabled()
        await agentServer.coordinator.setHandlers(
            approval: { [weak self] req in
                guard let self else { return .deny }
                return await self.requestUserApproval(req)
            },
            audit: { [weak self] entry in
                guard let self else { return }
                await self.recordAudit(entry)
            }
        )
        do {
            try agentServer.start()
            isAgentRunning = agentServer.isRunning
        } catch {
            errorBanner = "本地 SSH Agent 启动失败：\(error.localizedDescription)"
        }
        refreshScan()
    }

    private func withBusy<T>(_ work: () async throws -> T) async rethrows -> T {
        busyCount += 1
        defer { busyCount = max(0, busyCount - 1) }
        return try await work()
    }

    /// Applies a mutation to the vault and updates `self.payload` only if the same unlock session is still active.
    private func updateVault(_ transform: @escaping @Sendable (inout VaultPayload) throws -> Void) async throws {
        let gen = vaultSessionGeneration
        let updated = try await store.update(transform)
        guard isUnlocked, gen == vaultSessionGeneration else {
            throw VaultError.locked
        }
        payload = updated
    }

    // MARK: - Vault Lifecycle

    public func createVault(masterPassword: String) async {
        clearBanners()
        guard masterPassword.count >= 8 else {
            errorBanner = "主密码长度至少需要 8 位"
            return
        }
        await withBusy {
            do {
                let created = try await store.createNew(masterPassword: masterPassword)
                vaultSessionGeneration &+= 1
                payload = created
                isInitialized = true
                isUnlocked = true
                await syncAgentState()
                refreshScan()
                statusBanner = "保险库已创建（Argon2id + AES-256-GCM），可以开始零明文迁移"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func unlockVault(masterPassword: String) async {
        clearBanners()
        await withBusy {
            do {
                let opened = try await store.unlock(masterPassword: masterPassword)
                vaultSessionGeneration &+= 1
                payload = opened
                isUnlocked = true
                await syncAgentState()
                refreshScan()
                if selectedKeyID == nil { selectedKeyID = payload.keys.first?.id }
                if selectedHostID == nil { selectedHostID = payload.hosts.first?.id }
                statusBanner = "已解锁保险库，共托管 \(payload.keys.count) 把密钥"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func restoreVault(from url: URL, exportPassword: String, newMasterPassword: String) async {
        clearBanners()
        guard newMasterPassword.count >= 8 else {
            errorBanner = "新主密码长度至少需要 8 位"
            return
        }
        await withBusy {
            do {
                let (restored, skippedHosts) = try await store.restoreNewVault(
                    from: url,
                    exportPassword: exportPassword,
                    newMasterPassword: newMasterPassword
                )
                vaultSessionGeneration &+= 1
                payload = restored
                isInitialized = true
                isUnlocked = true
                await syncAgentState()
                refreshScan()
                statusBanner = "已从加密迁移包恢复 \(restored.keys.count) 把密钥和 \(restored.hosts.count) 个主机配置"
                    + Self.skippedHostsNote(skippedHosts)
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String) async -> Bool {
        clearBanners()
        guard newPassword.count >= 8 else {
            errorBanner = "新主密码长度至少需要 8 位"
            return false
        }
        return await withBusy {
            await flushPendingAuditNow()
            do {
                try await store.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                statusBanner = "保险库主密码已更新并重新加密"
                return true
            } catch {
                errorBanner = error.localizedDescription
                return false
            }
        }
    }

    public func lockVault(reason: String? = nil) async {
        await flushPendingAuditNow()
        vaultSessionGeneration &+= 1
        pendingAuditEntries.removeAll()
        auditFlushTask?.cancel()
        auditFlushTask = nil
        denyAllPendingApprovals()
        await store.lock()
        await agentServer.coordinator.updateKeys([], unlocked: false)
        payload = VaultPayload()
        isUnlocked = false
        selectedKeyID = nil
        selectedHostID = nil
        if let reason { statusBanner = reason }
    }

    /// Called on app termination (Cmd+Q, Dock Quit, or menu bar Quit) to clean up socket and pending prompts.
    public func shutdown() {
        auditFlushTask?.cancel()
        auditFlushTask = nil
        denyAllPendingApprovals()
        agentServer.stop()
    }

    private func syncAgentState() async {
        await agentServer.coordinator.updateKeys(
            payload.keys,
            unlocked: isUnlocked,
            gitRoutes: payload.gitRoutes
        )
        if isUnlocked && isTakeoverEnabled {
            do {
                try writeManagedSSHConfig()
            } catch {
                errorBanner = "同步 SSH 配置失败：\(error.localizedDescription)"
            }
        }
    }

    private static func skippedHostsNote(_ count: Int) -> String {
        count > 0 ? "；已丢弃 \(count) 个含不安全配置（可执行命令/注入）的主机" : ""
    }

    // MARK: - Signing Approval & Audit

    private func requestUserApproval(_ req: SigningApprovalRequest) async -> SigningApprovalOutcome {
        await withCheckedContinuation { continuation in
            approvalQueue.append((req, continuation))
            if approvalQueue.count == 1 {
                showHeadOfApprovalQueue()
            }
        }
    }

    /// Answers the request currently on screen and shows the next queued one, if any.
    /// - Parameter requestID: the request the user actually answered; a stale click (e.g. on a panel that was
    ///   already replaced) is ignored instead of answering the next queued request.
    public func resolvePendingApproval(_ outcome: SigningApprovalOutcome, requestID: UUID) {
        guard let head = approvalQueue.first, head.request.id == requestID else { return }
        approvalQueue.removeFirst()
        showHeadOfApprovalQueue()
        head.continuation.resume(returning: outcome)
    }

    private func denyAllPendingApprovals() {
        let all = approvalQueue
        approvalQueue.removeAll()
        showHeadOfApprovalQueue()
        for item in all {
            item.continuation.resume(returning: .deny)
        }
    }

    private func showHeadOfApprovalQueue() {
        let next = approvalQueue.first?.request
        pendingApproval = next
        onPendingApprovalChanged?(next)
    }

    func configuredHost(for request: SigningApprovalRequest) -> ParsedSSHHostEntry? {
        let alias = request.caller.originalHost
        guard !request.caller.isForwarded, !alias.isEmpty else { return nil }
        if isTakeoverEnabled, let host = payload.hosts.first(where: { $0.alias.caseInsensitiveCompare(alias) == .orderedSame }) {
            return ParsedSSHHostEntry(alias: host.alias, hostName: host.hostName, user: host.user, port: host.port)
        }
        return SSHConfigManager.parseExistingHosts().first { $0.alias.caseInsensitiveCompare(alias) == .orderedSame }
    }

    private func recordAudit(_ entry: SigningAuditEntry) async {
        guard isUnlocked else { return }
        // Update UI immediately and coalesce disk writes to avoid re-encrypting the entire vault on every rapid sign call.
        payload.auditLog.insert(entry, at: 0)
        if payload.auditLog.count > 300 {
            payload.auditLog = Array(payload.auditLog.prefix(300))
        }
        if let kid = entry.keyID,
           entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto,
           let idx = payload.keys.firstIndex(where: { $0.id == kid }) {
            payload.keys[idx].lastUsedAt = entry.timestamp
        }
        pendingAuditEntries.append(entry)
        auditFlushTask?.cancel()
        auditFlushTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            await self?.flushPendingAuditNow()
        }
    }

    private func flushPendingAuditNow() async {
        auditFlushTask?.cancel()
        auditFlushTask = nil
        guard isUnlocked, !pendingAuditEntries.isEmpty else { return }
        let batch = pendingAuditEntries
        pendingAuditEntries.removeAll()
        let gen = vaultSessionGeneration
        do {
            let updated = try await store.update { p in
                for entry in batch {
                    p.auditLog.insert(entry, at: 0)
                    if let kid = entry.keyID,
                       entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto,
                       let idx = p.keys.firstIndex(where: { $0.id == kid }) {
                        p.keys[idx].lastUsedAt = entry.timestamp
                    }
                }
                if p.auditLog.count > 300 {
                    p.auditLog = Array(p.auditLog.prefix(300))
                }
            }
            if isUnlocked, gen == vaultSessionGeneration {
                payload = updated
            }
        } catch {
            // Non-fatal
        }
    }

    // MARK: - Key CRUD & Certificates

    public func generateKey(
        name: String,
        kind: String,
        category: KeyCategory,
        comment: String,
        policy: ApprovalPolicy
    ) async {
        clearBanners()
        await withBusy {
            do {
                let material = try await Self.offMainActor {
                    switch kind {
                    case "ecdsaP384": return try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
                    case "rsa4096": return try OpenSSHKeyCodec.generateRSA(bits: 4096, comment: comment)
                    case "ed25519": return try OpenSSHKeyCodec.generateEd25519(comment: comment)
                    default: return try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
                    }
                }
                let safeComment = OpenSSHKeyCodec.sanitizePublicKeyComment(comment)
                let key = ManagedSSHKey(
                    name: name.isEmpty ? "新建 \(material.algorithm.displayName)" : name,
                    comment: safeComment,
                    category: category,
                    algorithm: material.algorithm,
                    fingerprintSHA256: material.fingerprintSHA256,
                    publicKeyLine: material.publicKeyLine,
                    publicKeyBlob: material.publicKeyBlob,
                    privateKeyOpenSSH: material.normalizedOpenSSHPEM,
                    approvalPolicy: policy
                )
                try await updateVault { $0.keys.insert(key, at: 0) }
                selectedKeyID = key.id
                await syncAgentState()
                refreshScan()
                statusBanner = "已生成 \(key.algorithm.displayName) 密钥「\(key.name)」并加密存入保险库"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func importPrivateKeyFile(
        url: URL,
        passphrase: String?,
        name: String,
        category: KeyCategory,
        policy: ApprovalPolicy
    ) async throws -> ManagedSSHKey {
        let data = try Data(contentsOf: url)
        let material = try await Self.offMainActor { try OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase) }

        var certInfo: CertificateInfo?
        let companionCert = URL(fileURLWithPath: url.path + "-cert.pub")
        if FileManager.default.fileExists(atPath: companionCert.path),
           let certText = try? String(contentsOf: companionCert, encoding: .utf8),
           let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(certText),
           parsedCert.innerPublicKeyBlob == material.publicKeyBlob {
            certInfo = parsedCert.info
        }

        if let existing = payload.keys.first(where: { $0.fingerprintSHA256 == material.fingerprintSHA256 }) {
            return existing
        }

        let key = ManagedSSHKey(
            name: name.isEmpty ? url.lastPathComponent : name,
            comment: material.comment,
            category: category,
            algorithm: material.algorithm,
            fingerprintSHA256: material.fingerprintSHA256,
            publicKeyLine: material.publicKeyLine,
            publicKeyBlob: material.publicKeyBlob,
            privateKeyOpenSSH: material.normalizedOpenSSHPEM,
            certificate: certInfo,
            approvalPolicy: policy,
            sourcePath: url.path
        )
        // Re-check inside the vault actor: another import of the same key may have completed while this one was
        // decrypting off the main actor.
        try await updateVault { p in
            guard !p.keys.contains(where: { $0.fingerprintSHA256 == key.fingerprintSHA256 }) else { return }
            p.keys.insert(key, at: 0)
        }
        let stored = payload.keys.first { $0.fingerprintSHA256 == key.fingerprintSHA256 } ?? key
        selectedKeyID = stored.id
        await syncAgentState()
        refreshScan()
        return stored
    }

    /// Runs CPU-heavy key crypto (bcrypt_pbkdf with many rounds, PBKDF2, RSA-4096 generation) off the main actor so
    /// the UI stays responsive. The work is pure computation on Sendable inputs and touches no app state.
    nonisolated private static func offMainActor<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    public func attachCertificate(to keyID: UUID, certText: String) async {
        clearBanners()
        do {
            let parsed = try OpenSSHKeyCodec.parseCertificateLine(certText)
            guard let target = payload.keys.first(where: { $0.id == keyID }) else { return }
            guard parsed.innerPublicKeyBlob == target.publicKeyBlob else {
                throw SSHKeyCodecError.certificateMismatch
            }
            try await updateVault { p in
                if let idx = p.keys.firstIndex(where: { $0.id == keyID }) {
                    p.keys[idx].certificate = parsed.info
                    p.keys[idx].updatedAt = Date()
                }
            }
            await syncAgentState()
            refreshScan()
            statusBanner = "已关联 OpenSSH CA 证书（Key ID：\(parsed.info.keyID)）"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func updateKey(_ updated: ManagedSSHKey) async {
        clearBanners()
        do {
            try await updateVault { p in
                if let idx = p.keys.firstIndex(where: { $0.id == updated.id }) {
                    var copy = updated
                    copy.updatedAt = Date()
                    p.keys[idx] = copy
                }
            }
            await syncAgentState()
            refreshScan()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func deleteKey(_ keyID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.keys.removeAll { $0.id == keyID }
                for i in p.hosts.indices where p.hosts[i].keyID == keyID {
                    p.hosts[i].keyID = nil
                }
                p.gitRoutes.removeAll { $0.keyID == keyID }
                p.rotationPlans.removeAll { $0.oldKeyID == keyID || $0.newKeyID == keyID }
            }
            if selectedKeyID == keyID { selectedKeyID = payload.keys.first?.id }
            await syncAgentState()
            refreshScan()
            statusBanner = "已从保险库删除密钥"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func rotateWeakKeyToP384(_ keyID: UUID) async {
        clearBanners()
        guard let oldKey = payload.keys.first(where: { $0.id == keyID }) else { return }
        if let existing = activeRotationPlan(for: keyID) {
            selectedKeyID = existing.newKeyID
            statusBanner = "该密钥已有进行中的轮换计划（进度 \(existing.progressText)）"
            return
        }
        do {
            let comment = OpenSSHKeyCodec.sanitizePublicKeyComment(
                oldKey.comment.isEmpty ? "\(oldKey.name)-p384" : oldKey.comment
            )
            let p384 = try await Self.offMainActor {
                try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
            }
            let newKey = ManagedSSHKey(
                name: "\(oldKey.name) (P-384)",
                comment: comment,
                category: oldKey.category,
                tags: oldKey.tags,
                notes: "由 \(oldKey.name)（\(oldKey.algorithm.displayName)）轮换生成。请按轮换清单逐一部署并验证后再删除旧密钥。",
                algorithm: p384.algorithm,
                fingerprintSHA256: p384.fingerprintSHA256,
                publicKeyLine: p384.publicKeyLine,
                publicKeyBlob: p384.publicKeyBlob,
                privateKeyOpenSSH: p384.normalizedOpenSSHPEM,
                approvalPolicy: oldKey.approvalPolicy
            )
            let initialTargets = buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
            let plan = KeyRotationPlan(oldKeyID: oldKey.id, newKeyID: newKey.id, targets: initialTargets)
            try await updateVault { p in
                p.keys.insert(newKey, at: 0)
                p.rotationPlans.insert(plan, at: 0)
            }
            selectedKeyID = newKey.id
            await syncAgentState()
            refreshScan()
            statusBanner = "已生成 ECDSA P-384 替代密钥「\(newKey.name)」并创建轮换进度清单（\(plan.progressText)）"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Key Rotation Progress Tracking

    public func activeRotationPlan(for keyID: UUID) -> KeyRotationPlan? {
        payload.rotationPlans.first { plan in
            (plan.oldKeyID == keyID || plan.newKeyID == keyID)
                && payload.keys.contains(where: { $0.id == plan.oldKeyID })
                && payload.keys.contains(where: { $0.id == plan.newKeyID })
        }
    }

    /// Detects an unlinked old/new key pair (e.g. `gh_tianguzhe` and `gh_tianguzhe (P-384)`) so existing rotated
    /// keys can immediately opt into progress tracking in one click.
    public func suggestedRotationPair(for key: ManagedSSHKey) -> (oldKey: ManagedSSHKey, newKey: ManagedSSHKey)? {
        guard activeRotationPlan(for: key.id) == nil else { return nil }
        let suffixes = [" (P-384)", " (Ed25519)", " (RSA-4096)"]
        for suffix in suffixes where key.name.hasSuffix(suffix) {
            let base = String(key.name.dropLast(suffix.count))
            if let old = payload.keys.first(where: { $0.id != key.id && $0.name == base && activeRotationPlan(for: $0.id) == nil }) {
                return (old, key)
            }
        }
        if key.algorithm.securityLevel >= .warning {
            for suffix in suffixes {
                let candidateName = key.name + suffix
                if let newer = payload.keys.first(where: { $0.id != key.id && $0.name == candidateName && activeRotationPlan(for: $0.id) == nil }) {
                    return (key, newer)
                }
            }
        }
        return nil
    }

    public func startRotationPlan(oldKeyID: UUID, newKeyID: UUID) async {
        clearBanners()
        guard oldKeyID != newKeyID,
              let oldKey = payload.keys.first(where: { $0.id == oldKeyID }),
              let newKey = payload.keys.first(where: { $0.id == newKeyID }) else { return }
        if activeRotationPlan(for: oldKeyID) != nil || activeRotationPlan(for: newKeyID) != nil {
            statusBanner = "该密钥已在轮换计划中"
            return
        }
        let targets = buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
        let plan = KeyRotationPlan(oldKeyID: oldKey.id, newKeyID: newKey.id, targets: targets)
        do {
            try await updateVault { p in
                p.rotationPlans.insert(plan, at: 0)
            }
            statusBanner = "已开启轮换进度追踪：\(oldKey.name) → \(newKey.name)（当前 \(plan.progressText)）"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func toggleRotationTarget(planID: UUID, targetID: UUID) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }),
                      let ti = p.rotationPlans[pi].targets.firstIndex(where: { $0.id == targetID }) else { return }
                let next = !p.rotationPlans[pi].targets[ti].isCompleted
                p.rotationPlans[pi].targets[ti].isCompleted = next
                p.rotationPlans[pi].targets[ti].completedAt = next ? now : nil
                if !next { p.rotationPlans[pi].targets[ti].verifiedWithNewKey = false }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func addRotationTarget(planID: UUID, target: RotationTarget) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }) else { return }
                p.rotationPlans[pi].targets.append(target)
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
            statusBanner = "已添加轮换目标「\(target.label)」"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func removeRotationTarget(planID: UUID, targetID: UUID) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }) else { return }
                p.rotationPlans[pi].targets.removeAll { $0.id == targetID }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func switchManagedHostToNewKey(planID: UUID, targetID: UUID) async {
        clearBanners()
        guard let plan = payload.rotationPlans.first(where: { $0.id == planID }),
              let target = plan.targets.first(where: { $0.id == targetID }),
              let hostID = target.hostID,
              var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = plan.newKeyID
        let saved = await upsertHost(host)
        if saved {
            statusBanner = "已将主机「\(host.alias)」切换为新密钥，并更新轮换进度"
        }
    }

    public func verifyRotationTargetWithNewKey(planID: UUID, targetID: UUID) async -> SSHConnectivityResult? {
        clearBanners()
        guard let plan = payload.rotationPlans.first(where: { $0.id == planID }),
              let target = plan.targets.first(where: { $0.id == targetID }),
              let newKey = payload.keys.first(where: { $0.id == plan.newKeyID }),
              let rawHost = target.testHost else { return nil }
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let user = (target.testUser?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            ? target.testUser!.trimmingCharacters(in: .whitespacesAndNewlines)
            : (target.kind == .gitService ? "git" : "root")
        do {
            try ManagedHost(alias: "verify", hostName: host, user: user, port: target.testPort).validate()
            let result = try await RemoteSSHTools.testKeyAuthentication(
                key: newKey,
                user: user,
                host: host,
                port: target.testPort,
                isGitService: target.kind == .gitService
            )
            if result.succeeded {
                let now = Date()
                try await updateVault { p in
                    guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }),
                          let ti = p.rotationPlans[pi].targets.firstIndex(where: { $0.id == targetID }) else { return }
                    p.rotationPlans[pi].targets[ti].isCompleted = true
                    p.rotationPlans[pi].targets[ti].verifiedWithNewKey = true
                    p.rotationPlans[pi].targets[ti].completedAt = now
                    p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
                }
                statusBanner = "新密钥验证「\(target.label)」通过，已自动标记为已完成"
            } else {
                errorBanner = "新密钥验证「\(target.label)」未通过：\(result.summary)"
            }
            return result
        } catch {
            errorBanner = "验证失败：\(error.localizedDescription)"
            return nil
        }
    }

    public func dismissRotationPlan(_ planID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.rotationPlans.removeAll { $0.id == planID }
            }
            statusBanner = "已结束该轮换进度追踪"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func buildInitialRotationTargets(oldKey: ManagedSSHKey, newKey: ManagedSSHKey) -> [RotationTarget] {
        var targets: [RotationTarget] = []
        var seenHostPort = Set<String>()
        let now = Date()

        func recordKey(host: String, port: Int) -> String {
            "\(host.lowercased()):\(port)"
        }

        // 1. Managed hosts bound to oldKey (pending) or already switched to newKey (completed).
        for host in payload.hosts where host.keyID == oldKey.id || host.keyID == newKey.id {
            let alreadySwitched = host.keyID == newKey.id
            let portSuffix = host.port == 22 ? "" : ":\(host.port)"
            let label = host.alias.lowercased() == host.hostName.lowercased()
                ? "\(host.alias)\(portSuffix)"
                : "\(host.alias) (\(host.hostName)\(portSuffix))"
            targets.append(RotationTarget(
                label: label,
                kind: .managedHost,
                hostID: host.id,
                testHost: host.hostName,
                testUser: host.user,
                testPort: host.port,
                isCompleted: alreadySwitched,
                completedAt: alreadySwitched ? now : nil
            ))
            seenHostPort.insert(recordKey(host: host.hostName, port: host.port))
        }

        // 2. Smart Git hosting inference from key name / comment / tags (e.g. `gh_tianguzhe` -> github.com).
        let hintText = "\(oldKey.name) \(oldKey.comment) \(oldKey.tags.joined(separator: " ")) \(oldKey.notes)"
        var addedGit = false
        for preset in GitHostCatalog.inferredPresets(matching: hintText) {
            let dedup = recordKey(host: preset.host, port: 22)
            guard !seenHostPort.contains(dedup) else { continue }
            seenHostPort.insert(dedup)
            targets.append(RotationTarget(
                label: preset.label,
                kind: .gitService,
                testHost: preset.host,
                testUser: "git",
                testPort: 22
            ))
            addedGit = true
        }

        // If the key is categorized as Git but didn't match a keyword, suggest Git hosts from ~/.ssh/known_hosts.
        if oldKey.category == .git && !addedGit {
            let discoveredGit = RemoteSSHTools.discoverKnownHostTargets(includeConfigOnlyTargets: false)
                .filter(\.isGitService)
                .prefix(3)
            for item in discoveredGit {
                let dedup = recordKey(host: item.host, port: item.port)
                guard !seenHostPort.contains(dedup) else { continue }
                seenHostPort.insert(dedup)
                targets.append(RotationTarget(
                    label: item.port == 22 ? item.host : "\(item.host):\(item.port)",
                    kind: .gitService,
                    testHost: item.host,
                    testUser: item.user,
                    testPort: item.port
                ))
            }
        }

        // 3. External SSH / Git destinations actually accessed with oldKey in signing audit log.
        for svc in recentExternalServices(for: oldKey.id) {
            let dedup = recordKey(host: svc.host, port: svc.port)
            guard !seenHostPort.contains(dedup) else { continue }
            seenHostPort.insert(dedup)
            targets.append(RotationTarget(
                label: svc.displayAddress,
                kind: svc.isGitService ? .gitService : .server,
                testHost: svc.host,
                testUser: svc.user,
                testPort: svc.port
            ))
        }

        return targets
    }

    // MARK: - Reverse Key -> Hosts / SSH Services Lookup

    public func boundHosts(for keyID: UUID) -> [ManagedHost] {
        payload.hosts
            .filter { $0.keyID == keyID }
            .sorted { $0.alias.localizedCaseInsensitiveCompare($1.alias) == .orderedAscending }
    }

    public func gitRoutes(for keyID: UUID) -> [GitIdentityRoute] {
        payload.gitRoutes
            .filter { $0.keyID == keyID }
            .sorted(by: Self.gitRouteSortOrder)
    }

    public var sortedGitRoutes: [GitIdentityRoute] {
        payload.gitRoutes.sorted(by: Self.gitRouteSortOrder)
    }

    private static func gitRouteSortOrder(_ lhs: GitIdentityRoute, _ rhs: GitIdentityRoute) -> Bool {
        if lhs.normalizedHost != rhs.normalizedHost {
            return lhs.normalizedHost < rhs.normalizedHost
        }
        if lhs.isHostDefault != rhs.isHostDefault {
            return !lhs.isHostDefault
        }
        return lhs.normalizedPathPrefix < rhs.normalizedPathPrefix
    }

    @discardableResult
    public func upsertGitRoute(_ rawRoute: GitIdentityRoute) async -> Bool {
        clearBanners()
        do {
            var route = rawRoute
            route.host = GitIdentityRoute.normalizeHost(route.host)
            route.pathPrefix = GitIdentityRoute.normalizePathPrefix(route.pathPrefix)
            try route.validate()
            guard payload.keys.contains(where: { $0.id == route.keyID }) else {
                errorBanner = "所选密钥不存在，请重新选择"
                return false
            }
            let normalizedRoute = route
            let targetRouteKey = normalizedRoute.routeKey
            try await updateVault { p in
                if p.gitRoutes.contains(where: { $0.id == normalizedRoute.id }) {
                    // Remove any other duplicate rule with the same (host, pathPrefix).
                    p.gitRoutes.removeAll { $0.id != normalizedRoute.id && $0.routeKey == targetRouteKey }
                    if let currentIdx = p.gitRoutes.firstIndex(where: { $0.id == normalizedRoute.id }) {
                        p.gitRoutes[currentIdx] = normalizedRoute
                    } else {
                        p.gitRoutes.append(normalizedRoute)
                    }
                } else if let dupIdx = p.gitRoutes.firstIndex(where: { $0.routeKey == targetRouteKey }) {
                    var updated = normalizedRoute
                    updated.id = p.gitRoutes[dupIdx].id
                    p.gitRoutes[dupIdx] = updated
                } else {
                    p.gitRoutes.append(normalizedRoute)
                }
            }
            await syncAgentState()
            guard errorBanner == nil else { return false }
            statusBanner = isTakeoverEnabled
                ? "已保存 Git 路由「\(route.displayPattern)」并同步至 SSH 配置"
                : "已保存 Git 路由「\(route.displayPattern)」（开启 SSH 接管后立即对本机 git 生效）"
            return true
        } catch {
            errorBanner = error.localizedDescription
            return false
        }
    }

    public func deleteGitRoute(_ routeID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.gitRoutes.removeAll { $0.id == routeID }
            }
            await syncAgentState()
            statusBanner = "已删除 Git 路径路由规则"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    /// Aggregates remote SSH / Git targets actually signed with `keyID` from the audit log, excluding hosts
    /// already explicitly bound to this key (or dismissed by the user) and deduplicating host aliases against IPs.
    public func recentExternalServices(for keyID: UUID) -> [KeyObservedService] {
        let bound = boundHosts(for: keyID)
        let routedHosts = gitRoutes(for: keyID).map(\.normalizedHost)
        let boundTokens = Set(bound.flatMap { [$0.alias.lowercased(), $0.hostName.lowercased()] } + routedHosts)
        let dismissed = Set(payload.keys.first(where: { $0.id == keyID })?.dismissedObservedServices ?? [])
        let hostByAlias = Dictionary(
            payload.hosts.map { ($0.alias.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var grouped: [String: KeyObservedService] = [:]
        for entry in payload.auditLog where entry.keyID == keyID {
            guard entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto else {
                continue
            }
            guard let raw = entry.resolvedTargetHost,
                  var parsed = Self.parseObservedTarget(raw) else { continue }
            if let matchedManaged = hostByAlias[parsed.host.lowercased()] {
                parsed.host = matchedManaged.hostName
                parsed.port = matchedManaged.port
                if parsed.user.isEmpty { parsed.user = matchedManaged.user }
            }
            if boundTokens.contains(parsed.host.lowercased()) { continue }

            let key = "\(parsed.user)@\(parsed.host.lowercased()):\(parsed.port)"
            if dismissed.contains(key) { continue }
            if var existing = grouped[key] {
                existing.useCount += 1
                if entry.timestamp > existing.lastUsedAt {
                    existing.lastUsedAt = entry.timestamp
                }
                grouped[key] = existing
            } else {
                grouped[key] = KeyObservedService(
                    rawTarget: raw,
                    user: parsed.user,
                    host: parsed.host,
                    port: parsed.port,
                    isGitService: Self.isGitServiceHost(parsed.host, user: parsed.user),
                    useCount: 1,
                    lastUsedAt: entry.timestamp
                )
            }
        }
        return grouped.values.sorted {
            if $0.lastUsedAt != $1.lastUsedAt { return $0.lastUsedAt > $1.lastUsedAt }
            return $0.useCount > $1.useCount
        }
    }

    public func dismissObservedService(_ serviceID: String, for keyID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                guard let idx = p.keys.firstIndex(where: { $0.id == keyID }) else { return }
                if !p.keys[idx].dismissedObservedServices.contains(serviceID) {
                    p.keys[idx].dismissedObservedServices.append(serviceID)
                }
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func dismissAllObservedServices(for keyID: UUID) async {
        let ids = recentExternalServices(for: keyID).map(\.id)
        guard !ids.isEmpty else { return }
        clearBanners()
        do {
            try await updateVault { p in
                guard let idx = p.keys.firstIndex(where: { $0.id == keyID }) else { return }
                for id in ids where !p.keys[idx].dismissedObservedServices.contains(id) {
                    p.keys[idx].dismissedObservedServices.append(id)
                }
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func bindHost(_ hostID: UUID, to keyID: UUID) async {
        guard var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = keyID
        let saved = await upsertHost(host)
        if saved, let key = payload.keys.first(where: { $0.id == keyID }) {
            statusBanner = "已将主机「\(host.alias)」绑定到密钥「\(key.name)」"
        }
    }

    public func unbindHost(_ hostID: UUID) async {
        guard var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = nil
        let saved = await upsertHost(host)
        if saved {
            statusBanner = "已解除主机「\(host.alias)」的密钥绑定"
        }
    }

    public static func isGitServiceHost(_ host: String, user: String = "") -> Bool {
        GitHostCatalog.isGitService(host: host, user: user)
    }

    private static func parseObservedTarget(_ raw: String) -> (user: String, host: String, port: Int)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("<") else { return nil }
        let user: String
        let hostPort: String
        if let atIdx = trimmed.firstIndex(of: "@") {
            user = String(trimmed[..<atIdx])
            hostPort = String(trimmed[trimmed.index(after: atIdx)...])
        } else {
            user = "root"
            hostPort = trimmed
        }
        guard !hostPort.isEmpty else { return nil }
        let host: String
        let port: Int
        if hostPort.hasPrefix("["), let closeBracket = hostPort.firstIndex(of: "]") {
            host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeBracket])
            let rest = hostPort[hostPort.index(after: closeBracket)...]
            if rest.hasPrefix(":"), let p = Int(rest.dropFirst()), (1...65535).contains(p) {
                port = p
            } else {
                port = 22
            }
        } else if let colon = hostPort.lastIndex(of: ":"),
                  hostPort.firstIndex(of: ":") == colon,
                  let p = Int(hostPort[hostPort.index(after: colon)...]),
                  (1...65535).contains(p) {
            host = String(hostPort[..<colon])
            port = p
        } else {
            host = hostPort
            port = 22
        }
        guard !host.isEmpty else { return nil }
        return (user.isEmpty ? "root" : user, host, port)
    }

    // MARK: - Host & SSH Config Takeover

    @discardableResult
    public func upsertHost(_ host: ManagedHost, enableTakeover: Bool = false) async -> Bool {
        clearBanners()
        do {
            try host.validate()
            let now = Date()
            try await updateVault { p in
                if let idx = p.hosts.firstIndex(where: { $0.id == host.id }) {
                    p.hosts[idx] = host
                } else {
                    p.hosts.append(host)
                }
                // Auto-sync any active rotation plan whose managedHost target was switched to the new key.
                for pi in p.rotationPlans.indices {
                    let plan = p.rotationPlans[pi]
                    for ti in p.rotationPlans[pi].targets.indices {
                        let t = p.rotationPlans[pi].targets[ti]
                        let matchesHost = t.hostID == host.id
                            || (t.kind == .managedHost && t.testHost?.lowercased() == host.hostName.lowercased() && t.testPort == host.port)
                        guard matchesHost else { continue }
                        if host.keyID == plan.newKeyID {
                            p.rotationPlans[pi].targets[ti].isCompleted = true
                            if p.rotationPlans[pi].targets[ti].completedAt == nil {
                                p.rotationPlans[pi].targets[ti].completedAt = now
                            }
                        } else if host.keyID == plan.oldKeyID {
                            p.rotationPlans[pi].targets[ti].isCompleted = false
                            p.rotationPlans[pi].targets[ti].completedAt = nil
                            p.rotationPlans[pi].targets[ti].verifiedWithNewKey = false
                        }
                    }
                    p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
                }
            }
            selectedHostID = host.id
            await syncAgentState()
            if enableTakeover && !isTakeoverEnabled {
                toggleTakeover(true)
            }
            guard errorBanner == nil else { return false }
            statusBanner = enableTakeover
                ? "已启用「\(host.alias)」的 SSH 接管"
                : "已保存主机「\(host.alias)」配置"
            return true
        } catch {
            errorBanner = error.localizedDescription
            return false
        }
    }

    public func deleteHost(_ hostID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.hosts.removeAll { $0.id == hostID }
                for pi in p.rotationPlans.indices {
                    for ti in p.rotationPlans[pi].targets.indices where p.rotationPlans[pi].targets[ti].hostID == hostID {
                        p.rotationPlans[pi].targets[ti].hostID = nil
                    }
                }
            }
            if selectedHostID == hostID { selectedHostID = payload.hosts.first?.id }
            await syncAgentState()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func toggleTakeover(_ enable: Bool) {
        clearBanners()
        do {
            if enable {
                try writeManagedSSHConfig()
                isTakeoverEnabled = true
                statusBanner = "已启用无侵入 SSH 接管（~/.ssh/config.d/keysentry.conf），所有私钥仅存于保险库"
            } else {
                try SSHConfigManager.disableTakeover()
                isTakeoverEnabled = false
                // Also clear global Host * takeover so re-enabling takeover later requires explicit opt-in again.
                if isGlobalAgentEnabled {
                    isGlobalAgentEnabled = false
                    UserDefaults.standard.set(false, forKey: Self.globalAgentDefaultsKey)
                }
                statusBanner = "已停用 KeySentry 的 SSH 接管配置（原有 ~/.ssh/config 未受影响）"
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    private func writeManagedSSHConfig() throws {
        try SSHConfigManager.syncManagedConfig(
            keys: payload.keys,
            hosts: payload.hosts,
            gitRoutes: payload.gitRoutes,
            enableGlobalIdentityAgent: isGlobalAgentEnabled
        )
    }

    /// Turns the `Host *` takeover on or off. While locked only the preference is saved: the payload is empty
    /// then, and rewriting the managed config would drop every managed host. It is applied on the next unlock.
    public func setGlobalAgent(_ enabled: Bool) {
        clearBanners()
        let previous = isGlobalAgentEnabled
        isGlobalAgentEnabled = enabled
        do {
            if isUnlocked && isTakeoverEnabled {
                try writeManagedSSHConfig()
            }
            UserDefaults.standard.set(enabled, forKey: Self.globalAgentDefaultsKey)
            statusBanner = enabled
                ? "已启用全局接管：本机所有 ssh 连接都将通过 KeySentry 获取密钥"
                : "已关闭全局接管：仅 KeySentry 登记的主机使用 KeySentry Agent"
        } catch {
            isGlobalAgentEnabled = previous
            errorBanner = "切换全局接管失败：\(error.localizedDescription)"
        }
    }

    public func refreshAgentConflicts() {
        agentConflicts = SSHConfigManager.detectAgentConflicts()
    }

    /// Registers/unregisters KeySentry as a login item. Only ever called from an explicit user toggle.
    public func setLaunchAtLogin(_ enabled: Bool) {
        clearBanners()
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            errorBanner = "设置登录时启动失败：\(error.localizedDescription)"
        }
        launchAtLoginStatus = SMAppService.mainApp.status
        if launchAtLoginStatus == .requiresApproval {
            statusBanner = "请在「系统设置 › 通用 › 登录项」中允许 KeySentry"
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    // MARK: - Risk Scanner & Remediation

    public func refreshScan() {
        scanReport = RiskScanner.scan(vaultPayload: isUnlocked ? payload : nil)
        isTakeoverEnabled = SSHConfigManager.isTakeoverEnabled()
    }

    public func remediate(_ finding: RiskFinding) async {
        clearBanners()
        do {
            switch finding.action {
            case .fixPermissions(let path, let mode):
                try RiskScanner.fixPermissions(path: path, mode: mode)
                refreshScan()
                statusBanner = "已将 \(URL(fileURLWithPath: path).lastPathComponent) 权限修复为 \(String(format: "%04o", mode))"
            case .migrateToVault:
                selectedSection = .migration
            case .shredPlaintextFile(let path):
                try OpenSSHKeyCodec.secureDeleteFile(at: URL(fileURLWithPath: path))
                refreshScan()
                statusBanner = "已删除本地明文私钥：\(URL(fileURLWithPath: path).lastPathComponent)"
            case .deleteOrphanedPublicKey(let path):
                try FileManager.default.removeItem(at: URL(fileURLWithPath: path))
                refreshScan()
                statusBanner = "已清理残余本地公钥：\(URL(fileURLWithPath: path).lastPathComponent)"
            case .rotateWeakKey(let keyID):
                await rotateWeakKeyToP384(keyID)
                selectedSection = .keys
            case .tightenApprovalPolicy(let keyID):
                if var key = payload.keys.first(where: { $0.id == keyID }) {
                    key.approvalPolicy = .alwaysAsk
                    await updateKey(key)
                    statusBanner = "已将「\(key.name)」收紧为「每次弹窗确认」"
                }
            case .none:
                break
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Zero-Plaintext Migration Wizard Actions

    public func migrateLocalSelection(
        keys: [DiscoveredLocalKey],
        customNames: [String: String] = [:],
        passphrases: [String: String],
        importHosts: Bool
    ) async -> (migrated: Int, failed: [String]) {
        clearBanners()
        var migratedCount = 0
        var failures: [String] = []
        var pathToKeyID: [String: UUID] = [:]

        for item in keys {
            do {
                let pass = passphrases[item.fileURL.path]
                let customName = (customNames[item.fileURL.path] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let finalName = customName.isEmpty ? item.fileName : customName
                let lower = "\(finalName) \(item.metadata.comment)".lowercased()
                let cat: KeyCategory = lower.contains("git") ? .git : (lower.contains("work") || lower.contains("prod") ? .work : .vps)
                let policy: ApprovalPolicy = cat.isHighValue ? .alwaysAsk : .approveForMinutes(5)
                let imported = try await importPrivateKeyFile(
                    url: item.fileURL,
                    passphrase: (pass?.isEmpty == false) ? pass : nil,
                    name: finalName,
                    category: cat,
                    policy: policy
                )
                pathToKeyID[item.fileURL.path] = imported.id
                migratedCount += 1
            } catch {
                failures.append("\(item.fileName)：\(error.localizedDescription)")
            }
        }

        if importHosts {
            let parsedHosts = SSHConfigManager.parseExistingHosts()
            for parsed in parsedHosts {
                if payload.hosts.contains(where: { $0.alias == parsed.alias }) { continue }
                let boundKeyID = parsed.identityFile.flatMap { pathToKeyID[$0] }
                    ?? payload.keys.first(where: { $0.sourcePath == parsed.identityFile })?.id
                let newHost = ManagedHost(
                    alias: parsed.alias,
                    hostName: parsed.hostName,
                    user: parsed.user,
                    port: parsed.port,
                    keyID: boundKeyID,
                    serverAliveInterval: parsed.serverAliveInterval,
                    serverAliveCountMax: parsed.serverAliveCountMax
                )
                await upsertHost(newHost)
            }
        }

        // Automatically enable non-intrusive config.d takeover
        do {
            try writeManagedSSHConfig()
        } catch {
            failures.append("SSH 配置接管：\(error.localizedDescription)")
        }
        isTakeoverEnabled = SSHConfigManager.isTakeoverEnabled()
        refreshScan()

        if failures.isEmpty {
            statusBanner = "已迁入 \(migratedCount) 把私钥并启用 Agent 接管，请先验证连通再销毁本地明文"
        } else {
            errorBanner = "部分私钥迁移失败：" + failures.joined(separator: "；")
        }
        return (migratedCount, failures)
    }

    public func shredMigratedLocalFiles(_ keys: [DiscoveredLocalKey]) {
        clearBanners()
        var deleted = 0
        var errors: [String] = []
        for item in keys where item.alreadyInVault {
            do {
                try OpenSSHKeyCodec.secureDeleteFile(at: item.fileURL)
                deleted += 1
            } catch {
                errors.append("\(item.fileName)：\(error.localizedDescription)")
            }
        }
        refreshScan()
        if errors.isEmpty {
            statusBanner = "已删除 \(deleted) 个本地明文私钥文件，当前 ~/.ssh/ 残余私钥：\(scanReport.localPrivateKeys.count)"
        } else {
            errorBanner = errors.joined(separator: "；")
        }
    }

    // MARK: - Remote Deploy & Audit

    public func deployPublicKey(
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
                    statusBanner = "\(msg)（\(user)@\(host):\(port)）"
                }
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func verifyHost(_ host: ManagedHost) async {
        clearBanners()
        await withBusy {
            do {
                let remoteHostname = try await RemoteSSHTools.verifyHostConnectivity(alias: host.alias)
                statusBanner = "验证通过：通过 KeySentry Agent 成功连接 \(host.alias)（远端主机名：\(remoteHostname)）"
            } catch {
                errorBanner = "连通验证失败：\(error.localizedDescription)"
            }
        }
    }

    public func testKeyConnectivity(
        key: ManagedSSHKey?,
        user: String,
        host: String,
        port: Int,
        isGitService: Bool
    ) async -> SSHConnectivityResult {
        clearBanners()
        return await withBusy {
            do {
                let result: SSHConnectivityResult
                if let key {
                    result = try await RemoteSSHTools.testKeyAuthentication(
                        key: key,
                        user: user,
                        host: host,
                        port: port,
                        isGitService: isGitService
                    )
                } else {
                    result = try await RemoteSSHTools.autoMatchKeyAuthentication(
                        keys: payload.keys,
                        user: user,
                        host: host,
                        port: port,
                        isGitService: isGitService
                    )
                }
                if result.succeeded {
                    statusBanner = result.summary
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

    public func auditRemoteHost(_ host: ManagedHost) async {
        clearBanners()
        await withBusy {
            do {
                let report = try await RemoteSSHTools.auditRemoteSSHD(hostAlias: host.alias)
                remoteAuditReports[host.alias] = report
                statusBanner = "已完成 \(host.alias) 远端 sshd 巡检，发现 \(report.findings.count) 项建议"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    // MARK: - Dual-Mode High-Strength Export & Import

    public func exportEncryptedVault(to url: URL, password: String) async {
        clearBanners()
        guard password.count >= 8 else {
            errorBanner = "导出密码至少需要 8 位"
            return
        }
        await withBusy {
            await flushPendingAuditNow()
            do {
                try await store.exportEncryptedBundle(to: url, exportPassword: password)
                statusBanner = "已导出高强度全库加密迁移包：\(url.lastPathComponent)"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func importEncryptedVault(from url: URL, password: String) async {
        clearBanners()
        await withBusy {
            let gen = vaultSessionGeneration
            do {
                let res = try await store.importEncryptedBundle(from: url, exportPassword: password)
                let latest = try await store.currentPayload()
                guard isUnlocked, gen == vaultSessionGeneration else { return }
                payload = latest
                await syncAgentState()
                refreshScan()
                statusBanner = "已合并导入 \(res.addedKeys) 把新密钥与 \(res.addedHosts) 个新主机"
                    + Self.skippedHostsNote(res.skippedHosts)
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func exportHighStrengthOpenSSHKey(key: ManagedSSHKey, to url: URL, passphrase: String) async {
        clearBanners()
        await withBusy {
            do {
                let privateKey = key.privateKeyOpenSSH
                let encrypted = try await Self.offMainActor {
                    try OpenSSHKeyCodec.exportHighStrengthOpenSSHPrivateKey(
                        unencryptedOpenSSHPEM: privateKey,
                        passphrase: passphrase,
                        bcryptRounds: 100
                    )
                }
                let fm = FileManager.default
                let dir = url.deletingLastPathComponent()
                let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
                guard fm.createFile(atPath: tmp.path, contents: encrypted, attributes: [.posixPermissions: 0o600]) else {
                    throw VaultError.ioFailed("无法写入导出文件（请检查目标目录写入权限或磁盘空间）")
                }
                do {
                    _ = try fm.replaceItemAt(url, withItemAt: tmp)
                    try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                } catch {
                    try? fm.removeItem(at: tmp)
                    throw VaultError.ioFailed("保存导出文件失败：\(error.localizedDescription)")
                }
                statusBanner = "已导出高强度 OpenSSH 私钥（bcrypt 100 轮 + AES-256-GCM）：\(url.lastPathComponent)"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    public func clearBanners() {
        statusBanner = nil
        errorBanner = nil
    }
}
