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
        await agentServer.coordinator.updateKeys(payload.keys, unlocked: isUnlocked)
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
                    case "ecdsa": return try OpenSSHKeyCodec.generateECDSAP256(comment: comment)
                    case "rsa4096": return try OpenSSHKeyCodec.generateRSA(bits: 4096, comment: comment)
                    default: return try OpenSSHKeyCodec.generateEd25519(comment: comment)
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
            }
            if selectedKeyID == keyID { selectedKeyID = payload.keys.first?.id }
            await syncAgentState()
            refreshScan()
            statusBanner = "已从保险库删除密钥"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func rotateWeakKeyToEd25519(_ keyID: UUID) async {
        clearBanners()
        guard let oldKey = payload.keys.first(where: { $0.id == keyID }) else { return }
        do {
            let comment = OpenSSHKeyCodec.sanitizePublicKeyComment(
                oldKey.comment.isEmpty ? "\(oldKey.name)-ed25519" : oldKey.comment
            )
            let ed = try await Self.offMainActor {
                try OpenSSHKeyCodec.generateEd25519(comment: comment)
            }
            let newKey = ManagedSSHKey(
                name: "\(oldKey.name) (Ed25519)",
                comment: comment,
                category: oldKey.category,
                tags: oldKey.tags,
                notes: "由弱密钥 \(oldKey.name)（\(oldKey.algorithm.displayName)）轮换生成。请将新公钥部署到关联服务器后再删除旧密钥。",
                algorithm: ed.algorithm,
                fingerprintSHA256: ed.fingerprintSHA256,
                publicKeyLine: ed.publicKeyLine,
                publicKeyBlob: ed.publicKeyBlob,
                privateKeyOpenSSH: ed.normalizedOpenSSHPEM,
                approvalPolicy: oldKey.approvalPolicy
            )
            try await updateVault { p in
                p.keys.insert(newKey, at: 0)
            }
            selectedKeyID = newKey.id
            await syncAgentState()
            refreshScan()
            statusBanner = "已生成替代密钥「\(newKey.name)」，请先一键部署到对应服务器再清理旧密钥"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Host & SSH Config Takeover

    @discardableResult
    public func upsertHost(_ host: ManagedHost, enableTakeover: Bool = false) async -> Bool {
        clearBanners()
        do {
            try host.validate()
            try await updateVault { p in
                if let idx = p.hosts.firstIndex(where: { $0.id == host.id }) {
                    p.hosts[idx] = host
                } else {
                    p.hosts.append(host)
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
            try await updateVault { $0.hosts.removeAll { $0.id == hostID } }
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
            case .rotateWeakKey(let keyID):
                await rotateWeakKeyToEd25519(keyID)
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
