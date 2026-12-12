import AppKit
import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import Observation
import ServiceManagement
import SwiftUI
import UserNotifications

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

    var rotationTarget: RotationTarget {
        RotationTarget(label: "待核对 · " + displayAddress, kind: isGitService ? .gitService : .server,
                       testHost: host, testUser: user, testPort: port)
    }

    public var displayAddress: String {
        let portSuffix = port == 22 ? "" : ":\(port)"
        return user.isEmpty ? "\(host)\(portSuffix)（账号待核对）" : "\(user)@\(host)\(portSuffix)"
    }
}

/// Receives the pid of an ssh process from a `@Sendable` launch callback.
@MainActor
private final class LaunchedProcess {
    var pid: Int32?
}

public enum UnlockPrompt: Equatable, Identifiable {
    case agent(AgentUnlockRequest)
    case manual(UUID)
    /// The client behind an `.agent` prompt stopped waiting (timed out or was cancelled) while the user was typing.
    /// Keeps the request's id so the panel on screen, and the password typed into it, stays in place.
    case ended(AgentUnlockRequest)

    public var id: UUID {
        switch self {
        case .agent(let request), .ended(let request): request.id
        case .manual(let id): id
        }
    }

    public var agentRequest: AgentUnlockRequest? {
        if case .agent(let request) = self { return request }
        return nil
    }
}

enum HostCheckKind: CaseIterable {
    case key, login, publicKeyDiagnostic, audit
}

@MainActor @Observable
final class HostCheck {
    let host: ManagedHost
    let startedAt = Date()
    var pid: Int32?
    var result: String?
    var failed = false
    var failureReason: SSHFailureReason?
    var hostKeyEndpoint: KnownHostEndpoint?
    var migrationVerification: (fingerprint: String, configuration: String)?
    var running: Bool { result == nil }

    init(host: ManagedHost) { self.host = host }
}

enum ConfigurationSaveResult: Equatable, Sendable {
    case saved
    case savedPendingSync(String)
    case failed(String)
}

struct LocalMigrationResult {
    var importedKeys = 0
    var skippedKeys = 0
    var importedHosts = 0
    var skippedHosts = 0
    var failedKeys: [DiscoveredLocalKey] = []
    var failedHostAliases: Set<String> = []
    var importedPaths: [String: UUID] = [:]
    var retryHostList = false
    var issues: [String] = []

    var summary: String {
        "密钥：迁入 \(importedKeys)，跳过 \(skippedKeys)，失败 \(failedKeys.count)；主机：迁入 \(importedHosts)，跳过 \(skippedHosts)，失败 \(failedHostAliases.count)"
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
    public var isUnlocked: Bool = false {
        // Any unlock path (create, unlock, restore) ends the prompt; the agent only withdraws prompts it raised.
        didSet { if isUnlocked, unlockPrompt != nil { setUnlockPrompt(nil) } }
    }
    public var isAgentRunning: Bool = false
    private var managedSSHConfigStatus = (available: false, included: false)
    public var isTakeoverEnabled: Bool { managedSSHConfigStatus.included }
    var hasManagedSSHConfig: Bool { managedSSHConfigStatus.available }
    private(set) var configSyncError: String?
    @ObservationIgnored private var managedConfigOperation: Task<Void, Never>?
    private var takeoverRevision: UInt64 = 0
    private var managedConfigStatusRevision: UInt64 = 0
    var confirmWildcardActivation = false
    /// ssh config directives that suspend a Git route, keyed by host; a host listed here has its routing paused.
    private(set) var gitRouteConflicts: [String: [AgentConflict]] = [:]
    /// Opt-in fallback IdentityAgent. Persisted; off by default.
    public var isGlobalAgentEnabled: Bool = UserDefaults.standard.bool(forKey: AppState.globalAgentDefaultsKey)
    public var agentConflicts: [AgentConflict] = []
    public var launchAtLoginStatus: SMAppService.Status = SMAppService.mainApp.status
    private static let globalAgentDefaultsKey = "KeySentry.globalIdentityAgentEnabled"
    private static let idleLockDefaultsKey = "KeySentry.idleLockMinutes"
    static let idleLockChoices = [0, 5, 15, 30, 60]
    private(set) var idleLockMinutes = {
        let saved = UserDefaults.standard.object(forKey: AppState.idleLockDefaultsKey) as? Int
        return saved.flatMap { AppState.idleLockChoices.contains($0) ? $0 : nil } ?? 15
    }()
    @ObservationIgnored private let idleLock = VaultIdleLock()
    private static let idleLockWarningLead = Duration.seconds(60)
    /// When the idle lock will fire, set only during the final warning window; any activity clears it.
    private(set) var idleLockDeadline: Date?

    public var payload = VaultPayload()
    public var scanReport: SecurityScanReport = SecurityScanReport(findings: [], localPrivateKeys: [], hasScanned: false)
    public private(set) var lastBackupReport: BackupImportReport?
    public var remoteAuditReports: [UUID: RemoteSSHAuditReport] = [:]
    private(set) var hostChecks: [UUID: [HostCheckKind: HostCheck]] = [:]

    public var selectedSection: SidebarSection = .keys
    public var selectedKeyID: UUID?
    public var selectedHostID: UUID?
    public var selectedHostsTab: HostsSubTab = .hosts

    /// The request currently shown to the user (head of `approvalQueue`).
    public var pendingApproval: SigningApprovalRequest?
    public var onPendingApprovalChanged: (@MainActor (SigningApprovalRequest?) -> Void)?
    /// The master-password panel on screen, if any: for an ssh/git client the agent is holding while locked, or
    /// opened by the user from the menu bar.
    public private(set) var unlockPrompt: UnlockPrompt?
    public var onUnlockPromptChanged: (@MainActor (UnlockPrompt?) -> Void)?
    /// Whether the unlock panel's password field holds text; decides if a withdrawn agent prompt stays open.
    @ObservationIgnored var unlockPromptHasInput = false
    /// FIFO of requests waiting for the user. Concurrent ssh/git operations each get their own answer instead of
    /// a new request silently denying the one on screen.
    private var approvalQueue: [(request: SigningApprovalRequest, continuation: CheckedContinuation<SigningApprovalOutcome, Never>)] = []
    public var queuedApprovalCount: Int { approvalQueue.count }

    public var gateError: String?
    public var gateStatus: String?
    private var workspaceStatus: String?
    private var workspaceError: String?
    @TaskLocal private static var actionSession: UInt64?
    private var acceptsWorkspaceResult: Bool {
        isUnlocked && !isLocking && (Self.actionSession == nil || Self.actionSession == vaultSessionGeneration)
    }
    /// True while the unlock session captured as `session` is still the active one and accepts results.
    private func isCurrent(_ session: UInt64) -> Bool {
        acceptsWorkspaceResult && session == vaultSessionGeneration
    }
    public var statusBanner: String? {
        get { workspaceStatus }
        set { if acceptsWorkspaceResult { workspaceStatus = newValue } }
    }
    public var errorBanner: String? {
        get { workspaceError }
        set { if acceptsWorkspaceResult { workspaceError = newValue } }
    }
    private var isLocking = false
    private var previousSelection: (key: UUID?, host: UUID?)?

    func performWorkspaceTask(_ work: @escaping @MainActor () async -> Void) {
        let session = vaultSessionGeneration
        Task {
            guard session == vaultSessionGeneration, isUnlocked, !isLocking else { return }
            noteVaultActivity()
            await Self.$actionSession.withValue(session) { await work() }
        }
    }
    private var busyCount: Int = 0
    private var busyEpoch: UInt64 = 0
    public var isBusy: Bool { busyCount > 0 || isLocking }

    /// Monotonic token incremented on every unlock/lock boundary so an in-flight `store.update` that
    /// resolves after `lockVault()` can never write decrypted keys back into `self.payload`.
    private var vaultSessionGeneration: UInt64 = 0
    private var pendingAuditEntries: [SigningAuditEntry] = []
    private var scanTask: Task<(SecurityScanReport, (available: Bool, included: Bool)), Never>?
    private var scanGeneration: UInt64 = 0
    private var isShuttingDown = false
    private var auditWrite: Task<Bool, Never>?
    private var auditFlushTask: Task<Void, Never>?

    private var sleepObservers: [NSObjectProtocol] = []

    public init(startServices: Bool = true) {
        guard startServices else { return }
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
        // Locking the screen (Ctrl-Cmd-Q, hot corner, lid-less displays) or switching to another user does not
        // necessarily sleep the display, yet leaves the Mac unattended; the agent must not keep signing meanwhile.
        // `com.apple.screenIsLocked` is undocumented but long-stable; the session notification covers Fast User
        // Switching, where the lock notification is not posted.
        let obs3 = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                await self?.lockVault(reason: "屏幕锁定已自动锁定保险库")
            }
        }
        let obs4 = nc.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                await self?.lockVault(reason: "切换用户已自动锁定保险库")
            }
        }
        sleepObservers = [obs1, obs2, obs3, obs4]
    }

    func setIdleLockMinutes(_ minutes: Int) {
        guard Self.idleLockChoices.contains(minutes), idleLockMinutes != minutes else { return }
        idleLockMinutes = minutes
        UserDefaults.standard.set(minutes, forKey: Self.idleLockDefaultsKey)
        noteVaultActivity()
    }

    func noteVaultActivity() {
        guard isUnlocked, !isLocking, !isShuttingDown else { return }
        let session = vaultSessionGeneration
        // Called on every key press and click; assigning unconditionally would invalidate observers each time.
        if idleLockDeadline != nil { idleLockDeadline = nil }
        let delay = idleLockMinutes > 0 ? Duration.seconds(idleLockMinutes * 60) : nil
        // Locking dismisses any open sheet and its unsaved input, so warn a minute ahead while it can still be avoided.
        idleLock.schedule(after: delay, warnBefore: Self.idleLockWarningLead, warn: { [weak self] in
            guard let self, self.isUnlocked, session == self.vaultSessionGeneration else { return }
            self.idleLockDeadline = Date().addingTimeInterval(TimeInterval(min(Self.idleLockWarningLead, delay ?? .zero).components.seconds))
        }) { [weak self] in
            guard let self, self.isUnlocked, session == self.vaultSessionGeneration else { return }
            await self.lockVault(reason: "保险库空闲超过 \(self.idleLockMinutes) 分钟，已自动锁定")
        }
    }

    public func bootstrap() async {
        isInitialized = await store.isInitialized
        refreshManagedSSHConfigStatus()
        await agentServer.coordinator.setHandlers(
            approval: { [weak self] req in
                guard let self else { return .deny }
                return await self.requestUserApproval(req)
            },
            audit: { [weak self] entry in
                guard let self else { return }
                await self.recordAudit(entry)
            },
            unlockRequest: { [weak self] request in
                await self?.presentUnlockRequest(request)
            }
        )
        do {
            try agentServer.start()
            isAgentRunning = agentServer.isRunning
        } catch {
            let message = "本地 SSH Agent 启动失败：\(error.localizedDescription)"
            if isUnlocked { errorBanner = message } else { gateError = message }
        }
        await refreshScan()
    }

    /// Stops and re-binds the agent socket. Recovers both a failed start (e.g. the path was briefly in use) and a
    /// socket deleted from disk while listening, which `start()` alone cannot fix because it is a no-op then.
    /// Live client connections are cut, so prompts on screen for them are denied first, as on quit. Keys and
    /// approval grants live in the coordinator and survive the restart.
    @discardableResult
    func restartAgent() async -> Bool {
        guard !isShuttingDown else { return false }
        denyAllPendingApprovals()
        agentServer.stop()
        do {
            try agentServer.start()
            isAgentRunning = agentServer.isRunning
            if isUnlocked { statusBanner = "SSH Agent 已重启" } else { gateStatus = "SSH Agent 已重启" }
            return true
        } catch {
            isAgentRunning = false
            let message = "SSH Agent 重启失败：\(error.localizedDescription)"
            if isUnlocked { errorBanner = message } else { gateError = message }
            return false
        }
    }

    private func withBusy<T>(_ work: () async throws -> T) async rethrows -> T {
        let epoch = busyEpoch
        busyCount += 1
        defer { if epoch == busyEpoch { busyCount -= 1 } }
        let session = Self.actionSession ?? (isUnlocked ? vaultSessionGeneration : nil)
        return try await Self.$actionSession.withValue(session) { try await work() }
    }

    /// Applies a mutation to the vault and updates `self.payload` only if the same unlock session is still active.
    private func updateVault(_ transform: @escaping @Sendable (inout VaultPayload) throws -> Void) async throws {
        guard acceptsWorkspaceResult else { throw VaultError.locked }
        let gen = vaultSessionGeneration
        let updated = try await store.update(transform)
        guard isUnlocked, gen == vaultSessionGeneration else {
            throw VaultError.locked
        }
        payload = updated
    }

    // MARK: - Vault Lifecycle

    public func createVault(masterPassword: String) async {
        guard !isLocking else { return }
        let started = vaultSessionGeneration
        gateError = nil
        gateStatus = nil
        guard masterPassword.count >= 8 else {
            gateError = "主密码长度至少需要 8 位"
            return
        }
        await withBusy {
            do {
                let created = try await store.createNew(masterPassword: masterPassword)
                guard started == vaultSessionGeneration, !isLocking else { return }
                vaultSessionGeneration &+= 1
                let openedSession = vaultSessionGeneration
                payload = created
                isInitialized = true
                isUnlocked = true
                noteVaultActivity()
                await syncAgentState()
                await refreshScan()
                guard isUnlocked, openedSession == vaultSessionGeneration else { return }
                statusBanner = "保险库已创建（Argon2id + AES-256-GCM），可以开始零明文迁移"
            } catch {
                if started == vaultSessionGeneration { gateError = error.localizedDescription }
            }
        }
    }

    public func unlockVault(masterPassword: String) async {
        guard !isLocking else { return }
        let started = vaultSessionGeneration
        gateError = nil
        gateStatus = nil
        await withBusy {
            do {
                let opened = try await store.unlock(masterPassword: masterPassword)
                guard started == vaultSessionGeneration, !isLocking else { return }
                vaultSessionGeneration &+= 1
                let openedSession = vaultSessionGeneration
                payload = opened
                if let previousSelection {
                    selectedKeyID = opened.keys.first(where: { $0.id == previousSelection.key })?.id
                    selectedHostID = opened.hosts.first(where: { $0.id == previousSelection.host })?.id
                } else {
                    selectedKeyID = opened.keys.first?.id
                    selectedHostID = opened.hosts.first?.id
                }
                self.previousSelection = nil
                isUnlocked = true
                noteVaultActivity()
                await repairLegacyRotationAccounts()
                await syncAgentState()
                await refreshScan()
                guard isUnlocked, openedSession == vaultSessionGeneration else { return }
                statusBanner = "已解锁保险库，共托管 \(payload.keys.count) 把密钥"
            } catch {
                if started == vaultSessionGeneration { gateError = error.localizedDescription }
            }
        }
    }

    private nonisolated static func localHostsForBackup() async throws -> [ManagedHost] {
        try await Task.detached {
            try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false).map {
                ManagedHost(alias: $0.alias, hostName: $0.hostName, user: $0.user, port: $0.port)
            }
        }.value
    }

    public func restoreVault(from url: URL, exportPassword: String, newMasterPassword: String) async throws {
        let started = vaultSessionGeneration
        guard !isLocking else { throw VaultError.locked }
        clearBanners()
        guard newMasterPassword.count >= 8 else {
            throw VaultError.ioFailed("新主密码长度至少需要 8 位")
        }
        try await withBusy {
            let localHosts = try await Self.localHostsForBackup()
            guard !isLocking, started == vaultSessionGeneration else { throw VaultError.locked }
            let (restored, report) = try await store.restoreNewVaultWithReport(
                from: url,
                exportPassword: exportPassword,
                newMasterPassword: newMasterPassword,
                localSSHHosts: localHosts
            )
            guard !isLocking, started == vaultSessionGeneration else { throw VaultError.locked }
            vaultSessionGeneration &+= 1
            let restoredSession = vaultSessionGeneration
            payload = restored
            isInitialized = true
            isUnlocked = true
            noteVaultActivity()
            await repairLegacyRotationAccounts()
            await syncAgentState()
            await refreshScan()
            if isUnlocked, restoredSession == vaultSessionGeneration { presentBackupResult(report, action: "恢复") }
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
        guard !isLocking else { return }
        idleLock.cancel()
        idleLockDeadline = nil
        isLocking = true
        busyEpoch &+= 1
        busyCount = 0
        if isUnlocked { previousSelection = (selectedKeyID, selectedHostID) }
        denyAllPendingApprovals()
        await agentServer.coordinator.updateKeys([], unlocked: false)
        await flushPendingAuditNow()
        vaultSessionGeneration &+= 1
        pendingAuditEntries.removeAll()
        auditFlushTask?.cancel()
        auditFlushTask = nil
        await store.lock()
        workspaceStatus = nil
        workspaceError = nil
        gateError = nil
        gateStatus = reason
        configSyncError = nil
        remoteAuditReports.removeAll()
        hostChecks.removeAll()
        lastBackupReport = nil
        payload = VaultPayload()
        isUnlocked = false
        selectedKeyID = nil
        selectedHostID = nil
        isLocking = false
        await refreshScan()
    }

    public func shutdown() async -> Bool {
        isShuttingDown = true
        idleLock.cancel()
        denyAllPendingApprovals()
        await agentServer.stopAndDrain()
        isAgentRunning = false
        if await flushPendingAuditNow() { return true }

        // Keep the batch and restore normal operation if persistence fails. The user can retry quitting.
        isShuttingDown = false
        noteVaultActivity()
        do {
            try agentServer.start()
            isAgentRunning = true
        } catch {
            errorBanner = "审计保存及 Agent 重启失败：\(error.localizedDescription)"
        }
        return false
    }

    @discardableResult
    private func syncAgentState() async -> ConfigurationSaveResult {
        let session = vaultSessionGeneration
        await syncAgentIdentities()
        guard isCurrent(session) else { return .failed(VaultError.locked.localizedDescription) }
        return await syncManagedConfig(requested: false)
    }

    private func syncAgentIdentities() async {
        guard !isLocking else { return }
        await agentServer.coordinator.updateKeys(payload.keys, unlocked: isUnlocked, gitRoutes: payload.gitRoutes,
                                                hosts: payload.hosts, verifiedSSHIdentities: payload.verifiedSSHIdentities)
    }

    private func presentBackupResult(_ report: BackupImportReport, action: String) {
        lastBackupReport = report
        let summary = "\(action)结果 · \(report.summary)"
        if report.failedKeys.isEmpty && report.failedHosts.isEmpty && report.notes.isEmpty {
            statusBanner = summary
        } else {
            errorBanner = summary + "。请在备份页核对明细。"
        }
        if !report.details.isEmpty { selectedSection = .backup }
    }

    // MARK: - Unlock on Demand

    private static let ownApplicationName = Bundle.main.bundleURL.deletingPathExtension().lastPathComponent

    private func presentUnlockRequest(_ request: AgentUnlockRequest?) {
        // No vault to unlock yet, or our own tooling (e.g. the self-check's `ssh-add -l`): answer the waiting client
        // now instead of prompting. A spoofed name can only suppress a prompt, never cause one.
        if let request, !isInitialized || request.source == Self.ownApplicationName {
            Task { await agentServer.coordinator.declineUnlock(request.id) }
            return
        }
        if let request {
            // An unlock racing the prompt is already answered by the agent; never prompt while unlocked.
            guard !isUnlocked else { return }
            gateError = nil
            setUnlockPrompt(.agent(request))
        } else if case .agent(let request) = unlockPrompt {
            // Closing the panel under the user's fingers loses what they typed and hides why; keep it as a plain
            // unlock instead. Nothing waits on it any more, so the command has to be run again afterwards.
            setUnlockPrompt(unlockPromptHasInput ? .ended(request) : nil)
        }
    }

    /// Opens the unlock panel without a waiting client (menu bar "解锁…").
    public func showUnlockPrompt() {
        guard isInitialized, !isUnlocked else { return }
        if unlockPrompt == nil { gateError = nil }
        setUnlockPrompt(unlockPrompt ?? .manual(UUID()))
    }

    /// The user closed the panel. For a waiting client that means "not now": the clients fail as locked and that
    /// app is not prompted again for a while.
    public func dismissUnlockPrompt(_ id: UUID) {
        guard let prompt = unlockPrompt, prompt.id == id else { return }
        setUnlockPrompt(nil)
        if case .agent(let request) = prompt {
            Task { await agentServer.coordinator.declineUnlock(request.id) }
        }
    }

    private func setUnlockPrompt(_ prompt: UnlockPrompt?) {
        if prompt == nil { unlockPromptHasInput = false }
        unlockPrompt = prompt
        onUnlockPromptChanged?(prompt)
    }

    // MARK: - Signing Approval & Audit

    private func requestUserApproval(_ req: SigningApprovalRequest) async -> SigningApprovalOutcome {
        await withTaskCancellationHandler {
            guard !Task.isCancelled, !isShuttingDown, !isLocking, isUnlocked else { return .deny }
            return await withCheckedContinuation { continuation in
                approvalQueue.append((req, continuation))
                if approvalQueue.count == 1 {
                    showHeadOfApprovalQueue()
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.completeApproval(req.id, with: .deny)
            }
        }
    }

    /// Answers the request currently on screen and shows the next queued one, if any.
    /// - Parameter requestID: the request the user actually answered; a stale click (e.g. on a panel that was
    ///   already replaced) is ignored instead of answering the next queued request.
    public func resolvePendingApproval(_ outcome: SigningApprovalOutcome, requestID: UUID) {
        guard let head = approvalQueue.first, head.request.id == requestID else { return }
        noteVaultActivity()
        completeApproval(requestID, with: outcome)
    }

    private func completeApproval(_ id: UUID, with outcome: SigningApprovalOutcome) {
        guard let index = approvalQueue.firstIndex(where: { $0.request.id == id }) else { return }
        let item = approvalQueue.remove(at: index)
        if index == 0 {
            showHeadOfApprovalQueue()
        }
        item.continuation.resume(returning: outcome)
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
        guard request.caller.signingPurpose == .sshLogin, !request.caller.isForwarded,
              request.caller.usesDefaultDestinationConfig, !alias.isEmpty else { return nil }
        return SSHConfigManager.approvalHost(for: alias)
    }

    private func recordAudit(_ entry: SigningAuditEntry) async {
        guard isUnlocked, !isLocking else { return }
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
        if entry.decision == .timedOut { notifyApprovalTimedOut(entry) }
        pendingAuditEntries.append(entry)
        guard auditFlushTask == nil, !isShuttingDown else { return }
        auditFlushTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            await self?.flushPendingAuditNow()
        }
    }

    /// A request that times out was asked while nobody watched the panel; ssh then only reports
    /// "Permission denied", so tell the user it was KeySentry. Permission is requested on first use, and the
    /// notification is posted once the user answers. Keys, hosts and process names are shown on the lock screen
    /// per the user's notification settings, so the body names the key and app but not the full command line.
    private func notifyApprovalTimedOut(_ entry: SigningAuditEntry) {
        let center = UNUserNotificationCenter.current()
        let content = UNMutableNotificationContent()
        content.title = "已自动拒绝签名请求"
        let app = entry.sourceApplication ?? entry.callerProcess
        let target = entry.targetHost.map { " → \($0)" } ?? ""
        content.body = "\(app) 请求使用「\(entry.keyName)」\(target)，超时未审批，已自动拒绝。"
        content.threadIdentifier = "signing-timeout"
        let request = UNNotificationRequest(identifier: entry.id.uuidString, content: content, trigger: nil)
        // Best effort: the denial itself is already in the signing log, and a banner about a failed notification
        // would just repeat it, so a refused permission or delivery error is deliberately not surfaced.
        Task {
            guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return }
            try? await center.add(request)
        }
    }

    @discardableResult
    private func flushPendingAuditNow() async -> Bool {
        auditFlushTask?.cancel()
        auditFlushTask = nil
        while let write = auditWrite {
            guard await write.value else { return false }
        }
        guard isUnlocked, !pendingAuditEntries.isEmpty else { return true }
        let write = Task {
            defer { auditWrite = nil }
            return await writePendingAudit()
        }
        auditWrite = write
        return await write.value
    }

    private func writePendingAudit() async -> Bool {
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
                Self.reconcileRotationAccounts(in: &p, newEntries: batch)
                if p.auditLog.count > 300 {
                    p.auditLog = Array(p.auditLog.prefix(300))
                }
            }
            if isUnlocked, gen == vaultSessionGeneration {
                payload = updated
            }
            return true
        } catch {
            if isUnlocked, gen == vaultSessionGeneration {
                pendingAuditEntries.insert(contentsOf: batch, at: 0)
                errorBanner = "签名审计保存失败：\(error.localizedDescription)"
            }
            return false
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
                await refreshScan()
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
        policy: ApprovalPolicy,
        refreshAfterImport: Bool = true
    ) async throws -> (key: ManagedSSHKey, source: KeyFileSnapshot) {
        let (material, source) = try await Self.offMainActor {
            let (data, snapshot) = try KeyFileSnapshot.read(at: url)
            return (try OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase), snapshot)
        }

        var certInfo: CertificateInfo?
        let companionCert = URL(fileURLWithPath: url.path + "-cert.pub")
        if FileManager.default.fileExists(atPath: companionCert.path),
           let certText = try? String(contentsOf: companionCert, encoding: .utf8),
           let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(certText),
           parsedCert.innerPublicKeyBlob == material.publicKeyBlob {
            certInfo = parsedCert.info
        }

        let stored = try await storeImportedKey(material, certificate: certInfo, name: name.isEmpty ? url.lastPathComponent : name,
                                                category: category, policy: policy, sourcePath: url.path,
                                                refreshAfterImport: refreshAfterImport)
        return (stored, source)
    }

    /// Imports a private key pasted as text (e.g. copied from a password manager). Same parsing and vault
    /// handling as a file import, minus the companion `-cert.pub` lookup and source snapshot, which need a path.
    /// The caller owns clearing the pasteboard; this never writes the text anywhere but the encrypted vault.
    public func importPrivateKeyText(_ text: String, passphrase: String?, name: String, category: KeyCategory,
                                     policy: ApprovalPolicy) async throws -> ManagedSSHKey {
        let data = Data(text.utf8)
        let material = try await Self.offMainActor { try OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase) }
        return try await storeImportedKey(material, certificate: nil, name: name.isEmpty ? "粘贴的私钥" : name,
                                          category: category, policy: policy, sourcePath: nil, refreshAfterImport: true)
    }

    /// Returns the vault's existing key when the fingerprint is already stored (name and category are then ignored).
    private func storeImportedKey(_ material: ParsedPrivateKeyMaterial, certificate certInfo: CertificateInfo?,
                                  name: String, category: KeyCategory, policy: ApprovalPolicy, sourcePath: String?,
                                  refreshAfterImport: Bool) async throws -> ManagedSSHKey {
        if let existing = payload.keys.first(where: { $0.fingerprintSHA256 == material.fingerprintSHA256 }) {
            return existing
        }

        let key = ManagedSSHKey(
            name: name,
            comment: material.comment,
            category: category,
            algorithm: material.algorithm,
            fingerprintSHA256: material.fingerprintSHA256,
            publicKeyLine: material.publicKeyLine,
            publicKeyBlob: material.publicKeyBlob,
            privateKeyOpenSSH: material.normalizedOpenSSHPEM,
            certificate: certInfo,
            approvalPolicy: policy,
            sourcePath: sourcePath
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
        if refreshAfterImport { await refreshScan() }
        return stored
    }

    /// Runs CPU-heavy key crypto (bcrypt_pbkdf with many rounds, PBKDF2, RSA-4096 generation) off the main actor so
    /// the UI stays responsive. The work is pure computation on Sendable inputs and touches no app state.
    nonisolated private static func offMainActor<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    /// Throws instead of setting `errorBanner` so the sheet can stay open with the input and show the error there.
    public func attachCertificate(to keyID: UUID, certText: String) async throws {
        clearBanners()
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
        await refreshScan()
        statusBanner = "已关联 OpenSSH CA 证书（Key ID：\(parsed.info.keyID)）"
    }

    @discardableResult
    func editKey(_ id: UUID, changes: @escaping @Sendable (inout ManagedSSHKey) -> Void) async -> Bool {
        clearBanners()
        do {
            try await updateVault { p in
                guard let index = p.keys.firstIndex(where: { $0.id == id }) else { throw VaultError.ioFailed("密钥已被删除") }
                changes(&p.keys[index])
                p.keys[index].updatedAt = Date()
            }
            await syncAgentState()
            await refreshScan()
            return true
        } catch {
            errorBanner = error.localizedDescription
            return false
        }
    }

    func deletionSummary(for id: UUID) -> String {
        let hosts = boundHosts(for: id).map { "\($0.alias)（\($0.user)@\($0.hostName):\($0.port)）" }
        let plans = payload.rotationPlans.filter { $0.oldKeyID == id || $0.newKeyID == id }.map { plan in
            let old = payload.keys.first { $0.id == plan.oldKeyID }?.name ?? "旧密钥"
            let new = payload.keys.first { $0.id == plan.newKeyID }?.name ?? "新密钥"
            return "\(old) → \(new)"
        }
        var lines = ["将永久删除保险库中的这把密钥。"]
        if !hosts.isEmpty { lines.append("将解除绑定（\(hosts.count)）：\n" + hosts.joined(separator: "\n")) }
        let routes = gitRoutes(for: id).map(\.displayPattern)
        if !routes.isEmpty { lines.append("将删除 Git 路由规则（\(routes.count)）：\n" + routes.joined(separator: "\n")) }
        if !plans.isEmpty { lines.append("将清除轮换计划（\(plans.count)）：\n" + plans.joined(separator: "\n")) }
        return lines.joined(separator: "\n\n")
    }

    public func deleteKey(_ keyID: UUID, retiringFrom planID: UUID? = nil) async {
        clearBanners()
        do {
            try await updateVault { p in
                if let planID {
                    guard let plan = p.rotationPlans.first(where: { $0.id == planID && $0.oldKeyID == keyID }),
                          plan.retirementNotes(hosts: p.hosts, gitRoutes: p.gitRoutes).isEmpty else {
                        throw VaultError.ioFailed("轮换状态已变化，请先核对主机绑定和新密钥验证结果")
                    }
                }
                p.keys.removeAll { $0.id == keyID }
                for i in p.hosts.indices where p.hosts[i].keyID == keyID {
                    p.hosts[i].keyID = nil
                }
                p.gitRoutes.removeAll { $0.keyID == keyID }
                p.verifiedSSHIdentities.removeAll { $0.keyID == keyID }
                p.rotationPlans.removeAll { $0.oldKeyID == keyID || $0.newKeyID == keyID }
            }
            if selectedKeyID == keyID { selectedKeyID = payload.keys.first?.id }
            await syncAgentState()
            await refreshScan()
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
            let initialTargets = await buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
            let plan = KeyRotationPlan(oldKeyID: oldKey.id, newKeyID: newKey.id, targets: initialTargets)
            try await updateVault { p in
                p.keys.insert(newKey, at: 0)
                p.rotationPlans.insert(plan, at: 0)
            }
            selectedKeyID = newKey.id
            await syncAgentState()
            await refreshScan()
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
        let targets = await buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
        // Checked after the suspension above so a plan created meanwhile is not duplicated.
        if activeRotationPlan(for: oldKeyID) != nil || activeRotationPlan(for: newKeyID) != nil {
            statusBanner = "该密钥已在轮换计划中"
            return
        }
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
        if saved == .saved {
            statusBanner = "已将主机「\(host.alias)」切换为新密钥，并更新轮换进度"
        }
    }

    public func verifyRotationTargetWithNewKey(planID: UUID, targetID: UUID) async -> SSHConnectivityResult? {
        clearBanners()
        guard let plan = payload.rotationPlans.first(where: { $0.id == planID }),
              let target = plan.targets.first(where: { $0.id == targetID }),
              let newKey = payload.keys.first(where: { $0.id == plan.newKeyID }) else { return nil }
        let linked = target.hostID.flatMap { id in payload.hosts.first { $0.id == id } }
        guard let rawHost = linked?.hostName ?? target.testHost else { return nil }
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = linked?.port ?? target.testPort
        let login = (linked?.user ?? target.testUser ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let user = login.isEmpty ? (target.kind == .gitService ? "git" : "root") : login
        do {
            try ManagedHost(alias: "verify", hostName: host, user: user, port: port).validate()
            if target.verifiedWithNewKey {
                try await updateVault { p in
                    guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }),
                          let ti = p.rotationPlans[pi].targets.firstIndex(of: target) else { throw VaultError.ioFailed("轮换目标已变化") }
                    p.rotationPlans[pi].targets[ti].verifiedWithNewKey = false
                }
            }
            var pending = target
            pending.verifiedWithNewKey = false
            let expectedTarget = pending
            let result = try await RemoteSSHTools.testKeyAuthentication(
                key: newKey,
                user: user,
                host: host,
                port: port,
                isGitService: target.kind == .gitService || GitHostCatalog.isGitService(host: host, user: user)
            )
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID && $0.newKeyID == newKey.id }),
                      let ti = p.rotationPlans[pi].targets.firstIndex(where: { $0.id == targetID }),
                      p.rotationPlans[pi].targets[ti] == expectedTarget else {
                    throw VaultError.ioFailed("轮换目标已变化，请重新验证")
                }
                p.rotationPlans[pi].targets[ti].testHost = host
                p.rotationPlans[pi].targets[ti].testUser = user
                p.rotationPlans[pi].targets[ti].testPort = port
                p.rotationPlans[pi].targets[ti].verifiedWithNewKey = result.succeeded
                if result.succeeded {
                    p.rotationPlans[pi].targets[ti].isCompleted = true
                    p.rotationPlans[pi].targets[ti].completedAt = now
                }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
            if result.succeeded {
                statusBanner = "新密钥已通过 \(user)@\(host):\(port) 的公钥认证"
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

    public func buildInitialRotationTargets(oldKey: ManagedSSHKey, newKey: ManagedSSHKey) async -> [RotationTarget] {
        var targets: [RotationTarget] = []
        var seenAccounts = Set<String>()
        let now = Date()

        func recordKey(user: String, host: String, port: Int) -> String {
            "\(user)@\(host.lowercased()):\(port)"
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
            seenAccounts.insert(recordKey(user: host.user, host: host.hostName, port: host.port))
        }

        // 2. Smart Git hosting inference from key name / comment / tags (e.g. `gh_tianguzhe` -> github.com).
        let hintText = "\(oldKey.name) \(oldKey.comment) \(oldKey.tags.joined(separator: " ")) \(oldKey.notes)"
        var addedGit = false
        for preset in GitHostCatalog.inferredPresets(matching: hintText) {
            let dedup = recordKey(user: "git", host: preset.host, port: 22)
            guard !seenAccounts.contains(dedup) else { continue }
            seenAccounts.insert(dedup)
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
            // Reads ~/.ssh files (including Includes), so keep it off the main actor.
            let discoveredGit = await Task.detached(priority: .utility) {
                RemoteSSHTools.discoverKnownHostTargets(includeConfigOnlyTargets: false).filter(\.isGitService).prefix(3)
            }.value
            for item in discoveredGit {
                let dedup = recordKey(user: item.user, host: item.host, port: item.port)
                guard !seenAccounts.contains(dedup) else { continue }
                seenAccounts.insert(dedup)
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
        for svc in recentExternalServices(for: oldKey.id, includingDismissed: true) {
            let dedup = recordKey(user: svc.user, host: svc.host, port: svc.port)
            guard !seenAccounts.contains(dedup) else { continue }
            seenAccounts.insert(dedup)
            targets.append(svc.rotationTarget)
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

    func upsertGitRoute(_ route: GitIdentityRoute, editing: Bool) async -> ConfigurationSaveResult {
        clearBanners()
        do {
            try await updateVault { try $0.saveGitRoute(route, editing: editing) }
            let result = await syncAgentState()
            switch result {
            case .saved:
                if let conflict = gitRouteConflicts[route.normalizedHost]?.first {
                    statusBanner = "规则已保存，但托管路由已暂停：\(conflict.location) 的「\(conflict.detail)」会覆盖独立选键。"
                } else {
                    statusBanner = isTakeoverEnabled ? "规则「\(route.displayPattern)」已同步到 SSH 配置" : "规则已保存，载入托管配置后生效"
                }
            case .savedPendingSync:
                statusBanner = "规则「\(route.displayPattern)」已保存到保险库，等待同步"
            case .failed: break
            }
            return result
        } catch { return .failed(error.localizedDescription) }
    }

    public func deleteGitRoute(_ routeID: UUID) async {
        clearBanners()
        do {
            try await updateVault { $0.gitRoutes.removeAll { $0.id == routeID } }
            switch await syncAgentState() {
            case .saved: statusBanner = "已删除 Git 路由规则"
            case .savedPendingSync: statusBanner = "已从保险库删除规则，等待同步"
            case .failed: break
            }
        } catch { errorBanner = error.localizedDescription }
    }

    /// Aggregates remote SSH / Git targets actually signed with `keyID` from the audit log, excluding hosts
    /// already explicitly bound to this key (or dismissed by the user) and deduplicating host aliases against IPs.
    public func recentExternalServices(for keyID: UUID, includingDismissed: Bool = false) -> [KeyObservedService] {
        let dismissed = includingDismissed ? [] : payload.keys.first(where: { $0.id == keyID })?.dismissedObservedServices ?? []
        return Self.observedServices(for: keyID, hosts: payload.hosts, routes: payload.gitRoutes, entries: payload.auditLog, dismissed: Set(dismissed))
    }

    private nonisolated static func observedServices(for keyID: UUID, hosts: [ManagedHost], routes: [GitIdentityRoute], entries: [SigningAuditEntry],
                                                     dismissed: Set<String> = []) -> [KeyObservedService] {
        let routedHosts = Set(routes.filter { $0.keyID == keyID }.map(\.normalizedHost))
        let boundAccounts = Set(hosts.filter { $0.keyID == keyID }.map { "\($0.user)@\($0.hostName.lowercased()):\($0.port)" })
        let hostByAlias = Dictionary(
            hosts.map { ($0.alias.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var grouped: [String: KeyObservedService] = [:]
        for entry in entries where entry.keyID == keyID {
            guard entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto else {
                continue
            }
            guard let raw = entry.resolvedTargetHost,
                  let parsed = SigningAuditEntry.parseLoginTarget(raw) else { continue }
            let managed = hostByAlias[parsed.host.lowercased()]
            let host = managed?.hostName ?? parsed.host
            let port = parsed.port ?? managed?.port ?? 22
            let user = parsed.user ?? managed?.user ?? ""
            let key = "\(user)@\(host.lowercased()):\(port)"
            if (user == "git" && port == 22 && routedHosts.contains(host.lowercased())) || boundAccounts.contains(key) || dismissed.contains(key) { continue }
            if var existing = grouped[key] {
                existing.useCount += 1
                if entry.timestamp > existing.lastUsedAt {
                    existing.lastUsedAt = entry.timestamp
                }
                grouped[key] = existing
            } else {
                grouped[key] = KeyObservedService(
                    rawTarget: raw,
                    user: user,
                    host: host,
                    port: port,
                    isGitService: GitHostCatalog.isGitService(host: host, user: user),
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

    private func repairLegacyRotationAccounts() async {
        guard payload.rotationPlans.contains(where: { $0.accountsReconciled != true }) else { return }
        do { try await updateVault { Self.reconcileRotationAccounts(in: &$0, newEntries: []) } }
        catch { errorBanner = error.localizedDescription }
    }

    private nonisolated static func reconcileRotationAccounts(in payload: inout VaultPayload, newEntries: [SigningAuditEntry]) {
        for index in payload.rotationPlans.indices {
            let plan = payload.rotationPlans[index]
            let entries = plan.accountsReconciled == true ? newEntries : payload.auditLog
            let services = observedServices(for: plan.oldKeyID, hosts: payload.hosts, routes: payload.gitRoutes, entries: entries)
            for service in services {
                let listed = plan.targets.contains { target in
                    target.testHost?.lowercased() == service.host.lowercased()
                        && target.testUser == service.user && target.testPort == service.port
                }
                if !listed {
                    payload.rotationPlans[index].targets.append(service.rotationTarget)
                    payload.rotationPlans[index].completedAt = nil
                }
            }
            payload.rotationPlans[index].accountsReconciled = true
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
        if saved == .saved, let key = payload.keys.first(where: { $0.id == keyID }) {
            statusBanner = "已将主机「\(host.alias)」绑定到密钥「\(key.name)」"
        }
    }

    public func unbindHost(_ hostID: UUID) async {
        guard var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = nil
        let saved = await upsertHost(host)
        if saved == .saved {
            statusBanner = "已解除主机「\(host.alias)」的密钥绑定"
        }
    }

    // MARK: - Host & SSH Config Takeover

    @discardableResult
    func upsertHost(_ host: ManagedHost, enableTakeover: Bool = false) async -> ConfigurationSaveResult {
        clearBanners()
        let session = vaultSessionGeneration
        let revision = takeoverRevision
        do {
            let changed = payload.hosts.first { $0.id == host.id } != host
            try await updateVault { try $0.saveHost(host) }
            await syncAgentIdentities()
            guard acceptsWorkspaceResult else { return .failed(VaultError.locked.localizedDescription) }
            if changed { hostChecks[host.id] = nil; remoteAuditReports[host.id] = nil }
            selectedHostID = host.id
            let configuration = await syncManagedConfig(requested: enableTakeover, expectedTakeoverRevision: revision)
            guard isCurrent(session) else { return .failed(VaultError.locked.localizedDescription) }
            if case .savedPendingSync = configuration {
                statusBanner = "主机「\(host.alias)」已保存到保险库"
                return configuration
            }
            if configuration == .saved {
                statusBanner = enableTakeover && hasManagedSSHConfig && revision == takeoverRevision
                    ? "已生成「\(host.alias)」的托管 SSH 配置" : "已保存主机「\(host.alias)」配置"
            }
            return configuration
        } catch {
            errorBanner = error.localizedDescription
            return .failed(error.localizedDescription)
        }
    }

    @discardableResult
    func retryConfigSync() async -> Bool {
        await syncManagedConfig(requested: true) == .saved
    }

    private func syncManagedConfig(requested: Bool, expectedTakeoverRevision: UInt64? = nil) async -> ConfigurationSaveResult {
        let session = vaultSessionGeneration
        let revision = expectedTakeoverRevision ?? takeoverRevision
        return await serializeManagedConfigOperation { [self] in
            guard isCurrent(session) else {
                return .failed(VaultError.locked.localizedDescription)
            }
            if requested, revision != takeoverRevision, !hasManagedSSHConfig {
                return .savedPendingSync("托管 SSH 配置已停用，请在 Agent 设置中重新生成。")
            }
            let mayCreate = requested && revision == takeoverRevision
            guard mayCreate || hasManagedSSHConfig || configSyncError != nil else { return .saved }
            do {
                let status = try await writeManagedSSHConfig()
                applyManagedConfigStatus(status)
                guard isCurrent(session) else {
                    return .failed(VaultError.locked.localizedDescription)
                }
                configSyncError = nil
                return .saved
            } catch {
                guard isCurrent(session) else {
                    return .failed(VaultError.locked.localizedDescription)
                }
                let reason = "SSH 配置同步失败：\(error.localizedDescription)"
                configSyncError = reason
                return .savedPendingSync(reason)
            }
        }
    }

    func moveHost(_ id: UUID, relativeTo anchor: UUID, after: Bool, visibleIDs: Set<UUID>) async {
        guard id != anchor else { return }
        do {
            try await updateVault { $0.moveHost(id, relativeTo: anchor, after: after, visibleIDs: visibleIDs) }
        } catch { errorBanner = "保存主机顺序失败：\(error.localizedDescription)" }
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
            hostChecks[hostID] = nil
            remoteAuditReports[hostID] = nil
            if selectedHostID == hostID { selectedHostID = payload.hosts.first?.id }
            await syncAgentState()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    public func toggleTakeover(_ enable: Bool, allowWildcardActivation: Bool = false) async {
        guard acceptsWorkspaceResult else { return }
        let session = vaultSessionGeneration
        await serializeManagedConfigOperation { [self] in
            guard isCurrent(session) else { return }
            clearBanners()
            do {
                if enable {
                    if !hasManagedSSHConfig, !allowWildcardActivation, try await Self.performManagedConfigIO({
                        try SSHConfigManager.hasWildcardManagedInclude()
                    }) {
                        guard isCurrent(session) else { return }
                        confirmWildcardActivation = true
                        return
                    }
                    guard isCurrent(session) else { return }
                    let status = try await writeManagedSSHConfig(allowWildcardActivation: allowWildcardActivation)
                    applyManagedConfigStatus(status)
                    configSyncError = nil
                    guard isCurrent(session) else { return }
                    statusBanner = "已生成托管 SSH 配置。请在 Agent 设置里复制 Include，粘贴到 ~/.ssh/config 的第一行。"
                } else {
                    let routeHosts = Set(payload.gitRoutes.map(\.normalizedHost))
                    let status = try await Self.performManagedConfigIO {
                        try SSHConfigManager.disableTakeover()
                        return Self.loadManagedConfigStatus(routeHosts: routeHosts)
                    }
                    applyManagedConfigStatus(status)
                    takeoverRevision &+= 1
                    configSyncError = nil
                    // Require explicit opt-in to the fallback when the snippet is generated again.
                    isGlobalAgentEnabled = false
                    UserDefaults.standard.set(false, forKey: Self.globalAgentDefaultsKey)
                    guard isCurrent(session) else { return }
                    statusBanner = "已移除 KeySentry 托管配置。可以在 SSH 配置中自行清理对应的 Include。"
                }
            } catch {
                guard isCurrent(session) else { return }
                errorBanner = error.localizedDescription
            }
        }
    }

    private typealias ManagedConfigStatus = (available: Bool, included: Bool, gitRouteConflicts: [String: [AgentConflict]])
    private nonisolated static let managedConfigQueue = DispatchQueue(label: "app.keysentry.managed-config", qos: .userInitiated)

    // Serialize the decision and published result as well as the file write.
    private func serializeManagedConfigOperation<T: Sendable>(_ work: @escaping @MainActor () async -> T) async -> T {
        let previous = managedConfigOperation
        let operation = Task {
            await previous?.value
            return await work()
        }
        managedConfigOperation = Task { _ = await operation.value }
        return await operation.value
    }

    private nonisolated static func performManagedConfigIO<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            managedConfigQueue.async { continuation.resume(with: Result(catching: work)) }
        }
    }

    private func writeManagedSSHConfig(allowWildcardActivation: Bool = false,
                                       globalAgent: Bool? = nil) async throws -> ManagedConfigStatus {
        let keys = payload.keys.map { key in
            var metadata = key
            metadata.privateKeyOpenSSH = Data()
            return metadata
        }
        let hosts = payload.hosts
        let routes = payload.gitRoutes
        let fallbackAgent = globalAgent ?? isGlobalAgentEnabled
        return try await Self.performManagedConfigIO {
            try SSHConfigManager.syncManagedConfig(
                keys: keys, hosts: hosts, gitRoutes: routes,
                enableGlobalIdentityAgent: fallbackAgent, allowWildcardActivation: allowWildcardActivation
            )
            return Self.loadManagedConfigStatus(routeHosts: Set(routes.map(\.normalizedHost)))
        }
    }

    private nonisolated static func loadManagedConfigStatus(routeHosts: Set<String>) -> ManagedConfigStatus {
        let status = SSHConfigManager.managedConfigStatus()
        let conflicts: [String: [AgentConflict]]
        do {
            conflicts = try SSHConfigManager.gitRoutingConflicts(hosts: routeHosts)
        } catch {
            // Unreadable config: routing stays paused for every host (as the managed snippet does), with the reason.
            let unreadable = AgentConflict(location: "SSH 配置", detail: "无法读取：\(error.localizedDescription)")
            conflicts = Dictionary(uniqueKeysWithValues: routeHosts.map { ($0, [unreadable]) })
        }
        return (status.available, status.included, conflicts)
    }

    private func applyManagedConfigStatus(_ status: ManagedConfigStatus) {
        managedConfigStatusRevision &+= 1
        managedSSHConfigStatus = (status.available, status.included)
        gitRouteConflicts = status.gitRouteConflicts
    }

    func refreshManagedSSHConfigStatus() {
        let routeHosts = Set(payload.gitRoutes.map(\.normalizedHost))
        applyManagedConfigStatus(Self.loadManagedConfigStatus(routeHosts: routeHosts))
    }

    func copyManagedSSHInclude() {
        refreshManagedSSHConfigStatus()
        guard hasManagedSSHConfig else {
            errorBanner = "尚无可载入的 KeySentry 托管配置。"
            return
        }
        noteVaultActivity()
        WorkspaceClipboard.copy(SSHConfigManager.managedIncludeDirective())
        statusBanner = "已复制 Include。请粘贴到 ~/.ssh/config 的第一行（任何 Host 段之前），否则只对其上方的 Host 生效。"
    }

    /// Changes the global fallback. While locked only the preference is saved: the payload is empty
    /// then, and rewriting the managed config would drop every managed host. It is applied on the next unlock.
    public func setGlobalAgent(_ enabled: Bool) async {
        let session = vaultSessionGeneration
        await serializeManagedConfigOperation { [self] in
            guard !isLocking, session == vaultSessionGeneration else { return }
            clearBanners()
            do {
                if acceptsWorkspaceResult && hasManagedSSHConfig {
                    let status = try await writeManagedSSHConfig(globalAgent: enabled)
                    applyManagedConfigStatus(status)
                }
                isGlobalAgentEnabled = enabled
                UserDefaults.standard.set(enabled, forKey: Self.globalAgentDefaultsKey)
                guard session == vaultSessionGeneration else { return }
                statusBanner = enabled
                    ? "已在托管配置中设为默认 SSH Agent"
                    : "已移除托管配置中的默认 SSH Agent"
            } catch {
                guard session == vaultSessionGeneration else { return }
                errorBanner = "切换全局接管失败：\(error.localizedDescription)"
            }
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

    public func refreshScan() async {
        scanTask?.cancel()
        scanGeneration &+= 1
        let request = scanGeneration
        let session = vaultSessionGeneration
        // Background scans need only public metadata; a worker may still be unwinding after lock.
        let metadata = isUnlocked ? VaultPayload(keys: payload.keys.map { key in
            var copy = key
            copy.privateKeyOpenSSH = Data()
            return copy
        }, hosts: payload.hosts) : nil
        let configRevision = managedConfigStatusRevision
        let task = Task.detached(priority: .utility) {
            (RiskScanner.scan(vaultPayload: metadata), SSHConfigManager.managedConfigStatus())
        }
        scanTask = task
        let (result, config) = await task.value
        guard request == scanGeneration, session == vaultSessionGeneration else { return }
        scanTask = nil
        scanReport = result
        if managedConfigStatusRevision == configRevision { managedSSHConfigStatus = config }
    }

    public func remediate(_ finding: RiskFinding) async {
        clearBanners()
        do {
            switch finding.action {
            case .fixPermissions(let path, let mode):
                try RiskScanner.fixPermissions(path: path, mode: mode)
                await refreshScan()
                statusBanner = "已将 \(URL(fileURLWithPath: path).lastPathComponent) 权限修复为 \(String(format: "%04o", mode))"
            case .migrateToVault:
                selectedSection = .migration
            case .shredPlaintextFile(let item):
                await shredMigratedLocalFiles([item])
            case .rotateWeakKey(let keyID):
                await rotateWeakKeyToP384(keyID)
                selectedSection = .keys
            case .tightenApprovalPolicy(let keyID):
                if let key = payload.keys.first(where: { $0.id == keyID }),
                   await editKey(keyID, changes: { $0.approvalPolicy = .alwaysAsk }) {
                    statusBanner = "已将「\(key.name)」收紧为「每次弹窗确认」"
                }
            case .exportBackup:
                selectedSection = .backup
            case .none:
                break
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Zero-Plaintext Migration Wizard Actions

    private static func identityPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    func migrationKeyID(for entry: ParsedSSHHostEntry, importedPaths: [String: UUID] = [:]) -> UUID? {
        for identity in entry.identityFiles {
            let path = Self.identityPath(identity)
            if let id = importedPaths[path] { return id }
            if let key = payload.keys.first(where: { $0.sourcePath.map(Self.identityPath) == path }) { return key.id }
        }
        return nil
    }

    func migrateLocalSelection(
        keys: [DiscoveredLocalKey],
        customNames: [String: String] = [:],
        passphrases: [String: String],
        importHosts: Bool,
        onlyHostAliases: Set<String>? = nil,
        previousPaths: [String: UUID] = [:]
    ) async -> LocalMigrationResult {
        clearBanners()
        let session = vaultSessionGeneration
        let revision = takeoverRevision
        return await withBusy {
            var result = LocalMigrationResult()
            result.importedPaths = previousPaths.filter { id in payload.keys.contains { $0.id == id.value } }
            for item in keys {
                guard isUnlocked, session == vaultSessionGeneration else { break }
                let path = item.fileURL.path
                do {
                    let existingIDs = Set(payload.keys.map(\.id))
                    let name = (customNames[path] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let finalName = name.isEmpty ? item.fileName : name
                    let lower = "\(finalName) \(item.metadata.comment)".lowercased()
                    let cat: KeyCategory = lower.contains("git") ? .git : (lower.contains("work") || lower.contains("prod") ? .work : .vps)
                    let pass = passphrases[path]
                    let imported = try await importPrivateKeyFile(
                        url: item.fileURL, passphrase: pass?.isEmpty == false ? pass : nil, name: finalName,
                        category: cat, policy: cat.isHighValue ? .alwaysAsk : .approveForMinutes(5), refreshAfterImport: false
                    )
                    result.importedPaths[Self.identityPath(path)] = imported.key.id
                    if existingIDs.contains(imported.key.id) { result.skippedKeys += 1 }
                    else { result.importedKeys += 1 }
                } catch {
                    result.failedKeys.append(item)
                    result.issues.append("\(item.fileName)：\(error.localizedDescription)")
                }
            }
            if importHosts, isUnlocked, session == vaultSessionGeneration {
                do {
                    let entries = try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false)
                    var seen = Set<String>()
                    let failedPaths = Set(result.failedKeys.map { Self.identityPath($0.fileURL.path) })
                    for entry in entries {
                        let alias = entry.alias.lowercased()
                        guard onlyHostAliases?.contains(alias) ?? true else { continue }
                        seen.insert(alias)
                        if payload.hosts.contains(where: { $0.alias.lowercased() == alias }) {
                            result.skippedHosts += 1
                            continue
                        }
                        do {
                            guard isUnlocked, session == vaultSessionGeneration else { throw VaultError.locked }
                            let keyID = migrationKeyID(for: entry, importedPaths: result.importedPaths)
                            if keyID == nil && entry.identityFiles.contains(where: { failedPaths.contains(Self.identityPath($0)) }) {
                                throw VaultError.ioFailed("关联私钥尚未迁入")
                            }
                            var host = ManagedHost(alias: entry.alias, hostName: entry.hostName, user: entry.user,
                                                   port: entry.port, keyID: keyID, serverAliveInterval: entry.serverAliveInterval,
                                                   serverAliveCountMax: entry.serverAliveCountMax)
                            host.inheritsSSHConfig = true
                            try await updateVault { [host] payload in try payload.saveHost(host) }
                            result.importedHosts += 1
                        } catch {
                            result.failedHostAliases.insert(alias)
                            result.issues.append("主机 \(entry.alias)：\(error.localizedDescription)")
                        }
                    }
                    result.skippedHosts += onlyHostAliases?.subtracting(seen).count ?? 0
                } catch {
                    result.retryHostList = true
                    result.failedHostAliases = onlyHostAliases ?? []
                    result.issues.append("读取 SSH 配置失败：\(error.localizedDescription)")
                }
            }
            guard isUnlocked, session == vaultSessionGeneration else {
                result.issues.append(VaultError.locked.localizedDescription)
                return result
            }
            await syncAgentIdentities()
            guard isCurrent(session) else { return result }
            switch await syncManagedConfig(requested: true, expectedTakeoverRevision: revision) {
            case .saved: break
            case .savedPendingSync(let reason), .failed(let reason): result.issues.append(reason)
            }
            guard isCurrent(session) else { return result }
            await refreshScan()
            return result
        }
    }

    public func shredMigratedLocalFiles(_ keys: [DiscoveredLocalKey]) async {
        clearBanners()
        var deleted = 0
        var errors: [String] = []
        for item in keys where item.alreadyInVault {
            do {
                guard acceptsWorkspaceResult else { throw VaultError.locked }
                guard let snapshot = item.snapshot, let fingerprint = item.metadata.fingerprintSHA256 else {
                    throw VaultError.ioFailed("缺少原文件校验信息，请重新扫描")
                }
                guard let verifiedConfiguration = verifiedMigrationConfiguration(for: item) else {
                    throw VaultError.ioFailed("请先在 Agent 自检中验证此密钥的所有绑定主机。")
                }
                try await store.removeMigratedFile(at: item.fileURL, snapshot: snapshot, fingerprint: fingerprint) {
                    guard try SSHConfigManager.migrationConfigurationFingerprint(preserving: item.fileURL) == verifiedConfiguration else {
                        throw VaultError.ioFailed("SSH 配置已变化，请重新验证主机连接。")
                    }
                }
                deleted += 1
            } catch {
                errors.append("\(item.fileName)：\(error.localizedDescription)")
            }
        }
        await refreshScan()
        if errors.isEmpty {
            statusBanner = "已删除 \(deleted) 个本地明文私钥文件，当前 ~/.ssh/ 残余私钥：\(scanReport.localPrivateKeys.count)"
        } else {
            errorBanner = errors.joined(separator: "；")
        }
    }

    func canShredMigratedFile(_ item: DiscoveredLocalKey) -> Bool {
        verifiedMigrationConfiguration(for: item) != nil
    }

    private func verifiedMigrationConfiguration(for item: DiscoveredLocalKey) -> String? {
        guard item.alreadyInVault,
              let fingerprint = item.metadata.fingerprintSHA256,
              let key = payload.keys.first(where: { $0.fingerprintSHA256 == fingerprint }) else { return nil }
        let hosts = payload.hosts.filter { $0.keyID == key.id }
        var configuration: String?
        for host in hosts {
            guard let check = hostChecks[host.id]?[.publicKeyDiagnostic], check.host == host,
                  let verified = check.migrationVerification, verified.fingerprint == fingerprint,
                  configuration == nil || configuration == verified.configuration else { return nil }
            configuration = verified.configuration
        }
        return configuration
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
                    statusBanner = "\(msg)（\(user)@\(host):\(port)）。可在主机页点「验证绑定密钥」确认生效。"
                }
            } catch RemoteSSHError.connectionFailed(.publicKeyRejected, _, _) {
                // Pushing rides on an existing key-based login; without one the password command is the only way in.
                errorBanner = "无法直接推送：当前没有可免密登录 \(user)@\(host) 的密钥。请在部署窗口复制命令，在终端用服务器密码完成部署。"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    func hostCheckLabel(_ check: HostCheck, kind: HostCheckKind) -> String {
        if let result = check.result { return result }
        if let pid = check.pid, approvalQueue.contains(where: { $0.request.caller.pid == pid }) { return "等待签名批准…" }
        return kind == .audit ? "正在巡检 sshd…" : "正在连接…"
    }

    private func runHostCheck(_ host: ManagedHost, kind: HostCheckKind,
                              work: (@escaping @Sendable (Int32) -> Void) async throws -> String) async {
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
            if let error = error as? RemoteSSHError, case .connectionFailed(let reason, _, let endpoint) = error {
                check.failureReason = reason
                check.hostKeyEndpoint = endpoint
            }
            check.result = error.localizedDescription
        }
    }

    /// ssh reports a signature this app refused as `Permission denied`, which reads like the server rejecting the
    /// key. The agent records its decision before replying, so a refusal for this ssh process is already logged.
    private func signingRefusal(pid: Int32?, since start: Date) -> SigningDecision? {
        guard let pid else { return nil }
        return payload.auditLog.first { $0.callerPID == pid && $0.timestamp >= start && !$0.decision.wasAllowed }?.decision
    }

    private static func signingRefusalMessage(_ decision: SigningDecision) -> String {
        "KeySentry 未放行这次签名（\(decision.label)），并非服务器拒绝了密钥"
    }

    public func verifyHost(_ host: ManagedHost) async {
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

    public func testConfiguredLogin(_ host: ManagedHost, diagnosePublicKey: Bool = false) async {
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
               (pendingAuditEntries + payload.auditLog).contains(where: {
                   $0.callerPID == pid && $0.timestamp >= start && $0.keyID == key.id && $0.purpose == .sshLogin
                       && [.approvedOnce, .approvedCached, .approvedAuto].contains($0.decision)
               }) {
                check.migrationVerification = (key.fingerprintSHA256, configuration)
            }
            let result = diagnosePublicKey ? "公钥认证成功" : "SSH 登录成功"
            return "\(result) · \(host.alias)（\(remote)）"
        }
    }

    public func testKeyConnectivity(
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
                var result: SSHConnectivityResult
                if let key {
                    result = try await RemoteSSHTools.testKeyAuthentication(
                        key: key,
                        user: user,
                        host: host,
                        port: port,
                        isGitService: isGitService,
                        configurationAlias: configurationAlias,
                        onLaunch: { pid in Task { @MainActor in launched.pid = pid } }
                    )
                } else {
                    result = try await RemoteSSHTools.autoMatchKeyAuthentication(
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

    private func recordVerifiedIdentity(_ result: SSHConnectivityResult, host: String, user: String, port: Int) async {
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

    public func auditRemoteHost(_ host: ManagedHost) async {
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

    // MARK: - Dual-Mode High-Strength Export & Import

    func exportSigningAudit(_ entries: [SigningAuditEntry], as format: SigningAuditExport, to url: URL) throws {
        guard isUnlocked else { throw VaultError.locked }
        try store.validateExportDestination(url)
        try format.encode(entries).write(to: url, options: .atomic)
    }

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
            } catch {
                errorBanner = error.localizedDescription
                return
            }
            // The bundle is already written; failing to note that must not read as a failed export.
            let exportedAt = Date()
            do {
                try await updateVault { $0.recordBackup(at: exportedAt) }
                statusBanner = "已导出高强度全库加密迁移包：\(url.lastPathComponent)"
            } catch {
                errorBanner = "备份已导出到 \(url.lastPathComponent)，但未能记录备份时间：\(error.localizedDescription)"
            }
            await refreshScan()
        }
    }

    public func importEncryptedVault(from url: URL, password: String) async throws {
        clearBanners()
        try await withBusy {
            let gen = vaultSessionGeneration
            let localHosts = try await Self.localHostsForBackup()
            guard isCurrent(gen) else { throw VaultError.locked }
            let res = try await store.importEncryptedBundleWithReport(from: url, exportPassword: password, localSSHHosts: localHosts)
            let latest = try await store.currentPayload()
            guard isCurrent(gen) else { throw VaultError.locked }
            payload = latest
            await syncAgentIdentities()
            guard isCurrent(gen) else { return }
            presentBackupResult(res, action: "合并")
            Task { [weak self] in
                guard let self, self.isCurrent(gen) else { return }
                _ = await self.syncManagedConfig(requested: false)
                guard self.isCurrent(gen) else { return }
                await self.refreshScan()
            }
        }
    }

    public func exportHighStrengthOpenSSHKey(key: ManagedSSHKey, to url: URL, passphrase: String) async {
        clearBanners()
        await withBusy {
            do {
                try store.validateExportDestination(url)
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
                    try store.validateExportDestination(url)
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
