import AppKit
import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import Observation
import ServiceManagement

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
        case .keys: "密钥与证书"
        case .hosts: "SSH 主机"
        case .migration: "零明文迁移"
        case .audit: "风险扫描"
        case .logs: "签名记录"
        case .backup: "备份与导出"
        }
    }

    public var icon: String {
        switch self {
        case .keys: "key"
        case .hosts: "server.rack"
        case .migration: "arrow.right.doc.on.clipboard"
        case .audit: "shield.lefthalf.filled"
        case .logs: "list.bullet.rectangle"
        case .backup: "lock.doc"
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
final class LaunchedProcess {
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
        case let .agent(request), let .ended(request): request.id
        case let .manual(id): id
        }
    }

    public var agentRequest: AgentUnlockRequest? {
        if case let .agent(request) = self { return request }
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
        case .hosts: "受管主机"
        case .gitRoutes: "Git 路径路由"
        }
    }
}

@MainActor
@Observable
public final class AppState {
    nonisolated static let maxImportedPrivateKeyBytes = 1_048_576
    nonisolated static let maxCompanionCertificateBytes = 256_000
    public let store = VaultStore()
    public let agentServer = SSHAgentServer()

    public var isInitialized: Bool = false
    public var isUnlocked: Bool = false {
        // Any unlock path (create, unlock, restore) ends the prompt; the agent only withdraws prompts it raised.
        didSet { if isUnlocked, unlockPrompt != nil { setUnlockPrompt(nil) } }
    }

    public var isAgentRunning: Bool = false
    var managedSSHConfigStatus = (available: false, included: false)
    public var isTakeoverEnabled: Bool { managedSSHConfigStatus.included }
    var hasManagedSSHConfig: Bool { managedSSHConfigStatus.available }
    var configSyncError: String?
    @ObservationIgnored var managedConfigOperation: Task<Void, Never>?
    var takeoverRevision: UInt64 = 0
    var managedConfigStatusRevision: UInt64 = 0
    var confirmWildcardActivation = false
    /// ssh config directives that suspend a Git route, keyed by host; a host listed here has its routing paused.
    var gitRouteConflicts: [String: [AgentConflict]] = [:]
    /// Opt-in fallback IdentityAgent. Persisted; off by default.
    public var isGlobalAgentEnabled: Bool = UserDefaults.standard.bool(forKey: AppState.globalAgentDefaultsKey)
    public var agentConflicts: [AgentConflict] = []
    public var launchAtLoginStatus: SMAppService.Status = SMAppService.mainApp.status
    static let globalAgentDefaultsKey = "KeySentry.globalIdentityAgentEnabled"
    static let idleLockDefaultsKey = "KeySentry.idleLockMinutes"
    static let idleLockChoices = [0, 5, 15, 30, 60]
    var idleLockMinutes = {
        let saved = UserDefaults.standard.object(forKey: AppState.idleLockDefaultsKey) as? Int
        return saved.flatMap { AppState.idleLockChoices.contains($0) ? $0 : nil } ?? 15
    }()

    @ObservationIgnored let idleLock = VaultIdleLock()
    static let idleLockWarningLead = Duration.seconds(60)
    /// When the idle lock will fire, set only during the final warning window; any activity clears it.
    var idleLockDeadline: Date?

    public var payload = VaultPayload()
    public var scanReport: SecurityScanReport = .init(findings: [], localPrivateKeys: [], hasScanned: false)
    public var lastBackupReport: BackupImportReport?
    public var remoteAuditReports: [UUID: RemoteSSHAuditReport] = [:]
    var hostChecks: [UUID: [HostCheckKind: HostCheck]] = [:]

    public var selectedSection: SidebarSection = .keys
    public var selectedKeyID: UUID?
    public var selectedHostID: UUID?
    public var selectedHostsTab: HostsSubTab = .hosts
    /// One-shot request from the menu bar to reveal a signing record; the log view clears it once scrolled.
    public var focusedSigningLogEntryID: UUID?

    /// The request currently shown to the user (head of `approvalQueue`).
    public var pendingApproval: SigningApprovalRequest?
    public var onPendingApprovalChanged: (@MainActor (SigningApprovalRequest?) -> Void)?
    /// The master-password panel on screen, if any: for an ssh/git client the agent is holding while locked, or
    /// opened by the user from the menu bar.
    public var unlockPrompt: UnlockPrompt?
    public var onUnlockPromptChanged: (@MainActor (UnlockPrompt?) -> Void)?
    /// Whether the unlock panel's password field holds text; decides if a withdrawn agent prompt stays open.
    @ObservationIgnored var unlockPromptHasInput = false
    /// FIFO of requests waiting for the user. Concurrent ssh/git operations each get their own answer instead of
    /// a new request silently denying the one on screen.
    var approvalQueue: [(request: SigningApprovalRequest, continuation: CheckedContinuation<SigningApprovalOutcome, Never>)] = []
    public var queuedApprovalCount: Int { approvalQueue.count }

    public var gateError: String?
    public var gateStatus: String?
    var workspaceStatus: String?
    /// File the current status banner reports on (an export), offered as "在 Finder 中显示". Any new status
    /// message clears it so the button never points at an older file.
    var statusBannerFileURL: URL?
    /// A `.keysentry` file opened from Finder or dropped on the window, waiting for the view that handles it:
    /// the restore sheet before a vault exists, otherwise the merge sheet on the backup page once unlocked.
    var pendingBackupFile: URL?
    /// Unbacked keys the user chose "稍后" for. Memory-only: the reminder returns after a relaunch, or as soon
    /// as another key is missing from the backup.
    var snoozedBackupReminderKeyIDs: Set<UUID> = []

    /// Mirrors the Touch ID wrap file next to the vault.
    public var isTouchIDUnlockEnabled = false
    /// Memory-only on purpose: the first unlock after every launch (including login) must use the master
    /// password, so it is typed regularly and not forgotten behind Touch ID. Forgetting it loses every key.
    var masterPasswordVerifiedThisLaunch = false

    /// Touch ID is offered only when enabled, already preceded by a password unlock this launch, and usable now.
    public var canOfferTouchIDUnlock: Bool {
        isInitialized && isTouchIDUnlockEnabled && masterPasswordVerifiedThisLaunch && BiometricAvailability.current == .available
    }

    /// Keys that exist only in this vault, when the user has not snoozed the reminder for exactly these keys.
    var unbackedKeysToRemind: [ManagedSSHKey] {
        let missing = payload.keysMissingFromBackup
        return Set(missing.map(\.id)).isSubset(of: snoozedBackupReminderKeyIDs) ? [] : missing
    }

    var workspaceError: String?
    @TaskLocal static var actionSession: UInt64?
    var acceptsWorkspaceResult: Bool {
        isUnlocked && !isLocking && (Self.actionSession == nil || Self.actionSession == vaultSessionGeneration)
    }

    /// True while the unlock session captured as `session` is still the active one and accepts results.
    func isCurrent(_ session: UInt64) -> Bool {
        acceptsWorkspaceResult && session == vaultSessionGeneration
    }

    public var statusBanner: String? {
        get { workspaceStatus }
        set {
            guard acceptsWorkspaceResult else { return }
            workspaceStatus = newValue
            statusBannerFileURL = nil
        }
    }

    func showStatus(_ message: String, revealing file: URL) {
        statusBanner = message
        if acceptsWorkspaceResult { statusBannerFileURL = file }
    }

    public var errorBanner: String? {
        get { workspaceError }
        set { if acceptsWorkspaceResult { workspaceError = newValue } }
    }

    var isLocking = false
    var previousSelection: (key: UUID?, host: UUID?)?

    func performWorkspaceTask(_ work: @escaping @MainActor () async -> Void) {
        let session = vaultSessionGeneration
        Task {
            guard session == vaultSessionGeneration, isUnlocked, !isLocking else { return }
            noteVaultActivity()
            await Self.$actionSession.withValue(session) { await work() }
        }
    }

    var busyCount: Int = 0
    var busyEpoch: UInt64 = 0
    public var isBusy: Bool { busyCount > 0 || isLocking }

    /// Monotonic token incremented on every unlock/lock boundary so an in-flight `store.update` that
    /// resolves after `lockVault()` can never write decrypted keys back into `self.payload`.
    var vaultSessionGeneration: UInt64 = 0
    var pendingAuditEntries: [SigningAuditEntry] = []
    var scanTask: Task<(SecurityScanReport, (available: Bool, included: Bool)), Never>?
    @ObservationIgnored var scanScheduleTask: Task<Void, Never>?
    var scanGeneration: UInt64 = 0
    var isShuttingDown = false
    var auditWrite: Task<Bool, Never>?
    var auditFlushTask: Task<Void, Never>?

    var sleepObservers: [NSObjectProtocol] = []

    public init(startServices: Bool = true) {
        guard startServices else { return }
        Task {
            await bootstrap()
        }
        setupSleepObservers()
    }

    func setupSleepObservers() {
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
            guard let self, isUnlocked, session == vaultSessionGeneration else { return }
            idleLockDeadline = Date().addingTimeInterval(TimeInterval(min(Self.idleLockWarningLead, delay ?? .zero).components.seconds))
        }) { [weak self] in
            guard let self, isUnlocked, session == vaultSessionGeneration else { return }
            await lockVault(reason: "保险库空闲超过 \(idleLockMinutes) 分钟，已自动锁定")
        }
    }

    public func bootstrap() async {
        isInitialized = await store.isInitialized
        isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
        refreshManagedSSHConfigStatus()
        await agentServer.coordinator.setHandlers(
            approval: { [weak self] req in
                guard let self else { return .deny }
                return await requestUserApproval(req)
            },
            audit: { [weak self] entry in
                guard let self else { return }
                await recordAudit(entry)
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
        await agentServer.stopAndDrain()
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

    func withBusy<T>(_ work: () async throws -> T) async rethrows -> T {
        let epoch = busyEpoch
        busyCount += 1
        defer { if epoch == busyEpoch { busyCount -= 1 } }
        let session = Self.actionSession ?? (isUnlocked ? vaultSessionGeneration : nil)
        return try await Self.$actionSession.withValue(session) { try await work() }
    }

    /// Applies a mutation to the vault and updates `self.payload` only if the same unlock session is still active.
    func updateVault(_ transform: @escaping @Sendable (inout VaultPayload) throws -> Void) async throws {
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
                masterPasswordVerifiedThisLaunch = true
                isTouchIDUnlockEnabled = false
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
        await unlockVault(usingMasterPassword: true) { [store] in try await store.unlock(masterPassword: masterPassword) }
    }

    /// Shared by the master-password and Touch ID paths so both finish the session identically (audit recovery,
    /// agent sync that answers waiting ssh clients, scan).
    func unlockVault(usingMasterPassword: Bool, open: () async throws -> VaultPayload) async {
        guard !isLocking else { return }
        let started = vaultSessionGeneration
        gateError = nil
        gateStatus = nil
        await withBusy {
            do {
                let opened = try await open()
                guard started == vaultSessionGeneration, !isLocking else { return }
                if usingMasterPassword { masterPasswordVerifiedThisLaunch = true }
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
                do {
                    let recovered = try await store.readAuditJournal()
                    let knownIDs = Set(opened.auditLog.map(\.id))
                    pendingAuditEntries = (pendingAuditEntries + recovered).filter { !knownIDs.contains($0.id) }
                    if pendingAuditEntries.isEmpty {
                        try? await store.clearAuditJournal()
                    }
                } catch {
                    gateError = "签名审计恢复失败：\(error.localizedDescription)"
                }
                if !pendingAuditEntries.isEmpty, await !flushPendingAuditNow() {
                    gateError = "已有签名审计记录尚未保存，请确认磁盘可写后重试。"
                }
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

    nonisolated static func localHostsForBackup() async throws -> [ManagedHost] {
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
            masterPasswordVerifiedThisLaunch = true
            isTouchIDUnlockEnabled = false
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
            guard await flushPendingAuditNow() else {
                errorBanner = "签名审计保存失败，暂不能修改主密码。"
                return false
            }
            do {
                try await store.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                let hadTouchID = isTouchIDUnlockEnabled
                isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
                statusBanner = hadTouchID && !isTouchIDUnlockEnabled
                    ? "保险库主密码已更新并重新加密。Touch ID 解锁已随旧密码失效，可在 SSH Agent 设置中重新开启。"
                    : "保险库主密码已更新并重新加密"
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
        scanScheduleTask?.cancel()
        scanScheduleTask = nil
        idleLockDeadline = nil
        isLocking = true
        busyEpoch &+= 1
        busyCount = 0
        if isUnlocked { previousSelection = (selectedKeyID, selectedHostID) }
        denyAllPendingApprovals()
        await agentServer.coordinator.updateKeys([], unlocked: false)
        let auditSaved = await flushPendingAuditNow()
        vaultSessionGeneration &+= 1
        auditFlushTask?.cancel()
        auditFlushTask = nil
        await store.lock()
        workspaceStatus = nil
        statusBannerFileURL = nil
        workspaceError = nil
        gateError = nil
        gateStatus = [reason, auditSaved ? nil : "部分签名审计记录将在下次解锁后重试保存"].compactMap(\.self).joined(separator: "；")
        configSyncError = nil
        remoteAuditReports.removeAll()
        hostChecks.removeAll()
        lastBackupReport = nil
        payload = VaultPayload()
        isUnlocked = false
        selectedKeyID = nil
        selectedHostID = nil
        focusedSigningLogEntryID = nil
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
    func syncAgentState() async -> ConfigurationSaveResult {
        let session = vaultSessionGeneration
        await syncAgentIdentities()
        guard isCurrent(session) else { return .failed(VaultError.locked.localizedDescription) }
        return await syncManagedConfig(requested: false)
    }

    func syncAgentIdentities() async {
        guard !isLocking else { return }
        await agentServer.coordinator.updateKeys(payload.keys, unlocked: isUnlocked, gitRoutes: payload.gitRoutes,
                                                 hosts: payload.hosts, verifiedSSHIdentities: payload.verifiedSSHIdentities)
    }

    func presentBackupResult(_ report: BackupImportReport, action: String) {
        lastBackupReport = report
        let summary = "\(action)结果 · \(report.summary)"
        if report.failedKeys.isEmpty, report.failedHosts.isEmpty, report.notes.isEmpty {
            statusBanner = summary
        } else {
            errorBanner = summary + "。请在备份页核对明细。"
        }
        if !report.details.isEmpty { selectedSection = .backup }
    }

    public func clearBanners() {
        statusBanner = nil
        errorBanner = nil
    }
}
