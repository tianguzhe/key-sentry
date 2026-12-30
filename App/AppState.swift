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
    case logs
    case security

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .keys: "密钥"
        case .hosts: "连接"
        case .logs: "活动"
        case .security: "安全中心"
        }
    }

    public var icon: String {
        switch self {
        case .keys: "key"
        case .hosts: "server.rack"
        case .logs: "list.bullet.rectangle"
        case .security: "shield.lefthalf.filled"
        }
    }
}

public enum SecuritySubTab: String, CaseIterable, Identifiable {
    case audit
    case migration
    case backup

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .audit: "风险扫描"
        case .migration: "零明文迁移"
        case .backup: "备份与恢复"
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

public enum KeysSubTab: String, CaseIterable, Identifiable {
    case ssh
    case age

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .ssh: "SSH 密钥"
        case .age: "age 密钥"
        }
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
    /// Answers `age-plugin-keysentry`; started, stopped, locked and unlocked together with the SSH agent.
    let ageServer = AgeAgentServer()

    public var isInitialized: Bool = false
    public var isUnlocked: Bool = false {
        // Any unlock path (create, unlock, restore) ends the prompt; the agent only withdraws prompts it raised.
        didSet { if isUnlocked, unlockPrompt != nil { setUnlockPrompt(nil) } }
    }

    public var isAgentRunning: Bool = false
    /// Why the age service is not listening; nil while it runs. Kept apart from the SSH agent, which works without it.
    var ageServerError: String?
    var managedSSHConfigStatus = (available: false, included: false)
    public var isTakeoverEnabled: Bool { managedSSHConfigStatus.included }
    var hasManagedSSHConfig: Bool { managedSSHConfigStatus.available }
    var configSyncError: String?
    @ObservationIgnored var managedConfigOperation: Task<Void, Never>?
    var takeoverRevision: UInt64 = 0
    var managedConfigStatusRevision: UInt64 = 0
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
    @ObservationIgnored var lastIdleActivityReschedule: ContinuousClock.Instant?
    private static let idleActivityRescheduleThrottle = Duration.seconds(5)
    static let idleLockWarningLead = Duration.seconds(60)
    /// When the idle lock will fire, set only during the final warning window; any activity clears it.
    var idleLockDeadline: Date?

    public var payload = VaultPayload()
    var backgroundGit = BackgroundGitSession()
    var agentKeys: [ManagedSSHKey] { payload.keys.map(backgroundGit.applying) }
    /// Decoupled audit history persisted in `vault.ks.audit-logs/` (not inside `vault.ks`).
    public var auditEntries: [SigningAuditEntry] = []
    public var scanReport: SecurityScanReport = .init(findings: [], localPrivateKeys: [], hasScanned: false)
    public var lastBackupReport: BackupImportReport?
    public var remoteAuditReports: [UUID: RemoteSSHAuditReport] = [:]
    var hostChecks: [UUID: [HostCheckKind: HostCheck]] = [:]

    public var selectedSection: SidebarSection = .keys
    public var selectedKeyID: UUID? {
        // Links to an SSH key (log, certificate reminders, risk scan) must not land on the age tab.
        didSet { if selectedKeyID != nil { selectedKeysTab = .ssh } }
    }

    public var selectedHostID: UUID?
    public var selectedHostsTab: HostsSubTab = .hosts
    public var selectedKeysTab: KeysSubTab = .ssh
    public var selectedSecurityTab: SecuritySubTab = .audit
    public var selectedAgeIdentityID: UUID?
    /// One-shot request from the menu bar to reveal a signing record; the log view clears it once scrolled.
    public var focusedSigningLogEntryID: UUID?

    /// The request currently shown to the user (head of `approvalQueue`).
    public var pendingApproval: ApprovalRequest?
    public var onPendingApprovalChanged: (@MainActor (ApprovalRequest?) -> Void)?
    /// The master-password panel on screen, if any: for an ssh/git client the agent is holding while locked, or
    /// opened by the user from the menu bar.
    public var unlockPrompt: UnlockPrompt?
    public var onUnlockPromptChanged: (@MainActor (UnlockPrompt?) -> Void)?
    /// Whether the unlock panel's password field holds text; decides if a withdrawn agent prompt stays open.
    @ObservationIgnored var unlockPromptHasInput = false
    /// FIFO of requests waiting for the user. Concurrent ssh/git or broker operations each get their own answer
    /// instead of a new request silently denying the one on screen.
    var approvalQueue: [(request: ApprovalRequest, continuation: CheckedContinuation<ApprovalDecision, Never>)] = []
    public var queuedApprovalCount: Int { approvalQueue.count }

    public var gateError: String?
    public var gateStatus: String?
    var workspaceStatus: String?
    /// File the current status banner reports on (an export), offered as "在 Finder 中显示". Any new status
    /// message clears it so the button never points at an older file.
    var statusBannerFileURL: URL?
    /// Toasts under the pointer. Shared because the main and Settings windows both show the message and run its
    /// timer: hovering one must keep the other from clearing it, and closing one must not end the other's hover.
    var hoveredStatusToasts: Set<UUID> = []
    /// Changes with every message, so repeating the same text restarts the timer.
    private(set) var statusRevision: UInt64 = 0
    /// A `.keysentry` file opened from Finder or dropped on the window, waiting for the view that handles it:
    /// the restore sheet before a vault exists, otherwise the merge sheet on the backup page once unlocked.
    var pendingBackupFile: URL?
    /// Unbacked keys the user chose "稍后" for. Memory-only: the reminder returns after a relaunch, or as soon
    /// as another key is missing from the backup.
    var snoozedBackupReminderKeyIDs: Set<UUID> = []
    /// Memory-only, like the reminder for unbacked keys.
    var outdatedBackupReminderSnoozed = false
    /// Memory-only, like the backup reminder: "稍后" lasts until the next launch.
    var connectSSHReminderSnoozed = false

    /// Mirrors the Touch ID wrap file next to the vault.
    public var isTouchIDUnlockEnabled = false
    /// Memory-only on purpose: the first unlock after every launch (including login) must use the master
    /// password, so it is typed regularly and not forgotten behind Touch ID. Forgetting it loses every key.
    var masterPasswordVerifiedThisLaunch = false

    /// Touch ID is offered only when enabled, already preceded by a password unlock this launch, and usable now.
    public var canOfferTouchIDUnlock: Bool {
        isInitialized && isTouchIDUnlockEnabled && masterPasswordVerifiedThisLaunch && BiometricAvailability.current == .available
    }

    /// SSH keys and age identities that exist only in this vault, when the user has not snoozed the reminder for
    /// exactly these.
    var unbackedKeyIDsToRemind: Set<UUID> {
        let missing = Set(payload.keysMissingFromBackup.map(\.id) + payload.ageIdentitiesMissingFromBackup.map(\.id))
        return missing.isSubset(of: snoozedBackupReminderKeyIDs) ? [] : missing
    }

    /// Set when every key is backed up but the backup itself should be replaced, unless snoozed.
    var backupStalenessToRemind: BackupStaleness? {
        outdatedBackupReminderSnoozed ? nil : payload.backupStaleness()
    }

    var securitySummary: SecurityCenterSummary {
        SecurityCenterSummary(
            criticalCount: scanReport.criticalCount,
            warningCount: scanReport.warningCount,
            pendingLocalKeyCount: scanReport.localPrivateKeys.count,
            unbackedKeyCount: payload.keysMissingFromBackup.count + payload.ageIdentitiesMissingFromBackup.count
        )
    }

    public func openSecurity(_ tab: SecuritySubTab) {
        selectedSecurityTab = tab
        selectedSection = .security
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
            statusRevision &+= 1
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
    var lockedGitAudit: [SigningAuditEntry] = []
    /// Coalesced key `lastUsedAt` updates kept in memory so routine signing writes only to `vault.ks.audit-logs/`
    /// instead of re-encrypting `vault.ks` on every call.
    var pendingKeyLastUsedAt: [UUID: Date] = [:]
    var lastPersistedKeyUsedAt: [UUID: Date] = [:]
    var scanTask: Task<(SecurityScanReport, (available: Bool, included: Bool)), Never>?
    @ObservationIgnored var scanScheduleTask: Task<Void, Never>?
    var scanGeneration: UInt64 = 0
    var isShuttingDown = false
    var auditWrite: Task<Bool, Never>?
    var auditFlushTask: Task<Void, Never>?
    /// Taken from `pendingAuditEntries` by a flush that has not finished. The journal must keep covering them.
    var savingAuditEntries: [SigningAuditEntry] = []
    /// Every flush rewrites the whole signing log of the day, so entries are collected first. They
    /// survive a crash meanwhile: each one is in the encrypted journal before `recordAudit` returns.
    var auditFlushDelay = Duration.seconds(30)
    /// Whether `auditFlushTask` runs without the delay. Only meaningful while that task exists.
    var isAuditFlushImmediate = false
    /// Consecutive failures to save the signing log.
    var auditFlushFailures = 0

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
        // necessarily sleep the display, yet leaves the Mac unattended; only the opt-in Git transport exception survives.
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
        // Not about locking: the signing log keeps a number of days, so it changes at midnight (or on the next wake).
        let obs5 = NotificationCenter.default.addObserver(forName: .NSCalendarDayChanged, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                await self?.refreshAuditEntries()
            }
        }
        sleepObservers = [obs1, obs2, obs3, obs4, obs5]
    }

    func setIdleLockMinutes(_ minutes: Int) {
        guard Self.idleLockChoices.contains(minutes), idleLockMinutes != minutes else { return }
        idleLockMinutes = minutes
        UserDefaults.standard.set(minutes, forKey: Self.idleLockDefaultsKey)
        noteVaultActivity(force: true)
    }

    func noteVaultActivity(force: Bool = false) {
        guard isUnlocked, !isLocking, !isShuttingDown else { return }
        let now = ContinuousClock.now
        // Scroll-wheel and key monitors fire at up to 120 Hz; idle lock granularity is in minutes, so avoid
        // cancelling and reallocating the sleep Task on every input event unless the warning banner is up.
        if !force, idleLockDeadline == nil,
           let last = lastIdleActivityReschedule,
           last.duration(to: now) < Self.idleActivityRescheduleThrottle
        {
            return
        }
        lastIdleActivityReschedule = now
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
        await ageServer.coordinator.setHandlers(
            approval: { [weak self] req in
                guard let self else { return .deny }
                return await requestUserApproval(req)
            },
            audit: { [weak self] entry in
                await self?.recordAudit(entry)
            },
            // Shares the SSH agent's prompt, its timeout and its quiet period after "暂不解锁".
            awaitUnlock: { [coordinator = agentServer.coordinator] caller in
                await coordinator.awaitUnlock(for: caller, bindings: [])
            }
        )
        do {
            try agentServer.start()
            isAgentRunning = agentServer.isRunning
        } catch {
            let message = "本地 SSH Agent 启动失败：\(error.localizedDescription)"
            if isUnlocked { errorBanner = message } else { gateError = message }
        }
        startAgeServer()
        await refreshScan()
    }

    /// A failure is shown on the age page only: people who never use age should not see an error for it.
    func startAgeServer() {
        do {
            try ageServer.start()
            ageServerError = nil
        } catch {
            ageServerError = error.localizedDescription
        }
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
        await ageServer.stopAndDrain()
        startAgeServer()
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
    /// Piggybacks any coalesced `pendingKeyLastUsedAt` timestamps onto the same atomic write so other mutations
    /// never revert an in-memory `lastUsedAt` back to an older persisted value.
    func updateVault(_ transform: @escaping @Sendable (inout VaultPayload) throws -> Void) async throws {
        guard acceptsWorkspaceResult else { throw VaultError.locked }
        let gen = vaultSessionGeneration
        let lastUsedSnapshot = pendingKeyLastUsedAt
        let updated = try await store.update { p in
            for (kid, timestamp) in lastUsedSnapshot {
                if let idx = p.keys.firstIndex(where: { $0.id == kid }) {
                    if let existing = p.keys[idx].lastUsedAt, existing >= timestamp { continue }
                    p.keys[idx].lastUsedAt = timestamp
                }
            }
            try transform(&p)
        }
        guard isUnlocked, gen == vaultSessionGeneration else {
            throw VaultError.locked
        }
        var merged = updated
        for (kid, timestamp) in lastUsedSnapshot {
            lastPersistedKeyUsedAt[kid] = max(lastPersistedKeyUsedAt[kid] ?? .distantPast, timestamp)
            if let currentPending = pendingKeyLastUsedAt[kid], currentPending <= timestamp {
                pendingKeyLastUsedAt.removeValue(forKey: kid)
            }
        }
        for (kid, timestamp) in pendingKeyLastUsedAt {
            if let idx = merged.keys.firstIndex(where: { $0.id == kid }) {
                merged.keys[idx].lastUsedAt = max(merged.keys[idx].lastUsedAt ?? .distantPast, timestamp)
            }
        }
        payload = merged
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
                backgroundGit = BackgroundGitSession()
                payload = created
                auditEntries = []
                pendingKeyLastUsedAt = [:]
                lastPersistedKeyUsedAt = [:]
                isInitialized = true
                isUnlocked = true
                masterPasswordVerifiedThisLaunch = true
                isTouchIDUnlockEnabled = false
                noteVaultActivity(force: true)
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
        let hadTouchID = isTouchIDUnlockEnabled
        await unlockVault(usingMasterPassword: true) { [store] in try await store.unlock(masterPassword: masterPassword) }
        guard isUnlocked else { return }
        // A master-password unlock may upgrade a v2 vault to v3. A password whose NFC form differs is re-keyed with a
        // new salt, which invalidates the Touch ID wrap; a failed upgrade leaves the vault usable and retries next time.
        isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
        if hadTouchID, !isTouchIDUnlockEnabled {
            statusBanner = "保险库已升级为新的加密格式，Touch ID 解锁随之失效，可在设置中重新开启。"
        }
        if let failure = await store.formatMigrationFailure {
            errorBanner = "保险库加密格式升级失败，下次用主密码解锁时会重试：\(failure)"
        }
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
                lastPersistedKeyUsedAt = Dictionary(uniqueKeysWithValues: opened.keys.compactMap { key in
                    key.lastUsedAt.map { (key.id, $0) }
                })
                if let previousSelection {
                    selectedKeyID = opened.keys.first(where: { $0.id == previousSelection.key })?.id
                    selectedHostID = opened.hosts.first(where: { $0.id == previousSelection.host })?.id
                } else {
                    selectedKeyID = opened.keys.first?.id
                    selectedHostID = opened.hosts.first?.id
                }
                self.previousSelection = nil
                pendingAuditEntries.append(contentsOf: lockedGitAudit)
                lockedGitAudit.removeAll()
                isUnlocked = true
                noteVaultActivity(force: true)
                var recoveredEntries: [SigningAuditEntry] = []
                do {
                    let loaded = try await store.loadAndMigrateAuditLog()
                    guard isUnlocked, openedSession == vaultSessionGeneration else { return }
                    auditEntries = loaded.entries
                    recoveredEntries = loaded.recoveredEntries
                    if let migrated = try? await store.currentPayload() {
                        guard isUnlocked, openedSession == vaultSessionGeneration else { return }
                        payload = migrated
                    }
                    // Left over when saving failed at the last lock; the journal has just brought back most of them.
                    pendingAuditEntries = VaultStore.entriesNotYetSaved(pendingAuditEntries, savedIDs: Set(loaded.entries.map(\.id)))
                    // Reconcile any allowed audit events newer than persisted `lastUsedAt` (e.g. after a crash
                    // before the 5-minute metadata coalesce flushed to `vault.ks`).
                    var latestByKey: [UUID: Date] = [:]
                    for entry in loaded.entries + pendingAuditEntries where entry.decision.wasAllowed {
                        if let kid = entry.keyID {
                            latestByKey[kid] = max(latestByKey[kid] ?? .distantPast, entry.timestamp)
                        }
                    }
                    for (kid, timestamp) in latestByKey {
                        if let idx = payload.keys.firstIndex(where: { $0.id == kid }),
                           (payload.keys[idx].lastUsedAt ?? .distantPast) < timestamp
                        {
                            payload.keys[idx].lastUsedAt = timestamp
                            pendingKeyLastUsedAt[kid] = max(pendingKeyLastUsedAt[kid] ?? .distantPast, timestamp)
                        }
                    }
                } catch {
                    guard isUnlocked, openedSession == vaultSessionGeneration else { return }
                    auditEntries = opened.auditLog
                    gateError = "签名审计恢复失败：\(error.localizedDescription)"
                }
                if !recoveredEntries.isEmpty || !pendingAuditEntries.isEmpty {
                    let needsMetadata = !recoveredEntries.isEmpty
                    if await !flushPendingAuditNow(persistVaultMetadata: needsMetadata, recoveredForReconciliation: recoveredEntries) {
                        gateError = "已有签名审计记录尚未保存，请确认磁盘可写后重试。"
                    }
                }
                await repairLegacyRotationAccounts()
                await syncAgentState()
                await refreshScan()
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
            let restoredAudit = await (try? store.readAuditLog()) ?? []
            guard !isLocking, restoredSession == vaultSessionGeneration else { throw VaultError.locked }
            backgroundGit = BackgroundGitSession()
            payload = restored
            auditEntries = restoredAudit
            pendingKeyLastUsedAt = [:]
            lastPersistedKeyUsedAt = Dictionary(uniqueKeysWithValues: restored.keys.compactMap { key in
                key.lastUsedAt.map { (key.id, $0) }
            })
            isInitialized = true
            isUnlocked = true
            masterPasswordVerifiedThisLaunch = true
            isTouchIDUnlockEnabled = false
            noteVaultActivity(force: true)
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
            guard await flushPendingAuditNow(persistVaultMetadata: true) else {
                errorBanner = "签名审计保存失败，暂不能修改主密码。"
                return false
            }
            do {
                try await store.changeMasterPassword(currentPassword: currentPassword, newPassword: newPassword)
                let hadTouchID = isTouchIDUnlockEnabled
                isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
                statusBanner = hadTouchID && !isTouchIDUnlockEnabled
                    ? "保险库主密码已更新并重新加密。Touch ID 解锁已随旧密码失效，可在设置中重新开启。"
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
        lastIdleActivityReschedule = nil
        scanScheduleTask?.cancel()
        scanScheduleTask = nil
        idleLockDeadline = nil
        isLocking = true
        busyEpoch &+= 1
        busyCount = 0
        if isUnlocked { previousSelection = (selectedKeyID, selectedHostID) }
        denyAllPendingApprovals()
        // Screen lock, display sleep and system sleep may arrive in succession after an idle lock.
        if isUnlocked {
            await ageServer.coordinator.updateIdentities([], unlocked: false)
            await agentServer.coordinator.updateKeys(agentKeys, unlocked: false, gitRoutes: payload.gitRoutes)
        }
        let backgroundGitEnabled = await agentServer.coordinator.hasLockedGitKeys
        let auditSaved = await flushPendingAuditNow(persistVaultMetadata: true)
        vaultSessionGeneration &+= 1
        auditFlushTask?.cancel()
        auditFlushTask = nil
        await store.lock()
        workspaceStatus = nil
        statusBannerFileURL = nil
        workspaceError = nil
        gateError = nil
        gateStatus = [reason, backgroundGitEnabled ? "已启用的 Git 密钥仍可自动推送和拉取" : nil, auditSaved ? nil : "部分签名审计记录将在下次解锁后重试保存"].compactMap(\.self).joined(separator: "；")
        configSyncError = nil
        remoteAuditReports.removeAll()
        hostChecks.removeAll()
        lastBackupReport = nil
        payload = VaultPayload()
        auditEntries = []
        pendingKeyLastUsedAt = [:]
        lastPersistedKeyUsedAt = [:]
        isUnlocked = false
        selectedKeyID = nil
        selectedHostID = nil
        selectedAgeIdentityID = nil
        focusedSigningLogEntryID = nil
        isLocking = false
        await refreshScan()
    }

    public func shutdown() async -> Bool {
        isShuttingDown = true
        idleLock.cancel()
        denyAllPendingApprovals()
        await agentServer.stopAndDrain()
        await ageServer.stopAndDrain()
        isAgentRunning = false
        if await flushPendingAuditNow(persistVaultMetadata: true) { return true }

        // Keep the batch and restore normal operation if persistence fails. The user can retry quitting.
        isShuttingDown = false
        noteVaultActivity(force: true)
        startAgeServer()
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
        // Late workspace tasks must not overwrite the locked agent with the cleared vault payload.
        guard acceptsWorkspaceResult else { return }
        // age first: unlocking the SSH coordinator releases every client waiting for the unlock, age ones included,
        // and they look up their identity right away.
        await ageServer.coordinator.updateIdentities(payload.ageIdentities, unlocked: true)
        // The vault may have been locked during that await; unlocking the SSH agent now would undo it.
        guard acceptsWorkspaceResult else { return }
        await agentServer.coordinator.updateKeys(agentKeys, unlocked: true, gitRoutes: payload.gitRoutes,
                                                 hosts: payload.hosts, verifiedSSHIdentities: payload.verifiedSSHIdentities)
    }

    func presentBackupResult(_ report: BackupImportReport, action: String) {
        lastBackupReport = report
        let summary = "\(action)结果 · \(report.summary)"
        if report.failedKeys.isEmpty, report.failedHosts.isEmpty, report.failedAgeIdentities.isEmpty,
           report.notes.isEmpty
        {
            statusBanner = summary
        } else {
            errorBanner = summary + "。请在「安全中心 › 备份与恢复」核对明细。"
        }
        if !report.details.isEmpty { openSecurity(.backup) }
    }

    public func clearBanners() {
        statusBanner = nil
        errorBanner = nil
    }
}
