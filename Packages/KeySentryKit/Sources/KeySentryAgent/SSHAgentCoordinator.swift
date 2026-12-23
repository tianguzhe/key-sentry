import Darwin
import Foundation
import KeySentryCore

public struct SigningApprovalRequest: Sendable, Identifiable {
    public let id: UUID
    public let keyID: UUID
    public let keyName: String
    public let keyAlgorithm: String
    public let keyFingerprint: String
    public let caller: AgentCallerInfo
    public let policy: ApprovalPolicy
    public let requestedAt: Date
    /// When the agent stops waiting and denies the request; nil when the producer did not set a deadline.
    public let expiresAt: Date?

    public init(
        id: UUID = UUID(),
        keyID: UUID,
        keyName: String,
        keyAlgorithm: String,
        keyFingerprint: String,
        caller: AgentCallerInfo,
        policy: ApprovalPolicy,
        requestedAt: Date = Date(),
        expiresAt: Date? = nil
    ) {
        self.id = id
        self.keyID = keyID
        self.keyName = keyName
        self.keyAlgorithm = keyAlgorithm
        self.keyFingerprint = keyFingerprint
        self.caller = caller
        self.policy = policy
        self.requestedAt = requestedAt
        self.expiresAt = expiresAt
    }
}

public enum SigningApprovalOutcome: Sendable {
    case approveOnce
    case approveForMinutes(Int)
    case deny
    case timedOut

    /// Runs `prompt`, cancelling it and answering `.timedOut` once `timeout` has passed.
    static func awaiting(timeout: Duration, prompt: @escaping @Sendable () async -> Self) async -> Self {
        await withTaskGroup(of: Self.self) { group in
            group.addTask { await prompt() }
            group.addTask {
                do {
                    try await ContinuousClock().sleep(for: timeout)
                    return .timedOut
                } catch {
                    return .deny
                }
            }
            let first = await group.next() ?? .deny
            group.cancelAll()
            return first
        }
    }
}

extension Duration {
    var timeInterval: TimeInterval { Double(components.seconds) + Double(components.attoseconds) / 1e18 }
}

/// A remembered "放行 N 分钟" approval, as shown to the user. `expiresAt` is converted from the agent's monotonic
/// clock at the time of the query, so it is only accurate to the second and should be re-queried, not stored.
public struct ActiveSigningGrant: Sendable, Identifiable, Equatable {
    public let id: UUID
    public let keyID: UUID
    public let keyName: String
    public let processName: String
    public let target: String
    public let expiresAt: Date
}

/// An app whose unlock prompt the user dismissed: its requests fail as locked, without asking, until `resumesAt`.
public struct PausedUnlockSource: Sendable, Identifiable, Equatable {
    public let source: String
    public let resumesAt: Date
    public var id: String { source }
}

/// A key that signs Git transport without asking, also while the vault is locked. Public metadata only.
public struct BackgroundGitKey: Sendable, Identifiable, Equatable {
    public let id: UUID
    public let name: String
}

public enum SSHAgentError: Error, LocalizedError, Sendable {
    case socketPathTooLong
    case socketCreateFailed(Int32)
    case socketBindFailed(Int32)
    case socketListenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong: "Agent Socket 路径超过 Unix 套接字长度限制"
        case let .socketCreateFailed(e): "创建 Unix Socket 失败（errno \(e)）"
        case let .socketBindFailed(e): "绑定 Agent Socket 失败（errno \(e)）"
        case let .socketListenFailed(e): "监听 Agent Socket 失败（errno \(e)）"
        }
    }
}

/// Thread-safe state actor backing the SSH Agent.
/// A local client is waiting for the locked vault; shown to the user as an unlock prompt.
public struct AgentUnlockRequest: Sendable, Equatable, Identifiable {
    public let id: UUID
    /// The app the request is attributed to (e.g. "Terminal", "Code"); declining quiets this source for a while.
    public let source: String
    public let callerChain: String

    public init(id: UUID = UUID(), source: String, callerChain: String) {
        self.id = id
        self.source = source
        self.callerChain = callerChain
    }
}

public actor SSHAgentCoordinator {
    /// Scope grants to the verified caller, key, SSH account and requested endpoint.
    /// Session binding adds a proven host key; a bound grant can never be used unbound.
    private struct CacheKey: Hashable {
        let keyID: UUID
        let callerPath: String
        let identity: SigningCallerIdentity
        // A host key may be shared by several accounts, aliases or ports.
        let loginUser: String
        let requestedHost: String
        let requestedPort: Int?
        let boundFingerprint: String?
    }

    private var keys: [ManagedSSHKey] = []
    private var gitRoutes: [GitIdentityRoute] = []
    private var boundHosts: [ManagedHost] = []
    private var verifiedSSHIdentities: [VerifiedSSHIdentity] = []
    private var isUnlocked: Bool = false
    public var hasLockedGitKeys: Bool { !isUnlocked && !keys.isEmpty }
    /// A remembered "放行 N 分钟" approval plus what the UI needs to list it and let the user revoke it early.
    private struct CachedApproval {
        let id = UUID()
        let expiry: ContinuousClock.Instant
        let keyName: String
        let processName: String
        let target: String
    }

    private static let maxApprovalCacheEntries = 1024
    private var approvalCache: [CacheKey: CachedApproval] = [:]
    private var approvalRevisions: [UUID: UUID] = [:]
    /// An empty dictionary still represents a prompt in progress. Waiting connections can cancel independently.
    private var inflightApprovals: [CacheKey: [UUID: AsyncStream<Void>.Continuation]] = [:]

    private let approvalTimeout: Duration
    private var approvalHandler: (@Sendable (SigningApprovalRequest) async -> SigningApprovalOutcome)?
    private var auditHandler: (@Sendable (SigningAuditEntry) async -> Void)?

    /// Unlock-on-demand. All clients waiting while locked share one prompt and are answered together.
    private let unlockWaitTimeout: Duration
    /// After the user declines, the same source is answered immediately (as locked) for this long, so background
    /// tools such as an editor's periodic `git fetch` cannot keep raising the prompt.
    private let unlockDeclineQuietPeriod: Duration
    private var unlockRequestHandler: (@Sendable (AgentUnlockRequest?) async -> Void)?
    private var pendingUnlock: AgentUnlockRequest?
    private var unlockWaiters: [UUID: CheckedContinuation<Bool, Never>] = [:]
    private var quietUnlockSources: [String: ContinuousClock.Instant] = [:]
    /// Show/withdraw notifications are chained so the UI can never receive a withdrawal before its prompt.
    private var unlockNotification: Task<Void, Never>?

    public static let defaultUnlockDeclineQuietPeriod = Duration.seconds(300)

    public init(approvalTimeout: Duration = .seconds(60), unlockWaitTimeout: Duration = .seconds(60),
                unlockDeclineQuietPeriod: Duration = SSHAgentCoordinator.defaultUnlockDeclineQuietPeriod)
    {
        self.approvalTimeout = approvalTimeout
        self.unlockWaitTimeout = unlockWaitTimeout
        self.unlockDeclineQuietPeriod = unlockDeclineQuietPeriod
    }

    /// - Parameter unlockRequest: Called with a request when a local client starts waiting for the locked vault,
    ///   and with nil once nobody waits any more (unlocked, declined, timed out or the clients went away).
    ///   Without it, a locked agent answers immediately with no identities.
    public func setHandlers(
        approval: (@Sendable (SigningApprovalRequest) async -> SigningApprovalOutcome)?,
        audit: (@Sendable (SigningAuditEntry) async -> Void)?,
        unlockRequest: (@Sendable (AgentUnlockRequest?) async -> Void)? = nil
    ) {
        approvalHandler = approval
        auditHandler = audit
        unlockRequestHandler = unlockRequest
    }

    /// Holds a local client's request while the vault is locked and asks the user to unlock, like 1Password does.
    /// - Returns: true once the vault is unlocked; false right away for forwarded requests, without a handler, or
    ///   while the source is quiet after a decline; false after `unlockWaitTimeout`, a decline or cancellation.
    public func awaitUnlock(for caller: AgentCallerInfo, bindings: [SessionBinding]) async -> Bool {
        if isUnlocked { return true }
        // A forwarded channel is driven by a remote host. Letting it raise a master-password prompt on this Mac
        // would let any server the user hops through solicit the password.
        guard !bindings.contains(where: \.isForwarding), unlockRequestHandler != nil else { return false }
        if !backgroundGitKeys(for: caller, bindings: bindings).isEmpty { return false }
        let source = caller.sourceApplication ?? caller.parentChain.last ?? caller.processName
        let now = ContinuousClock.now
        quietUnlockSources = quietUnlockSources.filter { $0.value > now }
        if let quietUntil = quietUnlockSources[source], quietUntil > now { return false }

        let waiterID = UUID()
        let timeout = unlockWaitTimeout
        let timer = Task {
            try? await Task.sleep(for: timeout)
            self.finishUnlockWait(waiterID, unlocked: false)
        }
        defer { timer.cancel() }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                unlockWaiters[waiterID] = continuation
                if Task.isCancelled {
                    finishUnlockWait(waiterID, unlocked: false)
                } else if pendingUnlock == nil {
                    let request = AgentUnlockRequest(source: source, callerChain: caller.chainDescription)
                    pendingUnlock = request
                    notifyUnlockHandler(request)
                }
            }
        } onCancel: {
            Task { await self.finishUnlockWait(waiterID, unlocked: false) }
        }
    }

    /// The user dismissed the prompt: every waiter is answered as locked and that source stays quiet for a while.
    public func declineUnlock(_ requestID: UUID) {
        guard let request = pendingUnlock, request.id == requestID else { return }
        quietUnlockSources[request.source] = .now + unlockDeclineQuietPeriod
        resolveAllUnlockWaiters(unlocked: false)
    }

    /// Apps currently not prompted because the user declined, soonest to resume first.
    public func pausedUnlockSources() -> [PausedUnlockSource] {
        let now = ContinuousClock.now
        let wallNow = Date()
        return quietUnlockSources.filter { $0.value > now }
            .map { PausedUnlockSource(source: $0.key, resumesAt: wallNow.addingTimeInterval(now.duration(to: $0.value).timeInterval)) }
            .sorted { $0.resumesAt < $1.resumesAt }
    }

    /// Lets the source raise the unlock prompt again on its next request.
    public func resumeUnlockPrompts(for source: String) {
        quietUnlockSources.removeValue(forKey: source)
    }

    /// Keys that sign Git transport unattended, in either vault state.
    public func backgroundGitKeys() -> [BackgroundGitKey] {
        keys.filter(\.allowsBackgroundGit).map { BackgroundGitKey(id: $0.id, name: $0.name) }
    }

    /// Ends unattended Git signing for every key. Works while locked, where it also drops the private keys the agent
    /// had kept in memory. A new revision makes a request already in progress fail instead of using the old grant.
    public func revokeBackgroundGit() {
        let revoked = Set(keys.filter(\.allowsBackgroundGit).map(\.id))
        guard !revoked.isEmpty else { return }
        if isUnlocked {
            keys = keys.map(BackgroundGitSession().applying)
            for id in revoked { approvalRevisions[id] = UUID() }
            approvalCache = approvalCache.filter { !revoked.contains($0.key.keyID) }
        } else {
            keys = []
            gitRoutes = []
            approvalRevisions = [:]
        }
    }

    private func finishUnlockWait(_ waiterID: UUID, unlocked: Bool) {
        unlockWaiters.removeValue(forKey: waiterID)?.resume(returning: unlocked)
        if unlockWaiters.isEmpty { withdrawUnlockPrompt() }
    }

    private func resolveAllUnlockWaiters(unlocked: Bool) {
        let waiters = unlockWaiters
        unlockWaiters.removeAll()
        for continuation in waiters.values { continuation.resume(returning: unlocked) }
        withdrawUnlockPrompt()
    }

    private func withdrawUnlockPrompt() {
        guard pendingUnlock != nil else { return }
        pendingUnlock = nil
        notifyUnlockHandler(nil)
    }

    private func notifyUnlockHandler(_ request: AgentUnlockRequest?) {
        guard let handler = unlockRequestHandler else { return }
        let previous = unlockNotification
        unlockNotification = Task {
            await previous?.value
            await handler(request)
        }
    }

    public func updateKeys(
        _ keys: [ManagedSSHKey],
        unlocked: Bool,
        gitRoutes: [GitIdentityRoute] = [],
        hosts: [ManagedHost] = [],
        verifiedSSHIdentities: [VerifiedSSHIdentity] = []
    ) {
        let previousKeys = Dictionary(self.keys.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        self.keys = unlocked ? keys : keys.filter(\.allowsBackgroundGit).map { key in
            var retained = key
            retained.notes = ""
            retained.tags = []
            retained.sourcePath = nil
            retained.dismissedObservedServices = []
            return retained
        }
        // Keep competing routes so locking cannot redirect a repository to a different key.
        if unlocked {
            self.gitRoutes = gitRoutes
        } else {
            approvalCache.removeAll()
            self.gitRoutes = self.keys.isEmpty ? [] : gitRoutes.map {
                GitIdentityRoute(host: $0.host, pathPrefix: $0.pathPrefix, keyID: $0.keyID)
            }
        }
        boundHosts = unlocked ? hosts.filter { $0.keyID != nil } : []
        self.verifiedSSHIdentities = unlocked ? verifiedSSHIdentities : []
        let wasUnlocked = isUnlocked
        isUnlocked = unlocked
        var revisions: [UUID: UUID] = [:]
        for key in self.keys {
            let before = previousKeys[key.id]
            if unlocked == wasUnlocked, before?.approvalPolicy == key.approvalPolicy,
               before?.allowsBackgroundGit == key.allowsBackgroundGit,
               before?.publicKeyBlob == key.publicKeyBlob,
               before?.privateKeyOpenSSH == key.privateKeyOpenSSH,
               before?.certificate == key.certificate
            {
                revisions[key.id] = approvalRevisions[key.id] ?? UUID()
            } else {
                revisions[key.id] = UUID()
            }
        }
        approvalCache = approvalCache.filter {
            revisions[$0.key.keyID] != nil && revisions[$0.key.keyID] == approvalRevisions[$0.key.keyID]
        }
        approvalRevisions = revisions
        if unlocked {
            quietUnlockSources.removeAll()
            resolveAllUnlockWaiters(unlocked: true)
        }
    }

    /// Time-limited approvals that can still be redeemed without asking, soonest expiry first. Expired entries are
    /// dropped here so the list never shows a grant the agent would no longer honor.
    public func activeSigningGrants() -> [ActiveSigningGrant] {
        let now = ContinuousClock.now
        approvalCache = approvalCache.filter { $0.value.expiry > now }
        let wallNow = Date()
        return approvalCache.map { key, cached in
            ActiveSigningGrant(
                id: cached.id,
                keyID: key.keyID,
                keyName: cached.keyName,
                processName: cached.processName,
                target: cached.target,
                expiresAt: wallNow.addingTimeInterval(TimeInterval(now.duration(to: cached.expiry).components.seconds))
            )
        }
        .sorted { $0.expiresAt < $1.expiresAt }
    }

    /// Revokes remembered approvals so the next matching request asks again; `nil` revokes all of them.
    /// A prompt already on screen is unaffected: it belongs to a request that was not covered by any grant.
    public func revokeSigningGrants(_ ids: Set<UUID>? = nil) {
        guard let ids else { approvalCache.removeAll(); return }
        approvalCache = approvalCache.filter { !ids.contains($0.value.id) }
    }

    /// Resolves the dynamic Git identity route matching `caller` (if any).
    /// Callers that explicitly passed `-i <file>` on the command line bypass dynamic routing so explicit
    /// key testing (`RemoteSSHTools`) and manual `ssh -i` overrides continue to work as requested.
    public func matchedGitRoute(for caller: AgentCallerInfo) -> GitIdentityRoute? {
        guard isUnlocked,
              !caller.hasExplicitIdentityFlag,
              !caller.originalHost.isEmpty,
              !gitRoutes.isEmpty
        else {
            return nil
        }
        let activeKeyIDs = Set(keys.map(\.id))
        let activeRoutes = gitRoutes.filter { activeKeyIDs.contains($0.keyID) }
        return GitIdentityRoute.match(
            host: caller.originalHost,
            repoPath: caller.gitRepoPath,
            in: activeRoutes
        )
    }

    private func backgroundGitKeys(for caller: AgentCallerInfo, bindings: [SessionBinding]) -> [ManagedSSHKey] {
        guard caller.isLocalGitTransport, bindings.count == 1, bindings.first?.isForwarding == false else { return [] }
        let host = GitIdentityRoute.normalizeHost(caller.originalHost)
        let routes = gitRoutes.filter { $0.normalizedHost == host }
        let route = GitIdentityRoute.match(host: caller.originalHost, repoPath: caller.gitRepoPath, in: routes)
        return keys.filter { key in
            key.allowsBackgroundGit && (routes.isEmpty || route?.keyID == key.id)
        }
    }

    public func advertisedIdentities(
        for caller: AgentCallerInfo? = nil, bindings: [SessionBinding] = []
    ) -> [(blob: Data, comment: String)] {
        let candidateKeys: [ManagedSSHKey]
        if !isUnlocked {
            guard let caller else { return [] }
            candidateKeys = backgroundGitKeys(for: caller, bindings: bindings)
        } else if let caller, !caller.hasExplicitIdentityFlag, !caller.originalHost.isEmpty, !gitRoutes.isEmpty {
            if let route = matchedGitRoute(for: caller),
               let routedKey = keys.first(where: { $0.id == route.keyID })
            {
                candidateKeys = [routedKey]
            } else {
                // If this host has Git path routes configured (without a default fallback), restrict
                // advertised keys to the unique keys configured for this host so unrelated VPS/other-platform
                // keys are never leaked to GitHub/GitLab or trigger MaxAuthTries failures.
                let targetHost = GitIdentityRoute.normalizeHost(caller.originalHost)
                let hostKeyIDs = Set(gitRoutes.filter { $0.normalizedHost == targetHost }.map(\.keyID))
                let hostKeys = keys.filter { hostKeyIDs.contains($0.id) }
                candidateKeys = hostKeys.isEmpty ? keysPreferringVerifiedIdentity(for: caller, bindings: bindings) : hostKeys
            }
        } else {
            candidateKeys = keysPreferringVerifiedIdentity(for: caller, bindings: bindings)
        }
        let now = Date()
        var list: [(Data, String)] = []
        for key in candidateKeys {
            if let cert = key.certificate, !cert.isExpired(at: now), !cert.isNotYetValid(at: now) {
                list.append((cert.rawCertBlob, "\(key.name) (cert)"))
            }
            list.append((key.publicKeyBlob, key.comment.isEmpty ? key.name : key.comment))
        }
        return list
    }

    private func keysPreferringVerifiedIdentity(for caller: AgentCallerInfo?, bindings: [SessionBinding]) -> [ManagedSSHKey] {
        // History can change ordering only, and only for a freshly verified server identity.
        guard let caller, caller.usesDefaultDestinationConfig, !caller.hasExplicitIdentityFlag,
              !caller.originalHost.isEmpty, caller.gitRepoPath.isEmpty,
              let server = bindings.last, !bindings.contains(where: \.isForwarding) else { return keys }
        let host = GitIdentityRoute.normalizeHost(caller.originalHost)
        let user = caller.requestedUser ?? NSUserName()
        let port = caller.requestedPort ?? 22
        guard !boundHosts.contains(where: {
                  $0.alias.caseInsensitiveCompare(host) == .orderedSame
                      || (GitIdentityRoute.normalizeHost($0.hostName) == host && $0.user == user && $0.port == port)
              }),
              let recorded = verifiedSSHIdentities.first(where: {
                  $0.matches(host: host, user: user, port: port) && $0.hostKeyFingerprint == server.hostKeyFingerprint
              }),
              let index = keys.firstIndex(where: { $0.id == recorded.keyID }), index > 0 else { return keys }
        var ordered = keys
        let preferred = ordered.remove(at: index)
        ordered.insert(preferred, at: 0)
        return ordered
    }

    /// Decides and performs one sign request.
    ///
    /// - Parameter bindings: verified session-bind records of the client connection, oldest first.
    /// - Returns: the SSH signature blob, or nil if denied or failed (always audited when a key matched).
    ///
    /// Rules (mirroring OpenSSH ssh-agent plus KeySentry approval policies):
    /// - If the connection is bound, the request must be for the most recent bound session, and that session must
    ///   not be a forwarding hop; otherwise it is refused without prompting.
    /// - Requests through a forwarded agent always prompt: no cache, no auto-approve, no "approve for N minutes".
    /// - The actor is re-entrant across the approval await, so the vault state and key are re-checked afterwards.
    public func handleSignRequest(
        keyBlob: Data,
        dataToSign: Data,
        flags: UInt32,
        caller: AgentCallerInfo,
        bindings: [SessionBinding] = []
    ) async -> Data? {
        let auth = UserAuthPayload(dataToSign, expectedKeyBlob: keyBlob)
        var enrichedCaller = caller
        enrichedCaller.signingPurpose = auth != nil ? .sshLogin : Self.signaturePurpose(dataToSign)
        enrichedCaller.isForwarded = bindings.contains(where: \.isForwarding)
        let backgroundKeys = auth?.user == "git" ? backgroundGitKeys(for: caller, bindings: bindings) : []
        let backgroundGit = backgroundKeys.contains { $0.publicKeyBlob == keyBlob || $0.certificate?.rawCertBlob == keyBlob }
        guard isUnlocked || backgroundGit else {
            await emitAudit(
                keyID: nil,
                keyName: "（已锁定）",
                fingerprint: SSHFingerprint.sha256(of: keyBlob),
                caller: enrichedCaller,
                decision: .deniedLocked
            )
            return nil
        }

        let eligibleKeys = backgroundGit ? backgroundKeys : keys
        guard let matched = eligibleKeys.first(where: {
            $0.publicKeyBlob == keyBlob || $0.certificate?.rawCertBlob == keyBlob
        }), let revision = approvalRevisions[matched.id] else { return nil }

        // Reject signing with an expired or not-yet-valid certificate even if a client asks for its blob directly.
        if let cert = matched.certificate, cert.rawCertBlob == keyBlob {
            let now = Date()
            if cert.isExpired(at: now) || cert.isNotYetValid(at: now) {
                await emitAudit(
                    keyID: matched.id,
                    keyName: matched.name,
                    fingerprint: matched.fingerprintSHA256,
                    caller: enrichedCaller,
                    decision: .failed
                )
                return nil
            }
        }

        if let auth {
            enrichedCaller.signingUser = auth.user
            if enrichedCaller.targetHost.isEmpty {
                enrichedCaller.targetHost = "\(auth.user)@<目标主机>"
            } else if !enrichedCaller.targetHost.contains("@") {
                enrichedCaller.targetHost = "\(auth.user)@\(enrichedCaller.targetHost)"
            }
        }
        let unboundDestination = caller.targetHost.isEmpty ? "" : enrichedCaller.targetHost
        // Format the display endpoint for audit drafts without changing the authorization scope.
        if let auth, !caller.originalHost.isEmpty {
            let address = caller.originalHost.contains(":") ? "[\(caller.originalHost)]" : caller.originalHost
            let port = caller.requestedPort.map { ":\($0)" } ?? ""
            enrichedCaller.targetHost = "\(auth.user)@\(address)\(port)"
        }

        if let current = bindings.last {
            guard !current.isForwarding,
                  let auth, auth.sessionID == current.sessionID,
                  auth.hostKey.map({ $0 == current.hostKeyBlob }) ?? true
            else {
                await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .deniedSessionBinding)
                return nil
            }
            enrichedCaller.boundHostKeyFingerprint = current.hostKeyFingerprint
        }

        // Annotate matched Git route for approval UI & audit log, and enforce specific path routes
        // so a client cannot bypass advertised identity filtering to sign with a different org's key.
        let auditRoute = backgroundGit ? GitIdentityRoute.match(host: caller.originalHost, repoPath: caller.gitRepoPath, in: gitRoutes) : matchedGitRoute(for: enrichedCaller)
        if !enrichedCaller.isForwarded, let route = auditRoute {
            enrichedCaller.matchedGitRoute = route.displayPattern
            if !route.isHostDefault, matched.id != route.keyID {
                await emitAudit(
                    keyID: matched.id,
                    keyName: matched.name,
                    fingerprint: matched.fingerprintSHA256,
                    caller: enrichedCaller,
                    decision: .failed
                )
                return nil
            }
        }

        // Only authenticated SSH payloads with an identified destination can redeem a remembered approval.
        let boundFingerprint = bindings.last?.hostKeyFingerprint
        let canApproveAutomatically = !enrichedCaller.isForwarded && caller.verifiedIdentity != nil
        var cacheKey: CacheKey?
        if case .approveForMinutes = matched.approvalPolicy, canApproveAutomatically,
           let auth, boundFingerprint != nil || !unboundDestination.isEmpty, let identity = caller.verifiedIdentity
        {
            cacheKey = CacheKey(
                keyID: matched.id, callerPath: caller.executablePath, identity: identity,
                loginUser: auth.user,
                requestedHost: boundFingerprint == nil || caller.originalHost.isEmpty ? unboundDestination : caller.originalHost.lowercased(),
                requestedPort: caller.requestedPort,
                boundFingerprint: boundFingerprint
            )
        }

        let approval: ApprovalResolution = if backgroundGit || (matched.approvalPolicy == .autoWhileUnlocked && canApproveAutomatically) {
            ApprovalResolution(decision: .approvedAuto)
        } else {
            await decideApproval(for: matched, caller: enrichedCaller, cacheKey: cacheKey, revision: revision)
        }
        defer {
            if approval.ownsPrompt, let cacheKey, let waiters = inflightApprovals.removeValue(forKey: cacheKey) {
                for continuation in waiters.values { continuation.finish() }
            }
        }
        let decision = approval.decision
        let refusal: SigningDecision? = if Task.isCancelled {
            .clientDisconnected
        } else if !isUnlocked && !backgroundGit {
            .deniedLocked
        } else if approvalRevisions[matched.id] != revision {
            .deniedPolicyChanged
        } else if decision != .approvedOnce && decision != .approvedCached && decision != .approvedAuto {
            decision
        } else if let cert = matched.certificate, cert.rawCertBlob == keyBlob,
                  cert.isExpired() || cert.isNotYetValid()
        {
            .failed
        } else if !enrichedCaller.isForwarded, let currentRoute = matchedGitRoute(for: enrichedCaller),
                  !currentRoute.isHostDefault, currentRoute.keyID != matched.id
        {
            .deniedPolicyChanged
        } else {
            nil
        }
        if let refusal {
            await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: refusal)
            return nil
        }

        do {
            let signatureBlob = try OpenSSHKeyCodec.signInMemory(
                unencryptedOpenSSHPEM: matched.privateKeyOpenSSH,
                dataToSign: dataToSign,
                flags: flags
            )
            if let cacheKey, let duration = approval.rememberFor {
                approvalCache[cacheKey] = CachedApproval(
                    expiry: .now.advanced(by: duration),
                    keyName: matched.name,
                    processName: enrichedCaller.processName,
                    target: caller.originalHost.isEmpty && caller.targetHost.isEmpty ? (cacheKey.boundFingerprint ?? enrichedCaller.targetHost) : enrichedCaller.targetHost
                )
                if approvalCache.count > Self.maxApprovalCacheEntries {
                    let excess = approvalCache.count - Self.maxApprovalCacheEntries
                    let toRemove = approvalCache
                        .sorted { $0.value.expiry < $1.value.expiry }
                        .prefix(excess)
                        .map(\.key)
                    for key in toRemove { approvalCache.removeValue(forKey: key) }
                }
            }
            await emitAudit(
                keyID: matched.id,
                keyName: matched.name,
                fingerprint: matched.fingerprintSHA256,
                caller: enrichedCaller,
                decision: decision
            )
            return signatureBlob
        } catch {
            await emitAudit(
                keyID: matched.id,
                keyName: matched.name,
                fingerprint: matched.fingerprintSHA256,
                caller: enrichedCaller,
                decision: .failed
            )
            return nil
        }
    }

    private struct UserAuthPayload {
        let sessionID: Data
        let user: String
        let hostKey: Data?

        init?(_ data: Data, expectedKeyBlob: Data) {
            var reader = SSHWireReader(data)
            guard let sessionID = try? reader.readData(), !sessionID.isEmpty,
                  (try? reader.readByte()) == 50,
                  let user = try? reader.readString(), !user.isEmpty,
                  (try? reader.readString()) == "ssh-connection",
                  let method = try? reader.readString(),
                  (try? reader.readByte()) == 1,
                  (try? reader.readString()) != nil,
                  (try? reader.readData()) == expectedKeyBlob else { return nil }
            switch method {
            case "publickey":
                hostKey = nil
            case "publickey-hostbound-v00@openssh.com":
                guard let key = try? reader.readData(), !key.isEmpty else { return nil }
                hostKey = key
            default:
                return nil
            }
            guard reader.remaining == 0 else { return nil }
            self.sessionID = sessionID
            self.user = user
        }
    }

    private static func signaturePurpose(_ data: Data) -> SigningPurpose {
        let magic = Data("SSHSIG".utf8)
        guard data.starts(with: magic) else { return .other }
        var reader = SSHWireReader(Data(data.dropFirst(magic.count)))
        guard let namespace = try? reader.readString(), !namespace.isEmpty,
              (try? reader.readData()) != nil,
              let algorithm = try? reader.readString(),
              let hash = try? reader.readData(),
              reader.remaining == 0,
              (algorithm == "sha256" && hash.count == 32) || (algorithm == "sha512" && hash.count == 64) else { return .other }
        return namespace == "git" ? .gitSignature : .fileSignature
    }

    private struct ApprovalResolution {
        let decision: SigningDecision
        var ownsPrompt = false
        var rememberFor: Duration?
    }

    private func decideApproval(
        for key: ManagedSSHKey, caller: AgentCallerInfo, cacheKey: CacheKey?, revision: UUID
    ) async -> ApprovalResolution {
        if let cacheKey {
            let waiterID = UUID()
            while inflightApprovals[cacheKey] != nil {
                guard !Task.isCancelled, approvalRevisions[key.id] == revision else { return ApprovalResolution(decision: .deniedPolicyChanged) }
                let (stream, continuation) = AsyncStream<Void>.makeStream()
                inflightApprovals[cacheKey]?[waiterID] = continuation
                var iterator = stream.makeAsyncIterator()
                _ = await iterator.next()
                inflightApprovals[cacheKey]?.removeValue(forKey: waiterID)
            }
            guard !Task.isCancelled, approvalRevisions[key.id] == revision else { return ApprovalResolution(decision: .deniedPolicyChanged) }
            if let cached = approvalCache[cacheKey], cached.expiry > .now { return ApprovalResolution(decision: .approvedCached) }
            approvalCache.removeValue(forKey: cacheKey)
            inflightApprovals[cacheKey] = [:]
        }
        let ownsPrompt = cacheKey != nil
        guard !Task.isCancelled, let approvalHandler else {
            return ApprovalResolution(decision: .deniedByUser, ownsPrompt: ownsPrompt)
        }
        let request = SigningApprovalRequest(
            keyID: key.id,
            keyName: key.name,
            keyAlgorithm: key.algorithm.displayName,
            keyFingerprint: key.fingerprintSHA256,
            caller: caller,
            policy: cacheKey == nil ? .alwaysAsk : key.approvalPolicy,
            expiresAt: Date().addingTimeInterval(approvalTimeout.timeInterval)
        )
        let outcome = await SigningApprovalOutcome.awaiting(timeout: approvalTimeout) { await approvalHandler(request) }
        guard !Task.isCancelled, approvalRevisions[key.id] == revision else {
            return ApprovalResolution(decision: .deniedPolicyChanged, ownsPrompt: ownsPrompt)
        }
        switch outcome {
        case .deny:
            return ApprovalResolution(decision: .deniedByUser, ownsPrompt: ownsPrompt)
        case .timedOut:
            return ApprovalResolution(decision: .timedOut, ownsPrompt: ownsPrompt)
        case .approveOnce:
            return ApprovalResolution(decision: .approvedOnce, ownsPrompt: ownsPrompt)
        case let .approveForMinutes(requested):
            var duration: Duration?
            if ownsPrompt, case let .approveForMinutes(allowed) = key.approvalPolicy, requested > 0, allowed > 0 {
                duration = .seconds(Double(min(requested, allowed)) * 60)
            }
            return ApprovalResolution(decision: .approvedOnce, ownsPrompt: ownsPrompt, rememberFor: duration)
        }
    }

    private func emitAudit(
        keyID: UUID?,
        keyName: String,
        fingerprint: String,
        caller: AgentCallerInfo,
        decision: SigningDecision
    ) async {
        guard let auditHandler else { return }
        let entry = SigningAuditEntry(caller: caller, keyID: keyID, keyName: keyName, keyFingerprint: fingerprint,
                                      decision: decision)
        await auditHandler(entry)
    }
}

public extension SigningAuditEntry {
    /// Records what the agent knew about `caller` when it decided on a signing request.
    init(caller: AgentCallerInfo, keyID: UUID?, keyName: String, keyFingerprint: String,
         decision: SigningDecision, timestamp: Date = Date())
    {
        let isLogin = caller.signingPurpose == .sshLogin
        let targetHost = isLogin && !caller.targetHost.isEmpty ? caller.targetHost : nil
        let targetDetail = isLogin && !caller.targetDetail.isEmpty ? caller.targetDetail : nil
        let routeDetail = caller.matchedGitRoute.map { "路由：\($0)" }
        let hostKey = caller.boundHostKeyFingerprint.isEmpty ? nil : caller.boundHostKeyFingerprint
        let intentSummary = isLogin ? caller.intentSummary : caller.signingPurpose.label
        // Git commands put "仓库：<repo>" in targetDetail; the repository is recorded on its own instead.
        let repository = isLogin && !caller.gitRepository.isEmpty ? caller.gitRepository : nil
        let operationDetail = [repository == nil ? targetDetail : nil, routeDetail].compactMap(\.self).joined(separator: " · ")

        self.init(
            timestamp: timestamp,
            keyID: keyID,
            keyName: keyName,
            keyFingerprint: keyFingerprint,
            callerProcess: caller.processName,
            callerPath: caller.commandLine.isEmpty ? caller.executablePath : caller.commandLine,
            callerChain: [
                caller.isForwarded ? "⚠️ 来自 Agent 转发" : nil,
                intentSummary,
                targetHost,
                targetDetail,
                routeDetail,
                hostKey.map { "主机密钥 \($0)" },
                caller.chainDescription,
            ].compactMap(\.self).joined(separator: " · "),
            callerPID: caller.pid,
            decision: decision,
            targetHost: targetHost,
            purpose: caller.signingPurpose,
            verifiedCaller: caller.verifiedIdentity,
            usesDefaultSSHConfig: isLogin ? caller.usesDefaultDestinationConfig : nil,
            sourceApplication: caller.sourceApplication,
            context: SigningAuditContext(
                isForwarded: caller.isForwarded,
                actionKind: SigningAuditActionKind(caller.requestKind),
                intentSummary: intentSummary,
                repository: repository,
                operationDetail: operationDetail.isEmpty ? nil : operationDetail,
                hostKeyFingerprint: hostKey,
                processChain: (caller.parentChain.isEmpty ? [caller.processName] : caller.parentChain).filter { !$0.isEmpty }
            )
        )
    }
}

extension SigningAuditActionKind {
    init(_ kind: SSHRequestKind) {
        switch kind {
        case .gitPush: self = .gitPush
        case .gitFetch: self = .gitFetch
        case .gitTest: self = .gitTest
        case .git: self = .git
        case .login: self = .login
        case .remoteCommand: self = .remoteCommand
        case .transfer: self = .transfer
        case .unknown: self = .unknown
        }
    }
}
