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

public enum SSHAgentError: Error, LocalizedError, Sendable {
    case socketPathTooLong
    case socketCreateFailed(Int32)
    case socketBindFailed(Int32)
    case socketListenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong: return "Agent Socket 路径超过 Unix 套接字长度限制"
        case let .socketCreateFailed(e): return "创建 Unix Socket 失败（errno \(e)）"
        case let .socketBindFailed(e): return "绑定 Agent Socket 失败（errno \(e)）"
        case let .socketListenFailed(e): return "监听 Agent Socket 失败（errno \(e)）"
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
    /// Scope of a time-limited approval: the key, the calling program and the destination. The destination is the
    /// host key proven via session-bind when available, otherwise the argv-derived target (best effort for
    /// clients without session-bind). Without the destination, approving `/usr/bin/ssh` once would silently
    /// cover every ssh invocation to any server for the whole window.
    private struct CacheKey: Hashable {
        let keyID: UUID
        let callerPath: String
        let identity: SigningCallerIdentity
        let destination: String
    }

    private var keys: [ManagedSSHKey] = []
    private var gitRoutes: [GitIdentityRoute] = []
    private var boundHosts: [ManagedHost] = []
    private var verifiedSSHIdentities: [VerifiedSSHIdentity] = []
    private var isUnlocked: Bool = false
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

    public init(approvalTimeout: Duration = .seconds(60), unlockWaitTimeout: Duration = .seconds(60),
                unlockDeclineQuietPeriod: Duration = .seconds(300))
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
        self.keys = unlocked ? keys : []
        self.gitRoutes = unlocked ? gitRoutes : []
        boundHosts = unlocked ? hosts.filter { $0.keyID != nil } : []
        self.verifiedSSHIdentities = unlocked ? verifiedSSHIdentities : []
        isUnlocked = unlocked
        var revisions: [UUID: UUID] = [:]
        for key in self.keys {
            let before = previousKeys[key.id]
            if before?.approvalPolicy == key.approvalPolicy,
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

    public func advertisedIdentities(
        for caller: AgentCallerInfo? = nil, bindings: [SessionBinding] = []
    ) -> [(blob: Data, comment: String)] {
        guard isUnlocked else { return [] }
        let candidateKeys: [ManagedSSHKey]
        if let caller, !caller.hasExplicitIdentityFlag, !caller.originalHost.isEmpty, !gitRoutes.isEmpty {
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
        guard isUnlocked else {
            await emitAudit(
                keyID: nil,
                keyName: "（已锁定）",
                fingerprint: SSHFingerprint.sha256(of: keyBlob),
                caller: enrichedCaller,
                decision: .deniedLocked
            )
            return nil
        }

        guard let matched = keys.first(where: {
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
        if !enrichedCaller.isForwarded, let route = matchedGitRoute(for: enrichedCaller) {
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
        let destination = bindings.last?.hostKeyFingerprint ?? unboundDestination
        let canApproveAutomatically = !enrichedCaller.isForwarded && caller.verifiedIdentity != nil
        var cacheKey: CacheKey?
        if case .approveForMinutes = matched.approvalPolicy, canApproveAutomatically,
           auth != nil, !destination.isEmpty, let identity = caller.verifiedIdentity
        {
            cacheKey = CacheKey(keyID: matched.id, callerPath: caller.executablePath, identity: identity, destination: destination)
        }

        let approval: ApprovalResolution
        if matched.approvalPolicy == .autoWhileUnlocked && canApproveAutomatically {
            approval = ApprovalResolution(decision: .approvedAuto)
        } else {
            approval = await decideApproval(for: matched, caller: enrichedCaller, cacheKey: cacheKey, revision: revision)
        }
        defer {
            if approval.ownsPrompt, let cacheKey, let waiters = inflightApprovals.removeValue(forKey: cacheKey) {
                for continuation in waiters.values { continuation.finish() }
            }
        }
        let decision = approval.decision
        let refusal: SigningDecision?
        if Task.isCancelled {
            refusal = .clientDisconnected
        } else if !isUnlocked {
            refusal = .deniedLocked
        } else if approvalRevisions[matched.id] != revision {
            refusal = .deniedPolicyChanged
        } else if decision != .approvedOnce && decision != .approvedCached && decision != .approvedAuto {
            refusal = decision
        } else if let cert = matched.certificate, cert.rawCertBlob == keyBlob,
                  cert.isExpired() || cert.isNotYetValid()
        {
            refusal = .failed
        } else if !enrichedCaller.isForwarded, let currentRoute = matchedGitRoute(for: enrichedCaller),
                  !currentRoute.isHostDefault, currentRoute.keyID != matched.id
        {
            refusal = .deniedPolicyChanged
        } else {
            refusal = nil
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
                    target: enrichedCaller.targetHost.isEmpty ? cacheKey.destination : enrichedCaller.targetHost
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
            expiresAt: Date().addingTimeInterval(Double(approvalTimeout.components.seconds)
                + Double(approvalTimeout.components.attoseconds) / 1e18)
        )
        let timeout = approvalTimeout
        let outcome = await withTaskGroup(of: SigningApprovalOutcome.self) { group in
            group.addTask { await approvalHandler(request) }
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
        let operationDetail = [repository == nil ? targetDetail : nil, routeDetail].compactMap { $0 }.joined(separator: " · ")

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
            ].compactMap { $0 }.joined(separator: " · "),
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

/// Native macOS Unix Domain Socket SSH Agent Server (RFC draft-miller-ssh-agent).
public final class SSHAgentServer: @unchecked Sendable {
    private static let msgFailure: UInt8 = 5
    private static let msgRequestIdentities: UInt8 = 11
    private static let msgIdentitiesAnswer: UInt8 = 12
    private static let msgSignRequest: UInt8 = 13
    private static let msgSignResponse: UInt8 = 14
    private static let msgSuccess: UInt8 = 6
    private static let msgExtension: UInt8 = 27
    private static let maxConcurrentClients = 64

    public let socketURL: URL
    public let coordinator: SSHAgentCoordinator

    private let lock = NSLock()
    private var socketLease: ExclusiveFileLease?
    private var ownedSocket: stat?
    private var serverFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private let clients = DispatchGroup()
    private var activeClientFDs: Set<Int32> = []
    private let queue = DispatchQueue(label: "app.keysentry.ssh-agent", qos: .userInitiated, attributes: .concurrent)

    public init(socketURL: URL = KeySentryPaths.agentSocketURL, coordinator: SSHAgentCoordinator = SSHAgentCoordinator()) {
        self.socketURL = socketURL
        self.coordinator = coordinator
    }

    public var isRunning: Bool {
        lock.withLock { serverFD >= 0 }
    }

    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        if serverFD >= 0 { return }

        let dir = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let path = socketURL.path
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < maxLen else {
            throw SSHAgentError.socketPathTooLong
        }

        let lease = try ExclusiveFileLease(for: socketURL)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SSHAgentError.socketCreateFailed(errno) }
        guard Self.setCloseOnExec(fd) else {
            let code = errno
            close(fd)
            throw SSHAgentError.socketCreateFailed(code)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (i, b) in pathBytes.enumerated() {
                rawBuf[i] = b
            }
            rawBuf[pathBytes.count] = 0
        }

        // Older agents may not participate in the sidecar lock. Only reclaim a refused socket of the same owner.
        var existing = stat()
        if lstat(path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFSOCK, existing.st_uid == geteuid() else {
                close(fd)
                throw SSHAgentError.socketBindFailed(EADDRINUSE)
            }
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            guard probe >= 0 else { let code = errno; close(fd); throw SSHAgentError.socketCreateFailed(code) }
            _ = fcntl(probe, F_SETFL, O_NONBLOCK)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            let code = errno
            close(probe)
            var current = stat()
            guard rc < 0, code == ECONNREFUSED, lstat(path, &current) == 0,
                  current.st_dev == existing.st_dev, current.st_ino == existing.st_ino, unlink(path) == 0
            else {
                close(fd)
                throw VaultError.inUse
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            close(fd)
            throw SSHAgentError.socketBindFailed(err)
        }

        // Restrict socket strictly to current user (0600); fail closed if the mode cannot be enforced.
        guard chmod(path, 0o600) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SSHAgentError.socketBindFailed(err)
        }

        guard listen(fd, 64) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SSHAgentError.socketListenFailed(err)
        }

        // Prevent SIGPIPE from crashing the app if a client disconnects abruptly
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        // Non-blocking listen socket so accept() drains cleanly without stalling the dispatch source on client RST.
        let fdFlags = fcntl(fd, F_GETFL, 0)
        if fdFlags >= 0 {
            _ = fcntl(fd, F_SETFL, fdFlags | O_NONBLOCK)
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.acceptIncoming(serverFD: fd)
        }
        source.setCancelHandler {
            close(fd)
        }

        var bound = stat()
        if lstat(path, &bound) == 0 { ownedSocket = bound }
        socketLease = lease
        serverFD = fd
        acceptSource = source
        source.resume()
    }

    public func stop() {
        let sourceToCancel = lock.withLock {
            let source = acceptSource
            acceptSource = nil
            serverFD = -1
            // A descriptor cannot be unregistered, closed and reused during shutdown.
            for fd in activeClientFDs { _ = Darwin.shutdown(fd, SHUT_RDWR) }
            var current = stat()
            if let ownedSocket, lstat(socketURL.path, &current) == 0,
               current.st_dev == ownedSocket.st_dev, current.st_ino == ownedSocket.st_ino
            {
                unlink(socketURL.path)
            }
            ownedSocket = nil
            socketLease = nil
            return source
        }
        sourceToCancel?.cancel()
    }

    /// Called after pending prompts have been denied; all sign/audit callbacks finish before returning.
    public func stopAndDrain() async {
        stop()
        await withCheckedContinuation { continuation in
            clients.notify(queue: queue) { continuation.resume() }
        }
    }

    deinit {
        stop()
    }

    private func acceptIncoming(serverFD: Int32) {
        let expectedUID = geteuid()
        while true {
            var clientAddr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    accept(serverFD, sockPtr, &addrLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            guard Self.setCloseOnExec(clientFD) else {
                close(clientFD)
                continue
            }

            // Ensure client socket is blocking (the listener is O_NONBLOCK) and never emits SIGPIPE.
            let cFlags = fcntl(clientFD, F_GETFL, 0)
            if cFlags >= 0 && (cFlags & O_NONBLOCK) != 0 {
                _ = fcntl(clientFD, F_SETFL, cFlags & ~O_NONBLOCK)
            }
            var noSigPipe: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            // Defense in depth beyond 0600 socket permissions: verify peer effective UID matches ours.
            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(clientFD, &peerUID, &peerGID) == 0, peerUID == expectedUID else {
                close(clientFD)
                continue
            }

            let admitted: Bool = lock.withLock {
                guard self.serverFD == serverFD, activeClientFDs.count < Self.maxConcurrentClients else {
                    return false
                }
                clients.enter()
                activeClientFDs.insert(clientFD)
                return true
            }
            guard admitted else {
                close(clientFD)
                continue
            }

            let caller = ProcessInspector.inspect(socketFD: clientFD)
            let coord = coordinator
            // One dedicated OS thread per client: the protocol loop blocks in read(), and clients may stay
            // connected indefinitely (ControlMaster, ForwardAgent, idle sockets). Running this on the Swift
            // cooperative pool (only ~CPU-count threads) would let a handful of idle clients starve every
            // actor in the process, including this coordinator, and freeze all signing.
            let thread = Thread { [weak self, clients] in
                defer {
                    self?.unregisterClient(fd: clientFD)
                    close(clientFD)
                    clients.leave()
                }
                Self.serveClient(fd: clientFD, caller: caller, coordinator: coord)
            }
            thread.name = "app.keysentry.ssh-agent.client"
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }

    private func unregisterClient(fd: Int32) {
        lock.withLock {
            _ = activeClientFDs.remove(fd)
        }
    }

    private static func setCloseOnExec(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFD, 0)
        guard flags >= 0 else { return false }
        return fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0
    }

    private static func serveClient(fd: Int32, caller: AgentCallerInfo, coordinator: SSHAgentCoordinator) {
        // Session bindings are per connection: OpenSSH binds each agent connection before using it.
        var bindings: [SessionBinding] = []
        while true {
            guard let lenBytes = readExact(fd: fd, count: 4) else { break }
            let msgLen = (UInt32(lenBytes[0]) << 24)
                | (UInt32(lenBytes[1]) << 16)
                | (UInt32(lenBytes[2]) << 8)
                | UInt32(lenBytes[3])
            guard msgLen >= 1, msgLen <= 1_048_576, let body = readExact(fd: fd, count: Int(msgLen)) else { break }

            let msgType = body[0]
            let payload = Data(body.dropFirst())
            let response: Data

            switch msgType {
            case msgRequestIdentities:
                let currentBindings = bindings
                // Watching the socket ends the unlock wait as soon as the client gives up (e.g. Ctrl-C).
                let identities = runBlocking(watching: fd) {
                    _ = await coordinator.awaitUnlock(for: caller, bindings: currentBindings)
                    return await coordinator.advertisedIdentities(for: caller, bindings: currentBindings)
                }
                var w = SSHWireWriter()
                w.writeByte(msgIdentitiesAnswer)
                w.writeUInt32(UInt32(identities.count))
                for item in identities {
                    w.writeData(item.blob)
                    w.writeString(item.comment)
                }
                response = w.data

            case msgSignRequest:
                var r = SSHWireReader(payload)
                if let keyBlob = try? r.readData(),
                   let dataToSign = try? r.readData(),
                   let flags = try? r.readUInt32(), r.remaining == 0,
                   case let currentBindings = bindings,
                   let sigBlob = runBlocking(watching: fd, {
                       await coordinator.handleSignRequest(
                           keyBlob: keyBlob,
                           dataToSign: dataToSign,
                           flags: flags,
                           caller: caller,
                           bindings: currentBindings
                       )
                   })
                {
                    var w = SSHWireWriter()
                    w.writeByte(msgSignResponse)
                    w.writeData(sigBlob)
                    response = w.data
                } else {
                    response = Data([msgFailure])
                }

            case msgExtension:
                var r = SSHWireReader(payload)
                // OpenSSH PROTOCOL.agent: once a connection has been bound with isForwarding == false
                // (an authentication session), no further session-bind messages are permitted on it.
                let alreadyBoundNonForwarding = bindings.contains(where: { !$0.isForwarding })
                if !alreadyBoundNonForwarding,
                   (try? r.readString()) == SessionBinding.extensionName,
                   bindings.count < SessionBinding.maxBindingsPerConnection,
                   let binding = SessionBinding.parseAndVerify(&r)
                {
                    bindings.append(binding)
                    response = Data([msgSuccess])
                } else {
                    response = Data([msgFailure])
                }

            default:
                response = Data([msgFailure])
            }

            if !writePacket(fd: fd, payload: response) {
                break
            }
        }
    }

    /// Bridges a client thread into the async coordinator. Blocking on the semaphore is safe only because
    /// callers run on the dedicated client threads created in `acceptIncoming`, never on the cooperative pool.
    private static func runBlocking<T: Sendable>(
        watching fd: Int32? = nil, _ operation: @escaping @Sendable () async -> T
    ) -> T {
        let peerEvents = fd.map { watchPeer($0) } ?? -1
        let box = BlockingResultBox<T>()
        let done = DispatchSemaphore(value: 0)
        let task = Task {
            box.set(await operation())
            done.signal()
        }
        if peerEvents >= 0 {
            defer { close(peerEvents) }
            while done.wait(timeout: .now() + .milliseconds(100)) == .timedOut {
                var event = kevent()
                var now = timespec()
                let count = kevent(peerEvents, nil, 0, &event, 1, &now)
                if (count == 1 && event.flags & UInt16(EV_EOF | EV_ERROR) != 0) || (count < 0 && errno != EINTR) {
                    task.cancel()
                    done.wait()
                    break
                }
            }
            return box.take()
        }
        done.wait()
        return box.take()
    }

    /// Watch EOF without consuming a subsequent request from the connection's protocol stream.
    private static func watchPeer(_ fd: Int32) -> Int32 {
        let events = kqueue()
        guard events >= 0 else { return -1 }
        var change = kevent(
            ident: UInt(fd), filter: Int16(EVFILT_READ), flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0, data: 0, udata: nil
        )
        guard kevent(events, &change, 1, nil, 0, nil) == 0 else {
            close(events)
            return -1
        }
        return events
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var total = 0
        while total < count {
            let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: total), count - total)
            }
            if n <= 0 {
                if n < 0, errno == EINTR { continue }
                return nil
            }
            total += n
        }
        return Data(buffer)
    }

    private static func writePacket(fd: Int32, payload: Data) -> Bool {
        var framed = SSHWireWriter()
        framed.writeData(payload)
        let bytes = Array(framed.data)
        var written = 0
        while written < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: written), bytes.count - written)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            written += n
        }
        return true
    }
}

private final class BlockingResultBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }

    /// Only called after the producing task has signalled, so the value is always present.
    func take() -> T {
        lock.withLock { value! }
    }
}
