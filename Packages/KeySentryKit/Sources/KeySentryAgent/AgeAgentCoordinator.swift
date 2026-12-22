import Foundation
import KeySentryAgeWire
import KeySentryCore

public struct AgeDecryptApprovalRequest: Sendable, Identifiable {
    public let id: UUID
    public let identityName: String
    public let identityFingerprint: String
    /// How many of the request's files this identity can open. The age plugin protocol does not carry file names.
    public let fileCount: Int
    public let caller: AgentCallerInfo
    /// `.alwaysAsk` whenever a time-limited approval could not be remembered for this caller.
    public let policy: ApprovalPolicy
    public let expiresAt: Date
}

/// Holds the unlocked age identities and decides whether a file key may leave KeySentry.
///
/// Seeds never leave this process. A file key does (age needs it for the payload), so it is returned only after
/// approval and wiped otherwise.
public actor AgeAgentCoordinator {
    /// The verified identity is that of the plugin, which any local program can launch. The process chain and source
    /// app are unverified, but adding them can only narrow a grant: approving Terminal does not cover another app.
    private struct GrantKey: Hashable {
        let identityID: UUID
        let caller: SigningCallerIdentity
        let executablePath: String
        let processChain: [String]
        let sourceApplication: String?
    }

    private struct Grant {
        let id = UUID()
        let expiry: ContinuousClock.Instant
    }

    private struct Match {
        let identity: ManagedAgeIdentity
        var fileKeys: [AgeDecryptResponse.FileKey]
    }

    private let approvalTimeout: Duration
    private var identities: [ManagedAgeIdentity] = []
    private var isUnlocked = false
    /// Changes on every lock and unlock, so an approval can never be redeemed in a later unlock session.
    private var session = 0
    private var grants: [GrantKey: Grant] = [:]
    private var approvalHandler: (@Sendable (AgeDecryptApprovalRequest) async -> SigningApprovalOutcome)?
    private var auditHandler: (@Sendable (SigningAuditEntry) async -> Void)?
    private var unlockHandler: (@Sendable (AgentCallerInfo) async -> Bool)?

    public init(approvalTimeout: Duration = .seconds(60)) {
        self.approvalTimeout = approvalTimeout
    }

    /// - Parameter awaitUnlock: Asks the user to unlock and returns true once they have. By then
    ///   `updateIdentities(_:unlocked:)` must already have been called with the unlocked identities.
    public func setHandlers(
        approval: (@Sendable (AgeDecryptApprovalRequest) async -> SigningApprovalOutcome)?,
        audit: (@Sendable (SigningAuditEntry) async -> Void)?,
        awaitUnlock: (@Sendable (AgentCallerInfo) async -> Bool)?
    ) {
        approvalHandler = approval
        auditHandler = audit
        unlockHandler = awaitUnlock
    }

    public func updateIdentities(_ identities: [ManagedAgeIdentity], unlocked: Bool) {
        if unlocked != isUnlocked { session += 1 }
        isUnlocked = unlocked
        let previous = self.identities
        self.identities = unlocked ? identities : []
        // Deleting an identity or changing its policy ends the approvals given under the old one.
        grants = grants.filter { key, _ in
            guard let current = self.identities.first(where: { $0.id == key.identityID }),
                  let before = previous.first(where: { $0.id == key.identityID }) else { return false }
            return Self.sameAuthority(before, current)
        }
    }

    public func activeGrants() -> [ActiveSigningGrant] {
        let now = ContinuousClock.now
        grants = grants.filter { $0.value.expiry > now }
        return grants.compactMap { key, grant in
            guard let identity = identities.first(where: { $0.id == key.identityID }) else { return nil }
            return ActiveSigningGrant(
                id: grant.id, keyID: identity.id, keyName: identity.name,
                processName: key.sourceApplication ?? key.processChain.dropFirst().first ?? key.caller.identifier,
                target: AuditEventKind.ageDecrypt.label,
                expiresAt: Date().addingTimeInterval(now.duration(to: grant.expiry).timeInterval)
            )
        }
        .sorted { $0.expiresAt < $1.expiresAt }
    }

    /// Revokes remembered approvals; `nil` revokes all of them.
    public func revokeGrants(_ ids: Set<UUID>? = nil) {
        guard let ids else { grants.removeAll(); return }
        grants = grants.filter { !ids.contains($0.value.id) }
    }

    /// Answers one plugin request.
    ///
    /// Order matters: handles are checked first, then the vault is unlocked, then the stanzas are tried, and only a
    /// request that some identity can actually open raises an approval prompt. The actor is re-entrant while waiting
    /// for the user, so lock state and identity are checked again afterwards.
    public func handle(_ request: AgeDecryptRequest, caller: AgentCallerInfo) async -> AgeDecryptResponse {
        var handles: [(index: Int, id: UUID)] = []
        // `age -j keysentry` names no identity, so every one in the vault is tried, as an SSH agent offers all keys.
        let usesAllIdentities = request.identities.contains(AgeKeyEncoding.defaultPluginHandle)
        var errors: [AgeDecryptResponse.Failure] = []
        for (index, text) in request.identities.enumerated() where text != AgeKeyEncoding.defaultPluginHandle {
            if let id = try? AgeKeyEncoding.decodePluginHandle(text) {
                handles.append((index, id))
            } else {
                errors.append(.identity(index: index, message: "无法识别的 KeySentry 句柄"))
            }
        }
        // The plugin spec forbids using the remaining identities once one of them is invalid.
        guard errors.isEmpty else { return AgeDecryptResponse(errors: errors) }

        if !isUnlocked {
            guard await unlockHandler?(caller) == true, isUnlocked else { return .failure("KeySentry 保险库已锁定") }
        }

        if usesAllIdentities, identities.isEmpty { return .failure("KeySentry 保险库中还没有 age 密钥") }
        var selected: [ManagedAgeIdentity] = usesAllIdentities ? identities : []
        for (index, id) in handles {
            guard let identity = identities.first(where: { $0.id == id }) else {
                errors.append(.identity(index: index, message: "KeySentry 保险库中没有此句柄对应的 age 密钥"))
                continue
            }
            if !selected.contains(where: { $0.id == id }) { selected.append(identity) }
        }
        guard errors.isEmpty else { return AgeDecryptResponse(errors: errors) }

        let startedIn = session
        var (matches, failures) = Self.unwrap(request.files, with: selected)
        defer {
            for index in matches.indices { Self.wipe(&matches[index].fileKeys) }
        }
        var response = AgeDecryptResponse(errors: failures)
        for match in matches {
            let decision = await decide(match, caller: caller, session: startedIn)
            await auditHandler?(SigningAuditEntry(ageDecryptBy: caller, identity: match.identity,
                                                  fileCount: match.fileKeys.count, decision: decision))
            if decision.wasAllowed {
                response.fileKeys += match.fileKeys
            } else {
                response.errors.append(.internal(message: Self.refusalMessage(decision)))
            }
        }
        return response
    }

    /// Trial-unwraps every stanza. Files with a malformed stanza yield errors and no key, as the plugin spec requires.
    private static func unwrap(_ files: [AgeDecryptRequest.File], with identities: [ManagedAgeIdentity])
        -> (matches: [Match], failures: [AgeDecryptResponse.Failure])
    {
        var matches = identities.map { Match(identity: $0, fileKeys: []) }
        var failures: [AgeDecryptResponse.Failure] = []
        for file in files {
            var found: (position: Int, key: Data)?
            var fileFailures: [AgeDecryptResponse.Failure] = []
            for stanza in file.stanzas {
                do {
                    for (position, identity) in identities.enumerated() {
                        let result = try AgePQ.unwrap(arguments: stanza.args, body: stanza.body, seed: identity.seed)
                        if case let .fileKey(key) = result, found == nil { found = (position, key) }
                    }
                } catch let AgePQError.malformedStanza(reason) {
                    fileFailures.append(.stanza(file: file.index, index: stanza.index, message: "收件人信息格式错误：\(reason)"))
                } catch {
                    fileFailures.append(.internal(message: "KeySentry 解封文件密钥失败"))
                }
            }
            if fileFailures.isEmpty, let found {
                matches[found.position].fileKeys.append(.init(index: file.index, key: found.key))
            }
            failures += fileFailures
        }
        return (matches.filter { !$0.fileKeys.isEmpty }, failures)
    }

    private func decide(_ match: Match, caller: AgentCallerInfo, session startedIn: Int) async -> SigningDecision {
        let identity = match.identity
        // Earlier matches of the same request may have waited for the user, so check before honoring a grant too.
        if let refusal = refusal(for: identity, session: startedIn) { return refusal }

        // Same rule as SSH signing: only a caller whose code signature was verified may skip the prompt.
        let grantKey = caller.verifiedIdentity.map {
            GrantKey(identityID: identity.id, caller: $0, executablePath: caller.executablePath,
                     processChain: caller.parentChain, sourceApplication: caller.sourceApplication)
        }
        var allowedMinutes: Int?
        if let grantKey {
            switch identity.approvalPolicy {
            case .autoWhileUnlocked:
                return .approvedAuto
            case let .approveForMinutes(minutes):
                if let grant = grants[grantKey], grant.expiry > .now { return .approvedCached }
                allowedMinutes = minutes
            case .alwaysAsk:
                break
            }
        }

        guard let approvalHandler else { return .deniedByUser }
        let prompt = AgeDecryptApprovalRequest(
            id: UUID(), identityName: identity.name, identityFingerprint: identity.fingerprintSHA256,
            fileCount: match.fileKeys.count, caller: caller,
            policy: allowedMinutes == nil ? .alwaysAsk : identity.approvalPolicy,
            expiresAt: Date().addingTimeInterval(approvalTimeout.timeInterval)
        )
        let outcome = await SigningApprovalOutcome.awaiting(timeout: approvalTimeout) { await approvalHandler(prompt) }

        if let refusal = refusal(for: identity, session: startedIn) { return refusal }
        switch outcome {
        case .deny: return .deniedByUser
        case .timedOut: return .timedOut
        case .approveOnce: return .approvedOnce
        case let .approveForMinutes(requested):
            if let grantKey, let allowedMinutes, requested > 0, allowedMinutes > 0 {
                grants[grantKey] = Grant(expiry: .now + .seconds(min(requested, allowedMinutes) * 60))
            }
            return .approvedOnce
        }
    }

    /// Why a request that was valid when it arrived must no longer be honored, if anything changed since.
    private func refusal(for identity: ManagedAgeIdentity, session startedIn: Int) -> SigningDecision? {
        if Task.isCancelled { return .clientDisconnected }
        guard isUnlocked else { return .deniedLocked }
        guard session == startedIn, let current = identities.first(where: { $0.id == identity.id }),
              Self.sameAuthority(identity, current) else { return .deniedPolicyChanged }
        return nil
    }

    private static func sameAuthority(_ lhs: ManagedAgeIdentity, _ rhs: ManagedAgeIdentity) -> Bool {
        lhs.seed == rhs.seed && lhs.approvalPolicy == rhs.approvalPolicy
    }

    private static func refusalMessage(_ decision: SigningDecision) -> String {
        switch decision {
        case .deniedByUser: "已在 KeySentry 中拒绝解密请求"
        case .timedOut: "KeySentry 审批超时，已自动拒绝"
        case .deniedLocked: "KeySentry 保险库已锁定"
        case .deniedPolicyChanged: "KeySentry 中的密钥或审批策略已变化，请重试"
        default: "KeySentry 未批准解密请求"
        }
    }

    private static func wipe(_ fileKeys: inout [AgeDecryptResponse.FileKey]) {
        for index in fileKeys.indices {
            fileKeys[index].key.resetBytes(in: 0 ..< fileKeys[index].key.count)
        }
    }
}

extension SigningAuditEntry {
    /// Never records file keys or stanza contents.
    init(ageDecryptBy caller: AgentCallerInfo, identity: ManagedAgeIdentity, fileCount: Int, decision: SigningDecision) {
        let kind = AuditEventKind.ageDecrypt
        self.init(
            eventKind: kind,
            keyID: identity.id,
            keyName: identity.name,
            keyFingerprint: identity.fingerprintSHA256,
            callerProcess: caller.processName,
            callerPath: caller.commandLine.isEmpty ? caller.executablePath : caller.commandLine,
            callerChain: [kind.label, "\(fileCount) 个文件", caller.chainDescription].joined(separator: " · "),
            callerPID: caller.pid,
            decision: decision,
            verifiedCaller: caller.verifiedIdentity,
            sourceApplication: caller.sourceApplication,
            context: SigningAuditContext(
                isForwarded: false, actionKind: .ageDecrypt, intentSummary: kind.label, repository: nil,
                operationDetail: "\(fileCount) 个文件", hostKeyFingerprint: nil,
                processChain: caller.parentChain
            )
        )
    }
}
