import Foundation

public struct SigningCallerIdentity: Codable, Hashable, Sendable {
    public let identifier: String
    public let teamIdentifier: String?
    public let codeHash: Data

    public init(identifier: String, teamIdentifier: String?, codeHash: Data) {
        self.identifier = identifier
        self.teamIdentifier = teamIdentifier
        self.codeHash = codeHash
    }

    public var label: String {
        teamIdentifier.map { "\(identifier) · \($0)" } ?? identifier
    }
}

public enum AuditEventKind: String, Codable, Sendable, Equatable, CaseIterable {
    case sshSigning
    case secretBroker
    case sshCertificate
    case remotePasskey
    case ageDecrypt

    public var label: String {
        switch self {
        case .sshSigning: "SSH 签名"
        case .secretBroker: "凭据代发"
        case .sshCertificate: "SSH 证书"
        case .remotePasskey: "远程 Passkey"
        case .ageDecrypt: "age 解密"
        }
    }

    public var icon: String {
        switch self {
        case .sshSigning: "key"
        case .secretBroker: "network.badge.shield.half.filled"
        case .sshCertificate: "checkmark.seal"
        case .remotePasskey: "person.badge.key"
        case .ageDecrypt: "lock.open"
        }
    }
}

public enum SigningPurpose: String, Codable, Sendable {
    case sshLogin
    case gitSignature
    case fileSignature
    case other

    public var label: String {
        switch self {
        case .sshLogin: "SSH 登录"
        case .gitSignature: "Git 提交或标签签名"
        case .fileSignature: "SSH 文件签名"
        case .other: "其他签名请求"
        }
    }
}

public enum SigningDecision: String, Codable, Sendable {
    case approvedOnce
    case approvedCached
    case approvedAuto
    case deniedByUser
    case timedOut
    case clientDisconnected
    case deniedPolicyChanged
    case deniedLocked
    /// Refused by session-bind checks (forwarding-bound session or session-ID mismatch); never prompted.
    case deniedSessionBinding
    case failed

    public var wasAllowed: Bool {
        switch self {
        case .approvedOnce, .approvedCached, .approvedAuto: true
        case .deniedByUser, .timedOut, .clientDisconnected, .deniedPolicyChanged, .deniedLocked, .deniedSessionBinding, .failed: false
        }
    }

    public var label: String {
        switch self {
        case .approvedOnce: "已批准（本次）"
        case .approvedCached: "已放行（缓存期内）"
        case .approvedAuto: "已自动放行"
        case .deniedByUser: "已拒绝"
        case .timedOut: "已拒绝（审批超时）"
        case .clientDisconnected: "已取消（客户端断开）"
        case .deniedPolicyChanged: "已拦截（审批条件已变化）"
        case .deniedLocked: "已拦截（保险库已锁定）"
        case .deniedSessionBinding: "已拦截（会话绑定校验失败）"
        case .failed: "签名失败"
        }
    }

    public var shortLabel: String {
        switch self {
        case .approvedOnce: "已批准"
        case .approvedCached: "缓存放行"
        case .approvedAuto: "自动放行"
        case .deniedByUser: "已拒绝"
        case .timedOut: "审批超时"
        case .clientDisconnected: "客户端断开"
        case .deniedPolicyChanged: "审批条件变化"
        case .deniedLocked: "锁定拦截"
        case .deniedSessionBinding: "绑定拦截"
        case .failed: "签名失败"
        }
    }
}

/// Raw values are persisted in `SigningAuditContext`; never rename existing cases.
public enum SigningAuditActionKind: String, Codable, Sendable, Equatable {
    case gitPush
    case gitFetch
    case gitTest
    case git
    case login
    case remoteCommand
    case transfer
    case gitSignature
    case fileSignature
    case otherSignature
    case forwarded
    case ageDecrypt
    case unknown

    public var shortTitle: String {
        switch self {
        case .gitPush: "推送代码"
        case .gitFetch: "拉取代码"
        case .gitTest: "Git 连通测试"
        case .git: "Git 操作"
        case .login: "SSH 登录"
        case .remoteCommand: "执行命令"
        case .transfer: "文件传输"
        case .gitSignature: SigningPurpose.gitSignature.label
        case .fileSignature: SigningPurpose.fileSignature.label
        case .otherSignature: SigningPurpose.other.label
        case .forwarded: "Agent 转发"
        case .ageDecrypt: AuditEventKind.ageDecrypt.label
        case .unknown: "SSH 签名"
        }
    }

    public var icon: String {
        switch self {
        case .gitPush: "arrow.up.right"
        case .gitFetch: "arrow.down.left"
        case .gitTest: "link"
        case .git: "point.3.connected.trianglepath.dotted"
        case .login: "server.rack"
        case .remoteCommand: "terminal"
        case .transfer: "arrow.left.arrow.right"
        case .gitSignature: "signature"
        case .fileSignature: "doc.badge.checkmark"
        case .otherSignature: "key"
        case .forwarded: "exclamationmark.shield"
        case .ageDecrypt: AuditEventKind.ageDecrypt.icon
        case .unknown: "key"
        }
    }
}

public struct SigningAuditDetail: Sendable, Equatable {
    public var actionKind: SigningAuditActionKind
    public var isForwarded: Bool
    public var intentSummary: String
    public var targetHost: String?
    public var repository: String?
    public var operationDetail: String?
    public var hostKeyFingerprint: String?
    /// Process chain ordered leaf → root (e.g. `["ssh", "git", "Codex", "ChatGPT"]`).
    public var processChain: [String]
    public var commandLine: String?
    public var sourceApplication: String?

    /// Primary concise target for collapsed log rows (e.g. repo path or `user@host`).
    public var primaryTarget: String? {
        if let repository, !repository.isEmpty { return repository }
        if let targetHost, !targetHost.isEmpty { return targetHost }
        if let operationDetail, !operationDetail.isEmpty { return operationDetail }
        return nil
    }

    /// Application name observed from the local bundle, with legacy records falling back to the process chain.
    public var originApp: String? {
        if let sourceApplication = sourceApplication?.trimmingCharacters(in: .whitespacesAndNewlines),
           !sourceApplication.isEmpty
        {
            return sourceApplication
        }
        guard processChain.count > 1 else { return nil }
        return processChain.last
    }

    public var sourceDisplayName: String {
        let name = originApp ?? processChain.first ?? "未知进程"
        switch name.lowercased() {
        case "studio", "studio64", "android studio": return "Android Studio"
        case "codex (aperitif)": return "Codex"
        default: return name
        }
    }
}

/// Request facts captured when the entry is recorded. Entries written before this existed only carry the
/// human-readable `callerChain`, which `SigningAuditEntry.parsedDetail` still parses as a fallback.
public struct SigningAuditContext: Codable, Sendable, Equatable {
    public var isForwarded: Bool
    public var actionKind: SigningAuditActionKind
    public var intentSummary: String
    public var repository: String?
    public var operationDetail: String?
    public var hostKeyFingerprint: String?
    /// Process chain ordered leaf → root.
    public var processChain: [String]

    public init(isForwarded: Bool, actionKind: SigningAuditActionKind, intentSummary: String, repository: String?,
                operationDetail: String?, hostKeyFingerprint: String?, processChain: [String])
    {
        self.isForwarded = isForwarded
        self.actionKind = actionKind
        self.intentSummary = intentSummary
        self.repository = repository
        self.operationDetail = operationDetail
        self.hostKeyFingerprint = hostKeyFingerprint
        self.processChain = processChain
    }

    private enum CodingKeys: String, CodingKey {
        case isForwarded, actionKind, intentSummary, repository, operationDetail, hostKeyFingerprint, processChain
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        isForwarded = try c.decode(Bool.self, forKey: .isForwarded)
        // The audit log decodes as one array, so a kind added by a newer version must not make the whole vault
        // unreadable here; the kind is display-only and `.unknown` falls back to the generic classification.
        actionKind = (try? c.decode(SigningAuditActionKind.self, forKey: .actionKind)) ?? .unknown
        intentSummary = try c.decode(String.self, forKey: .intentSummary)
        repository = try c.decodeIfPresent(String.self, forKey: .repository)
        operationDetail = try c.decodeIfPresent(String.self, forKey: .operationDetail)
        hostKeyFingerprint = try c.decodeIfPresent(String.self, forKey: .hostKeyFingerprint)
        processChain = try c.decode([String].self, forKey: .processChain)
    }
}

public struct SigningAuditEntry: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var timestamp: Date
    /// Broad capability domain for multi-event audit logs; defaults to `.sshSigning` for pre-existing records.
    public var eventKind: AuditEventKind
    public var keyID: UUID?
    public var keyName: String
    public var keyFingerprint: String
    public var callerProcess: String
    /// The caller's full command line, or its executable path when argv was unavailable. The key name is kept
    /// for compatibility with existing vaults.
    public var callerPath: String
    /// Human-readable " · "-joined summary, kept for search and export.
    public var callerChain: String
    public var callerPID: Int32
    public var decision: SigningDecision
    /// Structured remote destination recorded on newer entries (e.g. `git@github.com`, `root@198.84.116.41:22222`).
    public var targetHost: String?
    public var purpose: SigningPurpose?
    public var verifiedCaller: SigningCallerIdentity?
    public var usesDefaultSSHConfig: Bool?
    /// Display metadata only. The verified identity describes the process connected to the Agent.
    public var sourceApplication: String?
    /// Structured request facts; nil on entries recorded before it was introduced.
    public var context: SigningAuditContext?
    /// Tamper-evident sequential hash chain metadata assigned when persisted to `vault.ks.audit-logs/`.
    public var chainLink: AuditChainLink?

    private enum CodingKeys: String, CodingKey {
        case id, timestamp, eventKind, keyID, keyName, keyFingerprint, callerProcess, callerPath
        case callerChain, callerPID, decision, targetHost, purpose, verifiedCaller
        case usesDefaultSSHConfig, sourceApplication, context, chainLink
    }

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        eventKind: AuditEventKind = .sshSigning,
        keyID: UUID?,
        keyName: String,
        keyFingerprint: String,
        callerProcess: String,
        callerPath: String,
        callerChain: String,
        callerPID: Int32,
        decision: SigningDecision,
        targetHost: String? = nil,
        purpose: SigningPurpose? = nil,
        verifiedCaller: SigningCallerIdentity? = nil,
        usesDefaultSSHConfig: Bool? = nil,
        sourceApplication: String? = nil,
        context: SigningAuditContext? = nil,
        chainLink: AuditChainLink? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.eventKind = eventKind
        self.keyID = keyID
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.callerProcess = callerProcess
        self.callerPath = callerPath
        self.callerChain = callerChain
        self.callerPID = callerPID
        self.decision = decision
        self.targetHost = targetHost
        self.purpose = purpose
        self.verifiedCaller = verifiedCaller
        self.usesDefaultSSHConfig = usesDefaultSSHConfig
        self.sourceApplication = sourceApplication
        self.context = context
        self.chainLink = chainLink
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        timestamp = try c.decode(Date.self, forKey: .timestamp)
        // Missing on pre-existing vaults; unrecognized future event kinds fall back cleanly so logs stay readable.
        eventKind = (try? c.decodeIfPresent(AuditEventKind.self, forKey: .eventKind)) ?? .sshSigning
        keyID = try c.decodeIfPresent(UUID.self, forKey: .keyID)
        keyName = try c.decode(String.self, forKey: .keyName)
        keyFingerprint = try c.decode(String.self, forKey: .keyFingerprint)
        callerProcess = try c.decode(String.self, forKey: .callerProcess)
        callerPath = try c.decode(String.self, forKey: .callerPath)
        callerChain = try c.decode(String.self, forKey: .callerChain)
        callerPID = try c.decode(Int32.self, forKey: .callerPID)
        decision = try c.decode(SigningDecision.self, forKey: .decision)
        targetHost = try c.decodeIfPresent(String.self, forKey: .targetHost)
        purpose = try c.decodeIfPresent(SigningPurpose.self, forKey: .purpose)
        verifiedCaller = try c.decodeIfPresent(SigningCallerIdentity.self, forKey: .verifiedCaller)
        usesDefaultSSHConfig = try c.decodeIfPresent(Bool.self, forKey: .usesDefaultSSHConfig)
        sourceApplication = try c.decodeIfPresent(String.self, forKey: .sourceApplication)
        context = try c.decodeIfPresent(SigningAuditContext.self, forKey: .context)
        chainLink = try c.decodeIfPresent(AuditChainLink.self, forKey: .chainLink)
    }

    /// Returns `targetHost` if stored structurally, or falls back to extracting a `user@host[:port]` token from
    /// legacy `callerChain` entries persisted before `targetHost` was added.
    public var resolvedTargetHost: String? {
        if eventKind != .sshSigning {
            let raw = targetHost?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return raw.isEmpty ? nil : raw
        }
        guard purpose == nil || purpose == .sshLogin else { return nil }
        if let raw = targetHost?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty,
           !raw.contains("<目标主机>")
        {
            return raw
        }
        for segment in callerChain.components(separatedBy: " · ") {
            let trimmed = segment.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.contains("@"),
               !trimmed.contains(" "),
               !trimmed.contains("<目标主机>"),
               !trimmed.hasPrefix("SHA256:")
            {
                return trimmed
            }
        }
        return nil
    }

    public static func parseLoginTarget(_ raw: String) -> (user: String?, host: String, port: Int?)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("<") else { return nil }
        let destination = trimmed.lowercased().hasPrefix("ssh://") ? trimmed.dropFirst(6) : trimmed[...]
        let separator = destination.firstIndex(of: "@")
        let user = separator.map { String(destination[..<$0]) }
        let address = separator.map { destination[destination.index(after: $0)...] } ?? destination
        guard !address.isEmpty, !address.contains("/"), !address.contains("@") else { return nil }

        if address.hasPrefix("[") {
            guard let bracket = address.firstIndex(of: "]") else { return nil }
            let host = String(address.dropFirst()[..<bracket])
            let suffix = address[address.index(after: bracket)...]
            if suffix.isEmpty { return (user, host, nil) }
            guard suffix.first == ":", let port = try? ManagedHost.parsePort(String(suffix.dropFirst())) else { return nil }
            return (user, host, port)
        }
        if let colon = address.firstIndex(of: ":"), colon == address.lastIndex(of: ":") {
            let suffix = address[address.index(after: colon)...]
            guard let port = try? ManagedHost.parsePort(String(suffix)) else { return nil }
            return (user, String(address[..<colon]), port)
        }
        return (user, String(address), nil)
    }

    /// Structured display fields for compact & expanded UI. New entries use the recorded `context`; older ones
    /// fall back to parsing `callerChain`. Both paths share the classification below.
    public var parsedDetail: SigningAuditDetail {
        let recorded: SigningAuditContext
        var targetHost: String?
        if let context {
            recorded = context
            targetHost = resolvedTargetHost
        } else {
            (recorded, targetHost) = legacyContext()
        }

        var actionKind = recorded.actionKind
        var intentSummary = recorded.intentSummary
        var repository = recorded.repository
        var operationDetail = recorded.operationDetail
        let processChain = recorded.processChain.isEmpty && !callerProcess.isEmpty ? [callerProcess] : recorded.processChain

        let trimmedCommand = callerPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let commandLine = trimmedCommand.isEmpty ? nil : trimmedCommand

        if actionKind == .unknown {
            let lowerCmd = (commandLine ?? "").lowercased()
            if recorded.isForwarded {
                actionKind = .forwarded
            } else if lowerCmd.contains("git-receive-pack") {
                actionKind = .gitPush
            } else if lowerCmd.contains("git-upload-pack") {
                actionKind = .gitFetch
            } else if processChain.contains(where: { $0.lowercased() == "git" }) {
                actionKind = .git
            } else if targetHost != nil {
                actionKind = .login
            }
        }

        if let purpose {
            switch purpose {
            case .sshLogin:
                if actionKind == .unknown { actionKind = .login }
            case .gitSignature: actionKind = .gitSignature
            case .fileSignature: actionKind = .fileSignature
            case .other: actionKind = .otherSignature
            }
            if purpose != .sshLogin {
                intentSummary = purpose.label
                targetHost = nil
                repository = nil
                operationDetail = nil
            }
        }

        if intentSummary.isEmpty {
            intentSummary = actionKind.shortTitle
        }

        return SigningAuditDetail(
            actionKind: actionKind,
            isForwarded: recorded.isForwarded,
            intentSummary: intentSummary,
            targetHost: targetHost,
            repository: repository,
            operationDetail: operationDetail,
            hostKeyFingerprint: recorded.hostKeyFingerprint,
            processChain: processChain,
            commandLine: commandLine,
            sourceApplication: sourceApplication
        )
    }

    /// Recovers request facts from the display text that entries stored before `context` existed.
    /// It depends on the exact UI wording those versions wrote, so it must not be changed to follow new copy.
    private func legacyContext() -> (context: SigningAuditContext, targetHost: String?) {
        var context = SigningAuditContext(isForwarded: false, actionKind: .unknown, intentSummary: "", repository: nil,
                                          operationDetail: nil, hostKeyFingerprint: nil, processChain: [])
        var targetHost = resolvedTargetHost
        let segments = callerChain
            .components(separatedBy: " · ")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for segment in segments {
            if segment.contains("Agent 转发") {
                context.isForwarded = true
                continue
            }
            if segment.hasPrefix("主机密钥 ") {
                let fp = String(segment.dropFirst("主机密钥 ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !fp.isEmpty { context.hostKeyFingerprint = fp }
                continue
            }
            if segment.contains(" ← ") {
                context.processChain = segment
                    .components(separatedBy: " ← ")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                continue
            }
            if let prefix = ["仓库：", "仓库:"].first(where: segment.hasPrefix) {
                let repo = String(segment.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !repo.isEmpty { context.repository = repo }
                continue
            }
            if let detectedKind = Self.detectActionKind(fromIntent: segment) {
                if context.actionKind == .unknown { context.actionKind = detectedKind }
                if context.intentSummary.isEmpty { context.intentSummary = segment }
                continue
            }
            if let targetHost, segment == targetHost {
                continue
            }
            if segment.contains("@"), !segment.contains(" "), !segment.hasPrefix("SHA256:") {
                if targetHost == nil { targetHost = segment }
                continue
            }
            if context.processChain.isEmpty, segment == callerProcess {
                context.processChain = [segment]
                continue
            }
            context.operationDetail = context.operationDetail.map { "\($0) · \(segment)" } ?? segment
        }
        return (context, targetHost)
    }

    private static func detectActionKind(fromIntent segment: String) -> SigningAuditActionKind? {
        if segment.contains("推送代码") { return .gitPush }
        if segment.contains("拉取代码") { return .gitFetch }
        if segment.contains("文件传输") { return .transfer }
        if segment.contains("Git SSH 连通测试") { return .gitTest }
        if segment.contains("Git SSH 操作") { return .git }
        if segment.contains("连接服务器并执行命令") { return .remoteCommand }
        if segment.contains("连接服务器") { return .login }
        if segment.contains("SSH 签名请求") { return .unknown }
        return nil
    }
}
