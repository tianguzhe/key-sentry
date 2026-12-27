import Foundation

/// High-level SSH integration scope shown to the user, collapsing managed Include status and the optional
/// fallback `Host *` IdentityAgent into one clear mental model.
public enum SSHConnectionMode: String, CaseIterable, Equatable, Sendable {
    case disconnected
    case managedOnly
    case allConnections

    public static func current(isSSHConnected: Bool, isGlobalAgentEnabled: Bool) -> SSHConnectionMode {
        guard isSSHConnected else { return .disconnected }
        return isGlobalAgentEnabled ? .allConnections : .managedOnly
    }

    public var title: String {
        switch self {
        case .disconnected: "未接入"
        case .managedOnly: "仅已配置的主机与 Git 路由"
        case .allConnections: "所有 SSH 连接（默认 Agent）"
        }
    }

    public var detail: String {
        switch self {
        case .disconnected: "ssh 和 git 暂不使用保险库中的密钥。"
        case .managedOnly: "仅对 KeySentry 管理的 SSH 主机和 Git 路径路由生效。"
        case .allConnections: "为所有未指定其他 Agent 的 SSH 连接提供 KeySentry。"
        }
    }
}

/// Decides which connectivity check a host's primary "测试连接" action should run so normal verification also
/// satisfies zero-plaintext migration verification whenever SSH integration is already active.
public enum HostTestStrategy: Equatable, Sendable {
    /// Runs `ssh` through the active `~/.ssh/config` with public-key diagnostics and records migration
    /// verification when the bound vault key authenticates through KeySentry.
    case configuredWithMigrationCheck
    /// Directly probes the remote server with the bound vault key (used before SSH is connected).
    case directKeyAuth
    /// Runs a plain configured login check when neither SSH integration nor a bound key is present.
    case configuredLoginOnly

    public static func recommended(isSSHConnected: Bool, hasBoundKey: Bool) -> HostTestStrategy {
        if isSSHConnected {
            return .configuredWithMigrationCheck
        }
        return hasBoundKey ? .directKeyAuth : .configuredLoginOnly
    }
}

/// Summary badge counts for the unified Security Center (risk audit, migration, and vault backup).
public struct SecurityCenterSummary: Equatable, Sendable {
    public let riskIssueCount: Int
    public let pendingLocalKeyCount: Int
    public let unbackedKeyCount: Int

    public var needsAttention: Bool {
        riskIssueCount > 0 || pendingLocalKeyCount > 0 || unbackedKeyCount > 0
    }

    public init(criticalCount: Int, warningCount: Int, pendingLocalKeyCount: Int, unbackedKeyCount: Int) {
        riskIssueCount = max(0, criticalCount) + max(0, warningCount)
        self.pendingLocalKeyCount = max(0, pendingLocalKeyCount)
        self.unbackedKeyCount = max(0, unbackedKeyCount)
    }
}
