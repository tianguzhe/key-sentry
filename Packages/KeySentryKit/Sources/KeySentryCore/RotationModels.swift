import Foundation

public enum RotationTargetKind: String, Codable, Sendable, CaseIterable, Identifiable {
    case managedHost
    case gitService
    case server
    case other

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .managedHost: "托管主机"
        case .gitService: "Git 平台"
        case .server: "外部服务器"
        case .other: "其他目标"
        }
    }

    public var icon: String {
        switch self {
        case .managedHost: "server.rack"
        case .gitService: "chevron.left.forwardslash.chevron.right"
        case .server: "terminal"
        case .other: "checklist"
        }
    }
}

public struct RotationTarget: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var label: String
    public var kind: RotationTargetKind
    public var hostID: UUID?
    public var testHost: String?
    public var testUser: String?
    public var testPort: Int
    public var isCompleted: Bool
    public var completedAt: Date?
    public var verifiedWithNewKey: Bool

    public func matchesEndpoint(of host: ManagedHost) -> Bool {
        testHost?.lowercased() == host.hostName.lowercased() && testUser == host.user && testPort == host.port
    }

    public init(
        id: UUID = UUID(),
        label: String,
        kind: RotationTargetKind,
        hostID: UUID? = nil,
        testHost: String? = nil,
        testUser: String? = nil,
        testPort: Int = 22,
        isCompleted: Bool = false,
        completedAt: Date? = nil,
        verifiedWithNewKey: Bool = false
    ) {
        self.id = id
        self.label = label
        self.kind = kind
        self.hostID = hostID
        self.testHost = testHost
        self.testUser = testUser
        self.testPort = testPort
        self.isCompleted = isCompleted
        self.completedAt = completedAt
        self.verifiedWithNewKey = verifiedWithNewKey
    }
}

public struct KeyRotationPlan: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var oldKeyID: UUID
    public var newKeyID: UUID
    public var targets: [RotationTarget]
    /// Missing in plans built before audit targets were matched by user, host and port.
    public var accountsReconciled: Bool?
    public var createdAt: Date
    public var completedAt: Date?

    public init(
        id: UUID = UUID(),
        oldKeyID: UUID,
        newKeyID: UUID,
        targets: [RotationTarget] = [],
        createdAt: Date = Date(),
        completedAt: Date? = nil
    ) {
        self.id = id
        self.oldKeyID = oldKeyID
        self.newKeyID = newKeyID
        self.targets = targets
        accountsReconciled = true
        self.createdAt = createdAt
        self.completedAt = completedAt
    }

    public var completedCount: Int {
        targets.filter(\.isCompleted).count
    }

    public var totalCount: Int {
        targets.count
    }

    public var isAllCompleted: Bool {
        !targets.isEmpty && completedCount == totalCount
    }

    public func retirementNotes(hosts: [ManagedHost], gitRoutes: [GitIdentityRoute]) -> [String] {
        var notes: [String] = []
        let bound = hosts.filter { $0.keyID == oldKeyID }.count
        if bound > 0 { notes.append("\(bound) 个主机账号仍绑定旧密钥") }
        let routes = gitRoutes.filter { $0.keyID == oldKeyID }.map(\.displayPattern).sorted()
        if !routes.isEmpty { notes.append("仍有 Git 规则使用旧密钥：" + routes.joined(separator: "、")) }
        let unverified = targets.filter { target in
            guard target.verifiedWithNewKey else { return true }
            // Older vaults may hold a verification from before the linked host was edited.
            guard let id = target.hostID, let host = hosts.first(where: { $0.id == id }) else { return false }
            return !target.matchesEndpoint(of: host)
        }.count
        if unverified > 0 { notes.append("\(unverified) 个目标尚未验证新密钥") }
        if targets.isEmpty { notes.append("尚未登记轮换目标") }
        else if !isAllCompleted { notes.append("\(totalCount - completedCount) 个目标尚未完成切换") }
        return notes
    }

    public var progressFraction: Double {
        guard totalCount > 0 else { return 0 }
        return Double(completedCount) / Double(totalCount)
    }

    public var progressText: String {
        totalCount > 0 ? "\(completedCount)/\(totalCount)" : "待添加目标"
    }
}
