import Foundation

public struct VerifiedSSHIdentity: Codable, Sendable, Equatable {
    public let host: String
    public let user: String
    public let port: Int
    public let hostKeyFingerprint: String
    public let keyID: UUID

    public init(host: String, user: String, port: Int, hostKeyFingerprint: String, keyID: UUID) {
        self.host = GitIdentityRoute.normalizeHost(host)
        self.user = user
        self.port = port
        self.hostKeyFingerprint = hostKeyFingerprint
        self.keyID = keyID
    }

    public func matches(host: String, user: String, port: Int) -> Bool {
        self.host == GitIdentityRoute.normalizeHost(host) && self.user == user && self.port == port
    }
}

/// Why an existing backup is worth replacing although it contains every private key.
public enum BackupStaleness: Sendable, Equatable {
    /// Hosts, Git routes or key settings changed since the export.
    case configurationChanged
    case old
}

public struct VaultPayload: Codable, Sendable, Equatable {
    /// Highest payload version this build can read. Version 2 adds `ageIdentities`.
    ///
    /// Builds before age support reject versions above 1 instead of silently dropping unknown fields on the
    /// next save, so a payload holding age identities is written as version 2 to make a downgraded KeySentry
    /// refuse it rather than lose those keys. Payloads without age identities stay at version 1 so a downgrade
    /// still works for users who never used the feature.
    public static let currentVersion = 2

    public var version: Int
    public var keys: [ManagedSSHKey]
    public var hosts: [ManagedHost]
    public var gitRoutes: [GitIdentityRoute]
    public var auditLog: [SigningAuditEntry]
    public var verifiedSSHIdentities: [VerifiedSSHIdentity]
    public var rotationPlans: [KeyRotationPlan]
    public var updatedAt: Date
    /// When this vault was last exported as a `.keysentry` backup; nil if never (including vaults predating this).
    public var lastBackupAt: Date?
    /// Every key that has been in an exported backup. Private keys exist only in the vault, so a key missing here
    /// is lost for good if this Mac or the master password is lost.
    public var backedUpKeyIDs: Set<UUID>
    /// When something a backup restores (see `hasSameBackupContent`) last changed; nil in vaults that have not
    /// changed since this was introduced. Optional metadata: older builds ignore and drop it.
    public var configurationChangedAt: Date?
    /// age post-quantum identities. Their IDs share `backedUpKeyIDs` with SSH keys (UUIDs never collide).
    public var ageIdentities: [ManagedAgeIdentity]

    public var keysMissingFromBackup: [ManagedSSHKey] { keys.filter { !backedUpKeyIDs.contains($0.id) } }
    public var ageIdentitiesMissingFromBackup: [ManagedAgeIdentity] {
        ageIdentities.filter { !backedUpKeyIDs.contains($0.id) }
    }

    /// Names of every SSH key and age identity that no exported backup contains.
    public var namesMissingFromBackup: [String] {
        keysMissingFromBackup.map(\.name) + ageIdentitiesMissingFromBackup.map(\.name)
    }

    /// Edits tend to come in bursts, so a recent backup is not reported right after the next edit.
    static let changedBackupGracePeriod: TimeInterval = 7 * 86400
    static let maxBackupAge: TimeInterval = 30 * 86400

    /// Nil also when there is no backup or a key is missing from it: those have their own, more urgent reminder.
    public func backupStaleness(at now: Date = Date()) -> BackupStaleness? {
        guard let lastBackupAt, namesMissingFromBackup.isEmpty else { return nil }
        let age = now.timeIntervalSince(lastBackupAt)
        if let configurationChangedAt, configurationChangedAt > lastBackupAt, age >= Self.changedBackupGracePeriod {
            return .configurationChanged
        }
        return age >= Self.maxBackupAge ? .old : nil
    }

    /// Whether a backup of `other` would restore the same keys, hosts and routes. Ignores what changes through mere
    /// use (last use, observed services, rotation progress) and the display order.
    func hasSameBackupContent(as other: VaultPayload) -> Bool {
        func keyContent(_ keys: [ManagedSSHKey]) -> [UUID: ManagedSSHKey] {
            Dictionary(keys.map { key in
                var copy = key
                copy.lastUsedAt = nil
                copy.updatedAt = .distantPast
                copy.dismissedObservedServices = []
                return (key.id, copy)
            }, uniquingKeysWith: { first, _ in first })
        }
        func byID<T: Identifiable>(_ items: [T]) -> [T.ID: T] {
            Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        }
        return keyContent(keys) == keyContent(other.keys)
            && byID(hosts) == byID(other.hosts)
            && byID(gitRoutes) == byID(other.gitRoutes)
            && byID(ageIdentities) == byID(other.ageIdentities)
    }

    /// The version written to disk: 2 only when the payload holds data older builds cannot represent.
    var requiredVersion: Int { ageIdentities.isEmpty ? 1 : 2 }

    /// IDs of every SSH key and age identity.
    public var allKeyIDs: Set<UUID> { Set(keys.map(\.id)).union(ageIdentities.map(\.id)) }

    /// - Parameter keyIDs: what the exported file holds, as returned by `VaultStore.exportEncryptedBundle`. Not
    ///   necessarily the current keys: one may have been added since the export read the vault.
    public mutating func recordBackup(of keyIDs: Set<UUID>, at date: Date) {
        lastBackupAt = date
        backedUpKeyIDs.formUnion(keyIDs)
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case keys
        case hosts
        case gitRoutes
        case auditLog
        case verifiedSSHIdentities
        case rotationPlans
        case updatedAt
        case lastBackupAt
        case backedUpKeyIDs
        case configurationChangedAt
        case ageIdentities
    }

    public init(
        version: Int = 1,
        keys: [ManagedSSHKey] = [],
        hosts: [ManagedHost] = [],
        gitRoutes: [GitIdentityRoute] = [],
        auditLog: [SigningAuditEntry] = [],
        verifiedSSHIdentities: [VerifiedSSHIdentity] = [],
        rotationPlans: [KeyRotationPlan] = [],
        updatedAt: Date = Date(),
        lastBackupAt: Date? = nil,
        backedUpKeyIDs: Set<UUID> = [],
        ageIdentities: [ManagedAgeIdentity] = []
    ) {
        self.version = version
        self.keys = keys
        self.hosts = hosts
        self.gitRoutes = gitRoutes
        self.auditLog = auditLog
        self.verifiedSSHIdentities = verifiedSSHIdentities
        self.rotationPlans = rotationPlans
        self.updatedAt = updatedAt
        self.lastBackupAt = lastBackupAt
        self.backedUpKeyIDs = backedUpKeyIDs
        self.ageIdentities = ageIdentities
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedVersion = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
        guard (0 ... Self.currentVersion).contains(decodedVersion) else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: c,
                debugDescription: "不支持的保险库数据版本 \(decodedVersion)"
            )
        }
        version = max(decodedVersion, 1)
        keys = try c.decodeIfPresent([ManagedSSHKey].self, forKey: .keys) ?? []
        hosts = try c.decodeIfPresent([ManagedHost].self, forKey: .hosts) ?? []
        gitRoutes = try c.decodeIfPresent([GitIdentityRoute].self, forKey: .gitRoutes) ?? []
        auditLog = try c.decodeIfPresent([SigningAuditEntry].self, forKey: .auditLog) ?? []
        verifiedSSHIdentities = try Array((c.decodeIfPresent([VerifiedSSHIdentity].self, forKey: .verifiedSSHIdentities) ?? []).prefix(100))
        rotationPlans = try c.decodeIfPresent([KeyRotationPlan].self, forKey: .rotationPlans) ?? []
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
        lastBackupAt = try c.decodeIfPresent(Date.self, forKey: .lastBackupAt)
        backedUpKeyIDs = try c.decodeIfPresent(Set<UUID>.self, forKey: .backedUpKeyIDs) ?? []
        configurationChangedAt = try c.decodeIfPresent(Date.self, forKey: .configurationChangedAt)
        ageIdentities = try c.decodeIfPresent([ManagedAgeIdentity].self, forKey: .ageIdentities) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(requiredVersion, forKey: .version)
        try c.encode(keys, forKey: .keys)
        try c.encode(hosts, forKey: .hosts)
        try c.encode(gitRoutes, forKey: .gitRoutes)
        try c.encode(auditLog, forKey: .auditLog)
        try c.encode(verifiedSSHIdentities, forKey: .verifiedSSHIdentities)
        try c.encode(rotationPlans, forKey: .rotationPlans)
        try c.encode(updatedAt, forKey: .updatedAt)
        try c.encodeIfPresent(lastBackupAt, forKey: .lastBackupAt)
        try c.encode(backedUpKeyIDs, forKey: .backedUpKeyIDs)
        try c.encodeIfPresent(configurationChangedAt, forKey: .configurationChangedAt)
        // Omitted when empty so version-1 payloads stay byte-compatible with what older builds wrote.
        if !ageIdentities.isEmpty { try c.encode(ageIdentities, forKey: .ageIdentities) }
    }
}

public struct AuditHostDraft: Sendable, Identifiable {
    public let id: UUID
    public let originalHost: String
    public let alias: String
    public var hostName: String
    public let user: String
    public var port: Int?
    public let keyID: UUID
}

public extension VaultPayload {
    func hostDraft(from entry: SigningAuditEntry, defaultUser: String) -> AuditHostDraft? {
        guard entry.purpose == .sshLogin, !entry.parsedDetail.isForwarded,
              [.approvedOnce, .approvedCached, .approvedAuto].contains(entry.decision),
              let keyID = entry.keyID, keys.contains(where: { $0.id == keyID }),
              let target = entry.resolvedTargetHost, let endpoint = SigningAuditEntry.parseLoginTarget(target) else { return nil }
        let user = endpoint.user ?? defaultUser
        let normalized = GitIdentityRoute.normalizeHost(endpoint.host)
        guard !hosts.contains(where: {
            $0.alias.caseInsensitiveCompare(endpoint.host) == .orderedSame
                || (GitIdentityRoute.normalizeHost($0.hostName) == normalized && $0.user == user && $0.port == endpoint.port)
        }) else { return nil }
        let alias = GitHostCatalog.suggestedAlias(forHost: endpoint.host.replacingOccurrences(of: ":", with: "-"))
        let recorded = ManagedHost(alias: alias, hostName: endpoint.host, user: user, port: endpoint.port ?? 22, keyID: keyID)
        guard (try? recorded.validate()) != nil else { return nil }
        return AuditHostDraft(id: entry.id, originalHost: endpoint.host, alias: alias, hostName: "", user: user,
                              port: endpoint.port, keyID: keyID)
    }

    mutating func rememberVerifiedSSHIdentity(_ identity: VerifiedSSHIdentity) {
        guard !identity.host.isEmpty, !identity.user.isEmpty, (1 ... 65535).contains(identity.port),
              identity.hostKeyFingerprint.hasPrefix("SHA256:"),
              keys.contains(where: { $0.id == identity.keyID }) else { return }
        verifiedSSHIdentities.removeAll { $0.matches(host: identity.host, user: identity.user, port: identity.port) }
        verifiedSSHIdentities = [identity] + verifiedSSHIdentities.filter { previous in
            keys.contains { $0.id == previous.keyID }
        }.prefix(99)
    }

    func gitRouteConflict(for route: GitIdentityRoute) -> String? {
        guard let other = gitRoutes.first(where: { $0.id != route.id && $0.routeKey == route.routeKey }) else { return nil }
        let name = keys.first { $0.id == other.keyID }?.name ?? "已移除的密钥"
        return "「\(other.displayPattern)」已绑定「\(name)」。请改用其他路径，或编辑已有规则。"
    }

    mutating func saveGitRoute(_ route: GitIdentityRoute, editing: Bool) throws {
        try route.validate()
        guard keys.contains(where: { $0.id == route.keyID }) else { throw VaultError.ioFailed("所选密钥已被删除") }
        if let conflict = gitRouteConflict(for: route) { throw VaultError.ioFailed(conflict) }
        if let index = gitRoutes.firstIndex(where: { $0.id == route.id }) {
            gitRoutes[index] = route
        } else if editing {
            throw VaultError.ioFailed("这条规则已被删除")
        } else {
            gitRoutes.append(route)
        }
    }

    /// Reorder only visible rows so a filtered move preserves the positions of hidden hosts.
    mutating func moveHost(_ id: UUID, relativeTo anchor: UUID, after: Bool, visibleIDs: Set<UUID>) {
        guard id != anchor else { return }
        let slots = hosts.indices.filter { visibleIDs.contains(hosts[$0].id) }
        var visible = slots.map { hosts[$0] }
        guard let source = visible.firstIndex(where: { $0.id == id }),
              let target = visible.firstIndex(where: { $0.id == anchor }) else { return }
        let moving = visible.remove(at: source)
        let insertion = target - (source < target ? 1 : 0) + (after ? 1 : 0)
        visible.insert(moving, at: insertion)
        for (slot, host) in zip(slots, visible) { hosts[slot] = host }
    }

    func matchingHosts(for target: ManagedHost) -> [ManagedHost] {
        hosts.filter { $0.hostName.caseInsensitiveCompare(target.hostName) == .orderedSame && $0.port == target.port && $0.user == target.user }
    }

    func takeoverHost(for target: ManagedHost, selectedAlias: String?) throws -> ManagedHost {
        let matches = matchingHosts(for: target)
        if let selectedAlias {
            if let existing = matches.first(where: { $0.alias.caseInsensitiveCompare(selectedAlias) == .orderedSame }) { return existing }
        } else {
            guard matches.count <= 1 else { throw VaultError.ioFailed("此账号有多个主机别名，请选择要接管的别名") }
            if let existing = matches.first { return existing }
        }
        var host = target
        host.alias = selectedAlias ?? target.alias
        if let conflict = aliasConflict(for: host.alias, excluding: nil) { throw conflict }
        try host.validate()
        return host
    }

    func aliasConflict(for alias: String, excluding id: UUID?) -> HostValidationError? {
        guard let other = hosts.first(where: { $0.id != id && $0.alias.caseInsensitiveCompare(alias) == .orderedSame }) else { return nil }
        return .duplicateAlias(alias, "\(other.user)@\(other.hostName):\(other.port)")
    }

    mutating func saveHost(_ host: ManagedHost, now: Date = Date()) throws {
        try host.validate()
        if let error = aliasConflict(for: host.alias, excluding: host.id) { throw error }
        if let index = hosts.firstIndex(where: { $0.id == host.id }) { hosts[index] = host }
        else { hosts.append(host) }

        for pi in rotationPlans.indices {
            let newID = rotationPlans[pi].newKeyID
            for ti in rotationPlans[pi].targets.indices {
                var target = rotationPlans[pi].targets[ti]
                guard target.kind == .managedHost else { continue }
                let sameAccount = target.matchesEndpoint(of: host)
                // A linked target belongs to its host ID even when two aliases share an endpoint.
                if let linkedID = target.hostID {
                    guard linkedID == host.id else { continue }
                } else {
                    guard sameAccount,
                          hosts.filter({ target.matchesEndpoint(of: $0) }).count == 1 else { continue }
                }
                target.hostID = host.id
                target.testHost = host.hostName
                target.testUser = host.user
                target.testPort = host.port
                target.label = host.alias
                target.isCompleted = host.keyID == newID
                target.completedAt = target.isCompleted ? (target.completedAt ?? now) : nil
                if !sameAccount || !target.isCompleted { target.verifiedWithNewKey = false }
                rotationPlans[pi].targets[ti] = target
            }
            rotationPlans[pi].completedAt = rotationPlans[pi].isAllCompleted ? now : nil
        }
    }
}
