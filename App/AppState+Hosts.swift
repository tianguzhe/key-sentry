import Foundation
import KeySentryAudit
import KeySentryCore

@MainActor
public extension AppState {
    // MARK: - Reverse Key -> Hosts / SSH Services Lookup

    func boundHosts(for keyID: UUID) -> [ManagedHost] {
        payload.hosts
            .filter { $0.keyID == keyID }
            .sorted { $0.alias.localizedCaseInsensitiveCompare($1.alias) == .orderedAscending }
    }

    func gitRoutes(for keyID: UUID) -> [GitIdentityRoute] {
        payload.gitRoutes
            .filter { $0.keyID == keyID }
            .sorted(by: Self.gitRouteSortOrder)
    }

    var sortedGitRoutes: [GitIdentityRoute] {
        payload.gitRoutes.sorted(by: Self.gitRouteSortOrder)
    }

    internal static func gitRouteSortOrder(_ lhs: GitIdentityRoute, _ rhs: GitIdentityRoute) -> Bool {
        if lhs.normalizedHost != rhs.normalizedHost {
            return lhs.normalizedHost < rhs.normalizedHost
        }
        if lhs.isHostDefault != rhs.isHostDefault {
            return !lhs.isHostDefault
        }
        return lhs.normalizedPathPrefix < rhs.normalizedPathPrefix
    }

    internal func upsertGitRoute(_ route: GitIdentityRoute, editing: Bool) async -> ConfigurationSaveResult {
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

    func deleteGitRoute(_ routeID: UUID) async {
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
    func recentExternalServices(for keyID: UUID, includingDismissed: Bool = false) -> [KeyObservedService] {
        let dismissed = includingDismissed ? [] : payload.keys.first(where: { $0.id == keyID })?.dismissedObservedServices ?? []
        return Self.observedServices(for: keyID, hosts: payload.hosts, routes: payload.gitRoutes, entries: auditEntries, dismissed: Set(dismissed))
    }

    internal nonisolated static func observedServices(for keyID: UUID, hosts: [ManagedHost], routes: [GitIdentityRoute], entries: [SigningAuditEntry],
                                                      dismissed: Set<String> = []) -> [KeyObservedService]
    {
        let routedHosts = Set(routes.filter { $0.keyID == keyID }.map(\.normalizedHost))
        let boundAccounts = Set(hosts.filter { $0.keyID == keyID }.map { "\($0.user)@\($0.hostName.lowercased()):\($0.port)" })
        let hostByAlias = Dictionary(
            hosts.map { ($0.alias.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var grouped: [String: KeyObservedService] = [:]
        for entry in entries where entry.keyID == keyID {
            guard entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto,
                  let raw = entry.resolvedTargetHost,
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

    /// Latest signing requests addressed to `host`, by its alias or by its exact account, address and port.
    func recentSignings(for host: ManagedHost) -> [SigningAuditRun] {
        let matching = auditEntries.lazy.filter { entry in
            guard entry.eventKind == .sshSigning, let raw = entry.resolvedTargetHost,
                  let target = SigningAuditEntry.parseLoginTarget(raw) else { return false }
            let name = target.host.lowercased()
            return name == host.alias.lowercased()
                || (name == host.hostName.lowercased() && (target.port ?? 22) == host.port && target.user.map { $0 == host.user } ?? true)
        }
        return SigningAuditRun.runs(from: matching, limit: 5)
    }

    internal func repairLegacyRotationAccounts() async {
        guard payload.rotationPlans.contains(where: { $0.accountsReconciled != true }) else { return }
        let snapshot = auditEntries
        do { try await updateVault { _ = Self.reconcileRotationAccounts(in: &$0, auditEntries: snapshot, newEntries: []) } }
        catch { errorBanner = error.localizedDescription }
    }

    @discardableResult
    internal nonisolated static func reconcileRotationAccounts(
        in payload: inout VaultPayload,
        auditEntries: [SigningAuditEntry],
        newEntries: [SigningAuditEntry]
    ) -> Bool {
        var changed = false
        for index in payload.rotationPlans.indices {
            let plan = payload.rotationPlans[index]
            let entries = plan.accountsReconciled == true ? newEntries : auditEntries
            let services = observedServices(for: plan.oldKeyID, hosts: payload.hosts, routes: payload.gitRoutes, entries: entries)
            for service in services {
                let listed = plan.targets.contains { target in
                    target.testHost?.lowercased() == service.host.lowercased()
                        && target.testUser == service.user && target.testPort == service.port
                }
                if !listed {
                    payload.rotationPlans[index].targets.append(service.rotationTarget)
                    payload.rotationPlans[index].completedAt = nil
                    changed = true
                }
            }
            if payload.rotationPlans[index].accountsReconciled != true {
                payload.rotationPlans[index].accountsReconciled = true
                changed = true
            }
        }
        return changed
    }

    func dismissObservedService(_ serviceID: String, for keyID: UUID) async {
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

    func dismissAllObservedServices(for keyID: UUID) async {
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

    func bindHost(_ hostID: UUID, to keyID: UUID) async {
        guard var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = keyID
        let saved = await upsertHost(host)
        if saved == .saved, let key = payload.keys.first(where: { $0.id == keyID }) {
            statusBanner = "已将主机「\(host.alias)」绑定到密钥「\(key.name)」"
        }
    }

    func unbindHost(_ hostID: UUID) async {
        guard var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = nil
        let saved = await upsertHost(host)
        if saved == .saved {
            statusBanner = "已解除主机「\(host.alias)」的密钥绑定"
        }
    }
}
