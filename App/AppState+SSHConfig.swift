import Foundation
import KeySentryAudit
import KeySentryCore
import ServiceManagement

@MainActor
extension AppState {
    // MARK: - Host & SSH Config Takeover

    @discardableResult
    func upsertHost(_ host: ManagedHost, enableTakeover: Bool = false) async -> ConfigurationSaveResult {
        clearBanners()
        let session = vaultSessionGeneration
        let revision = takeoverRevision
        do {
            let changed = payload.hosts.first { $0.id == host.id } != host
            try await updateVault { try $0.saveHost(host) }
            await syncAgentIdentities()
            guard acceptsWorkspaceResult else { return .failed(VaultError.locked.localizedDescription) }
            if changed { hostChecks[host.id] = nil; remoteAuditReports[host.id] = nil }
            selectedHostID = host.id
            let configuration = await syncManagedConfig(requested: enableTakeover, expectedTakeoverRevision: revision)
            guard isCurrent(session) else { return .failed(VaultError.locked.localizedDescription) }
            if case .savedPendingSync = configuration {
                statusBanner = "主机「\(host.alias)」已保存到保险库"
                return configuration
            }
            if configuration == .saved {
                statusBanner = enableTakeover && hasManagedSSHConfig && revision == takeoverRevision
                    ? "已生成「\(host.alias)」的托管 SSH 配置" : "已保存主机「\(host.alias)」配置"
            }
            return configuration
        } catch {
            errorBanner = error.localizedDescription
            return .failed(error.localizedDescription)
        }
    }

    @discardableResult
    func retryConfigSync() async -> Bool {
        await syncManagedConfig(requested: true) == .saved
    }

    func syncManagedConfig(requested: Bool, expectedTakeoverRevision: UInt64? = nil) async -> ConfigurationSaveResult {
        let session = vaultSessionGeneration
        let revision = expectedTakeoverRevision ?? takeoverRevision
        return await serializeManagedConfigOperation { [self] in
            guard isCurrent(session) else {
                return .failed(VaultError.locked.localizedDescription)
            }
            if requested, revision != takeoverRevision, !hasManagedSSHConfig {
                return .savedPendingSync("托管 SSH 配置已停用，请在设置中重新接入。")
            }
            let mayCreate = requested && revision == takeoverRevision
            guard mayCreate || hasManagedSSHConfig || configSyncError != nil else { return .saved }
            do {
                let status = try await writeManagedSSHConfig()
                applyManagedConfigStatus(status)
                guard isCurrent(session) else {
                    return .failed(VaultError.locked.localizedDescription)
                }
                configSyncError = nil
                return .saved
            } catch {
                guard isCurrent(session) else {
                    return .failed(VaultError.locked.localizedDescription)
                }
                let reason = "SSH 配置同步失败：\(error.localizedDescription)"
                configSyncError = reason
                return .savedPendingSync(reason)
            }
        }
    }

    func moveHost(_ id: UUID, relativeTo anchor: UUID, after: Bool, visibleIDs: Set<UUID>) async {
        guard id != anchor else { return }
        do {
            try await updateVault { $0.moveHost(id, relativeTo: anchor, after: after, visibleIDs: visibleIDs) }
        } catch { errorBanner = "保存主机顺序失败：\(error.localizedDescription)" }
    }

    public func deleteHost(_ hostID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.hosts.removeAll { $0.id == hostID }
                for pi in p.rotationPlans.indices {
                    for ti in p.rotationPlans[pi].targets.indices where p.rotationPlans[pi].targets[ti].hostID == hostID {
                        p.rotationPlans[pi].targets[ti].hostID = nil
                    }
                }
            }
            hostChecks[hostID] = nil
            remoteAuditReports[hostID] = nil
            if selectedHostID == hostID { selectedHostID = payload.hosts.first?.id }
            await syncAgentState()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    /// What connecting (or disconnecting) ssh would change in the user's own config, for review. Nothing is written.
    func planSSHInclude(removing: Bool) async throws -> SSHIncludeChange? {
        try await Self.performManagedConfigIO {
            try removing ? SSHConfigManager.planIncludeRemoval() : SSHConfigManager.planIncludeInstall()
        }
    }

    /// Generates the managed snippet and applies the edit of `~/.ssh/config` the user just reviewed.
    /// - Parameter change: nil when the Include is already there or will be added by hand.
    /// - Returns: the backup of the previous config, if one was edited.
    func connectSSH(_ change: SSHIncludeChange?) async throws -> URL? {
        try await editSSHConnection { [self] in
            // The review names both files, so an existing wildcard Include may start loading the snippet right away.
            try await applyManagedConfigStatus(writeManagedSSHConfig(allowWildcardActivation: true))
            configSyncError = nil
            let backup = try await Self.performManagedConfigIO { try change.flatMap { try SSHConfigManager.applyIncludeChange($0) } }
            refreshAgentConflicts()
            return backup
        }
    }

    /// Removes the Include first: if that fails, ssh keeps working with the snippet still in place.
    func disconnectSSH(_ change: SSHIncludeChange?) async throws -> URL? {
        try await editSSHConnection { [self] in
            let backup = try await Self.performManagedConfigIO {
                let backup = try change.flatMap { try SSHConfigManager.applyIncludeChange($0) }
                try SSHConfigManager.disableTakeover()
                return backup
            }
            takeoverRevision &+= 1
            configSyncError = nil
            // Require explicit opt-in to the fallback when the snippet is generated again.
            isGlobalAgentEnabled = false
            UserDefaults.standard.set(false, forKey: Self.globalAgentDefaultsKey)
            return backup
        }
    }

    private func editSSHConnection(_ work: @escaping @MainActor () async throws -> URL?) async throws -> URL? {
        let session = vaultSessionGeneration
        return try await serializeManagedConfigOperation { [self] () async -> Result<URL?, any Error> in
            guard isCurrent(session) else { return .failure(VaultError.locked) }
            clearBanners()
            let result: Result<URL?, any Error>
            do { result = try await .success(work()) } catch { result = .failure(error) }
            // Part of the work may have been done even when it failed.
            refreshManagedSSHConfigStatus()
            return result
        }.get()
    }

    typealias ManagedConfigStatus = (available: Bool, included: Bool, gitRouteConflicts: [String: [AgentConflict]])
    nonisolated static let managedConfigQueue = DispatchQueue(label: "app.keysentry.managed-config", qos: .userInitiated)

    /// Serialize the decision and published result as well as the file write.
    func serializeManagedConfigOperation<T: Sendable>(_ work: @escaping @MainActor () async -> T) async -> T {
        let previous = managedConfigOperation
        let operation = Task {
            await previous?.value
            return await work()
        }
        managedConfigOperation = Task { _ = await operation.value }
        return await operation.value
    }

    nonisolated static func performManagedConfigIO<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            managedConfigQueue.async { continuation.resume(with: Result(catching: work)) }
        }
    }

    func writeManagedSSHConfig(allowWildcardActivation: Bool = false,
                               globalAgent: Bool? = nil) async throws -> ManagedConfigStatus
    {
        let keys = payload.keys.map { key in
            var metadata = key
            metadata.privateKeyOpenSSH = Data()
            return metadata
        }
        let hosts = payload.hosts
        let routes = payload.gitRoutes
        let fallbackAgent = globalAgent ?? isGlobalAgentEnabled
        return try await Self.performManagedConfigIO {
            try SSHConfigManager.syncManagedConfig(
                keys: keys, hosts: hosts, gitRoutes: routes,
                enableGlobalIdentityAgent: fallbackAgent, allowWildcardActivation: allowWildcardActivation
            )
            return Self.loadManagedConfigStatus(routeHosts: Set(routes.map(\.normalizedHost)))
        }
    }

    nonisolated static func loadManagedConfigStatus(routeHosts: Set<String>) -> ManagedConfigStatus {
        let status = SSHConfigManager.managedConfigStatus()
        let conflicts: [String: [AgentConflict]]
        do {
            conflicts = try SSHConfigManager.gitRoutingConflicts(hosts: routeHosts)
        } catch {
            // Unreadable config: routing stays paused for every host (as the managed snippet does), with the reason.
            let unreadable = AgentConflict(location: "SSH 配置", detail: "无法读取：\(error.localizedDescription)")
            conflicts = Dictionary(uniqueKeysWithValues: routeHosts.map { ($0, [unreadable]) })
        }
        return (status.available, status.included, conflicts)
    }

    func applyManagedConfigStatus(_ status: ManagedConfigStatus) {
        managedConfigStatusRevision &+= 1
        managedSSHConfigStatus = (status.available, status.included)
        gitRouteConflicts = status.gitRouteConflicts
    }

    func refreshManagedSSHConfigStatus() {
        let routeHosts = Set(payload.gitRoutes.map(\.normalizedHost))
        applyManagedConfigStatus(Self.loadManagedConfigStatus(routeHosts: routeHosts))
    }

    /// Changes the global fallback. While locked only the preference is saved: the payload is empty
    /// then, and rewriting the managed config would drop every managed host. It is applied on the next unlock.
    public func setGlobalAgent(_ enabled: Bool) async {
        let session = vaultSessionGeneration
        await serializeManagedConfigOperation { [self] in
            guard !isLocking, session == vaultSessionGeneration else { return }
            clearBanners()
            do {
                if acceptsWorkspaceResult, hasManagedSSHConfig {
                    let status = try await writeManagedSSHConfig(globalAgent: enabled)
                    applyManagedConfigStatus(status)
                }
                isGlobalAgentEnabled = enabled
                UserDefaults.standard.set(enabled, forKey: Self.globalAgentDefaultsKey)
                guard session == vaultSessionGeneration else { return }
                statusBanner = enabled
                    ? "已在托管配置中设为默认 SSH Agent"
                    : "已移除托管配置中的默认 SSH Agent"
            } catch {
                guard session == vaultSessionGeneration else { return }
                errorBanner = "切换默认 SSH Agent 失败：\(error.localizedDescription)"
            }
        }
    }

    public func refreshAgentConflicts() {
        agentConflicts = SSHConfigManager.detectAgentConflicts()
    }

    /// Registers/unregisters KeySentry as a login item. Only ever called from an explicit user toggle.
    public func setLaunchAtLogin(_ enabled: Bool) {
        clearBanners()
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            errorBanner = "设置登录时启动失败：\(error.localizedDescription)"
        }
        launchAtLoginStatus = SMAppService.mainApp.status
        if launchAtLoginStatus == .requiresApproval {
            statusBanner = "请在「系统设置 › 通用 › 登录项」中允许 KeySentry"
            SMAppService.openSystemSettingsLoginItems()
        }
    }
}
