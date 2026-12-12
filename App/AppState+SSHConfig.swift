import AppKit
import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import Observation
import ServiceManagement
import SwiftUI
import UserNotifications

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
                return .savedPendingSync("托管 SSH 配置已停用，请在 Agent 设置中重新生成。")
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

    public func toggleTakeover(_ enable: Bool, allowWildcardActivation: Bool = false) async {
        guard acceptsWorkspaceResult else { return }
        let session = vaultSessionGeneration
        await serializeManagedConfigOperation { [self] in
            guard isCurrent(session) else { return }
            clearBanners()
            do {
                if enable {
                    if !hasManagedSSHConfig, !allowWildcardActivation, try await Self.performManagedConfigIO({
                        try SSHConfigManager.hasWildcardManagedInclude()
                    }) {
                        guard isCurrent(session) else { return }
                        confirmWildcardActivation = true
                        return
                    }
                    guard isCurrent(session) else { return }
                    let status = try await writeManagedSSHConfig(allowWildcardActivation: allowWildcardActivation)
                    applyManagedConfigStatus(status)
                    configSyncError = nil
                    guard isCurrent(session) else { return }
                    statusBanner = "已生成托管 SSH 配置。请在 Agent 设置里复制 Include，粘贴到 ~/.ssh/config 的第一行。"
                } else {
                    let routeHosts = Set(payload.gitRoutes.map(\.normalizedHost))
                    let status = try await Self.performManagedConfigIO {
                        try SSHConfigManager.disableTakeover()
                        return Self.loadManagedConfigStatus(routeHosts: routeHosts)
                    }
                    applyManagedConfigStatus(status)
                    takeoverRevision &+= 1
                    configSyncError = nil
                    // Require explicit opt-in to the fallback when the snippet is generated again.
                    isGlobalAgentEnabled = false
                    UserDefaults.standard.set(false, forKey: Self.globalAgentDefaultsKey)
                    guard isCurrent(session) else { return }
                    statusBanner = "已移除 KeySentry 托管配置。可以在 SSH 配置中自行清理对应的 Include。"
                }
            } catch {
                guard isCurrent(session) else { return }
                errorBanner = error.localizedDescription
            }
        }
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

    func copyManagedSSHInclude() {
        refreshManagedSSHConfigStatus()
        guard hasManagedSSHConfig else {
            errorBanner = "尚无可载入的 KeySentry 托管配置。"
            return
        }
        noteVaultActivity()
        WorkspaceClipboard.copy(SSHConfigManager.managedIncludeDirective())
        statusBanner = "已复制 Include。请粘贴到 ~/.ssh/config 的第一行（任何 Host 段之前），否则只对其上方的 Host 生效。"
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
                errorBanner = "切换全局接管失败：\(error.localizedDescription)"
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
