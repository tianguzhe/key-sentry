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
    // MARK: - Zero-Plaintext Migration Wizard Actions

    static func identityPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    func migrationKeyID(for entry: ParsedSSHHostEntry, importedPaths: [String: UUID] = [:]) -> UUID? {
        for identity in entry.identityFiles {
            let path = Self.identityPath(identity)
            if let id = importedPaths[path] { return id }
            if let key = payload.keys.first(where: { $0.sourcePath.map(Self.identityPath) == path }) { return key.id }
        }
        return nil
    }

    func migrateLocalSelection(
        keys: [DiscoveredLocalKey],
        customNames: [String: String] = [:],
        passphrases: [String: String],
        importHosts: Bool,
        onlyHostAliases: Set<String>? = nil,
        previousPaths: [String: UUID] = [:]
    ) async -> LocalMigrationResult {
        clearBanners()
        let session = vaultSessionGeneration
        let revision = takeoverRevision
        return await withBusy {
            var result = LocalMigrationResult()
            result.importedPaths = previousPaths.filter { id in payload.keys.contains { $0.id == id.value } }
            for item in keys {
                guard isUnlocked, session == vaultSessionGeneration else { break }
                let path = item.fileURL.path
                do {
                    let existingIDs = Set(payload.keys.map(\.id))
                    let name = (customNames[path] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let finalName = name.isEmpty ? item.fileName : name
                    let lower = "\(finalName) \(item.metadata.comment)".lowercased()
                    let cat: KeyCategory = lower.contains("git") ? .git : (lower.contains("work") || lower.contains("prod") ? .work : .vps)
                    let pass = passphrases[path]
                    let imported = try await importPrivateKeyFile(
                        url: item.fileURL, passphrase: pass?.isEmpty == false ? pass : nil, name: finalName,
                        category: cat, policy: cat.isHighValue ? .alwaysAsk : .approveForMinutes(5), refreshAfterImport: false
                    )
                    result.importedPaths[Self.identityPath(path)] = imported.key.id
                    if existingIDs.contains(imported.key.id) { result.skippedKeys += 1 }
                    else { result.importedKeys += 1 }
                } catch {
                    result.failedKeys.append(item)
                    result.issues.append("\(item.fileName)：\(error.localizedDescription)")
                }
            }
            if importHosts, isUnlocked, session == vaultSessionGeneration {
                do {
                    let entries = try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false)
                    var seen = Set<String>()
                    let failedPaths = Set(result.failedKeys.map { Self.identityPath($0.fileURL.path) })
                    for entry in entries {
                        let alias = entry.alias.lowercased()
                        guard onlyHostAliases?.contains(alias) ?? true else { continue }
                        seen.insert(alias)
                        if payload.hosts.contains(where: { $0.alias.lowercased() == alias }) {
                            result.skippedHosts += 1
                            continue
                        }
                        do {
                            guard isUnlocked, session == vaultSessionGeneration else { throw VaultError.locked }
                            let keyID = migrationKeyID(for: entry, importedPaths: result.importedPaths)
                            if keyID == nil && entry.identityFiles.contains(where: { failedPaths.contains(Self.identityPath($0)) }) {
                                throw VaultError.ioFailed("关联私钥尚未迁入")
                            }
                            var host = ManagedHost(alias: entry.alias, hostName: entry.hostName, user: entry.user,
                                                   port: entry.port, keyID: keyID, serverAliveInterval: entry.serverAliveInterval,
                                                   serverAliveCountMax: entry.serverAliveCountMax)
                            host.inheritsSSHConfig = true
                            try await updateVault { [host] payload in try payload.saveHost(host) }
                            result.importedHosts += 1
                        } catch {
                            result.failedHostAliases.insert(alias)
                            result.issues.append("主机 \(entry.alias)：\(error.localizedDescription)")
                        }
                    }
                    result.skippedHosts += onlyHostAliases?.subtracting(seen).count ?? 0
                } catch {
                    result.retryHostList = true
                    result.failedHostAliases = onlyHostAliases ?? []
                    result.issues.append("读取 SSH 配置失败：\(error.localizedDescription)")
                }
            }
            guard isUnlocked, session == vaultSessionGeneration else {
                result.issues.append(VaultError.locked.localizedDescription)
                return result
            }
            await syncAgentIdentities()
            guard isCurrent(session) else { return result }
            switch await syncManagedConfig(requested: true, expectedTakeoverRevision: revision) {
            case .saved: break
            case let .savedPendingSync(reason), let .failed(reason): result.issues.append(reason)
            }
            guard isCurrent(session) else { return result }
            await refreshScan()
            return result
        }
    }

    public func shredMigratedLocalFiles(_ keys: [DiscoveredLocalKey]) async {
        clearBanners()
        var deleted = 0
        var errors: [String] = []
        for item in keys where item.alreadyInVault {
            do {
                guard acceptsWorkspaceResult else { throw VaultError.locked }
                guard let snapshot = item.snapshot, let fingerprint = item.metadata.fingerprintSHA256 else {
                    throw VaultError.ioFailed("缺少原文件校验信息，请重新扫描")
                }
                guard let verifiedConfiguration = verifiedMigrationConfiguration(for: item) else {
                    throw VaultError.ioFailed("请先在 Agent 自检中验证此密钥的所有绑定主机。")
                }
                try await store.removeMigratedFile(at: item.fileURL, snapshot: snapshot, fingerprint: fingerprint) {
                    guard try SSHConfigManager.migrationConfigurationFingerprint(preserving: item.fileURL) == verifiedConfiguration else {
                        throw VaultError.ioFailed("SSH 配置已变化，请重新验证主机连接。")
                    }
                }
                deleted += 1
            } catch {
                errors.append("\(item.fileName)：\(error.localizedDescription)")
            }
        }
        await refreshScan()
        if errors.isEmpty {
            statusBanner = "已删除 \(deleted) 个本地明文私钥文件，当前 ~/.ssh/ 残余私钥：\(scanReport.localPrivateKeys.count)"
        } else {
            errorBanner = errors.joined(separator: "；")
        }
    }

    func canShredMigratedFile(_ item: DiscoveredLocalKey) -> Bool {
        verifiedMigrationConfiguration(for: item) != nil
    }

    func verifiedMigrationConfiguration(for item: DiscoveredLocalKey) -> String? {
        guard item.alreadyInVault,
              let fingerprint = item.metadata.fingerprintSHA256,
              let key = payload.keys.first(where: { $0.fingerprintSHA256 == fingerprint }) else { return nil }
        let hosts = payload.hosts.filter { $0.keyID == key.id }
        var configuration: String?
        for host in hosts {
            guard let check = hostChecks[host.id]?[.publicKeyDiagnostic], check.host == host,
                  let verified = check.migrationVerification, verified.fingerprint == fingerprint,
                  configuration == nil || configuration == verified.configuration else { return nil }
            configuration = verified.configuration
        }
        return configuration
    }
}
