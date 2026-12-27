import Foundation
import KeySentryAudit
import KeySentryCore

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
            var preparedKeys: [(item: DiscoveredLocalKey, request: ImportedKeyRequest)] = []
            var existingFingerprints = Set(payload.keys.map(\.fingerprintSHA256))
            for item in keys {
                guard isUnlocked, session == vaultSessionGeneration else { break }
                let path = item.fileURL.path
                do {
                    let name = (customNames[path] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let finalName = name.isEmpty ? item.fileName : name
                    let lower = "\(finalName) \(item.metadata.comment)".lowercased()
                    let cat: KeyCategory = lower.contains("git") ? .git : (lower.contains("work") || lower.contains("prod") ? .work : .vps)
                    let pass = passphrases[path]
                    let parsed = try await parsePrivateKeyFile(at: item.fileURL, passphrase: pass?.isEmpty == false ? pass : nil)
                    preparedKeys.append((item, ImportedKeyRequest(
                        material: parsed.material,
                        certificate: parsed.certificate,
                        name: finalName,
                        category: cat,
                        policy: cat.isHighValue ? .alwaysAsk : .approveForMinutes(5),
                        sourcePath: path
                    )))
                    if existingFingerprints.insert(parsed.material.fingerprintSHA256).inserted {
                        result.importedKeys += 1
                    } else {
                        result.skippedKeys += 1
                    }
                } catch {
                    result.failedKeys.append(item)
                    result.issues.append("\(item.fileName)：\(error.localizedDescription)")
                }
            }
            if !preparedKeys.isEmpty {
                do {
                    let stored = try await storeImportedKeys(preparedKeys.map(\.request), refreshAfterImport: false,
                                                             syncAfterImport: false)
                    let storedByFingerprint = Dictionary(stored.map { ($0.fingerprintSHA256, $0.id) },
                                                         uniquingKeysWith: { first, _ in first })
                    for prepared in preparedKeys {
                        if let keyID = storedByFingerprint[prepared.request.material.fingerprintSHA256] {
                            result.importedPaths[Self.identityPath(prepared.item.fileURL.path)] = keyID
                        }
                    }
                } catch {
                    result.importedKeys = 0
                    result.skippedKeys = 0
                    result.failedKeys.append(contentsOf: preparedKeys.map(\.item))
                    result.issues.append("批量写入密钥失败：\(error.localizedDescription)")
                }
            }
            if importHosts, isUnlocked, session == vaultSessionGeneration {
                do {
                    let entries = try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false)
                    var seen = Set<String>()
                    let failedPaths = Set(result.failedKeys.map { Self.identityPath($0.fileURL.path) })
                    var preview = payload
                    var preparedHosts: [(entry: ParsedSSHHostEntry, host: ManagedHost)] = []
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
                            if keyID == nil, entry.identityFiles.contains(where: { failedPaths.contains(Self.identityPath($0)) }) {
                                throw VaultError.ioFailed("关联私钥尚未迁入")
                            }
                            var host = ManagedHost(alias: entry.alias, hostName: entry.hostName, user: entry.user,
                                                   port: entry.port, keyID: keyID, serverAliveInterval: entry.serverAliveInterval,
                                                   serverAliveCountMax: entry.serverAliveCountMax)
                            host.inheritsSSHConfig = true
                            try preview.saveHost(host)
                            preparedHosts.append((entry, host))
                        } catch {
                            result.failedHostAliases.insert(alias)
                            result.issues.append("主机 \(entry.alias)：\(error.localizedDescription)")
                        }
                    }
                    if !preparedHosts.isEmpty {
                        let hostsToWrite = preparedHosts
                        do {
                            try await updateVault { payload in
                                for prepared in hostsToWrite { try payload.saveHost(prepared.host) }
                            }
                            result.importedHosts += hostsToWrite.count
                        } catch {
                            for prepared in hostsToWrite {
                                result.failedHostAliases.insert(prepared.entry.alias.lowercased())
                                result.issues.append("主机 \(prepared.entry.alias)：\(error.localizedDescription)")
                            }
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
            scheduleScan()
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
                    throw VaultError.ioFailed("请先在「连接」中对每台绑定主机执行「测试连接」（或在设置 › 自检中验证）。")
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
