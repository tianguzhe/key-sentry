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
public extension AppState {
    // MARK: - Key Rotation Progress Tracking

    func activeRotationPlan(for keyID: UUID) -> KeyRotationPlan? {
        payload.rotationPlans.first { plan in
            (plan.oldKeyID == keyID || plan.newKeyID == keyID)
                && payload.keys.contains(where: { $0.id == plan.oldKeyID })
                && payload.keys.contains(where: { $0.id == plan.newKeyID })
        }
    }

    /// Detects an unlinked old/new key pair (e.g. `gh_tianguzhe` and `gh_tianguzhe (P-384)`) so existing rotated
    /// keys can immediately opt into progress tracking in one click.
    func suggestedRotationPair(for key: ManagedSSHKey) -> (oldKey: ManagedSSHKey, newKey: ManagedSSHKey)? {
        guard activeRotationPlan(for: key.id) == nil else { return nil }
        let suffixes = [" (P-384)", " (Ed25519)", " (RSA-4096)"]
        for suffix in suffixes where key.name.hasSuffix(suffix) {
            let base = String(key.name.dropLast(suffix.count))
            if let old = payload.keys.first(where: { $0.id != key.id && $0.name == base && activeRotationPlan(for: $0.id) == nil }) {
                return (old, key)
            }
        }
        if key.algorithm.securityLevel >= .warning {
            for suffix in suffixes {
                let candidateName = key.name + suffix
                if let newer = payload.keys.first(where: { $0.id != key.id && $0.name == candidateName && activeRotationPlan(for: $0.id) == nil }) {
                    return (key, newer)
                }
            }
        }
        return nil
    }

    func startRotationPlan(oldKeyID: UUID, newKeyID: UUID) async {
        clearBanners()
        guard oldKeyID != newKeyID,
              let oldKey = payload.keys.first(where: { $0.id == oldKeyID }),
              let newKey = payload.keys.first(where: { $0.id == newKeyID }) else { return }
        let targets = await buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
        // Checked after the suspension above so a plan created meanwhile is not duplicated.
        if activeRotationPlan(for: oldKeyID) != nil || activeRotationPlan(for: newKeyID) != nil {
            statusBanner = "该密钥已在轮换计划中"
            return
        }
        let plan = KeyRotationPlan(oldKeyID: oldKey.id, newKeyID: newKey.id, targets: targets)
        do {
            try await updateVault { p in
                p.rotationPlans.insert(plan, at: 0)
            }
            statusBanner = "已开启轮换进度追踪：\(oldKey.name) → \(newKey.name)（当前 \(plan.progressText)）"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func toggleRotationTarget(planID: UUID, targetID: UUID) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }),
                      let ti = p.rotationPlans[pi].targets.firstIndex(where: { $0.id == targetID }) else { return }
                let next = !p.rotationPlans[pi].targets[ti].isCompleted
                p.rotationPlans[pi].targets[ti].isCompleted = next
                p.rotationPlans[pi].targets[ti].completedAt = next ? now : nil
                if !next { p.rotationPlans[pi].targets[ti].verifiedWithNewKey = false }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func addRotationTarget(planID: UUID, target: RotationTarget) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }) else { return }
                p.rotationPlans[pi].targets.append(target)
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
            statusBanner = "已添加轮换目标「\(target.label)」"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func removeRotationTarget(planID: UUID, targetID: UUID) async {
        clearBanners()
        do {
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }) else { return }
                p.rotationPlans[pi].targets.removeAll { $0.id == targetID }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func switchManagedHostToNewKey(planID: UUID, targetID: UUID) async {
        clearBanners()
        guard let plan = payload.rotationPlans.first(where: { $0.id == planID }),
              let target = plan.targets.first(where: { $0.id == targetID }),
              let hostID = target.hostID,
              var host = payload.hosts.first(where: { $0.id == hostID }) else { return }
        host.keyID = plan.newKeyID
        let saved = await upsertHost(host)
        if saved == .saved {
            statusBanner = "已将主机「\(host.alias)」切换为新密钥，并更新轮换进度"
        }
    }

    func verifyRotationTargetWithNewKey(planID: UUID, targetID: UUID) async -> SSHConnectivityResult? {
        clearBanners()
        guard let plan = payload.rotationPlans.first(where: { $0.id == planID }),
              let target = plan.targets.first(where: { $0.id == targetID }),
              let newKey = payload.keys.first(where: { $0.id == plan.newKeyID }) else { return nil }
        let linked = target.hostID.flatMap { id in payload.hosts.first { $0.id == id } }
        guard let rawHost = linked?.hostName ?? target.testHost else { return nil }
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = linked?.port ?? target.testPort
        let login = (linked?.user ?? target.testUser ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let user = login.isEmpty ? (target.kind == .gitService ? "git" : "root") : login
        do {
            try ManagedHost(alias: "verify", hostName: host, user: user, port: port).validate()
            if target.verifiedWithNewKey {
                try await updateVault { p in
                    guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID }),
                          let ti = p.rotationPlans[pi].targets.firstIndex(of: target) else { throw VaultError.ioFailed("轮换目标已变化") }
                    p.rotationPlans[pi].targets[ti].verifiedWithNewKey = false
                }
            }
            var pending = target
            pending.verifiedWithNewKey = false
            let expectedTarget = pending
            let result = try await RemoteSSHTools.testKeyAuthentication(
                key: newKey,
                user: user,
                host: host,
                port: port,
                isGitService: target.kind == .gitService || GitHostCatalog.isGitService(host: host, user: user)
            )
            let now = Date()
            try await updateVault { p in
                guard let pi = p.rotationPlans.firstIndex(where: { $0.id == planID && $0.newKeyID == newKey.id }),
                      let ti = p.rotationPlans[pi].targets.firstIndex(where: { $0.id == targetID }),
                      p.rotationPlans[pi].targets[ti] == expectedTarget
                else {
                    throw VaultError.ioFailed("轮换目标已变化，请重新验证")
                }
                p.rotationPlans[pi].targets[ti].testHost = host
                p.rotationPlans[pi].targets[ti].testUser = user
                p.rotationPlans[pi].targets[ti].testPort = port
                p.rotationPlans[pi].targets[ti].verifiedWithNewKey = result.succeeded
                if result.succeeded {
                    p.rotationPlans[pi].targets[ti].isCompleted = true
                    p.rotationPlans[pi].targets[ti].completedAt = now
                }
                p.rotationPlans[pi].completedAt = p.rotationPlans[pi].isAllCompleted ? now : nil
            }
            if result.succeeded {
                statusBanner = "新密钥已通过 \(user)@\(host):\(port) 的公钥认证"
            } else {
                errorBanner = "新密钥验证「\(target.label)」未通过：\(result.summary)"
            }
            return result
        } catch {
            errorBanner = "验证失败：\(error.localizedDescription)"
            return nil
        }
    }

    func dismissRotationPlan(_ planID: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in
                p.rotationPlans.removeAll { $0.id == planID }
            }
            statusBanner = "已结束该轮换进度追踪"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func buildInitialRotationTargets(oldKey: ManagedSSHKey, newKey: ManagedSSHKey) async -> [RotationTarget] {
        var targets: [RotationTarget] = []
        var seenAccounts = Set<String>()
        let now = Date()

        func recordKey(user: String, host: String, port: Int) -> String {
            "\(user)@\(host.lowercased()):\(port)"
        }

        // 1. Managed hosts bound to oldKey (pending) or already switched to newKey (completed).
        for host in payload.hosts where host.keyID == oldKey.id || host.keyID == newKey.id {
            let alreadySwitched = host.keyID == newKey.id
            let portSuffix = host.port == 22 ? "" : ":\(host.port)"
            let label = host.alias.lowercased() == host.hostName.lowercased()
                ? "\(host.alias)\(portSuffix)"
                : "\(host.alias) (\(host.hostName)\(portSuffix))"
            targets.append(RotationTarget(
                label: label,
                kind: .managedHost,
                hostID: host.id,
                testHost: host.hostName,
                testUser: host.user,
                testPort: host.port,
                isCompleted: alreadySwitched,
                completedAt: alreadySwitched ? now : nil
            ))
            seenAccounts.insert(recordKey(user: host.user, host: host.hostName, port: host.port))
        }

        // 2. Smart Git hosting inference from key name / comment / tags (e.g. `gh_tianguzhe` -> github.com).
        let hintText = "\(oldKey.name) \(oldKey.comment) \(oldKey.tags.joined(separator: " ")) \(oldKey.notes)"
        var addedGit = false
        for preset in GitHostCatalog.inferredPresets(matching: hintText) {
            let dedup = recordKey(user: "git", host: preset.host, port: 22)
            guard !seenAccounts.contains(dedup) else { continue }
            seenAccounts.insert(dedup)
            targets.append(RotationTarget(
                label: preset.label,
                kind: .gitService,
                testHost: preset.host,
                testUser: "git",
                testPort: 22
            ))
            addedGit = true
        }

        // If the key is categorized as Git but didn't match a keyword, suggest Git hosts from ~/.ssh/known_hosts.
        if oldKey.category == .git, !addedGit {
            // Reads ~/.ssh files (including Includes), so keep it off the main actor.
            let discoveredGit = await Task.detached(priority: .utility) {
                RemoteSSHTools.discoverKnownHostTargets(includeConfigOnlyTargets: false).filter(\.isGitService).prefix(3)
            }.value
            for item in discoveredGit {
                let dedup = recordKey(user: item.user, host: item.host, port: item.port)
                guard !seenAccounts.contains(dedup) else { continue }
                seenAccounts.insert(dedup)
                targets.append(RotationTarget(
                    label: item.port == 22 ? item.host : "\(item.host):\(item.port)",
                    kind: .gitService,
                    testHost: item.host,
                    testUser: item.user,
                    testPort: item.port
                ))
            }
        }

        // 3. External SSH / Git destinations actually accessed with oldKey in signing audit log.
        for svc in recentExternalServices(for: oldKey.id, includingDismissed: true) {
            let dedup = recordKey(user: svc.user, host: svc.host, port: svc.port)
            guard !seenAccounts.contains(dedup) else { continue }
            seenAccounts.insert(dedup)
            targets.append(svc.rotationTarget)
        }

        return targets
    }
}
