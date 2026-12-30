import Foundation
import KeySentryAudit
import KeySentryCore

@MainActor
public extension AppState {
    // MARK: - Risk Scanner & Remediation

    /// Coalesces scans caused by a burst of metadata edits while keeping explicit scans immediate.
    func scheduleScan(after delay: Duration = .milliseconds(250)) {
        guard !isShuttingDown, !isLocking else { return }
        scanScheduleTask?.cancel()
        let session = vaultSessionGeneration
        scanScheduleTask = Task { [weak self] in
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }
            guard let self else { return }
            scanScheduleTask = nil
            guard isUnlocked, session == vaultSessionGeneration, !isLocking else { return }
            await refreshScan()
        }
    }

    func refreshScan() async {
        scanScheduleTask?.cancel()
        scanScheduleTask = nil
        scanTask?.cancel()
        scanGeneration &+= 1
        let request = scanGeneration
        let session = vaultSessionGeneration
        // Background scans need only public metadata; a worker may still be unwinding after lock.
        var metadata: VaultPayload?
        if isUnlocked {
            var copy = VaultPayload(keys: agentKeys, hosts: payload.hosts, lastBackupAt: payload.lastBackupAt,
                                    backedUpKeyIDs: payload.backedUpKeyIDs, ageIdentities: payload.ageIdentities)
            copy.configurationChangedAt = payload.configurationChangedAt
            for index in copy.keys.indices { copy.keys[index].privateKeyOpenSSH = Data() }
            for index in copy.ageIdentities.indices { copy.ageIdentities[index].seed = Data() }
            metadata = copy
        }
        let configRevision = managedConfigStatusRevision
        let task = Task.detached(priority: .utility) { [metadata] in
            (RiskScanner.scan(vaultPayload: metadata), SSHConfigManager.managedConfigStatus())
        }
        scanTask = task
        let (result, config) = await task.value
        guard request == scanGeneration, session == vaultSessionGeneration else { return }
        scanTask = nil
        scanReport = result
        if managedConfigStatusRevision == configRevision { managedSSHConfigStatus = config }
    }

    func remediate(_ finding: RiskFinding) async {
        clearBanners()
        do {
            switch finding.action {
            case let .fixPermissions(path, mode):
                try RiskScanner.fixPermissions(path: path, mode: mode)
                await refreshScan()
                statusBanner = "已将 \(URL(fileURLWithPath: path).lastPathComponent) 权限修复为 \(String(format: "%04o", mode))"
            case .migrateToVault:
                openSecurity(.migration)
            case let .shredPlaintextFile(item):
                await shredMigratedLocalFiles([item])
            case let .rotateWeakKey(keyID):
                await rotateWeakKeyToP384(keyID)
                selectedSection = .keys
            case let .tightenApprovalPolicy(keyID):
                guard let key = payload.keys.first(where: { $0.id == keyID }) else { return }
                // Revoke the in-memory exception before awaiting any disk or config writes.
                await setBackgroundGit(false, for: key)
                if await editKey(keyID, changes: { $0.approvalPolicy = .alwaysAsk }) {
                    statusBanner = "已将「\(key.name)」收紧为「每次弹窗确认」"
                }
            case .exportBackup:
                openSecurity(.backup)
            case .none:
                break
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }
}
