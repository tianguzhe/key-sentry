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
    // MARK: - Risk Scanner & Remediation

    func refreshScan() async {
        scanTask?.cancel()
        scanGeneration &+= 1
        let request = scanGeneration
        let session = vaultSessionGeneration
        // Background scans need only public metadata; a worker may still be unwinding after lock.
        let metadata = isUnlocked ? VaultPayload(keys: payload.keys.map { key in
            var copy = key
            copy.privateKeyOpenSSH = Data()
            return copy
        }, hosts: payload.hosts) : nil
        let configRevision = managedConfigStatusRevision
        let task = Task.detached(priority: .utility) {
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
                selectedSection = .migration
            case let .shredPlaintextFile(item):
                await shredMigratedLocalFiles([item])
            case let .rotateWeakKey(keyID):
                await rotateWeakKeyToP384(keyID)
                selectedSection = .keys
            case let .tightenApprovalPolicy(keyID):
                if let key = payload.keys.first(where: { $0.id == keyID }),
                   await editKey(keyID, changes: { $0.approvalPolicy = .alwaysAsk })
                {
                    statusBanner = "已将「\(key.name)」收紧为「每次弹窗确认」"
                }
            case .exportBackup:
                selectedSection = .backup
            case .none:
                break
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }
}
