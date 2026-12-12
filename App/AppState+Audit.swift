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
    // MARK: - Signing Approval & Audit

    func requestUserApproval(_ req: SigningApprovalRequest) async -> SigningApprovalOutcome {
        await withTaskCancellationHandler {
            guard !Task.isCancelled, !isShuttingDown, !isLocking, isUnlocked else { return .deny }
            return await withCheckedContinuation { continuation in
                approvalQueue.append((req, continuation))
                if approvalQueue.count == 1 {
                    showHeadOfApprovalQueue()
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.completeApproval(req.id, with: .deny)
            }
        }
    }

    /// Answers the request currently on screen and shows the next queued one, if any.
    /// - Parameter requestID: the request the user actually answered; a stale click (e.g. on a panel that was
    ///   already replaced) is ignored instead of answering the next queued request.
    public func resolvePendingApproval(_ outcome: SigningApprovalOutcome, requestID: UUID) {
        guard let head = approvalQueue.first, head.request.id == requestID else { return }
        noteVaultActivity()
        completeApproval(requestID, with: outcome)
    }

    func completeApproval(_ id: UUID, with outcome: SigningApprovalOutcome) {
        guard let index = approvalQueue.firstIndex(where: { $0.request.id == id }) else { return }
        let item = approvalQueue.remove(at: index)
        if index == 0 {
            showHeadOfApprovalQueue()
        }
        item.continuation.resume(returning: outcome)
    }

    func denyAllPendingApprovals() {
        let all = approvalQueue
        approvalQueue.removeAll()
        showHeadOfApprovalQueue()
        for item in all {
            item.continuation.resume(returning: .deny)
        }
    }

    func showHeadOfApprovalQueue() {
        let next = approvalQueue.first?.request
        pendingApproval = next
        onPendingApprovalChanged?(next)
    }

    func configuredHost(for request: SigningApprovalRequest) -> ParsedSSHHostEntry? {
        let alias = request.caller.originalHost
        guard request.caller.signingPurpose == .sshLogin, !request.caller.isForwarded,
              request.caller.usesDefaultDestinationConfig, !alias.isEmpty else { return nil }
        return SSHConfigManager.approvalHost(for: alias)
    }

    func recordAudit(_ entry: SigningAuditEntry) async {
        guard isUnlocked, !isLocking else { return }
        // Update UI immediately and coalesce disk writes to avoid re-encrypting the entire vault on every rapid sign call.
        payload.auditLog.insert(entry, at: 0)
        if payload.auditLog.count > 300 {
            payload.auditLog = Array(payload.auditLog.prefix(300))
        }
        if let kid = entry.keyID,
           entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto,
           let idx = payload.keys.firstIndex(where: { $0.id == kid })
        {
            payload.keys[idx].lastUsedAt = entry.timestamp
        }
        if entry.decision == .timedOut { notifyApprovalTimedOut(entry) }
        pendingAuditEntries.append(entry)
        do {
            try await store.writeAuditJournal(pendingAuditEntries)
        } catch {
            errorBanner = "签名审计 journal 保存失败：\(error.localizedDescription)"
        }
        guard auditFlushTask == nil, !isShuttingDown else { return }
        auditFlushTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled else { return }
            await self?.flushPendingAuditNow()
        }
    }

    /// A request that times out was asked while nobody watched the panel; ssh then only reports
    /// "Permission denied", so tell the user it was KeySentry. Permission is requested on first use, and the
    /// notification is posted once the user answers. Keys, hosts and process names are shown on the lock screen
    /// per the user's notification settings, so the body names the key and app but not the full command line.
    func notifyApprovalTimedOut(_ entry: SigningAuditEntry) {
        let center = UNUserNotificationCenter.current()
        let content = UNMutableNotificationContent()
        content.title = "已自动拒绝签名请求"
        let app = entry.sourceApplication ?? entry.callerProcess
        let target = entry.targetHost.map { " → \($0)" } ?? ""
        content.body = "\(app) 请求使用「\(entry.keyName)」\(target)，超时未审批，已自动拒绝。"
        content.threadIdentifier = "signing-timeout"
        let request = UNNotificationRequest(identifier: entry.id.uuidString, content: content, trigger: nil)
        // Best effort: the denial itself is already in the signing log, and a banner about a failed notification
        // would just repeat it, so a refused permission or delivery error is deliberately not surfaced.
        Task {
            guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return }
            try? await center.add(request)
        }
    }

    @discardableResult
    func flushPendingAuditNow() async -> Bool {
        auditFlushTask?.cancel()
        auditFlushTask = nil
        while let write = auditWrite {
            guard await write.value else { return false }
        }
        guard isUnlocked, !pendingAuditEntries.isEmpty else { return true }
        let write = Task {
            defer { auditWrite = nil }
            return await writePendingAudit()
        }
        auditWrite = write
        return await write.value
    }

    func writePendingAudit() async -> Bool {
        let batch = pendingAuditEntries
        pendingAuditEntries.removeAll()
        let gen = vaultSessionGeneration
        do {
            let updated = try await store.update { p in
                for entry in batch {
                    p.auditLog.insert(entry, at: 0)
                    if let kid = entry.keyID,
                       entry.decision == .approvedOnce || entry.decision == .approvedCached || entry.decision == .approvedAuto,
                       let idx = p.keys.firstIndex(where: { $0.id == kid })
                    {
                        p.keys[idx].lastUsedAt = entry.timestamp
                    }
                }
                Self.reconcileRotationAccounts(in: &p, newEntries: batch)
                if p.auditLog.count > 300 {
                    p.auditLog = Array(p.auditLog.prefix(300))
                }
            }
            if isUnlocked, gen == vaultSessionGeneration {
                payload = updated
            }
            try? await store.clearAuditJournal()
            return true
        } catch {
            if isUnlocked, gen == vaultSessionGeneration {
                pendingAuditEntries.insert(contentsOf: batch, at: 0)
                errorBanner = "签名审计保存失败：\(error.localizedDescription)"
            }
            return false
        }
    }
}
