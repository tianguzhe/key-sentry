import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import UserNotifications

@MainActor
extension AppState {
    /// Minimum interval between persisting `key.lastUsedAt` updates to `vault.ks` during active sessions.
    private static let keyLastUsedPersistInterval: TimeInterval = 300

    // MARK: - Unified Approval Queue & Audit

    func enqueueApproval(_ request: ApprovalRequest) async -> ApprovalDecision {
        await withTaskCancellationHandler {
            guard !Task.isCancelled, !isShuttingDown, !isLocking, isUnlocked else { return .deny }
            return await withCheckedContinuation { continuation in
                approvalQueue.append((request, continuation))
                if approvalQueue.count == 1 {
                    showHeadOfApprovalQueue()
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.completeApproval(request.id, with: .deny)
            }
        }
    }

    func requestUserApproval(_ req: SigningApprovalRequest) async -> SigningApprovalOutcome {
        await enqueueApproval(.sshSigning(req)).signingOutcome
    }

    func requestUserApproval(_ req: AgeDecryptApprovalRequest) async -> SigningApprovalOutcome {
        await enqueueApproval(.ageDecrypt(req)).signingOutcome
    }

    /// Answers the request currently on screen and shows the next queued one, if any.
    /// - Parameter requestID: the request the user actually answered; a stale click (e.g. on a panel that was
    ///   already replaced) is ignored instead of answering the next queued request.
    public func resolvePendingApproval(_ decision: ApprovalDecision, requestID: UUID) {
        guard let head = approvalQueue.first, head.request.id == requestID else { return }
        noteVaultActivity()
        completeApproval(requestID, with: decision)
    }

    func completeApproval(_ id: UUID, with decision: ApprovalDecision) {
        guard let index = approvalQueue.firstIndex(where: { $0.request.id == id }) else { return }
        let item = approvalQueue.remove(at: index)
        if index == 0 {
            showHeadOfApprovalQueue()
        }
        item.continuation.resume(returning: decision)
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
        guard isUnlocked, !isLocking else {
            // The journal key is unavailable while locked. Bound the queue and never buffer arbitrary denied requests.
            if entry.decision == .approvedAuto, entry.purpose == .sshLogin,
               entry.context?.actionKind == .gitPush || entry.context?.actionKind == .gitFetch
            {
                lockedGitAudit.append(entry)
                if lockedGitAudit.count > VaultStore.maxAuditLogEntries { lockedGitAudit.removeFirst() }
            }
            return
        }
        // Update UI immediately and coalesce disk writes into the dedicated rolling audit file (`vault.ks.audit-log`)
        // so high-frequency signing/broker events do not re-encrypt `vault.ks` on every call.
        auditEntries.insert(entry, at: 0)
        if auditEntries.count > VaultStore.maxAuditLogEntries {
            auditEntries = Array(auditEntries.prefix(VaultStore.maxAuditLogEntries))
        }
        if let kid = entry.keyID,
           entry.decision.wasAllowed,
           let idx = payload.keys.firstIndex(where: { $0.id == kid })
        {
            payload.keys[idx].lastUsedAt = entry.timestamp
            pendingKeyLastUsedAt[kid] = entry.timestamp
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
        content.title = entry.eventKind == .ageDecrypt ? "已自动拒绝解密请求" : "已自动拒绝签名请求"
        let app = entry.sourceApplication ?? entry.callerProcess
        let target = entry.targetHost.map { " → \($0)" } ?? ""
        content.body = "\(app) 请求使用「\(entry.keyName)」\(target)，超时未审批，已自动拒绝。"
        content.threadIdentifier = "signing-timeout"
        let request = UNNotificationRequest(identifier: entry.id.uuidString, content: content, trigger: nil)
        // Best effort: the denial itself is already in the signing log, and a banner about a failed notification
        // would just repeat it, so a refused permission or delivery error is deliberately not surfaced.
        Task {
            guard await (try? center.requestAuthorization(options: [.alert, .sound])) == true else { return }
            try? await center.add(request)
        }
    }

    @discardableResult
    func flushPendingAuditNow(
        persistVaultMetadata: Bool = false,
        recoveredForReconciliation: [SigningAuditEntry] = []
    ) async -> Bool {
        auditFlushTask?.cancel()
        auditFlushTask = nil
        while let write = auditWrite {
            guard await write.value else { return false }
        }
        guard isUnlocked else { return true }
        let hasWork = !pendingAuditEntries.isEmpty
            || !recoveredForReconciliation.isEmpty
            || (persistVaultMetadata && !pendingKeyLastUsedAt.isEmpty)
        guard hasWork else { return true }
        let write = Task {
            defer { auditWrite = nil }
            return await writePendingAudit(
                persistVaultMetadata: persistVaultMetadata,
                recoveredForReconciliation: recoveredForReconciliation
            )
        }
        auditWrite = write
        return await write.value
    }

    func writePendingAudit(
        persistVaultMetadata: Bool = false,
        recoveredForReconciliation: [SigningAuditEntry] = []
    ) async -> Bool {
        let batch = pendingAuditEntries
        pendingAuditEntries.removeAll()
        let gen = vaultSessionGeneration

        if !batch.isEmpty {
            do {
                let updatedLog = try await store.appendAuditEntries(batch)
                if isUnlocked, gen == vaultSessionGeneration {
                    auditEntries = updatedLog
                }
                try? await store.clearAuditJournal()
            } catch {
                if isUnlocked, gen == vaultSessionGeneration {
                    pendingAuditEntries.insert(contentsOf: batch, at: 0)
                    errorBanner = "签名审计保存失败：\(error.localizedDescription)"
                }
                return false
            }
        }

        let reconciliationBatch = recoveredForReconciliation + batch
        let currentAuditSnapshot = auditEntries
        var probe = payload
        let rotationChanged = !reconciliationBatch.isEmpty && Self.reconcileRotationAccounts(
            in: &probe,
            auditEntries: currentAuditSnapshot,
            newEntries: reconciliationBatch
        )
        let lastUsedSnapshot = pendingKeyLastUsedAt
        let shouldPersistLastUsed = !lastUsedSnapshot.isEmpty && (
            persistVaultMetadata || lastUsedSnapshot.contains { kid, timestamp in
                guard let persisted = lastPersistedKeyUsedAt[kid] else { return true }
                return timestamp.timeIntervalSince(persisted) >= Self.keyLastUsedPersistInterval
            }
        )
        guard rotationChanged || shouldPersistLastUsed else { return true }

        do {
            let updated = try await store.update { p in
                if shouldPersistLastUsed {
                    for (kid, timestamp) in lastUsedSnapshot {
                        if let idx = p.keys.firstIndex(where: { $0.id == kid }) {
                            if let existing = p.keys[idx].lastUsedAt, existing >= timestamp { continue }
                            p.keys[idx].lastUsedAt = timestamp
                        }
                    }
                }
                if !reconciliationBatch.isEmpty {
                    _ = Self.reconcileRotationAccounts(
                        in: &p,
                        auditEntries: currentAuditSnapshot,
                        newEntries: reconciliationBatch
                    )
                }
            }
            if isUnlocked, gen == vaultSessionGeneration {
                var mergedPayload = updated
                if shouldPersistLastUsed {
                    for (kid, timestamp) in lastUsedSnapshot {
                        lastPersistedKeyUsedAt[kid] = max(lastPersistedKeyUsedAt[kid] ?? .distantPast, timestamp)
                        if let currentPending = pendingKeyLastUsedAt[kid], currentPending <= timestamp {
                            pendingKeyLastUsedAt.removeValue(forKey: kid)
                        }
                    }
                }
                // Re-apply any newer in-memory timestamps that arrived while `store.update` was awaiting.
                for (kid, timestamp) in pendingKeyLastUsedAt {
                    if let idx = mergedPayload.keys.firstIndex(where: { $0.id == kid }) {
                        mergedPayload.keys[idx].lastUsedAt = max(mergedPayload.keys[idx].lastUsedAt ?? .distantPast, timestamp)
                    }
                }
                payload = mergedPayload
            }
            return true
        } catch {
            if isUnlocked, gen == vaultSessionGeneration {
                errorBanner = "保险库元数据更新失败：\(error.localizedDescription)"
            }
            return false
        }
    }

    // MARK: - Audit Chain Integrity & Redacted Attestation Receipts

    func verifyAuditLogChain() async {
        guard isUnlocked else { return }
        clearBanners()
        _ = await flushPendingAuditNow()
        do {
            let report = try await store.verifyAuditChain()
            if report.isValid {
                if let first = report.firstSequence, let last = report.lastSequence {
                    let windowNote = report.isTruncatedWindow ? "（滚动窗口）" : ""
                    let legacyNote = report.legacyUnchainedEntries > 0 ? "，另含 \(report.legacyUnchainedEntries) 条升级前历史记录" : ""
                    let precisionNote = report.recoveredPrecisionEntries > 0
                        ? "，其中 \(report.recoveredPrecisionEntries) 条为旧版本按秒保存的记录（已补算毫秒后通过）" : ""
                    statusBanner = "审计哈希链校验通过：\(report.chainedEntries) 条记录连续完整（#\(first)–#\(last)\(windowNote)）\(legacyNote)\(precisionNote)"
                } else {
                    statusBanner = report.totalEntries == 0
                        ? "当前暂无审计记录"
                        : "当前 \(report.totalEntries) 条均为升级前历史记录，新记录将自动加入防篡改哈希链"
                }
            } else {
                errorBanner = "审计哈希链检测到 \(report.issues.count) 处异常，日志可能已被篡改或截断。"
            }
        } catch {
            errorBanner = "审计链校验失败：\(error.localizedDescription)"
        }
    }

    func copyAuditAttestationPublicKey() async {
        guard isUnlocked else { return }
        clearBanners()
        do {
            let info = try await store.attestationPublicKey()
            WorkspaceClipboard.copy(info.publicKeyPEM)
            let backing = info.isHardwareBacked ? "安全隔区硬件密钥" : "保险库加密软件密钥"
            statusBanner = "已复制审计验签公钥（P-256 PEM · \(backing) · \(info.keyID.prefix(12))…）"
        } catch {
            errorBanner = "导出验签公钥失败：\(error.localizedDescription)"
        }
    }

    func copyAuditAttestationReceipt(for entry: SigningAuditEntry) async {
        guard isUnlocked else { return }
        clearBanners()
        if entry.chainLink == nil, !pendingAuditEntries.isEmpty {
            _ = await flushPendingAuditNow()
        }
        do {
            let receipt = try await store.issueAttestationReceipt(for: entry)
            let json = try String(decoding: receipt.encodePrettyJSON(), as: UTF8.self)
            WorkspaceClipboard.copy(json)
            statusBanner = "已复制脱敏验证回执（ES256 签名，不含私钥、Token 或完整命令）"
        } catch {
            errorBanner = "生成验证回执失败：\(error.localizedDescription)"
        }
    }
}
