import Foundation
import KeySentryCore
import UniformTypeIdentifiers

@MainActor
public extension AppState {
    // MARK: - Dual-Mode High-Strength Export & Import

    func openBackupFile(_ url: URL) {
        pendingBackupFile = url
        if isUnlocked {
            openSecurity(.backup)
        } else if isInitialized {
            // Merging needs the current vault, so the file waits for the unlock instead of being dropped.
            gateError = nil
            gateStatus = "解锁后将合并备份「\(url.lastPathComponent)」"
        }
    }

    internal func exportSigningAudit(_ entries: [SigningAuditEntry], as format: SigningAuditExport, to url: URL) throws {
        guard isUnlocked else { throw VaultError.locked }
        try store.validateExportDestination(url)
        let data = try format.encode(entries)
        try AtomicFileWriter.write(data, to: url, permissions: 0o600)
        showStatus("已导出 \(entries.count) 条签名记录：\(url.lastPathComponent)", revealing: url)
    }

    func exportEncryptedVault(to url: URL, password: String) async {
        clearBanners()
        guard password.count >= 8 else {
            errorBanner = "导出密码至少需要 8 位"
            return
        }
        await withBusy {
            guard await flushPendingAuditNow(persistVaultMetadata: true) else {
                errorBanner = "签名审计保存失败，暂不能导出保险库。"
                return
            }
            // Taken before the export, so a change made while it runs counts as newer than the backup.
            let exportedAt = Date()
            let exportedKeyIDs: Set<UUID>
            do {
                exportedKeyIDs = try await store.exportEncryptedBundle(to: url, exportPassword: password)
            } catch {
                errorBanner = error.localizedDescription
                return
            }
            // The bundle is already written; failing to note that must not read as a failed export.
            do {
                try await updateVault { $0.recordBackup(of: exportedKeyIDs, at: exportedAt) }
                showStatus("已导出高强度全库加密迁移包：\(url.lastPathComponent)", revealing: url)
            } catch {
                errorBanner = "备份已导出到 \(url.lastPathComponent)，但未能记录备份时间：\(error.localizedDescription)"
            }
            scheduleScan()
        }
    }

    func importEncryptedVault(from url: URL, password: String) async throws {
        clearBanners()
        try await withBusy {
            guard await flushPendingAuditNow(persistVaultMetadata: true) else {
                throw VaultError.ioFailed("签名审计保存失败，暂不能合并备份")
            }
            let gen = vaultSessionGeneration
            let localHosts = try await Self.localHostsForBackup()
            guard isCurrent(gen) else { throw VaultError.locked }
            let res = try await store.importEncryptedBundleWithReport(from: url, exportPassword: password, localSSHHosts: localHosts)
            let latest = try await store.currentPayload()
            guard isCurrent(gen) else { throw VaultError.locked }
            payload = latest
            await syncAgentIdentities()
            guard isCurrent(gen) else { return }
            presentBackupResult(res, action: "合并")
            Task { [weak self] in
                guard let self, isCurrent(gen) else { return }
                _ = await syncManagedConfig(requested: false)
                guard isCurrent(gen) else { return }
                await refreshScan()
            }
        }
    }

    func exportHighStrengthOpenSSHKey(key: ManagedSSHKey, to url: URL, passphrase: String) async {
        clearBanners()
        await withBusy {
            do {
                try store.validateExportDestination(url)
                let privateKey = key.privateKeyOpenSSH
                let encrypted = try await Self.offMainActor {
                    try OpenSSHKeyCodec.exportHighStrengthOpenSSHPrivateKey(
                        unencryptedOpenSSHPEM: privateKey,
                        passphrase: passphrase,
                        bcryptRounds: 100
                    )
                }
                try store.validateExportDestination(url)
                try AtomicFileWriter.write(encrypted, to: url, permissions: 0o600)
                showStatus("已导出高强度 OpenSSH 私钥（bcrypt 100 轮 + AES-256-GCM）：\(url.lastPathComponent)", revealing: url)
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }
}

extension UTType {
    /// Declared in Info.plist (`UTExportedTypeDeclarations`), so Finder and file panels know `.keysentry`.
    static let keySentryBackup = UTType(exportedAs: "app.keysentry.backup")
}

extension URL {
    var isKeySentryBackup: Bool { isFileURL && pathExtension.caseInsensitiveCompare("keysentry") == .orderedSame }
}
