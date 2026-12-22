import Foundation
import KeySentryCore

enum AgeImportSource: Sendable {
    case file(URL)
    case text(String)
}

@MainActor
extension AppState {
    // MARK: - age Identities

    func generateAgeIdentity(name: String) async {
        clearBanners()
        await withBusy {
            do {
                let identity = try await Self.offMainActor { try ManagedAgeIdentity.generate(name: name) }
                try await updateVault { $0.ageIdentities.append(identity) }
                await finishAgeChange(selecting: identity.id)
                statusBanner = "已生成 age 密钥「\(name)」并加密存入保险库"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    /// Throws instead of setting `errorBanner` so the sheet can stay open with its input.
    ///
    /// - Parameter deletingSource: Securely delete the imported file afterwards. Skipped, with an explanation, when
    ///   the file also holds anything that was not imported, because deleting it would destroy those keys.
    func importAgeIdentities(from source: AgeImportSource, passphrase: String?, name: String, deletingSource: Bool) async throws {
        clearBanners()
        try await withBusy {
            // Derived off the main actor: a passphrase-protected file runs scrypt with up to 1 GiB of memory.
            let (parsed, snapshot) = try await Self.offMainActor {
                switch source {
                case let .file(url):
                    let (data, snapshot) = try KeyFileSnapshot.read(at: url, limit: AppState.maxImportedPrivateKeyBytes)
                    return try (AgeIdentityFile.parse(data, passphrase: passphrase), KeyFileSnapshot?.some(snapshot))
                case let .text(text):
                    return try (AgeIdentityFile.parse(Data(text.utf8), passphrase: passphrase), nil)
                }
            }
            let skipped = Self.ageImportSkips(parsed)
            guard !parsed.seeds.isEmpty else {
                throw VaultError.ioFailed((["没有找到可导入的 age 后量子私钥（AGE-SECRET-KEY-PQ-1…）"] + skipped).joined(separator: "；"))
            }

            var fileURL: URL?
            if case let .file(url) = source { fileURL = url }
            let fileName = fileURL?.lastPathComponent
            let before = Set(payload.ageIdentities.map(\.id))
            try await updateVault { _ = try $0.addImportedAgeIdentities(parsed, baseName: name, fileName: fileName) }
            let added = payload.ageIdentities.filter { !before.contains($0.id) }
            await finishAgeChange(selecting: added.first?.id)

            var summary = ["已导入 \(added.count) 把 age 密钥"]
            if parsed.seeds.count > added.count { summary.append("\(parsed.seeds.count - added.count) 把已在保险库中") }
            summary += skipped
            var deletionProblem: String?
            if deletingSource, let fileURL, let snapshot {
                if !skipped.isEmpty {
                    deletionProblem = "原文件中还有未导入的内容，已保留原文件"
                } else {
                    do {
                        try await Self.offMainActor { try snapshot.removeUnchanged(at: fileURL) }
                        summary.append("已删除原文件")
                    } catch {
                        deletionProblem = "原文件未能删除：\(error.localizedDescription)"
                    }
                }
            }
            let message = summary.joined(separator: "；")
            if let deletionProblem { errorBanner = "\(message)。\(deletionProblem)" } else { statusBanner = message }
        }
    }

    private static func ageImportSkips(_ parsed: ParsedAgeIdentityFile) -> [String] {
        [
            (parsed.skippedX25519, "把经典 X25519 密钥暂不支持"),
            (parsed.mismatchedPublicKeys, "把密钥与文件中注明的公钥不一致，已拒绝"),
            (parsed.skippedOther, "个其他类型的身份已跳过"),
            (parsed.invalidLines, "行内容无法识别"),
        ].filter { $0.0 > 0 }.map { "\($0.0) \($0.1)" }
    }

    func editAgeIdentity(_ id: UUID, changes: @escaping @Sendable (inout ManagedAgeIdentity) -> Void) async {
        clearBanners()
        do {
            try await updateVault { p in
                guard let index = p.ageIdentities.firstIndex(where: { $0.id == id }) else {
                    throw VaultError.ioFailed("age 密钥已被删除")
                }
                changes(&p.ageIdentities[index])
            }
            await finishAgeChange(selecting: id)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func deleteAgeIdentity(_ id: UUID) async {
        clearBanners()
        do {
            try await updateVault { p in p.ageIdentities.removeAll { $0.id == id } }
            await finishAgeChange(selecting: payload.ageIdentities.first?.id)
            statusBanner = "已从保险库删除 age 密钥"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func exportAgeIdentity(_ identity: ManagedAgeIdentity, to url: URL, passphrase: String) async {
        clearBanners()
        await withBusy {
            do {
                let encrypted = try await Self.offMainActor { try AgeIdentityFile.exportEncrypted(identity, passphrase: passphrase) }
                try store.validateExportDestination(url)
                try AtomicFileWriter.write(encrypted, to: url, permissions: 0o600)
                showStatus("已导出受口令保护的 age 私钥：\(url.lastPathComponent)", revealing: url)
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    func exportAgeHandle(_ identity: ManagedAgeIdentity, to url: URL) {
        clearBanners()
        do {
            try store.validateExportDestination(url)
            try AtomicFileWriter.write(Data(AgeIdentityFile.handleFileText(identity).utf8), to: url, permissions: 0o600)
            showStatus("已导出句柄文件（不含私钥）：\(url.lastPathComponent)", revealing: url)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    /// Writes a recipients file for `age -R`; the ~1960-character key is impractical as a command-line argument.
    func exportAgeRecipient(_ identity: ManagedAgeIdentity, to url: URL) {
        clearBanners()
        do {
            try store.validateExportDestination(url)
            try AtomicFileWriter.write(Data((identity.recipient + "\n").utf8), to: url, permissions: 0o644)
            showStatus("已导出公钥文件：\(url.lastPathComponent)", revealing: url)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    /// Unlike SSH keys, age identities do not appear in the managed ssh config, so only the services are synced.
    private func finishAgeChange(selecting id: UUID?) async {
        if let id { selectedAgeIdentityID = id }
        await syncAgentIdentities()
        scheduleScan()
    }
}
