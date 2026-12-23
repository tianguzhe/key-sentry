import Foundation
import KeySentryCore

struct ImportedKeyRequest: Sendable {
    let material: ParsedPrivateKeyMaterial
    let certificate: CertificateInfo?
    let name: String
    let category: KeyCategory
    let policy: ApprovalPolicy
    let sourcePath: String?
}

@MainActor
public extension AppState {
    // MARK: - Key CRUD & Certificates

    func generateKey(
        name: String,
        kind: String,
        category: KeyCategory,
        comment: String,
        policy: ApprovalPolicy
    ) async {
        clearBanners()
        await withBusy {
            do {
                let material = try await Self.offMainActor {
                    switch kind {
                    case "ecdsaP384": try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
                    case "rsa4096": try OpenSSHKeyCodec.generateRSA(bits: 4096, comment: comment)
                    case "ed25519": try OpenSSHKeyCodec.generateEd25519(comment: comment)
                    default: try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
                    }
                }
                let safeComment = OpenSSHKeyCodec.sanitizePublicKeyComment(comment)
                let key = ManagedSSHKey(
                    name: name.isEmpty ? "新建 \(material.algorithm.displayName)" : name,
                    comment: safeComment,
                    category: category,
                    algorithm: material.algorithm,
                    fingerprintSHA256: material.fingerprintSHA256,
                    publicKeyLine: material.publicKeyLine,
                    publicKeyBlob: material.publicKeyBlob,
                    privateKeyOpenSSH: material.normalizedOpenSSHPEM,
                    approvalPolicy: policy
                )
                try await updateVault { $0.keys.insert(key, at: 0) }
                selectedKeyID = key.id
                await syncAgentState()
                scheduleScan()
                statusBanner = "已生成 \(key.algorithm.displayName) 密钥「\(key.name)」并加密存入保险库"
            } catch {
                errorBanner = error.localizedDescription
            }
        }
    }

    func importPrivateKeyFile(
        url: URL,
        passphrase: String?,
        name: String,
        category: KeyCategory,
        policy: ApprovalPolicy,
        refreshAfterImport: Bool = true,
        syncAfterImport: Bool = true
    ) async throws -> (key: ManagedSSHKey, source: KeyFileSnapshot) {
        let parsed = try await parsePrivateKeyFile(at: url, passphrase: passphrase)
        let request = ImportedKeyRequest(
            material: parsed.material,
            certificate: parsed.certificate,
            name: name.isEmpty ? url.lastPathComponent : name,
            category: category,
            policy: policy,
            sourcePath: url.path
        )
        let stored = try await storeImportedKey(request, refreshAfterImport: refreshAfterImport, syncAfterImport: syncAfterImport)
        return (stored, parsed.source)
    }

    internal func parsePrivateKeyFile(at url: URL, passphrase: String?) async throws -> (
        material: ParsedPrivateKeyMaterial,
        certificate: CertificateInfo?,
        source: KeyFileSnapshot
    ) {
        let (material, source) = try await Self.offMainActor {
            let (data, snapshot) = try KeyFileSnapshot.read(at: url, limit: AppState.maxImportedPrivateKeyBytes)
            return try (OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase), snapshot)
        }

        var certInfo: CertificateInfo?
        let companionCert = URL(fileURLWithPath: url.path + "-cert.pub")
        if FileManager.default.fileExists(atPath: companionCert.path),
           let certData = try? KeyFileSnapshot.read(at: companionCert, limit: Self.maxCompanionCertificateBytes).data,
           let certText = String(data: certData, encoding: .utf8),
           let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(certText),
           parsedCert.innerPublicKeyBlob == material.publicKeyBlob
        {
            certInfo = parsedCert.info
        }
        return (material, certInfo, source)
    }

    /// Imports a private key pasted as text (e.g. copied from a password manager). Same parsing and vault
    /// handling as a file import, minus the companion `-cert.pub` lookup and source snapshot, which need a path.
    /// The caller owns clearing the pasteboard; this never writes the text anywhere but the encrypted vault.
    func importPrivateKeyText(_ text: String, passphrase: String?, name: String, category: KeyCategory,
                              policy: ApprovalPolicy) async throws -> ManagedSSHKey
    {
        let data = Data(text.utf8)
        let material = try await Self.offMainActor { try OpenSSHKeyCodec.importPrivateKey(data, passphrase: passphrase) }
        let request = ImportedKeyRequest(material: material, certificate: nil, name: name.isEmpty ? "粘贴的私钥" : name,
                                         category: category, policy: policy, sourcePath: nil)
        return try await storeImportedKey(request, refreshAfterImport: true, syncAfterImport: true)
    }

    /// Returns the vault's existing key when the fingerprint is already stored (name and category are then ignored).
    internal func storeImportedKey(_ request: ImportedKeyRequest, refreshAfterImport: Bool,
                                   syncAfterImport: Bool) async throws -> ManagedSSHKey
    {
        let stored = try await storeImportedKeys([request], refreshAfterImport: refreshAfterImport,
                                                 syncAfterImport: syncAfterImport).first
        guard let stored else { throw VaultError.ioFailed("导入的密钥未能写入保险库") }
        return stored
    }

    internal func storeImportedKeys(_ requests: [ImportedKeyRequest], refreshAfterImport: Bool,
                                    syncAfterImport: Bool) async throws -> [ManagedSSHKey]
    {
        guard !requests.isEmpty else { return [] }
        var fingerprints = Set(payload.keys.map(\.fingerprintSHA256))
        let newKeys = requests.compactMap { request -> ManagedSSHKey? in
            guard fingerprints.insert(request.material.fingerprintSHA256).inserted else { return nil }
            return ManagedSSHKey(
                name: request.name,
                comment: request.material.comment,
                category: request.category,
                algorithm: request.material.algorithm,
                fingerprintSHA256: request.material.fingerprintSHA256,
                publicKeyLine: request.material.publicKeyLine,
                publicKeyBlob: request.material.publicKeyBlob,
                privateKeyOpenSSH: request.material.normalizedOpenSSHPEM,
                certificate: request.certificate,
                approvalPolicy: request.policy,
                sourcePath: request.sourcePath
            )
        }
        // Re-check inside the vault actor so a concurrent import cannot insert the same fingerprint twice.
        try await updateVault { p in
            for key in newKeys where !p.keys.contains(where: { $0.fingerprintSHA256 == key.fingerprintSHA256 }) {
                p.keys.insert(key, at: 0)
            }
        }
        let stored = try requests.map { request in
            guard let key = payload.keys.first(where: { $0.fingerprintSHA256 == request.material.fingerprintSHA256 }) else {
                throw VaultError.ioFailed("导入的密钥未能写入保险库")
            }
            return key
        }
        selectedKeyID = stored.last?.id
        if syncAfterImport { await syncAgentState() }
        if refreshAfterImport { scheduleScan() }
        return stored
    }

    /// Runs CPU-heavy key crypto (bcrypt_pbkdf with many rounds, PBKDF2, RSA-4096 generation) off the main actor so
    /// the UI stays responsive. The work is pure computation on Sendable inputs and touches no app state.
    internal nonisolated static func offMainActor<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    /// Throws instead of setting `errorBanner` so the sheet can stay open with the input and show the error there.
    func attachCertificate(to keyID: UUID, certText: String) async throws {
        clearBanners()
        let parsed = try OpenSSHKeyCodec.parseCertificateLine(certText)
        guard let target = payload.keys.first(where: { $0.id == keyID }) else { return }
        guard parsed.innerPublicKeyBlob == target.publicKeyBlob else {
            throw SSHKeyCodecError.certificateMismatch
        }
        try await updateVault { p in
            if let idx = p.keys.firstIndex(where: { $0.id == keyID }) {
                p.keys[idx].certificate = parsed.info
                p.keys[idx].updatedAt = Date()
            }
        }
        await syncAgentState()
        scheduleScan()
        statusBanner = "已关联 OpenSSH CA 证书（Key ID：\(parsed.info.keyID)）"
    }

    internal func setBackgroundGit(_ enabled: Bool, for key: ManagedSSHKey) async {
        guard acceptsWorkspaceResult,
              let current = payload.keys.first(where: { $0.id == key.id && $0.publicKeyBlob == key.publicKeyBlob }) else { return }
        // Persist only the safe fallback. A crash or force quit must never restore the grant.
        if enabled, current.approvalPolicy != current.approvalPolicy.backgroundGitFallback {
            let session = vaultSessionGeneration
            guard await editKey(key.id, changes: { $0.approvalPolicy = $0.approvalPolicy.backgroundGitFallback }),
                  isCurrent(session), payload.keys.contains(where: { $0.id == key.id && $0.publicKeyBlob == key.publicKeyBlob }) else { return }
        }
        backgroundGit.setEnabled(enabled, for: key)
        await syncAgentIdentities()
        scheduleScan()
    }

    /// Ends unattended Git signing for every key, in either vault state.
    func revokeBackgroundGit() async {
        // Clear the session first: a lock or key sync that runs during the await must not hand the grant back.
        backgroundGit = BackgroundGitSession()
        await agentServer.coordinator.revokeBackgroundGit()
        if isUnlocked {
            scheduleScan()
        } else {
            // The lock message on screen may still say that Git keys stay usable.
            gateStatus = "已关闭自动放行 Git，锁定期间不再使用任何密钥"
        }
    }

    @discardableResult
    internal func editKey(_ id: UUID, changes: @escaping @Sendable (inout ManagedSSHKey) -> Void) async -> Bool {
        clearBanners()
        do {
            try await updateVault { p in
                guard let index = p.keys.firstIndex(where: { $0.id == id }) else { throw VaultError.ioFailed("密钥已被删除") }
                changes(&p.keys[index])
                p.keys[index].updatedAt = Date()
            }
            await syncAgentState()
            scheduleScan()
            return true
        } catch {
            errorBanner = error.localizedDescription
            return false
        }
    }

    internal func deletionSummary(for id: UUID) -> String {
        let hosts = boundHosts(for: id).map { "\($0.alias)（\($0.user)@\($0.hostName):\($0.port)）" }
        let plans = payload.rotationPlans.filter { $0.oldKeyID == id || $0.newKeyID == id }.map { plan in
            let old = payload.keys.first { $0.id == plan.oldKeyID }?.name ?? "旧密钥"
            let new = payload.keys.first { $0.id == plan.newKeyID }?.name ?? "新密钥"
            return "\(old) → \(new)"
        }
        var lines = ["将永久删除保险库中的这把密钥。"]
        if !hosts.isEmpty { lines.append("将解除绑定（\(hosts.count)）：\n" + hosts.joined(separator: "\n")) }
        let routes = gitRoutes(for: id).map(\.displayPattern)
        if !routes.isEmpty { lines.append("将删除 Git 路由规则（\(routes.count)）：\n" + routes.joined(separator: "\n")) }
        if !plans.isEmpty { lines.append("将清除轮换计划（\(plans.count)）：\n" + plans.joined(separator: "\n")) }
        return lines.joined(separator: "\n\n")
    }

    func deleteKey(_ keyID: UUID, retiringFrom planID: UUID? = nil) async {
        clearBanners()
        do {
            try await updateVault { p in
                if let planID {
                    guard let plan = p.rotationPlans.first(where: { $0.id == planID && $0.oldKeyID == keyID }),
                          plan.retirementNotes(hosts: p.hosts, gitRoutes: p.gitRoutes).isEmpty
                    else {
                        throw VaultError.ioFailed("轮换状态已变化，请先核对主机绑定和新密钥验证结果")
                    }
                }
                p.keys.removeAll { $0.id == keyID }
                for i in p.hosts.indices where p.hosts[i].keyID == keyID {
                    p.hosts[i].keyID = nil
                }
                p.gitRoutes.removeAll { $0.keyID == keyID }
                p.verifiedSSHIdentities.removeAll { $0.keyID == keyID }
                p.rotationPlans.removeAll { $0.oldKeyID == keyID || $0.newKeyID == keyID }
            }
            backgroundGit.revoke(keyID)
            if selectedKeyID == keyID { selectedKeyID = payload.keys.first?.id }
            await syncAgentState()
            scheduleScan()
            statusBanner = "已从保险库删除密钥"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func rotateWeakKeyToP384(_ keyID: UUID) async {
        clearBanners()
        guard let oldKey = payload.keys.first(where: { $0.id == keyID }) else { return }
        if let existing = activeRotationPlan(for: keyID) {
            selectedKeyID = existing.newKeyID
            statusBanner = "该密钥已有进行中的轮换计划（进度 \(existing.progressText)）"
            return
        }
        do {
            let comment = OpenSSHKeyCodec.sanitizePublicKeyComment(
                oldKey.comment.isEmpty ? "\(oldKey.name)-p384" : oldKey.comment
            )
            let p384 = try await Self.offMainActor {
                try OpenSSHKeyCodec.generateECDSAP384(comment: comment)
            }
            let newKey = ManagedSSHKey(
                name: "\(oldKey.name) (P-384)",
                comment: comment,
                category: oldKey.category,
                tags: oldKey.tags,
                notes: "由 \(oldKey.name)（\(oldKey.algorithm.displayName)）轮换生成。请按轮换清单逐一部署并验证后再删除旧密钥。",
                algorithm: p384.algorithm,
                fingerprintSHA256: p384.fingerprintSHA256,
                publicKeyLine: p384.publicKeyLine,
                publicKeyBlob: p384.publicKeyBlob,
                privateKeyOpenSSH: p384.normalizedOpenSSHPEM,
                approvalPolicy: oldKey.approvalPolicy
            )
            let initialTargets = await buildInitialRotationTargets(oldKey: oldKey, newKey: newKey)
            let plan = KeyRotationPlan(oldKeyID: oldKey.id, newKeyID: newKey.id, targets: initialTargets)
            try await updateVault { p in
                p.keys.insert(newKey, at: 0)
                p.rotationPlans.insert(plan, at: 0)
            }
            selectedKeyID = newKey.id
            await syncAgentState()
            scheduleScan()
            statusBanner = "已生成 ECDSA P-384 替代密钥「\(newKey.name)」并创建轮换进度清单（\(plan.progressText)）"
        } catch {
            errorBanner = error.localizedDescription
        }
    }
}
