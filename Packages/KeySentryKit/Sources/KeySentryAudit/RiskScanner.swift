import Foundation
import KeySentryCore

public enum FindingCategory: String, Codable, Sendable {
    case publicIdentity
    case uncheckedFile
    case weakAlgorithm
    case plaintextOnDisk
    case noPassphrase
    case loosePermissions
    case pendingCertificate
    case expiredCertificate
    case expiringCertificate
    case keyReuseOrPolicy
    case staleKey
    case weakSSHConfig
    case remoteSSHD
    case backup

    public var label: String {
        switch self {
        case .publicIdentity: "公钥引用"
        case .uncheckedFile: "未检查"
        case .weakAlgorithm: "弱加密算法"
        case .plaintextOnDisk: "磁盘残余私钥"
        case .noPassphrase: "无口令明文私钥"
        case .loosePermissions: "文件权限过宽"
        case .pendingCertificate: "证书尚未生效"
        case .expiredCertificate: "证书已过期"
        case .expiringCertificate: "证书即将过期"
        case .keyReuseOrPolicy: "策略 / 复用风险"
        case .staleKey: "长期未轮换"
        case .weakSSHConfig: "SSH 弱算法配置"
        case .remoteSSHD: "远端 sshd 配置"
        case .backup: "备份"
        }
    }
}

public enum FindingAction: Sendable, Equatable {
    case none
    case fixPermissions(path: String, targetMode: Int)
    case migrateToVault(path: String)
    case shredPlaintextFile(DiscoveredLocalKey)
    case rotateWeakKey(keyID: UUID)
    case tightenApprovalPolicy(keyID: UUID)
    case exportBackup
}

public struct RiskFinding: Sendable, Identifiable, Equatable {
    public var id: UUID
    public var severity: RiskSeverity
    public var category: FindingCategory
    public var title: String
    public var detail: String
    public var recommendation: String
    public var targetPath: String?
    public var keyID: UUID?
    public var action: FindingAction

    public init(
        id: UUID = UUID(),
        severity: RiskSeverity,
        category: FindingCategory,
        title: String,
        detail: String,
        recommendation: String,
        targetPath: String? = nil,
        keyID: UUID? = nil,
        action: FindingAction = .none
    ) {
        self.id = id
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.recommendation = recommendation
        self.targetPath = targetPath
        self.keyID = keyID
        self.action = action
    }
}

public struct DiscoveredLocalKey: Sendable, Identifiable, Equatable {
    public var id: String { fileURL.path }
    public var fileURL: URL
    public var fileName: String
    public var metadata: InspectedPrivateKeyMetadata
    public var posixPermissions: Int
    public var companionPublicKeyURL: URL?
    public var companionCertURL: URL?
    public var alreadyInVault: Bool
    public var snapshot: KeyFileSnapshot?

    public init(
        fileURL: URL,
        fileName: String,
        metadata: InspectedPrivateKeyMetadata,
        posixPermissions: Int,
        companionPublicKeyURL: URL?,
        companionCertURL: URL?,
        alreadyInVault: Bool,
        snapshot: KeyFileSnapshot? = nil
    ) {
        self.fileURL = fileURL
        self.fileName = fileName
        self.metadata = metadata
        self.posixPermissions = posixPermissions
        self.companionPublicKeyURL = companionPublicKeyURL
        self.companionCertURL = companionCertURL
        self.snapshot = snapshot
        self.alreadyInVault = alreadyInVault
    }
}

public struct SecurityScanReport: Sendable, Equatable {
    public var scannedAt: Date
    public var findings: [RiskFinding]
    public var localPrivateKeys: [DiscoveredLocalKey]
    public var score: Int?
    public var uncheckedCount: Int { findings.count { $0.category == .uncheckedFile } }

    public var criticalCount: Int { findings.filter { $0.severity == .critical }.count }
    public var warningCount: Int { findings.filter { $0.severity == .warning }.count }

    public var isZeroPlaintextAchieved: Bool {
        score != nil && localPrivateKeys.isEmpty
    }

    public init(scannedAt: Date = Date(), findings: [RiskFinding], localPrivateKeys: [DiscoveredLocalKey], hasScanned: Bool = true) {
        self.scannedAt = scannedAt
        self.findings = findings.sorted { $0.severity > $1.severity }
        self.localPrivateKeys = localPrivateKeys
        let penalty = findings.reduce(0) { sum, f in
            if f.category == .publicIdentity { return sum }
            switch f.severity {
            case .critical: return sum + 25
            case .warning: return sum + 10
            case .info: return sum + 3
            case .safe: return sum
            }
        }
        score = hasScanned && !findings.contains(where: { $0.category == .uncheckedFile }) ? max(0, 100 - penalty) : nil
    }
}

public enum RiskScanner {
    private static let ignoredFilenames: Set<String> = [
        "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", ".DS_Store",
    ]

    public static func scan(
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        vaultPayload: VaultPayload? = nil,
        now: Date = Date()
    ) -> SecurityScanReport {
        var findings: [RiskFinding] = []
        var discoveredKeys: [DiscoveredLocalKey] = []
        let fm = FileManager.default
        let vaultFingerprints = Set(vaultPayload?.keys.map(\.fingerprintSHA256) ?? [])

        let identityReferences = SSHConfigManager.publicIdentityReferences(from: sshDirectory.appendingPathComponent("config"))

        // 1. Scan ~/.ssh directory permissions & contents
        if fm.fileExists(atPath: sshDirectory.path) {
            if let dirMode = posixPermissions(of: sshDirectory), (dirMode & 0o077) != 0 {
                findings.append(RiskFinding(
                    severity: .warning,
                    category: .loosePermissions,
                    title: "~/.ssh 目录权限过宽（\(String(format: "%04o", dirMode))）",
                    detail: "路径 \(sshDirectory.path) 允许同机其他用户访问，OpenSSH 严格模式可能拒绝加载配置。",
                    recommendation: "将目录权限修复为 0700。",
                    targetPath: sshDirectory.path,
                    action: .fixPermissions(path: sshDirectory.path, targetMode: 0o700)
                ))
            }

            let resolvedSSHRoot = sshDirectory.resolvingSymlinksInPath().path
            var candidateURLs: [URL] = []
            var pendingDirectories = [sshDirectory]
            while let directory = pendingDirectories.popLast(), !Task.isCancelled {
                let urls: [URL]
                do {
                    urls = try fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
                } catch {
                    findings.append(unchecked(directory, reason: error.localizedDescription))
                    continue
                }
                for url in urls where !ignoredFilenames.contains(url.lastPathComponent) {
                    do {
                        let values = try url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey, .isPackageKey])
                        if values.isSymbolicLink == true {
                            var isDir: ObjCBool = false
                            if fm.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue { candidateURLs.append(url) }
                        } else if values.isDirectory == true {
                            if !["config.d", ".git"].contains(url.lastPathComponent), values.isPackage != true { pendingDirectories.append(url) }
                        } else if values.isRegularFile == true { candidateURLs.append(url) }
                    } catch { findings.append(unchecked(url, reason: error.localizedDescription)) }
                }
            }

            for url in candidateURLs.sorted(by: { $0.path < $1.path }) {
                if Task.isCancelled { break }
                let file: (data: Data, snapshot: KeyFileSnapshot)
                do { file = try KeyFileSnapshot.read(at: url, limit: 256_000) }
                catch {
                    findings.append(unchecked(url, reason: error.localizedDescription))
                    continue
                }
                let resolvedPath = url.resolvingSymlinksInPath().path
                let relativeName: String = if url.deletingLastPathComponent().resolvingSymlinksInPath().path == resolvedSSHRoot {
                    url.lastPathComponent
                } else if resolvedPath.hasPrefix(resolvedSSHRoot + "/") {
                    String(resolvedPath.dropFirst(resolvedSSHRoot.count + 1))
                } else {
                    url.lastPathComponent
                }
                let name = relativeName

                // Check OpenSSH CA cert files (*.pub with -cert)
                if name.hasSuffix(".pub") {
                    guard let text = String(data: file.data, encoding: .utf8) else { continue }
                    if text.contains("-cert-v01@openssh.com"),
                       let parsed = try? OpenSSHKeyCodec.parseCertificateLine(text)
                    {
                        if parsed.info.isExpired(at: now) {
                            findings.append(RiskFinding(
                                severity: .critical,
                                category: .expiredCertificate,
                                title: "本地证书已过期：\(name)",
                                detail: "证书 Key ID「\(parsed.info.keyID)」已于 \(formatDate(parsed.info.validBefore)) 过期。",
                                recommendation: "请向 CA 重新签发证书并移除过期文件。",
                                targetPath: url.path
                            ))
                        } else if parsed.info.isNotYetValid(at: now) {
                            findings.append(RiskFinding(severity: .warning, category: .pendingCertificate,
                                                        title: "证书尚未生效：\(name)",
                                                        detail: "本地生效时间：\(parsed.info.validAfter.formatted())",
                                                        recommendation: "生效后再使用此证书登录。", targetPath: url.path))
                        } else if parsed.info.isExpiringSoon(withinDays: 7, at: now) {
                            findings.append(RiskFinding(
                                severity: .warning,
                                category: .expiringCertificate,
                                title: "本地证书即将过期：\(name)",
                                detail: "证书将于 \(formatDate(parsed.info.validBefore)) 到期。",
                                recommendation: "请尽快续签证书。",
                                targetPath: url.path
                            ))
                        }
                    } else if let parsed = try? OpenSSHKeyCodec.parsePublicKeyLine(text) {
                        let scopes = identityReferences[url.resolvingSymlinksInPath().path] ?? []
                        if !scopes.isEmpty || parsed.algorithm.securityLevel >= .warning {
                            let weak = parsed.algorithm.securityLevel >= .warning
                            findings.append(RiskFinding(
                                severity: weak ? parsed.algorithm.securityLevel : .info,
                                category: weak ? .weakAlgorithm : .publicIdentity,
                                title: "\(weak ? "公钥算法提示" : "SSH 配置引用的公钥")：\(name)",
                                detail: scopes.isEmpty ? parsed.algorithm.securityReason : "引用此文件的 SSH 配置：\(scopes.sorted().joined(separator: "、"))",
                                recommendation: weak ? parsed.algorithm.securityReason : "此公钥可用于选择 Agent 中的身份。",
                                targetPath: url.path
                            ))
                        }
                    }
                    continue
                }

                // Inspect potential private keys
                guard let meta = try? OpenSSHKeyCodec.inspectPrivateKeyData(file.data) else {
                    if String(decoding: file.data.prefix(256), as: UTF8.self).contains("PRIVATE KEY-----") {
                        findings.append(unchecked(url, reason: "文件含私钥标记，但无法识别格式"))
                    }
                    continue
                }

                let perms = posixPermissions(of: url) ?? 0o600
                let pubURL = URL(fileURLWithPath: url.path + ".pub")
                let certURL = URL(fileURLWithPath: url.path + "-cert.pub")
                let inVault = meta.fingerprintSHA256.map { vaultFingerprints.contains($0) } ?? false

                let discovered = DiscoveredLocalKey(
                    fileURL: url,
                    fileName: name,
                    metadata: meta,
                    posixPermissions: perms,
                    companionPublicKeyURL: fm.fileExists(atPath: pubURL.path) ? pubURL : nil,
                    companionCertURL: fm.fileExists(atPath: certURL.path) ? certURL : nil,
                    alreadyInVault: inVault,
                    snapshot: file.snapshot
                )
                discoveredKeys.append(discovered)

                // Finding: loose permissions (e.g. 0644)
                if (perms & 0o077) != 0 {
                    findings.append(RiskFinding(
                        severity: .critical,
                        category: .loosePermissions,
                        title: "私钥权限过宽：\(name)（\(String(format: "%04o", perms))）",
                        detail: "私钥文件 \(url.path) 允许同机其他用户读取，OpenSSH 会直接忽略该私钥。",
                        recommendation: "建议迁入 KeySentry 保险库并销毁原文件，或先修复权限为 0600。",
                        targetPath: url.path,
                        action: .fixPermissions(path: url.path, targetMode: 0o600)
                    ))
                }

                // Report algorithm risks independently of the preferred generation default.
                if meta.algorithm.securityLevel >= .warning {
                    findings.append(RiskFinding(
                        severity: meta.algorithm.securityLevel,
                        category: .weakAlgorithm,
                        title: "本地弱算法私钥：\(name)（\(meta.algorithm.displayName)）",
                        detail: meta.algorithm.securityReason,
                        // Rotation only works on vault keys, so a key still on disk has to be migrated first.
                        recommendation: inVault
                            ? "该密钥已在保险库托管，可在保险库弱算法提醒中一键生成替代密钥并按轮换清单替换。"
                            : "先迁入 KeySentry 保险库，再一键生成替代密钥并按轮换清单替换，最后销毁本地文件。",
                        targetPath: url.path,
                        action: inVault ? .none : .migrateToVault(path: url.path)
                    ))
                }

                // Finding: unencrypted plaintext key on disk
                if !meta.isEncrypted {
                    findings.append(RiskFinding(
                        severity: .critical,
                        category: .noPassphrase,
                        title: "磁盘存在无口令明文私钥：\(name)",
                        detail: "文件 \(url.path) 未设口令且直接暴露在 ~/.ssh/，本机任意非沙盒软件或脚本均可直接读取上传。",
                        recommendation: inVault
                            ? "该密钥已在 KeySentry 保险库托管，验证连通后请立即安全销毁本地明文文件。"
                            : "请在「安全中心 › 零明文迁移」中将其迁入 KeySentry 加密保险库，验证后销毁原文件。",
                        targetPath: url.path,
                        action: inVault ? .shredPlaintextFile(discovered) : .migrateToVault(path: url.path)
                    ))
                } else {
                    findings.append(RiskFinding(
                        severity: .warning,
                        category: .plaintextOnDisk,
                        title: "磁盘仍留存私钥文件：\(name)",
                        detail: "尽管已加密，但文件仍位于 ~/.ssh/ 目录，可被离线窃取爆破。",
                        recommendation: inVault
                            ? "已在保险库中托管，建议验证后安全清理磁盘副本。"
                            : "建议迁入 KeySentry 统一托管以实现本地零私钥落盘。",
                        targetPath: url.path,
                        action: inVault ? .shredPlaintextFile(discovered) : .migrateToVault(path: url.path)
                    ))
                }
            }

            let config = sshDirectory.appendingPathComponent("config")
            do { findings += try SSHConfigManager.weakAlgorithmFindings(from: config) }
            catch { findings.append(unchecked(config, reason: error.localizedDescription)) }
        }

        // 2. Scan Vault Keys & Policies
        if let vaultPayload {
            let hostsByKey = Dictionary(grouping: vaultPayload.hosts.compactMap { h -> (UUID, ManagedHost)? in
                guard let kid = h.keyID else { return nil }
                return (kid, h)
            }, by: { $0.0 }).mapValues { $0.map(\.1) }

            for key in vaultPayload.keys {
                if key.algorithm.securityLevel >= .warning {
                    findings.append(RiskFinding(
                        severity: key.algorithm.securityLevel,
                        category: .weakAlgorithm,
                        title: "保险库弱算法密钥：\(key.name)（\(key.algorithm.displayName)）",
                        detail: key.algorithm.securityReason,
                        recommendation: "点击「轮换为 P-384」生成新密钥并部署到关联服务器后再清理旧密钥。",
                        keyID: key.id,
                        action: .rotateWeakKey(keyID: key.id)
                    ))
                }

                if let cert = key.certificate {
                    if cert.isExpired(at: now) {
                        findings.append(RiskFinding(
                            severity: .critical,
                            category: .expiredCertificate,
                            title: "关联证书已过期：\(key.name)",
                            detail: "CA 证书「\(cert.keyID)」已于 \(formatDate(cert.validBefore)) 过期，Agent 将不再通告该证书。",
                            recommendation: "请更新 CA 证书或移除过期证书。",
                            keyID: key.id
                        ))
                    } else if cert.isNotYetValid(at: now) {
                        findings.append(RiskFinding(severity: .warning, category: .pendingCertificate,
                                                    title: "证书尚未生效：\(key.name)",
                                                    detail: "本地生效时间：\(cert.validAfter.formatted())",
                                                    recommendation: "生效后再使用此证书登录。", keyID: key.id))
                    } else if cert.isExpiringSoon(withinDays: 7, at: now) {
                        findings.append(RiskFinding(
                            severity: .warning,
                            category: .expiringCertificate,
                            title: "关联证书即将过期：\(key.name)",
                            detail: "CA 证书将于 \(formatDate(cert.validBefore)) 到期。",
                            recommendation: "请提前向 CA 续签。",
                            keyID: key.id
                        ))
                    }
                }

                if key.category.isHighValue && (key.approvalPolicy == .autoWhileUnlocked || key.allowsBackgroundGit) {
                    findings.append(RiskFinding(
                        severity: .warning,
                        category: .keyReuseOrPolicy,
                        title: "高价值密钥未开启签名审批：\(key.name)",
                        detail: key.allowsBackgroundGit ? "该密钥允许后台 Git 推送和拉取，保险库锁定后仍可使用。" : "该密钥属于「\(key.category.label)」，但当前设为「解锁期间自动放行」，恶意脚本可能趁解锁期静默盗签。",
                        recommendation: "建议将高价值密钥改为「每次弹窗确认」。",
                        keyID: key.id,
                        action: .tightenApprovalPolicy(keyID: key.id)
                    ))
                }

                let ageDays = Int(now.timeIntervalSince(key.createdAt) / 86400)
                if ageDays > 365 {
                    findings.append(RiskFinding(
                        severity: .info,
                        category: .staleKey,
                        title: "密钥已使用超过 1 年：\(key.name)",
                        detail: "创建至今已 \(ageDays) 天，建议定期轮换以降低长期暴露风险。",
                        recommendation: "按计划轮换新密钥。",
                        keyID: key.id
                    ))
                }

                if key.category == .git, let boundHosts = hostsByKey[key.id], boundHosts.count >= 2 {
                    findings.append(RiskFinding(
                        severity: .warning,
                        category: .keyReuseOrPolicy,
                        title: "Git 专用密钥被复用于多台服务器：\(key.name)",
                        detail: "同一把 Git 密钥同时绑定了 \(boundHosts.count) 个主机配置，建议与普通 VPS 密钥隔离。",
                        recommendation: "为 VPS 单独使用一把 ECDSA P-384 密钥。",
                        keyID: key.id
                    ))
                }
            }

            // A gentle reminder (info, like key age): private keys exist only in the vault, so an unexported key
            // is lost with this Mac or the master password.
            let missing = vaultPayload.namesMissingFromBackup
            if !missing.isEmpty {
                let never = vaultPayload.lastBackupAt == nil
                findings.append(RiskFinding(
                    severity: .info,
                    category: .backup,
                    title: never ? "保险库从未导出备份" : "\(missing.count) 把密钥不在任何备份中",
                    detail: never
                        ? "私钥只保存在本机保险库中。更换电脑、硬盘损坏或忘记主密码时，没有备份的密钥将无法恢复。"
                        : "上次导出备份后新增了：\(missing.joined(separator: "、"))。",
                    recommendation: "在「安全中心 › 备份与恢复」中导出一份加密备份，并保存在这台 Mac 以外的地方。",
                    action: .exportBackup
                ))
            } else if let staleness = vaultPayload.backupStaleness(at: now) {
                findings.append(RiskFinding(
                    severity: .info,
                    category: .backup,
                    title: "备份已过期",
                    detail: staleness == .configurationChanged
                        ? "上次导出备份后修改过密钥、主机或 Git 路由，从旧备份恢复会丢失这些改动。"
                        : "上次导出备份已超过 30 天。",
                    recommendation: "在「安全中心 › 备份与恢复」中重新导出一份加密备份，并保存在这台 Mac 以外的地方。",
                    action: .exportBackup
                ))
            }
        }

        return SecurityScanReport(scannedAt: now, findings: findings, localPrivateKeys: discoveredKeys)
    }

    private static func unchecked(_ url: URL, reason: String) -> RiskFinding {
        RiskFinding(severity: .info, category: .uncheckedFile, title: "未检查 · " + url.lastPathComponent,
                    detail: "\(url.path) · \(reason)", recommendation: "核对文件和读取权限后重新扫描。", targetPath: url.path)
    }

    public static func fixPermissions(path: String, mode: Int) throws {
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
    }

    private static func posixPermissions(of url: URL) -> Int? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let perms = attrs[.posixPermissions] as? NSNumber else { return nil }
        return perms.intValue
    }

    private static func formatDate(_ date: Date) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd HH:mm"
        return fmt.string(from: date)
    }
}
