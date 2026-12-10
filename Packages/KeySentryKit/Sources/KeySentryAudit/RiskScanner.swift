import Foundation
import KeySentryCore

public enum FindingCategory: String, Codable, Sendable {
    case weakAlgorithm
    case plaintextOnDisk
    case noPassphrase
    case loosePermissions
    case expiredCertificate
    case expiringCertificate
    case keyReuseOrPolicy
    case staleKey
    case weakSSHConfig
    case remoteSSHD

    public var label: String {
        switch self {
        case .weakAlgorithm: return "弱加密算法"
        case .plaintextOnDisk: return "磁盘残余私钥"
        case .noPassphrase: return "无口令明文私钥"
        case .loosePermissions: return "文件权限过宽"
        case .expiredCertificate: return "证书已过期"
        case .expiringCertificate: return "证书即将过期"
        case .keyReuseOrPolicy: return "策略 / 复用风险"
        case .staleKey: return "长期未轮换"
        case .weakSSHConfig: return "SSH 弱算法配置"
        case .remoteSSHD: return "远端 sshd 配置"
        }
    }
}

public enum FindingAction: Sendable, Equatable {
    case none
    case fixPermissions(path: String, targetMode: Int)
    case migrateToVault(path: String)
    case shredPlaintextFile(path: String)
    case deleteOrphanedPublicKey(path: String)
    case rotateWeakKey(keyID: UUID)
    case tightenApprovalPolicy(keyID: UUID)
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

    public init(
        fileURL: URL,
        fileName: String,
        metadata: InspectedPrivateKeyMetadata,
        posixPermissions: Int,
        companionPublicKeyURL: URL?,
        companionCertURL: URL?,
        alreadyInVault: Bool
    ) {
        self.fileURL = fileURL
        self.fileName = fileName
        self.metadata = metadata
        self.posixPermissions = posixPermissions
        self.companionPublicKeyURL = companionPublicKeyURL
        self.companionCertURL = companionCertURL
        self.alreadyInVault = alreadyInVault
    }
}

public struct SecurityScanReport: Sendable, Equatable {
    public var scannedAt: Date
    public var findings: [RiskFinding]
    public var localPrivateKeys: [DiscoveredLocalKey]
    public var score: Int

    public var criticalCount: Int { findings.filter { $0.severity == .critical }.count }
    public var warningCount: Int { findings.filter { $0.severity == .warning }.count }
    public var infoCount: Int { findings.filter { $0.severity == .info }.count }

    public var isZeroPlaintextAchieved: Bool {
        localPrivateKeys.isEmpty
    }

    public init(scannedAt: Date = Date(), findings: [RiskFinding], localPrivateKeys: [DiscoveredLocalKey]) {
        self.scannedAt = scannedAt
        self.findings = findings.sorted { $0.severity > $1.severity }
        self.localPrivateKeys = localPrivateKeys
        let penalty = findings.reduce(0) { sum, f in
            switch f.severity {
            case .critical: return sum + 25
            case .warning: return sum + 10
            case .info: return sum + 3
            case .safe: return sum
            }
        }
        self.score = max(0, 100 - penalty)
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
            if let enumerator = fm.enumerator(
                at: sshDirectory,
                includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .isDirectoryKey],
                options: [.skipsPackageDescendants]
            ) {
                for case let url as URL in enumerator {
                    let name = url.lastPathComponent
                    if ignoredFilenames.contains(name) { continue }
                    let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])
                    if values?.isDirectory == true {
                        // Skip config.d (holds SSH config fragments, e.g. keysentry.conf) and nested .git directories.
                        if name == "config.d" || name == ".git" {
                            enumerator.skipDescendants()
                        }
                        continue
                    }
                    // Inspect both regular files and symlinks pointing to regular files so hidden or linked keys aren't missed.
                    if values?.isRegularFile == true {
                        candidateURLs.append(url)
                    } else if values?.isSymbolicLink == true {
                        var isDir: ObjCBool = false
                        if fm.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue {
                            candidateURLs.append(url)
                        }
                    }
                }
            }

            for url in candidateURLs.sorted(by: { $0.path < $1.path }) {
                let resolvedPath = url.resolvingSymlinksInPath().path
                let relativeName: String
                if url.deletingLastPathComponent().resolvingSymlinksInPath().path == resolvedSSHRoot {
                    relativeName = url.lastPathComponent
                } else if resolvedPath.hasPrefix(resolvedSSHRoot + "/") {
                    relativeName = String(resolvedPath.dropFirst(resolvedSSHRoot.count + 1))
                } else {
                    relativeName = url.lastPathComponent
                }
                let name = relativeName

                // Check OpenSSH CA cert files (*.pub with -cert)
                if name.hasSuffix(".pub") {
                    if let text = try? String(contentsOf: url, encoding: .utf8),
                       text.contains("-cert-v01@openssh.com"),
                       let parsed = try? OpenSSHKeyCodec.parseCertificateLine(text) {
                        if parsed.info.isExpired(at: now) {
                            findings.append(RiskFinding(
                                severity: .critical,
                                category: .expiredCertificate,
                                title: "本地证书已过期：\(name)",
                                detail: "证书 Key ID「\(parsed.info.keyID)」已于 \(formatDate(parsed.info.validBefore)) 过期。",
                                recommendation: "请向 CA 重新签发证书并移除过期文件。",
                                targetPath: url.path
                            ))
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
                    } else if let text = try? String(contentsOf: url, encoding: .utf8),
                              let parsedPub = try? OpenSSHKeyCodec.parsePublicKeyLine(text),
                              parsedPub.algorithm.securityLevel >= .warning {
                        let is256 = parsedPub.algorithm.isLegacy256BitCurve
                        let companionPrivPath = String(url.path.dropLast(4)) // strip ".pub"
                        let isOrphaned = !fm.fileExists(atPath: companionPrivPath)
                        let pubFP = SSHFingerprint.sha256(of: parsedPub.blob)
                        let inVault = vaultFingerprints.contains(pubFP)
                        findings.append(RiskFinding(
                            severity: parsedPub.algorithm.securityLevel,
                            category: .weakAlgorithm,
                            title: isOrphaned
                                ? "残余旧公钥文件：\(name)（\(parsedPub.algorithm.displayName)）"
                                : (is256
                                    ? "建议升级 256 位曲线公钥：\(name)（\(parsedPub.algorithm.displayName)）"
                                    : "弱算法公钥：\(name)（\(parsedPub.algorithm.displayName)）"),
                            detail: isOrphaned
                                ? "对应私钥已不在 ~/.ssh/ 中\(inVault ? "（由保险库托管）" : "，且保险库已无此密钥")。KeySentry 实际使用 ~/.keysentry/pub/，此旧 .pub 文件已无用处。\(parsedPub.algorithm.securityReason)"
                                : parsedPub.algorithm.securityReason,
                            recommendation: isOrphaned
                                ? "点击「清理残余公钥」直接删除这个无用的本地 .pub 文件。"
                                : "建议替换为 ECDSA P-384（或 RSA-4096）密钥并同步更新远端 authorized_keys。",
                            targetPath: url.path,
                            action: isOrphaned ? .deleteOrphanedPublicKey(path: url.path) : .none
                        ))
                    }
                    continue
                }

                // Inspect potential private keys
                guard let fileData = try? Data(contentsOf: url),
                      fileData.count <= 256_000,
                      let meta = try? OpenSSHKeyCodec.inspectPrivateKeyData(fileData) else {
                    continue
                }

                let perms = posixPermissions(of: url) ?? 0o600
                let pubURL = URL(fileURLWithPath: url.path + ".pub")
                let certURL = URL(fileURLWithPath: url.path + "-cert.pub")
                let inVault = meta.fingerprintSHA256.map { vaultFingerprints.contains($0) } ?? false

                discoveredKeys.append(DiscoveredLocalKey(
                    fileURL: url,
                    fileName: name,
                    metadata: meta,
                    posixPermissions: perms,
                    companionPublicKeyURL: fm.fileExists(atPath: pubURL.path) ? pubURL : nil,
                    companionCertURL: fm.fileExists(atPath: certURL.path) ? certURL : nil,
                    alreadyInVault: inVault
                ))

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

                // Finding: weak or legacy 256-bit curve algorithm (RSA < 2048, DSA, RSA 2048, Ed25519, P-256)
                if meta.algorithm.securityLevel >= .warning {
                    let is256 = meta.algorithm.isLegacy256BitCurve
                    findings.append(RiskFinding(
                        severity: meta.algorithm.securityLevel,
                        category: .weakAlgorithm,
                        title: is256
                            ? "建议升级本地 256 位曲线私钥：\(name)（\(meta.algorithm.displayName)）"
                            : "本地弱算法私钥：\(name)（\(meta.algorithm.displayName)）",
                        detail: meta.algorithm.securityReason,
                        recommendation: is256
                            ? "建议在 KeySentry 生成新的 ECDSA P-384 密钥逐步替换，并销毁本地明文文件。"
                            : "立即在 KeySentry 生成新的 ECDSA P-384 密钥替换该旧密钥，并销毁本地文件。",
                        targetPath: url.path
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
                            : "请使用「零明文迁移向导」将其迁入 KeySentry 加密保险库，验证后销毁原文件。",
                        targetPath: url.path,
                        action: inVault ? .shredPlaintextFile(path: url.path) : .migrateToVault(path: url.path)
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
                        action: inVault ? .shredPlaintextFile(path: url.path) : .migrateToVault(path: url.path)
                    ))
                }
            }

            // Scan ~/.ssh/config and ~/.ssh/config.d/*.conf (ignoring comment lines) for weak SHA-1 / ssh-dss algorithms
            var configFilesToScan: [URL] = [sshDirectory.appendingPathComponent("config")]
            let configDURL = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
            if let fragments = try? fm.contentsOfDirectory(at: configDURL, includingPropertiesForKeys: nil) {
                configFilesToScan.append(contentsOf: fragments.filter {
                    $0.lastPathComponent != "keysentry.conf" && $0.pathExtension == "conf"
                }.sorted(by: { $0.path < $1.path }))
            }
            for configURL in configFilesToScan {
                guard let cfgText = try? String(contentsOf: configURL, encoding: .utf8) else { continue }
                let hasWeakDirective = cfgText.components(separatedBy: .newlines).contains { rawLine in
                    let line = rawLine.trimmingCharacters(in: .whitespaces)
                    guard !line.isEmpty, !line.hasPrefix("#") else { return false }
                    let lower = line.lowercased()
                    return lower.contains("ssh-dss") || lower.contains("+ssh-rsa") || lower.contains("diffie-hellman-group1-sha1")
                }
                if hasWeakDirective {
                    let displayName = configURL.lastPathComponent == "config"
                        ? "~/.ssh/config"
                        : "~/.ssh/config.d/\(configURL.lastPathComponent)"
                    findings.append(RiskFinding(
                        severity: .critical,
                        category: .weakSSHConfig,
                        title: "\(displayName) 启用了不安全的传统算法",
                        detail: "检测到 ssh-dss、+ssh-rsa（SHA-1）或 diffie-hellman-group1-sha1，存在降级与碰撞攻击风险。",
                        recommendation: "请尽快升级目标主机 OpenSSH 并移除传统 SHA-1 / DSA 兼容项。",
                        targetPath: configURL.path
                    ))
                }
            }
        }

        // 2. Scan Vault Keys & Policies
        if let vaultPayload {
            let hostsByKey = Dictionary(grouping: vaultPayload.hosts.compactMap { h -> (UUID, ManagedHost)? in
                guard let kid = h.keyID else { return nil }
                return (kid, h)
            }, by: { $0.0 }).mapValues { $0.map(\.1) }

            for key in vaultPayload.keys {
                if key.algorithm.securityLevel >= .warning {
                    let is256 = key.algorithm.isLegacy256BitCurve
                    findings.append(RiskFinding(
                        severity: key.algorithm.securityLevel,
                        category: .weakAlgorithm,
                        title: is256
                            ? "建议升级 256 位曲线密钥：\(key.name)（\(key.algorithm.displayName)）"
                            : "保险库弱算法密钥：\(key.name)（\(key.algorithm.displayName)）",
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

                if key.category.isHighValue && key.approvalPolicy == .autoWhileUnlocked {
                    findings.append(RiskFinding(
                        severity: .warning,
                        category: .keyReuseOrPolicy,
                        title: "高价值密钥未开启签名审批：\(key.name)",
                        detail: "该密钥属于「\(key.category.label)」，但当前设为「解锁期间自动放行」，恶意脚本可能趁解锁期静默盗签。",
                        recommendation: "建议将高价值密钥改为「每次弹窗确认」。",
                        keyID: key.id,
                        action: .tightenApprovalPolicy(keyID: key.id)
                    ))
                }

                let ageDays = Int(now.timeIntervalSince(key.createdAt) / 86_400)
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
        }

        return SecurityScanReport(scannedAt: now, findings: findings, localPrivateKeys: discoveredKeys)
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
