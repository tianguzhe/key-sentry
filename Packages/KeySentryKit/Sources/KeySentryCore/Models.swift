import Foundation

public enum RiskSeverity: String, Codable, Sendable, CaseIterable, Comparable {
    case critical
    case warning
    case info
    case safe

    private var rank: Int {
        switch self {
        case .critical: return 3
        case .warning: return 2
        case .info: return 1
        case .safe: return 0
        }
    }

    public static func < (lhs: RiskSeverity, rhs: RiskSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var label: String {
        switch self {
        case .critical: return "高危"
        case .warning: return "中危"
        case .info: return "提示"
        case .safe: return "安全"
        }
    }
}

public enum KeyAlgorithm: Codable, Sendable, Equatable, Hashable {
    case ed25519
    case ecdsaP256
    case ecdsaP384
    case ecdsaP521
    case rsa(bits: Int)
    case dsa(bits: Int)
    case unknown(String)

    public var displayName: String {
        switch self {
        case .ed25519: return "Ed25519"
        case .ecdsaP256: return "ECDSA P-256"
        case .ecdsaP384: return "ECDSA P-384"
        case .ecdsaP521: return "ECDSA P-521"
        case .rsa(let bits): return "RSA-\(bits)"
        case .dsa(let bits): return bits > 0 ? "DSA-\(bits)" : "DSA"
        case .unknown(let raw): return raw
        }
    }

    public var sshKeyType: String {
        switch self {
        case .ed25519: return "ssh-ed25519"
        case .ecdsaP256: return "ecdsa-sha2-nistp256"
        case .ecdsaP384: return "ecdsa-sha2-nistp384"
        case .ecdsaP521: return "ecdsa-sha2-nistp521"
        case .rsa: return "ssh-rsa"
        case .dsa: return "ssh-dss"
        case .unknown(let raw): return raw
        }
    }

    public var securityLevel: RiskSeverity {
        switch self {
        case .ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521:
            return .safe
        case .rsa(let bits):
            if bits < 2048 { return .critical }
            if bits < 3072 { return .warning }
            return .safe
        case .dsa:
            return .critical
        case .unknown:
            return .warning
        }
    }

    public var securityReason: String {
        switch self {
        case .ed25519:
            return "现代椭圆曲线算法，强度高、性能好，推荐首选。"
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            return "NIST 椭圆曲线算法，安全性良好。"
        case .rsa(let bits) where bits < 2048:
            return "RSA-\(bits) 密钥长度过短，已被现代密码学淘汰，极易被分解破解，建议立即轮换为 Ed25519。"
        case .rsa(let bits) where bits < 3072:
            return "RSA-\(bits) 处于过渡强度，建议新部署升级至 Ed25519 或 RSA-4096。"
        case .rsa(let bits):
            return "RSA-\(bits) 满足高强度要求。"
        case .dsa:
            return "DSA 已被 OpenSSH 彻底废弃（存在随机数泄露与 1024 位上限风险），必须立即替换。"
        case .unknown(let raw):
            return "未识别的密钥类型（\(raw)），请人工核查。"
        }
    }
}

public enum KeyCategory: String, Codable, Sendable, CaseIterable, Identifiable {
    case vps
    case git
    case work
    case personal
    case other

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .vps: return "VPS 服务器"
        case .git: return "Git 代码托管"
        case .work: return "工作 / 生产"
        case .personal: return "个人设备"
        case .other: return "其他"
        }
    }

    public var isHighValue: Bool {
        self == .git || self == .work
    }
}

public enum ApprovalPolicy: Codable, Sendable, Equatable, Hashable {
    case alwaysAsk
    case approveForMinutes(Int)
    case autoWhileUnlocked

    public var displayName: String {
        switch self {
        case .alwaysAsk: return "每次弹窗确认"
        case .approveForMinutes(let m): return "批准后免确认 \(m) 分钟"
        case .autoWhileUnlocked: return "解锁期间自动放行"
        }
    }
}

public struct CertificateInfo: Codable, Sendable, Equatable, Hashable {
    public var certType: String
    public var serial: UInt64
    public var keyID: String
    public var validPrincipals: [String]
    public var validAfter: Date
    public var validBefore: Date
    public var extensions: [String]
    public var caFingerprintSHA256: String
    public var rawCertLine: String
    public var rawCertBlob: Data

    public init(
        certType: String,
        serial: UInt64,
        keyID: String,
        validPrincipals: [String],
        validAfter: Date,
        validBefore: Date,
        extensions: [String],
        caFingerprintSHA256: String,
        rawCertLine: String,
        rawCertBlob: Data
    ) {
        self.certType = certType
        self.serial = serial
        self.keyID = keyID
        self.validPrincipals = validPrincipals
        self.validAfter = validAfter
        self.validBefore = validBefore
        self.extensions = extensions
        self.caFingerprintSHA256 = caFingerprintSHA256
        self.rawCertLine = rawCertLine
        self.rawCertBlob = rawCertBlob
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        validBefore < now
    }

    public func isNotYetValid(at now: Date = Date()) -> Bool {
        validAfter > now
    }

    public func isExpiringSoon(withinDays days: Int = 7, at now: Date = Date()) -> Bool {
        !isExpired(at: now) && validBefore.timeIntervalSince(now) <= Double(days) * 86_400
    }
}

public struct ManagedSSHKey: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var name: String
    public var comment: String
    public var category: KeyCategory
    public var tags: [String]
    public var notes: String
    public var algorithm: KeyAlgorithm
    public var fingerprintSHA256: String
    public var publicKeyLine: String
    public var publicKeyBlob: Data
    /// Decrypted OpenSSH private key PEM stored ONLY inside the AES-256-GCM encrypted vault.
    public var privateKeyOpenSSH: Data
    public var certificate: CertificateInfo?
    public var approvalPolicy: ApprovalPolicy
    public var sourcePath: String?
    public var createdAt: Date
    public var updatedAt: Date
    public var lastUsedAt: Date?

    public init(
        id: UUID = UUID(),
        name: String,
        comment: String = "",
        category: KeyCategory = .vps,
        tags: [String] = [],
        notes: String = "",
        algorithm: KeyAlgorithm,
        fingerprintSHA256: String,
        publicKeyLine: String,
        publicKeyBlob: Data,
        privateKeyOpenSSH: Data,
        certificate: CertificateInfo? = nil,
        approvalPolicy: ApprovalPolicy = .alwaysAsk,
        sourcePath: String? = nil,
        createdAt: Date = Date(),
        updatedAt: Date = Date(),
        lastUsedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.comment = comment
        self.category = category
        self.tags = tags
        self.notes = notes
        self.algorithm = algorithm
        self.fingerprintSHA256 = fingerprintSHA256
        self.publicKeyLine = publicKeyLine
        self.publicKeyBlob = publicKeyBlob
        self.privateKeyOpenSSH = privateKeyOpenSSH
        self.certificate = certificate
        self.approvalPolicy = approvalPolicy
        self.sourcePath = sourcePath
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.lastUsedAt = lastUsedAt
    }

    public var effectiveRisk: RiskSeverity {
        var risk = algorithm.securityLevel
        if let cert = certificate {
            if cert.isExpired() {
                risk = max(risk, .critical)
            } else if cert.isExpiringSoon() {
                risk = max(risk, .warning)
            }
        }
        return risk
    }
}

public struct ManagedHost: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var alias: String
    public var hostName: String
    public var user: String
    public var port: Int
    public var keyID: UUID?
    public var serverAliveInterval: Int
    public var serverAliveCountMax: Int
    public var extraOptions: String
    public var notes: String

    public init(
        id: UUID = UUID(),
        alias: String,
        hostName: String,
        user: String = "root",
        port: Int = 22,
        keyID: UUID? = nil,
        serverAliveInterval: Int = 15,
        serverAliveCountMax: Int = 6,
        extraOptions: String = "",
        notes: String = ""
    ) {
        self.id = id
        self.alias = alias
        self.hostName = hostName
        self.user = user
        self.port = port
        self.keyID = keyID
        self.serverAliveInterval = serverAliveInterval
        self.serverAliveCountMax = serverAliveCountMax
        self.extraOptions = extraOptions
        self.notes = notes
    }
}

public enum HostValidationError: Error, LocalizedError, Sendable, Equatable {
    case invalidField(field: String, value: String)
    case invalidPort(Int)
    case forbiddenOption(String)

    public var errorDescription: String? {
        switch self {
        case .invalidField(let field, let value):
            return "主机字段「\(field)」不合法：\(value.debugDescription)（不能为空，不能含空白、控制字符、引号、#、通配符，不能以 - 开头）"
        case .invalidPort(let port):
            return "端口 \(port) 超出范围 1–65535"
        case .forbiddenOption(let keyword):
            return "附加选项不允许使用 \(keyword)：该指令会在本机执行命令/加载代码或破坏配置结构（跳板机请改用 ProxyJump）"
        }
    }
}

extension ManagedHost {
    /// ssh_config keywords rejected in `extraOptions`.
    /// Hosts can arrive from imported `.keysentry` bundles, i.e. untrusted input, and are rendered into
    /// `~/.ssh/config.d/keysentry.conf`. These keywords run local commands or load native code on the next
    /// `ssh` invocation (ProxyCommand, LocalCommand, KnownHostsCommand, PKCS11Provider, SecurityKeyProvider,
    /// XAuthLocation, `Match exec`), escape this host's block (Host, Match, Include), hijack agent/key routing
    /// (IdentityAgent, IdentityFile, IdentitiesOnly, CertificateFile), expose local ports/sockets via tunnels
    /// (LocalForward, RemoteForward, DynamicForward, Tunnel, ControlMaster/ControlPath/ControlPersist), or
    /// disable host-key verification (UserKnownHostsFile) / run arbitrary RemoteCommand.
    /// ProxyJump stays allowed.
    static let forbiddenExtraOptionKeywords: Set<String> = [
        "host", "match", "include",
        "proxycommand", "localcommand", "permitlocalcommand", "knownhostscommand",
        "pkcs11provider", "securitykeyprovider", "xauthlocation",
        "identityagent", "identityfile", "identitiesonly", "certificatefile",
        "localforward", "remoteforward", "dynamicforward", "tunnel", "permitremoteopen",
        "controlmaster", "controlpath", "controlpersist",
        "userknownhostsfile", "remotecommand",
    ]

    /// Characters that would break out of a single ssh_config token or be re-parsed as a pattern/comment.
    private static let forbiddenTokenCharacters = CharacterSet.whitespacesAndNewlines
        .union(.controlCharacters)
        .union(CharacterSet(charactersIn: "\"'\\#*?!,"))

    /// Validates every field that is rendered into ssh_config or passed to `/usr/bin/ssh` argv.
    /// Throws `HostValidationError` on the first violation.
    public func validate() throws {
        for (field, value) in [("别名", alias), ("HostName", hostName), ("User", user)] {
            guard !value.isEmpty,
                  !value.hasPrefix("-"),
                  value.unicodeScalars.allSatisfy({ !Self.forbiddenTokenCharacters.contains($0) }) else {
                throw HostValidationError.invalidField(field: field, value: value)
            }
        }
        guard (1...65_535).contains(port) else { throw HostValidationError.invalidPort(port) }

        for rawLine in extraOptions.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard line.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
                throw HostValidationError.invalidField(field: "附加选项", value: line)
            }
            // ssh_config accepts both "Keyword value" and "Keyword=value".
            let keyword = line.prefix { !$0.isWhitespace && $0 != "=" }
            let lowerKeyword = keyword.lowercased()
            if Self.forbiddenExtraOptionKeywords.contains(lowerKeyword) {
                throw HostValidationError.forbiddenOption(String(keyword))
            }
            let value = line.dropFirst(keyword.count)
                .trimmingCharacters(in: CharacterSet.whitespaces.union(CharacterSet(charactersIn: "=")))
                .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                .lowercased()
            // Allow explicitly disabling agent forwarding ("ForwardAgent no"), but reject enabling/redirecting it.
            if lowerKeyword == "forwardagent" && value != "no" {
                throw HostValidationError.forbiddenOption(String(keyword))
            }
            // Reject disabling host-key verification.
            if lowerKeyword == "stricthostkeychecking" && (value == "no" || value == "off") {
                throw HostValidationError.forbiddenOption("\(keyword) \(value)")
            }
        }
    }
}

public enum SigningDecision: String, Codable, Sendable {
    case approvedOnce
    case approvedCached
    case approvedAuto
    case deniedByUser
    case deniedLocked
    /// Refused by session-bind checks (forwarding-bound session or session-ID mismatch); never prompted.
    case deniedSessionBinding
    case failed

    public var label: String {
        switch self {
        case .approvedOnce: return "已批准（本次）"
        case .approvedCached: return "已放行（缓存期内）"
        case .approvedAuto: return "已自动放行"
        case .deniedByUser: return "已拒绝"
        case .deniedLocked: return "已拦截（保险库已锁定）"
        case .deniedSessionBinding: return "已拦截（会话绑定校验失败）"
        case .failed: return "签名失败"
        }
    }
}

public struct SigningAuditEntry: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var timestamp: Date
    public var keyID: UUID?
    public var keyName: String
    public var keyFingerprint: String
    public var callerProcess: String
    public var callerPath: String
    public var callerChain: String
    public var callerPID: Int32
    public var decision: SigningDecision

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        keyID: UUID?,
        keyName: String,
        keyFingerprint: String,
        callerProcess: String,
        callerPath: String,
        callerChain: String,
        callerPID: Int32,
        decision: SigningDecision
    ) {
        self.id = id
        self.timestamp = timestamp
        self.keyID = keyID
        self.keyName = keyName
        self.keyFingerprint = keyFingerprint
        self.callerProcess = callerProcess
        self.callerPath = callerPath
        self.callerChain = callerChain
        self.callerPID = callerPID
        self.decision = decision
    }
}

public struct VaultPayload: Codable, Sendable, Equatable {
    public var version: Int
    public var keys: [ManagedSSHKey]
    public var hosts: [ManagedHost]
    public var auditLog: [SigningAuditEntry]
    public var updatedAt: Date

    public init(
        version: Int = 1,
        keys: [ManagedSSHKey] = [],
        hosts: [ManagedHost] = [],
        auditLog: [SigningAuditEntry] = [],
        updatedAt: Date = Date()
    ) {
        self.version = version
        self.keys = keys
        self.hosts = hosts
        self.auditLog = auditLog
        self.updatedAt = updatedAt
    }
}
