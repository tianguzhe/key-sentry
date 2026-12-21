import Foundation

public enum RiskSeverity: String, Codable, Sendable, CaseIterable, Comparable {
    case critical
    case warning
    case info
    case safe

    private var rank: Int {
        switch self {
        case .critical: 3
        case .warning: 2
        case .info: 1
        case .safe: 0
        }
    }

    public static func < (lhs: RiskSeverity, rhs: RiskSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var label: String {
        switch self {
        case .critical: "高危"
        case .warning: "中危"
        case .info: "提示"
        case .safe: "安全"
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
        case .ed25519: "Ed25519"
        case .ecdsaP256: "ECDSA P-256"
        case .ecdsaP384: "ECDSA P-384"
        case .ecdsaP521: "ECDSA P-521"
        case let .rsa(bits): "RSA-\(bits)"
        case let .dsa(bits): bits > 0 ? "DSA-\(bits)" : "DSA"
        case let .unknown(raw): raw
        }
    }

    public var sshKeyType: String {
        switch self {
        case .ed25519: "ssh-ed25519"
        case .ecdsaP256: "ecdsa-sha2-nistp256"
        case .ecdsaP384: "ecdsa-sha2-nistp384"
        case .ecdsaP521: "ecdsa-sha2-nistp521"
        case .rsa: "ssh-rsa"
        case .dsa: "ssh-dss"
        case let .unknown(raw): raw
        }
    }

    public var securityLevel: RiskSeverity {
        switch self {
        case .ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521:
            return .safe
        case let .rsa(bits):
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
            "Ed25519 属于 256 位椭圆曲线（经典强度约 128-bit）。适用于现代 OpenSSH 公钥认证。"
        case .ecdsaP256:
            "NIST P-256 属于 256 位椭圆曲线（经典强度约 128-bit）。可按照组织的算法策略选择使用。"
        case .ecdsaP384, .ecdsaP521:
            "NIST 高强度椭圆曲线（\(displayName)），是 KeySentry 支持的高强度算法。"
        case let .rsa(bits) where bits < 2048:
            "RSA-\(bits) 密钥长度过短，已被现代密码学淘汰，极易被分解破解，建议立即轮换为 ECDSA P-384。"
        case let .rsa(bits) where bits < 3072:
            "RSA-\(bits) 处于过渡强度，建议新部署升级至 ECDSA P-384 或 RSA-4096。"
        case let .rsa(bits):
            "RSA-\(bits) 满足当前高强度过渡标准，且兼容性良好。"
        case .dsa:
            "DSA 已被 OpenSSH 彻底废弃（存在随机数泄露与 1024 位上限风险），必须立即替换为 ECDSA P-384。"
        case let .unknown(raw):
            "未识别的密钥类型（\(raw)），请人工核查。"
        }
    }
}

public enum KeyCategory: String, Codable, Sendable, CaseIterable, Identifiable {
    case vps
    case git
    case nas
    case networkDevice
    case work
    case personal
    case other

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .vps: "VPS 服务器"
        case .git: "Git 代码托管"
        case .nas: "NAS 存储"
        case .networkDevice: "网络设备"
        case .work: "工作 / 生产"
        case .personal: "个人设备"
        case .other: "其他"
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

    /// Never weaken an existing stricter policy when retiring automatic Git access.
    public var backgroundGitFallback: Self {
        switch self {
        case .alwaysAsk: self
        case let .approveForMinutes(minutes) where minutes <= 5: self
        default: .approveForMinutes(5)
        }
    }

    public var displayName: String {
        switch self {
        case .alwaysAsk: "每次弹窗确认"
        case let .approveForMinutes(m): "批准后免确认 \(m) 分钟"
        case .autoWhileUnlocked: "解锁期间自动放行"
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

    public enum Validity: String, Sendable {
        case pending = "尚未生效"
        case valid = "有效"
        case expiring = "即将到期"
        case expired = "已过期"

        public var severity: RiskSeverity {
            switch self {
            case .pending, .expiring: .warning
            case .valid: .safe
            case .expired: .critical
            }
        }
    }

    public func validity(at now: Date = Date()) -> Validity {
        if isExpired(at: now) { return .expired }
        if isNotYetValid(at: now) { return .pending }
        return isExpiringSoon(at: now) ? .expiring : .valid
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        validBefore <= now
    }

    public func isNotYetValid(at now: Date = Date()) -> Bool {
        validAfter > now
    }

    public func isExpiringSoon(withinDays days: Int = 7, at now: Date = Date()) -> Bool {
        !isExpired(at: now) && validBefore.timeIntervalSince(now) <= Double(days) * 86400
    }
}

/// Owned by the running app, independent of vault lock cycles. Never retain private material here.
public struct BackgroundGitSession: Sendable {
    private var publicKeys: [UUID: Data] = [:]

    public init() {}

    public func contains(_ key: ManagedSSHKey) -> Bool {
        publicKeys[key.id] == key.publicKeyBlob
    }

    public mutating func setEnabled(_ enabled: Bool, for key: ManagedSSHKey) {
        publicKeys[key.id] = enabled ? key.publicKeyBlob : nil
    }

    public mutating func revoke(_ id: UUID) {
        publicKeys.removeValue(forKey: id)
    }

    public func applying(to key: ManagedSSHKey) -> ManagedSSHKey {
        var copy = key
        copy.allowsBackgroundGit = contains(key)
        return copy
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
    // Runtime projection for the agent and risk scanner only. Deliberately excluded from CodingKeys.
    public fileprivate(set) var allowsBackgroundGit = false
    private enum LegacyCodingKeys: String, CodingKey { case allowsBackgroundGit }
    public var sourcePath: String?
    public var createdAt: Date
    public var updatedAt: Date
    public var lastUsedAt: Date?
    /// Observed service IDs (`user@host:port`) the user dismissed from this key's reverse-lookup history.
    public var dismissedObservedServices: [String]

    private enum CodingKeys: String, CodingKey {
        case id, name, comment, category, tags, notes, algorithm
        case fingerprintSHA256, publicKeyLine, publicKeyBlob, privateKeyOpenSSH
        case certificate, approvalPolicy, sourcePath
        case createdAt, updatedAt, lastUsedAt, dismissedObservedServices
    }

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
        lastUsedAt: Date? = nil,
        dismissedObservedServices: [String] = []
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
        self.dismissedObservedServices = dismissedObservedServices
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        comment = try c.decode(String.self, forKey: .comment)
        category = try c.decode(KeyCategory.self, forKey: .category)
        tags = try c.decode([String].self, forKey: .tags)
        notes = try c.decode(String.self, forKey: .notes)
        algorithm = try c.decode(KeyAlgorithm.self, forKey: .algorithm)
        fingerprintSHA256 = try c.decode(String.self, forKey: .fingerprintSHA256)
        publicKeyLine = try c.decode(String.self, forKey: .publicKeyLine)
        publicKeyBlob = try c.decode(Data.self, forKey: .publicKeyBlob)
        privateKeyOpenSSH = try c.decode(Data.self, forKey: .privateKeyOpenSSH)
        certificate = try c.decodeIfPresent(CertificateInfo.self, forKey: .certificate)
        approvalPolicy = try c.decode(ApprovalPolicy.self, forKey: .approvalPolicy)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        if try legacy.decodeIfPresent(Bool.self, forKey: .allowsBackgroundGit) == true {
            approvalPolicy = approvalPolicy.backgroundGitFallback
        }
        sourcePath = try c.decodeIfPresent(String.self, forKey: .sourcePath)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        updatedAt = try c.decode(Date.self, forKey: .updatedAt)
        lastUsedAt = try c.decodeIfPresent(Date.self, forKey: .lastUsedAt)
        dismissedObservedServices = try c.decodeIfPresent([String].self, forKey: .dismissedObservedServices) ?? []
    }

    public var effectiveRisk: RiskSeverity {
        max(algorithm.securityLevel, certificate?.validity().severity ?? .safe)
    }
}

/// Editable fields of a key. A draft must never replace signing history, policy, or key material.
public struct KeyMetadata: Equatable, Sendable {
    public var name: String
    public var category: KeyCategory
    public var tags: [String]
    public var notes: String

    public init(_ key: ManagedSSHKey) {
        name = key.name
        category = key.category
        tags = key.tags
        notes = key.notes
    }

    public func applyChanges(since original: Self, to key: inout ManagedSSHKey) {
        if name != original.name { key.name = name }
        if category != original.category { key.category = category }
        if tags != original.tags { key.tags = tags }
        if notes != original.notes { key.notes = notes }
    }
}
