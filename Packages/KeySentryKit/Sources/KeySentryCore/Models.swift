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
        case let .rsa(bits): return "RSA-\(bits)"
        case let .dsa(bits): return bits > 0 ? "DSA-\(bits)" : "DSA"
        case let .unknown(raw): return raw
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
        case let .unknown(raw): return raw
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
            return "Ed25519 属于 256 位椭圆曲线（经典强度约 128-bit）。适用于现代 OpenSSH 公钥认证。"
        case .ecdsaP256:
            return "NIST P-256 属于 256 位椭圆曲线（经典强度约 128-bit）。可按照组织的算法策略选择使用。"
        case .ecdsaP384, .ecdsaP521:
            return "NIST 高强度椭圆曲线（\(displayName)），是 KeySentry 支持的高强度算法。"
        case let .rsa(bits) where bits < 2048:
            return "RSA-\(bits) 密钥长度过短，已被现代密码学淘汰，极易被分解破解，建议立即轮换为 ECDSA P-384。"
        case let .rsa(bits) where bits < 3072:
            return "RSA-\(bits) 处于过渡强度，建议新部署升级至 ECDSA P-384 或 RSA-4096。"
        case let .rsa(bits):
            return "RSA-\(bits) 满足当前高强度过渡标准，且兼容性良好。"
        case .dsa:
            return "DSA 已被 OpenSSH 彻底废弃（存在随机数泄露与 1024 位上限风险），必须立即替换为 ECDSA P-384。"
        case let .unknown(raw):
            return "未识别的密钥类型（\(raw)），请人工核查。"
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
        case .vps: return "VPS 服务器"
        case .git: return "Git 代码托管"
        case .nas: return "NAS 存储"
        case .networkDevice: return "网络设备"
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
        case let .approveForMinutes(m): return "批准后免确认 \(m) 分钟"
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

public struct ManagedHost: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var alias: String
    public var hostName: String
    public var user: String
    public var port: Int
    public var keyID: UUID?
    public var inheritsSSHConfig: Bool?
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
    case duplicateAlias(String, String)
    case invalidPortText
    case invalidPort(Int)
    case forbiddenOption(String)
    /// `HostName user@host` is passed to ssh verbatim and fails as an unresolvable name.
    case userInHostName(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidField(field, value):
            return "主机字段「\(field)」不合法：\(value.debugDescription)（不能为空，不能含空白、控制字符、引号、#、通配符，不能以 - 开头）"
        case let .duplicateAlias(alias, destination):
            return "别名「\(alias)」已用于 \(destination)，请换一个别名"
        case .invalidPortText: return "请输入 1–65535 之间的整数端口"
        case let .invalidPort(port):
            return "端口 \(port) 超出范围 1–65535"
        case let .forbiddenOption(keyword):
            return "附加选项不允许使用 \(keyword)：该指令会在本机执行命令/加载代码或破坏配置结构（跳板机请改用 ProxyJump）"
        case let .userInHostName(value):
            return "主机地址「\(value)」不能包含 @。请只填域名或 IP，用户名请填在「用户名」里"
        }
    }
}

public extension ManagedHost {
    static func parsePort(_ text: String) throws -> Int {
        guard let port = Int(text.trimmingCharacters(in: .whitespacesAndNewlines)) else { throw HostValidationError.invalidPortText }
        guard (1 ... 65535).contains(port) else { throw HostValidationError.invalidPort(port) }
        return port
    }

    /// ssh_config keywords rejected in `extraOptions`.
    /// Hosts can arrive from imported `.keysentry` bundles, i.e. untrusted input, and are rendered into
    /// `~/.ssh/config.d/keysentry.conf`. These keywords run local commands or load native code on the next
    /// `ssh` invocation (ProxyCommand, LocalCommand, KnownHostsCommand, PKCS11Provider, SecurityKeyProvider,
    /// XAuthLocation, `Match exec`), escape this host's block (Host, Match, Include), hijack agent/key routing
    /// (IdentityAgent, IdentityFile, IdentitiesOnly, CertificateFile), expose local ports/sockets via tunnels
    /// (LocalForward, RemoteForward, DynamicForward, Tunnel, ControlMaster/ControlPath/ControlPersist), or
    /// disable host-key verification (UserKnownHostsFile) / run arbitrary RemoteCommand.
    /// ProxyJump stays allowed.
    internal static let forbiddenExtraOptionKeywords: Set<String> = [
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
    func validate() throws {
        for (field, value) in [("别名", alias), ("主机地址", hostName), ("用户名", user)] {
            guard !value.isEmpty,
                  !value.hasPrefix("-"),
                  value.unicodeScalars.allSatisfy({ !Self.forbiddenTokenCharacters.contains($0) })
            else {
                throw HostValidationError.invalidField(field: field, value: value)
            }
        }
        // User names may legitimately contain @ (directory accounts); a host address never does.
        if hostName.contains("@") { throw HostValidationError.userInHostName(hostName) }
        guard (1 ... 65535).contains(port) else { throw HostValidationError.invalidPort(port) }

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
            if lowerKeyword == "forwardagent", value != "no" {
                throw HostValidationError.forbiddenOption(String(keyword))
            }
            // Reject disabling host-key verification.
            if lowerKeyword == "stricthostkeychecking", value == "no" || value == "off" {
                throw HostValidationError.forbiddenOption("\(keyword) \(value)")
            }
        }
    }
}

public enum GitRouteValidationError: Error, LocalizedError, Sendable, Equatable {
    case invalidHost(String)
    case invalidPathPrefix(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidHost(value):
            return "Git 主机「\(value)」不合法（请填写域名或 IP，如 github.com，不能含空白、路径或通配符）"
        case let .invalidPathPrefix(value):
            return "仓库路径前缀「\(value)」不合法（请填写组织名或 组织/仓库，如 my-org 或 my-org/repo，留空表示该主机默认密钥）"
        }
    }
}

/// Routes SSH Git operations on a shared host (e.g. `github.com`) to a specific vault key based on
/// the repository namespace/path (`owner`, `group/subgroup`, or `owner/repo`), eliminating SSH host aliases.
public struct GitIdentityRoute: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: UUID
    /// Canonical host name (e.g. "github.com", "gitlab.com"). Rendered into `Host <host>` in managed ssh_config.
    public var host: String
    /// Repository path prefix without leading/trailing slashes or `.git` (e.g. "acme", "acme/team", "acme/app").
    /// Empty string means the default fallback key for this host (used for unmatched repos and `ssh -T`).
    public var pathPrefix: String
    public var keyID: UUID
    public var notes: String
    public var createdAt: Date

    private enum CodingKeys: String, CodingKey {
        case id, host, pathPrefix, keyID, notes, createdAt
    }

    public init(
        id: UUID = UUID(),
        host: String,
        pathPrefix: String = "",
        keyID: UUID,
        notes: String = "",
        createdAt: Date = Date()
    ) {
        self.id = id
        self.host = Self.normalizeHost(host)
        self.pathPrefix = Self.normalizePathPrefix(pathPrefix)
        self.keyID = keyID
        self.notes = notes
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        host = try Self.normalizeHost(c.decode(String.self, forKey: .host))
        pathPrefix = try Self.normalizePathPrefix(c.decodeIfPresent(String.self, forKey: .pathPrefix) ?? "")
        keyID = try c.decode(UUID.self, forKey: .keyID)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
    }

    public var normalizedHost: String { Self.normalizeHost(host) }
    public var normalizedPathPrefix: String { Self.normalizePathPrefix(pathPrefix) }
    public var isHostDefault: Bool { normalizedPathPrefix.isEmpty }

    /// Canonical uniqueness key so duplicate rules on the same `(host, pathPrefix)` update in place.
    public var routeKey: String {
        "\(normalizedHost)/\(normalizedPathPrefix)"
    }

    public var displayPattern: String {
        isHostDefault ? "\(normalizedHost)（默认兜底）" : "\(normalizedHost)/\(normalizedPathPrefix)"
    }

    private static let forbiddenHostChars = CharacterSet.whitespacesAndNewlines
        .union(.controlCharacters)
        .union(CharacterSet(charactersIn: "\"'\\#*?!,/:@"))

    private static let forbiddenPathChars = CharacterSet.whitespacesAndNewlines
        .union(.controlCharacters)
        .union(CharacterSet(charactersIn: "\"'\\#*?!:"))

    public static func normalizeHost(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// Normalizes a repo path or route prefix: trims quotes/slashes, strips trailing `/*` and `.git`, lowercases.
    public static func normalizePathPrefix(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("/") { s.removeFirst() }
        while s.hasSuffix("/*") { s.removeLast(2) }
        while s.hasSuffix("/") { s.removeLast() }
        if s.lowercased().hasSuffix(".git") {
            s = String(s.dropLast(4))
        }
        while s.hasSuffix("/") { s.removeLast() }
        return s.lowercased()
    }

    /// Normalizes an incoming git remote repo path from `ssh` argv (e.g. `'/Acme/Repo.git'` -> `acme/repo`).
    public static func normalizeRepoPath(_ raw: String) -> String {
        normalizePathPrefix(raw)
    }

    /// Convenience parser for user input: accepts `org`, `org/repo`, `github.com/org/repo`,
    /// `git@github.com:org/repo.git`, or `https://github.com/org/repo.git`.
    public static func parseRuleInput(_ raw: String, fallbackHost: String) -> (host: String, pathPrefix: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        guard !trimmed.isEmpty else {
            return (normalizeHost(fallbackHost), "")
        }

        // URL form: https://github.com/org/repo.git, https://github.com/org?tab=repositories,
        // https://github.com, or ssh://git@github.com:22/org/repo.git
        if let schemeRange = trimmed.range(of: "://") {
            var afterScheme = String(trimmed[schemeRange.upperBound...])
            if let qIdx = afterScheme.firstIndex(where: { $0 == "?" || $0 == "#" }) {
                afterScheme = String(afterScheme[..<qIdx])
            }
            if let slashIdx = afterScheme.firstIndex(of: "/") {
                let authority = String(afterScheme[..<slashIdx])
                let path = String(afterScheme[slashIdx...])
                let hostPart = stripUserAndPort(from: authority)
                if !hostPart.isEmpty {
                    return (normalizeHost(hostPart), normalizePathPrefix(path))
                }
            } else {
                let hostPart = stripUserAndPort(from: afterScheme)
                if !hostPart.isEmpty {
                    return (normalizeHost(hostPart), "")
                }
            }
        }

        // SCP-style git remote: git@github.com:org/repo.git
        if let colonIdx = trimmed.firstIndex(of: ":"), !trimmed[..<colonIdx].contains("/") {
            let lhs = String(trimmed[..<colonIdx])
            let rhs = String(trimmed[trimmed.index(after: colonIdx)...])
            let hostPart = stripUserAndPort(from: lhs)
            if !hostPart.isEmpty {
                return (normalizeHost(hostPart), normalizePathPrefix(rhs))
            }
        }

        // Host-prefixed shorthand: github.com/org or github.com/org/repo (first segment looks like a domain)
        if let slashIdx = trimmed.firstIndex(of: "/") {
            let first = String(trimmed[..<slashIdx])
            let rest = String(trimmed[trimmed.index(after: slashIdx)...])
            if first.contains("."), !first.hasPrefix("."), !first.hasSuffix(".") {
                return (normalizeHost(first), normalizePathPrefix(rest))
            }
        }

        return (normalizeHost(fallbackHost), normalizePathPrefix(trimmed))
    }

    /// An explicit URL port is a presentation hint; Git identity routes match across ports.
    public static func explicitPort(in input: String) -> Int? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        guard text.contains("://") else { return nil }
        return URLComponents(string: text)?.port
    }

    private static func stripUserAndPort(from authority: String) -> String {
        let withoutUser = authority.split(separator: "@", maxSplits: 1).last.map(String.init) ?? authority
        if withoutUser.hasPrefix("["), let close = withoutUser.firstIndex(of: "]") {
            return String(withoutUser[withoutUser.index(after: withoutUser.startIndex) ..< close])
        }
        return withoutUser.split(separator: ":", maxSplits: 1).first.map(String.init) ?? withoutUser
    }

    /// Validates fields before persistence or rendering `Host <host>` into `~/.ssh/config.d/keysentry.conf`.
    public func validate() throws {
        let h = normalizedHost
        guard !h.isEmpty,
              !h.hasPrefix("-"),
              h.unicodeScalars.allSatisfy({ !Self.forbiddenHostChars.contains($0) })
        else {
            throw GitRouteValidationError.invalidHost(host)
        }
        let p = normalizedPathPrefix
        if !p.isEmpty {
            guard p.unicodeScalars.allSatisfy({ !Self.forbiddenPathChars.contains($0) }) else {
                throw GitRouteValidationError.invalidPathPrefix(pathPrefix)
            }
            let segments = p.split(separator: "/", omittingEmptySubsequences: false)
            guard segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
                throw GitRouteValidationError.invalidPathPrefix(pathPrefix)
            }
        }
    }

    /// Resolves the best matching route for `(host, repoPath)`.
    /// Specificity order: deepest path segment match (`org/repo` > `org/sub` > `org`) > host default (`pathPrefix == ""`).
    /// Matches on `/` boundaries so `acme` matches `acme/app` but never `acme-corp/app`.
    public static func match(
        host: String,
        repoPath: String,
        in routes: [GitIdentityRoute]
    ) -> GitIdentityRoute? {
        let targetHost = normalizeHost(host)
        guard !targetHost.isEmpty else { return nil }
        let hostRoutes = routes.filter { $0.normalizedHost == targetHost }
        guard !hostRoutes.isEmpty else { return nil }

        let normalizedRepo = normalizeRepoPath(repoPath)
        if !normalizedRepo.isEmpty {
            var best: GitIdentityRoute?
            var bestSegments = 0
            var bestLength = 0
            for route in hostRoutes where !route.isHostDefault {
                let prefix = route.normalizedPathPrefix
                guard normalizedRepo == prefix || normalizedRepo.hasPrefix(prefix + "/") else {
                    continue
                }
                let segments = prefix.split(separator: "/").count
                if segments > bestSegments || (segments == bestSegments && prefix.count > bestLength) {
                    best = route
                    bestSegments = segments
                    bestLength = prefix.count
                }
            }
            if let best {
                return best
            }
        }
        return hostRoutes.first(where: \.isHostDefault)
    }
}

public struct SigningCallerIdentity: Codable, Hashable, Sendable {
    public let identifier: String
    public let teamIdentifier: String?
    public let codeHash: Data

    public init(identifier: String, teamIdentifier: String?, codeHash: Data) {
        self.identifier = identifier
        self.teamIdentifier = teamIdentifier
        self.codeHash = codeHash
    }

    public var label: String {
        teamIdentifier.map { "\(identifier) · \($0)" } ?? identifier
    }
}

public enum SigningPurpose: String, Codable, Sendable {
    case sshLogin
    case gitSignature
    case fileSignature
    case other

    public var label: String {
        switch self {
        case .sshLogin: "SSH 登录"
        case .gitSignature: "Git 提交或标签签名"
        case .fileSignature: "SSH 文件签名"
        case .other: "其他签名请求"
        }
    }
}

public enum SigningDecision: String, Codable, Sendable {
    case approvedOnce
    case approvedCached
    case approvedAuto
    case deniedByUser
    case timedOut
    case clientDisconnected
    case deniedPolicyChanged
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
        case .timedOut: return "已拒绝（审批超时）"
        case .clientDisconnected: return "已取消（客户端断开）"
        case .deniedPolicyChanged: return "已拦截（审批条件已变化）"
        case .deniedLocked: return "已拦截（保险库已锁定）"
        case .deniedSessionBinding: return "已拦截（会话绑定校验失败）"
        case .failed: return "签名失败"
        }
    }

    public var shortLabel: String {
        switch self {
        case .approvedOnce: return "已批准"
        case .approvedCached: return "缓存放行"
        case .approvedAuto: return "自动放行"
        case .deniedByUser: return "已拒绝"
        case .timedOut: return "审批超时"
        case .clientDisconnected: return "客户端断开"
        case .deniedPolicyChanged: return "审批条件变化"
        case .deniedLocked: return "锁定拦截"
        case .deniedSessionBinding: return "绑定拦截"
        case .failed: return "签名失败"
        }
    }
}

/// Raw values are persisted in `SigningAuditContext`; never rename existing cases.
public enum SigningAuditActionKind: String, Codable, Sendable, Equatable {
    case gitPush
    case gitFetch
    case gitTest
    case git
    case login
    case remoteCommand
    case transfer
    case gitSignature
    case fileSignature
    case otherSignature
    case forwarded
    case unknown

    public var shortTitle: String {
        switch self {
        case .gitPush: return "推送代码"
        case .gitFetch: return "拉取代码"
        case .gitTest: return "Git 连通测试"
        case .git: return "Git 操作"
        case .login: return "SSH 登录"
        case .remoteCommand: return "执行命令"
        case .transfer: return "文件传输"
        case .gitSignature: return SigningPurpose.gitSignature.label
        case .fileSignature: return SigningPurpose.fileSignature.label
        case .otherSignature: return SigningPurpose.other.label
        case .forwarded: return "Agent 转发"
        case .unknown: return "SSH 签名"
        }
    }

    public var icon: String {
        switch self {
        case .gitPush: return "arrow.up.right"
        case .gitFetch: return "arrow.down.left"
        case .gitTest: return "link"
        case .git: return "point.3.connected.trianglepath.dotted"
        case .login: return "server.rack"
        case .remoteCommand: return "terminal"
        case .transfer: return "arrow.left.arrow.right"
        case .gitSignature: return "signature"
        case .fileSignature: return "doc.badge.checkmark"
        case .otherSignature: return "key"
        case .forwarded: return "exclamationmark.shield"
        case .unknown: return "key"
        }
    }
}

public struct SigningAuditDetail: Sendable, Equatable {
    public var actionKind: SigningAuditActionKind
    public var isForwarded: Bool
    public var intentSummary: String
    public var targetHost: String?
    public var repository: String?
    public var operationDetail: String?
    public var hostKeyFingerprint: String?
    /// Process chain ordered leaf → root (e.g. `["ssh", "git", "Codex", "ChatGPT"]`).
    public var processChain: [String]
    public var commandLine: String?
    public var sourceApplication: String?

    /// Primary concise target for collapsed log rows (e.g. repo path or `user@host`).
    public var primaryTarget: String? {
        if let repository, !repository.isEmpty { return repository }
        if let targetHost, !targetHost.isEmpty { return targetHost }
        if let operationDetail, !operationDetail.isEmpty { return operationDetail }
        return nil
    }

    /// Application name observed from the local bundle, with legacy records falling back to the process chain.
    public var originApp: String? {
        if let sourceApplication = sourceApplication?.trimmingCharacters(in: .whitespacesAndNewlines),
           !sourceApplication.isEmpty
        {
            return sourceApplication
        }
        guard processChain.count > 1 else { return nil }
        return processChain.last
    }

    public var sourceDisplayName: String {
        let name = originApp ?? processChain.first ?? "未知进程"
        switch name.lowercased() {
        case "studio", "studio64", "android studio": return "Android Studio"
        case "codex (aperitif)": return "Codex"
        default: return name
        }
    }
}

/// Request facts captured when the entry is recorded. Entries written before this existed only carry the
/// human-readable `callerChain`, which `SigningAuditEntry.parsedDetail` still parses as a fallback.
public struct SigningAuditContext: Codable, Sendable, Equatable {
    public var isForwarded: Bool
    public var actionKind: SigningAuditActionKind
    public var intentSummary: String
    public var repository: String?
    public var operationDetail: String?
    public var hostKeyFingerprint: String?
    /// Process chain ordered leaf → root.
    public var processChain: [String]

    public init(isForwarded: Bool, actionKind: SigningAuditActionKind, intentSummary: String, repository: String?,
                operationDetail: String?, hostKeyFingerprint: String?, processChain: [String])
    {
        self.isForwarded = isForwarded
        self.actionKind = actionKind
        self.intentSummary = intentSummary
        self.repository = repository
        self.operationDetail = operationDetail
        self.hostKeyFingerprint = hostKeyFingerprint
        self.processChain = processChain
    }

    private enum CodingKeys: String, CodingKey {
        case isForwarded, actionKind, intentSummary, repository, operationDetail, hostKeyFingerprint, processChain
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        isForwarded = try c.decode(Bool.self, forKey: .isForwarded)
        // The audit log decodes as one array, so a kind added by a newer version must not make the whole vault
        // unreadable here; the kind is display-only and `.unknown` falls back to the generic classification.
        actionKind = (try? c.decode(SigningAuditActionKind.self, forKey: .actionKind)) ?? .unknown
        intentSummary = try c.decode(String.self, forKey: .intentSummary)
        repository = try c.decodeIfPresent(String.self, forKey: .repository)
        operationDetail = try c.decodeIfPresent(String.self, forKey: .operationDetail)
        hostKeyFingerprint = try c.decodeIfPresent(String.self, forKey: .hostKeyFingerprint)
        processChain = try c.decode([String].self, forKey: .processChain)
    }
}

public struct SigningAuditEntry: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var timestamp: Date
    public var keyID: UUID?
    public var keyName: String
    public var keyFingerprint: String
    public var callerProcess: String
    /// The caller's full command line, or its executable path when argv was unavailable. The key name is kept
    /// for compatibility with existing vaults.
    public var callerPath: String
    /// Human-readable " · "-joined summary, kept for search and export.
    public var callerChain: String
    public var callerPID: Int32
    public var decision: SigningDecision
    /// Structured remote destination recorded on newer entries (e.g. `git@github.com`, `root@198.84.116.41:22222`).
    public var targetHost: String?
    public var purpose: SigningPurpose?
    public var verifiedCaller: SigningCallerIdentity?
    public var usesDefaultSSHConfig: Bool?
    /// Display metadata only. The verified identity describes the process connected to the Agent.
    public var sourceApplication: String?
    /// Structured request facts; nil on entries recorded before it was introduced.
    public var context: SigningAuditContext?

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
        decision: SigningDecision,
        targetHost: String? = nil,
        purpose: SigningPurpose? = nil,
        verifiedCaller: SigningCallerIdentity? = nil,
        usesDefaultSSHConfig: Bool? = nil,
        sourceApplication: String? = nil,
        context: SigningAuditContext? = nil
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
        self.targetHost = targetHost
        self.purpose = purpose
        self.verifiedCaller = verifiedCaller
        self.usesDefaultSSHConfig = usesDefaultSSHConfig
        self.sourceApplication = sourceApplication
        self.context = context
    }

    /// Returns `targetHost` if stored structurally, or falls back to extracting a `user@host[:port]` token from
    /// legacy `callerChain` entries persisted before `targetHost` was added.
    public var resolvedTargetHost: String? {
        guard purpose == nil || purpose == .sshLogin else { return nil }
        if let raw = targetHost?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty,
           !raw.contains("<目标主机>")
        {
            return raw
        }
        for segment in callerChain.components(separatedBy: " · ") {
            let trimmed = segment.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.contains("@"),
               !trimmed.contains(" "),
               !trimmed.contains("<目标主机>"),
               !trimmed.hasPrefix("SHA256:")
            {
                return trimmed
            }
        }
        return nil
    }

    public static func parseLoginTarget(_ raw: String) -> (user: String?, host: String, port: Int?)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("<") else { return nil }
        let destination = trimmed.lowercased().hasPrefix("ssh://") ? trimmed.dropFirst(6) : trimmed[...]
        let separator = destination.firstIndex(of: "@")
        let user = separator.map { String(destination[..<$0]) }
        let address = separator.map { destination[destination.index(after: $0)...] } ?? destination
        guard !address.isEmpty, !address.contains("/"), !address.contains("@") else { return nil }

        if address.hasPrefix("[") {
            guard let bracket = address.firstIndex(of: "]") else { return nil }
            let host = String(address.dropFirst()[..<bracket])
            let suffix = address[address.index(after: bracket)...]
            if suffix.isEmpty { return (user, host, nil) }
            guard suffix.first == ":", let port = try? ManagedHost.parsePort(String(suffix.dropFirst())) else { return nil }
            return (user, host, port)
        }
        if let colon = address.firstIndex(of: ":"), colon == address.lastIndex(of: ":") {
            let suffix = address[address.index(after: colon)...]
            guard let port = try? ManagedHost.parsePort(String(suffix)) else { return nil }
            return (user, String(address[..<colon]), port)
        }
        return (user, String(address), nil)
    }

    /// Structured display fields for compact & expanded UI. New entries use the recorded `context`; older ones
    /// fall back to parsing `callerChain`. Both paths share the classification below.
    public var parsedDetail: SigningAuditDetail {
        let recorded: SigningAuditContext
        var targetHost: String?
        if let context {
            recorded = context
            targetHost = resolvedTargetHost
        } else {
            (recorded, targetHost) = legacyContext()
        }

        var actionKind = recorded.actionKind
        var intentSummary = recorded.intentSummary
        var repository = recorded.repository
        var operationDetail = recorded.operationDetail
        let processChain = recorded.processChain.isEmpty && !callerProcess.isEmpty ? [callerProcess] : recorded.processChain

        let trimmedCommand = callerPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let commandLine = trimmedCommand.isEmpty ? nil : trimmedCommand

        if actionKind == .unknown {
            let lowerCmd = (commandLine ?? "").lowercased()
            if recorded.isForwarded {
                actionKind = .forwarded
            } else if lowerCmd.contains("git-receive-pack") {
                actionKind = .gitPush
            } else if lowerCmd.contains("git-upload-pack") {
                actionKind = .gitFetch
            } else if processChain.contains(where: { $0.lowercased() == "git" }) {
                actionKind = .git
            } else if targetHost != nil {
                actionKind = .login
            }
        }

        if let purpose {
            switch purpose {
            case .sshLogin:
                if actionKind == .unknown { actionKind = .login }
            case .gitSignature: actionKind = .gitSignature
            case .fileSignature: actionKind = .fileSignature
            case .other: actionKind = .otherSignature
            }
            if purpose != .sshLogin {
                intentSummary = purpose.label
                targetHost = nil
                repository = nil
                operationDetail = nil
            }
        }

        if intentSummary.isEmpty {
            intentSummary = actionKind.shortTitle
        }

        return SigningAuditDetail(
            actionKind: actionKind,
            isForwarded: recorded.isForwarded,
            intentSummary: intentSummary,
            targetHost: targetHost,
            repository: repository,
            operationDetail: operationDetail,
            hostKeyFingerprint: recorded.hostKeyFingerprint,
            processChain: processChain,
            commandLine: commandLine,
            sourceApplication: sourceApplication
        )
    }

    /// Recovers request facts from the display text that entries stored before `context` existed.
    /// It depends on the exact UI wording those versions wrote, so it must not be changed to follow new copy.
    private func legacyContext() -> (context: SigningAuditContext, targetHost: String?) {
        var context = SigningAuditContext(isForwarded: false, actionKind: .unknown, intentSummary: "", repository: nil,
                                          operationDetail: nil, hostKeyFingerprint: nil, processChain: [])
        var targetHost = resolvedTargetHost
        let segments = callerChain
            .components(separatedBy: " · ")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for segment in segments {
            if segment.contains("Agent 转发") {
                context.isForwarded = true
                continue
            }
            if segment.hasPrefix("主机密钥 ") {
                let fp = String(segment.dropFirst("主机密钥 ".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !fp.isEmpty { context.hostKeyFingerprint = fp }
                continue
            }
            if segment.contains(" ← ") {
                context.processChain = segment
                    .components(separatedBy: " ← ")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                continue
            }
            if let prefix = ["仓库：", "仓库:"].first(where: segment.hasPrefix) {
                let repo = String(segment.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !repo.isEmpty { context.repository = repo }
                continue
            }
            if let detectedKind = Self.detectActionKind(fromIntent: segment) {
                if context.actionKind == .unknown { context.actionKind = detectedKind }
                if context.intentSummary.isEmpty { context.intentSummary = segment }
                continue
            }
            if let targetHost, segment == targetHost {
                continue
            }
            if segment.contains("@"), !segment.contains(" "), !segment.hasPrefix("SHA256:") {
                if targetHost == nil { targetHost = segment }
                continue
            }
            if context.processChain.isEmpty, segment == callerProcess {
                context.processChain = [segment]
                continue
            }
            context.operationDetail = context.operationDetail.map { "\($0) · \(segment)" } ?? segment
        }
        return (context, targetHost)
    }

    private static func detectActionKind(fromIntent segment: String) -> SigningAuditActionKind? {
        if segment.contains("推送代码") { return .gitPush }
        if segment.contains("拉取代码") { return .gitFetch }
        if segment.contains("文件传输") { return .transfer }
        if segment.contains("Git SSH 连通测试") { return .gitTest }
        if segment.contains("Git SSH 操作") { return .git }
        if segment.contains("连接服务器并执行命令") { return .remoteCommand }
        if segment.contains("连接服务器") { return .login }
        if segment.contains("SSH 签名请求") { return .unknown }
        return nil
    }
}

public enum RotationTargetKind: String, Codable, Sendable, CaseIterable, Identifiable {
    case managedHost
    case gitService
    case server
    case other

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .managedHost: return "托管主机"
        case .gitService: return "Git 平台"
        case .server: return "外部服务器"
        case .other: return "其他目标"
        }
    }

    public var icon: String {
        switch self {
        case .managedHost: return "server.rack"
        case .gitService: return "chevron.left.forwardslash.chevron.right"
        case .server: return "terminal"
        case .other: return "checklist"
        }
    }
}

public struct RotationTarget: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var label: String
    public var kind: RotationTargetKind
    public var hostID: UUID?
    public var testHost: String?
    public var testUser: String?
    public var testPort: Int
    public var isCompleted: Bool
    public var completedAt: Date?
    public var verifiedWithNewKey: Bool

    public func matchesEndpoint(of host: ManagedHost) -> Bool {
        testHost?.lowercased() == host.hostName.lowercased() && testUser == host.user && testPort == host.port
    }

    public init(
        id: UUID = UUID(),
        label: String,
        kind: RotationTargetKind,
        hostID: UUID? = nil,
        testHost: String? = nil,
        testUser: String? = nil,
        testPort: Int = 22,
        isCompleted: Bool = false,
        completedAt: Date? = nil,
        verifiedWithNewKey: Bool = false
    ) {
        self.id = id
        self.label = label
        self.kind = kind
        self.hostID = hostID
        self.testHost = testHost
        self.testUser = testUser
        self.testPort = testPort
        self.isCompleted = isCompleted
        self.completedAt = completedAt
        self.verifiedWithNewKey = verifiedWithNewKey
    }
}

public struct KeyRotationPlan: Codable, Sendable, Equatable, Identifiable {
    public var id: UUID
    public var oldKeyID: UUID
    public var newKeyID: UUID
    public var targets: [RotationTarget]
    /// Missing in plans built before audit targets were matched by user, host and port.
    public var accountsReconciled: Bool?
    public var createdAt: Date
    public var completedAt: Date?

    public init(
        id: UUID = UUID(),
        oldKeyID: UUID,
        newKeyID: UUID,
        targets: [RotationTarget] = [],
        createdAt: Date = Date(),
        completedAt: Date? = nil
    ) {
        self.id = id
        self.oldKeyID = oldKeyID
        self.newKeyID = newKeyID
        self.targets = targets
        accountsReconciled = true
        self.createdAt = createdAt
        self.completedAt = completedAt
    }

    public var completedCount: Int {
        targets.filter(\.isCompleted).count
    }

    public var totalCount: Int {
        targets.count
    }

    public var isAllCompleted: Bool {
        !targets.isEmpty && completedCount == totalCount
    }

    public func retirementNotes(hosts: [ManagedHost], gitRoutes: [GitIdentityRoute]) -> [String] {
        var notes: [String] = []
        let bound = hosts.filter { $0.keyID == oldKeyID }.count
        if bound > 0 { notes.append("\(bound) 个主机账号仍绑定旧密钥") }
        let routes = gitRoutes.filter { $0.keyID == oldKeyID }.map(\.displayPattern).sorted()
        if !routes.isEmpty { notes.append("仍有 Git 规则使用旧密钥：" + routes.joined(separator: "、")) }
        let unverified = targets.filter { target in
            guard target.verifiedWithNewKey else { return true }
            // Older vaults may hold a verification from before the linked host was edited.
            guard let id = target.hostID, let host = hosts.first(where: { $0.id == id }) else { return false }
            return !target.matchesEndpoint(of: host)
        }.count
        if unverified > 0 { notes.append("\(unverified) 个目标尚未验证新密钥") }
        if targets.isEmpty { notes.append("尚未登记轮换目标") }
        else if !isAllCompleted { notes.append("\(totalCount - completedCount) 个目标尚未完成切换") }
        return notes
    }

    public var progressFraction: Double {
        guard totalCount > 0 else { return 0 }
        return Double(completedCount) / Double(totalCount)
    }

    public var progressText: String {
        totalCount > 0 ? "\(completedCount)/\(totalCount)" : "待添加目标"
    }
}

public struct VerifiedSSHIdentity: Codable, Sendable, Equatable {
    public let host: String
    public let user: String
    public let port: Int
    public let hostKeyFingerprint: String
    public let keyID: UUID

    public init(host: String, user: String, port: Int, hostKeyFingerprint: String, keyID: UUID) {
        self.host = GitIdentityRoute.normalizeHost(host)
        self.user = user
        self.port = port
        self.hostKeyFingerprint = hostKeyFingerprint
        self.keyID = keyID
    }

    public func matches(host: String, user: String, port: Int) -> Bool {
        self.host == GitIdentityRoute.normalizeHost(host) && self.user == user && self.port == port
    }
}

public struct VaultPayload: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public var version: Int
    public var keys: [ManagedSSHKey]
    public var hosts: [ManagedHost]
    public var gitRoutes: [GitIdentityRoute]
    public var auditLog: [SigningAuditEntry]
    public var verifiedSSHIdentities: [VerifiedSSHIdentity]
    public var rotationPlans: [KeyRotationPlan]
    public var updatedAt: Date
    /// When this vault was last exported as a `.keysentry` backup; nil if never (including vaults predating this).
    public var lastBackupAt: Date?
    /// Every key that has been in an exported backup. Private keys exist only in the vault, so a key missing here
    /// is lost for good if this Mac or the master password is lost.
    public var backedUpKeyIDs: Set<UUID>

    public var keysMissingFromBackup: [ManagedSSHKey] { keys.filter { !backedUpKeyIDs.contains($0.id) } }

    /// Marks the current keys as contained in a backup exported at `date`.
    public mutating func recordBackup(at date: Date) {
        lastBackupAt = date
        backedUpKeyIDs.formUnion(keys.map(\.id))
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case keys
        case hosts
        case gitRoutes
        case auditLog
        case verifiedSSHIdentities
        case rotationPlans
        case updatedAt
        case lastBackupAt
        case backedUpKeyIDs
    }

    public init(
        version: Int = 1,
        keys: [ManagedSSHKey] = [],
        hosts: [ManagedHost] = [],
        gitRoutes: [GitIdentityRoute] = [],
        auditLog: [SigningAuditEntry] = [],
        verifiedSSHIdentities: [VerifiedSSHIdentity] = [],
        rotationPlans: [KeyRotationPlan] = [],
        updatedAt: Date = Date(),
        lastBackupAt: Date? = nil,
        backedUpKeyIDs: Set<UUID> = []
    ) {
        self.version = version
        self.keys = keys
        self.hosts = hosts
        self.gitRoutes = gitRoutes
        self.auditLog = auditLog
        self.verifiedSSHIdentities = verifiedSSHIdentities
        self.rotationPlans = rotationPlans
        self.updatedAt = updatedAt
        self.lastBackupAt = lastBackupAt
        self.backedUpKeyIDs = backedUpKeyIDs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedVersion = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
        guard (0 ... Self.currentVersion).contains(decodedVersion) else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: c,
                debugDescription: "不支持的保险库数据版本 \(decodedVersion)"
            )
        }
        version = max(decodedVersion, 1)
        keys = try c.decodeIfPresent([ManagedSSHKey].self, forKey: .keys) ?? []
        hosts = try c.decodeIfPresent([ManagedHost].self, forKey: .hosts) ?? []
        gitRoutes = try c.decodeIfPresent([GitIdentityRoute].self, forKey: .gitRoutes) ?? []
        auditLog = try c.decodeIfPresent([SigningAuditEntry].self, forKey: .auditLog) ?? []
        verifiedSSHIdentities = try Array((c.decodeIfPresent([VerifiedSSHIdentity].self, forKey: .verifiedSSHIdentities) ?? []).prefix(100))
        rotationPlans = try c.decodeIfPresent([KeyRotationPlan].self, forKey: .rotationPlans) ?? []
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
        lastBackupAt = try c.decodeIfPresent(Date.self, forKey: .lastBackupAt)
        backedUpKeyIDs = try c.decodeIfPresent(Set<UUID>.self, forKey: .backedUpKeyIDs) ?? []
    }
}

public struct AuditHostDraft: Sendable, Identifiable {
    public let id: UUID
    public let originalHost: String
    public let alias: String
    public var hostName: String
    public let user: String
    public var port: Int?
    public let keyID: UUID
}

public extension VaultPayload {
    func hostDraft(from entry: SigningAuditEntry, defaultUser: String) -> AuditHostDraft? {
        guard entry.purpose == .sshLogin, !entry.parsedDetail.isForwarded,
              [.approvedOnce, .approvedCached, .approvedAuto].contains(entry.decision),
              let keyID = entry.keyID, keys.contains(where: { $0.id == keyID }),
              let target = entry.resolvedTargetHost, let endpoint = SigningAuditEntry.parseLoginTarget(target) else { return nil }
        let user = endpoint.user ?? defaultUser
        let normalized = GitIdentityRoute.normalizeHost(endpoint.host)
        guard !hosts.contains(where: {
            $0.alias.caseInsensitiveCompare(endpoint.host) == .orderedSame
                || (GitIdentityRoute.normalizeHost($0.hostName) == normalized && $0.user == user && $0.port == endpoint.port)
        }) else { return nil }
        let alias = GitHostCatalog.suggestedAlias(forHost: endpoint.host.replacingOccurrences(of: ":", with: "-"))
        let recorded = ManagedHost(alias: alias, hostName: endpoint.host, user: user, port: endpoint.port ?? 22, keyID: keyID)
        guard (try? recorded.validate()) != nil else { return nil }
        return AuditHostDraft(id: entry.id, originalHost: endpoint.host, alias: alias, hostName: "", user: user,
                              port: endpoint.port, keyID: keyID)
    }

    mutating func rememberVerifiedSSHIdentity(_ identity: VerifiedSSHIdentity) {
        guard !identity.host.isEmpty, !identity.user.isEmpty, (1 ... 65535).contains(identity.port),
              identity.hostKeyFingerprint.hasPrefix("SHA256:"),
              keys.contains(where: { $0.id == identity.keyID }) else { return }
        verifiedSSHIdentities.removeAll { $0.matches(host: identity.host, user: identity.user, port: identity.port) }
        verifiedSSHIdentities = [identity] + verifiedSSHIdentities.filter { previous in
            keys.contains { $0.id == previous.keyID }
        }.prefix(99)
    }

    func gitRouteConflict(for route: GitIdentityRoute) -> String? {
        guard let other = gitRoutes.first(where: { $0.id != route.id && $0.routeKey == route.routeKey }) else { return nil }
        let name = keys.first { $0.id == other.keyID }?.name ?? "已移除的密钥"
        return "「\(other.displayPattern)」已绑定「\(name)」。请改用其他路径，或编辑已有规则。"
    }

    mutating func saveGitRoute(_ route: GitIdentityRoute, editing: Bool) throws {
        try route.validate()
        guard keys.contains(where: { $0.id == route.keyID }) else { throw VaultError.ioFailed("所选密钥已被删除") }
        if let conflict = gitRouteConflict(for: route) { throw VaultError.ioFailed(conflict) }
        if let index = gitRoutes.firstIndex(where: { $0.id == route.id }) {
            gitRoutes[index] = route
        } else if editing {
            throw VaultError.ioFailed("这条规则已被删除")
        } else {
            gitRoutes.append(route)
        }
    }

    /// Reorder only visible rows so a filtered move preserves the positions of hidden hosts.
    mutating func moveHost(_ id: UUID, relativeTo anchor: UUID, after: Bool, visibleIDs: Set<UUID>) {
        guard id != anchor else { return }
        let slots = hosts.indices.filter { visibleIDs.contains(hosts[$0].id) }
        var visible = slots.map { hosts[$0] }
        guard let source = visible.firstIndex(where: { $0.id == id }),
              let target = visible.firstIndex(where: { $0.id == anchor }) else { return }
        let moving = visible.remove(at: source)
        let insertion = target - (source < target ? 1 : 0) + (after ? 1 : 0)
        visible.insert(moving, at: insertion)
        for (slot, host) in zip(slots, visible) { hosts[slot] = host }
    }

    func matchingHosts(for target: ManagedHost) -> [ManagedHost] {
        hosts.filter { $0.hostName.caseInsensitiveCompare(target.hostName) == .orderedSame && $0.port == target.port && $0.user == target.user }
    }

    func takeoverHost(for target: ManagedHost, selectedAlias: String?) throws -> ManagedHost {
        let matches = matchingHosts(for: target)
        if let selectedAlias {
            if let existing = matches.first(where: { $0.alias.caseInsensitiveCompare(selectedAlias) == .orderedSame }) { return existing }
        } else {
            guard matches.count <= 1 else { throw VaultError.ioFailed("此账号有多个主机别名，请选择要接管的别名") }
            if let existing = matches.first { return existing }
        }
        var host = target
        host.alias = selectedAlias ?? target.alias
        if let conflict = aliasConflict(for: host.alias, excluding: nil) { throw conflict }
        try host.validate()
        return host
    }

    func aliasConflict(for alias: String, excluding id: UUID?) -> HostValidationError? {
        guard let other = hosts.first(where: { $0.id != id && $0.alias.caseInsensitiveCompare(alias) == .orderedSame }) else { return nil }
        return .duplicateAlias(alias, "\(other.user)@\(other.hostName):\(other.port)")
    }

    mutating func saveHost(_ host: ManagedHost, now: Date = Date()) throws {
        try host.validate()
        if let error = aliasConflict(for: host.alias, excluding: host.id) { throw error }
        if let index = hosts.firstIndex(where: { $0.id == host.id }) { hosts[index] = host }
        else { hosts.append(host) }

        for pi in rotationPlans.indices {
            let newID = rotationPlans[pi].newKeyID
            for ti in rotationPlans[pi].targets.indices {
                var target = rotationPlans[pi].targets[ti]
                guard target.kind == .managedHost else { continue }
                let sameAccount = target.matchesEndpoint(of: host)
                // A linked target belongs to its host ID even when two aliases share an endpoint.
                if let linkedID = target.hostID {
                    guard linkedID == host.id else { continue }
                } else {
                    guard sameAccount,
                          hosts.filter({ target.matchesEndpoint(of: $0) }).count == 1 else { continue }
                }
                target.hostID = host.id
                target.testHost = host.hostName
                target.testUser = host.user
                target.testPort = host.port
                target.label = host.alias
                target.isCompleted = host.keyID == newID
                target.completedAt = target.isCompleted ? (target.completedAt ?? now) : nil
                if !sameAccount || !target.isCompleted { target.verifiedWithNewKey = false }
                rotationPlans[pi].targets[ti] = target
            }
            rotationPlans[pi].completedAt = rotationPlans[pi].isAllCompleted ? now : nil
        }
    }
}

/// Shared catalog of well-known Git SSH hosting providers used across host discovery, reverse lookup,
/// and rotation progress suggestions.
public enum GitHostCatalog {
    public struct Preset: Sendable, Equatable, Identifiable {
        public var id: String { host }
        public let alias: String
        public let label: String
        public let host: String
        public let keywords: [String]

        public init(alias: String, label: String, host: String, keywords: [String]) {
            self.alias = alias
            self.label = label
            self.host = host
            self.keywords = keywords
        }
    }

    public static let presets: [Preset] = [
        Preset(alias: "github", label: "GitHub (github.com)", host: "github.com", keywords: ["github", "gh_", "gh-"]),
        Preset(alias: "codeup", label: "阿里云效 Codeup (codeup.aliyun.com)", host: "codeup.aliyun.com", keywords: ["codeup", "aliyun"]),
        Preset(alias: "gitlab", label: "GitLab (gitlab.com)", host: "gitlab.com", keywords: ["gitlab"]),
        Preset(alias: "gitee", label: "Gitee (gitee.com)", host: "gitee.com", keywords: ["gitee"]),
        Preset(alias: "bitbucket", label: "Bitbucket (bitbucket.org)", host: "bitbucket.org", keywords: ["bitbucket"]),
        Preset(alias: "codeberg", label: "Codeberg (codeberg.org)", host: "codeberg.org", keywords: ["codeberg"]),
    ]

    /// Where a user removes an SSH key from a hosted Git account.
    public struct SSHKeySettingsGuide: Sendable, Equatable {
        public let url: URL?
        public let instruction: String
    }

    /// Only links confirmed to exist (checked against each site's 404 behavior in 2026-12); GitLab's URL could not
    /// be confirmed that way, so it gets its documented menu path instead.
    public static func sshKeySettings(forHost host: String) -> SSHKeySettingsGuide? {
        switch host.lowercased() {
        case "github.com", "ssh.github.com":
            return SSHKeySettingsGuide(url: URL(string: "https://github.com/settings/keys"), instruction: "GitHub → Settings → SSH and GPG keys")
        case "bitbucket.org":
            return SSHKeySettingsGuide(url: URL(string: "https://bitbucket.org/account/settings/ssh-keys/"), instruction: "Bitbucket → Personal settings → SSH keys")
        case "codeberg.org":
            return SSHKeySettingsGuide(url: URL(string: "https://codeberg.org/user/settings/keys"), instruction: "Codeberg → Settings → SSH / GPG Keys")
        case "gitee.com":
            return SSHKeySettingsGuide(url: URL(string: "https://gitee.com/profile/sshkeys"), instruction: "Gitee → 设置 → SSH 公钥")
        case "gitlab.com":
            return SSHKeySettingsGuide(url: nil, instruction: "GitLab：头像 → Edit profile → Access → SSH keys")
        default:
            return nil
        }
    }

    public static func isGitService(host: String, user: String = "") -> Bool {
        let lower = host.lowercased()
        return user.lowercased() == "git"
            || lower.contains("github.com")
            || lower.contains("gitlab.")
            || lower.contains("gitee.com")
            || lower.contains("bitbucket.org")
            || lower.contains("codeberg.org")
            || lower.contains("codeup.aliyun.com")
            || lower.contains("coding.net")
            || lower.contains("gitcode.")
            || lower.contains("git.code.tencent.com")
            || lower.contains("dev.azure.com")
            || lower.hasPrefix("git.")
    }

    public static func inferredPresets(matching text: String) -> [Preset] {
        let lower = text.lowercased()
        return presets.filter { preset in
            preset.keywords.contains { lower.contains($0) }
        }
    }

    public static func suggestedAlias(forHost host: String) -> String {
        let lower = host.lowercased()
        if let preset = presets.first(where: { $0.host == lower }) {
            return preset.alias
        }
        let cleaned = lower
            .replacingOccurrences(of: ".com", with: "")
            .replacingOccurrences(of: ".", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "_-"))
        return cleaned.isEmpty ? "host" : cleaned
    }
}
