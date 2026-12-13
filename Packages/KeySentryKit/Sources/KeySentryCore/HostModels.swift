import Foundation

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
            "主机字段「\(field)」不合法：\(value.debugDescription)（不能为空，不能含空白、控制字符、引号、#、通配符，不能以 - 开头）"
        case let .duplicateAlias(alias, destination):
            "别名「\(alias)」已用于 \(destination)，请换一个别名"
        case .invalidPortText: "请输入 1–65535 之间的整数端口"
        case let .invalidPort(port):
            "端口 \(port) 超出范围 1–65535"
        case let .forbiddenOption(keyword):
            "附加选项不允许使用 \(keyword)：该指令会在本机执行命令/加载代码或破坏配置结构（跳板机请改用 ProxyJump）"
        case let .userInHostName(value):
            "主机地址「\(value)」不能包含 @。请只填域名或 IP，用户名请填在「用户名」里"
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
