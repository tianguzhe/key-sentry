import Foundation
import KeySentryCore

public struct ParsedSSHHostEntry: Sendable, Equatable, Identifiable {
    public var id: String { alias }
    public var alias: String
    public var hostName: String
    public var user: String
    public var port: Int
    public var identityFile: String?
    public var serverAliveInterval: Int
    public var serverAliveCountMax: Int

    public init(
        alias: String,
        hostName: String,
        user: String = "root",
        port: Int = 22,
        identityFile: String? = nil,
        serverAliveInterval: Int = 15,
        serverAliveCountMax: Int = 6
    ) {
        self.alias = alias
        self.hostName = hostName
        self.user = user
        self.port = port
        self.identityFile = identityFile
        self.serverAliveInterval = serverAliveInterval
        self.serverAliveCountMax = serverAliveCountMax
    }
}

/// Another SSH agent configuration that KeySentry's `IdentityAgent` would override.
public struct AgentConflict: Sendable, Equatable, Identifiable {
    public var id: String { location + detail }
    /// Where it was found, e.g. "~/.ssh/config:12" or a socket path.
    public var location: String
    public var detail: String

    public init(location: String, detail: String) {
        self.location = location
        self.detail = detail
    }
}

/// Manages non-intrusive `~/.ssh/config.d/keysentry.conf` + single `Include` line + `.pub`-only exports.
public enum SSHConfigManager {
    private static let managedHeader = "# Managed by KeySentry — 请勿手工修改本文件（卸载时直接删除即可）"

    public static func parseExistingHosts(from configURL: URL = KeySentryPaths.sshConfigURL) -> [ParsedSSHHostEntry] {
        guard let text = try? String(contentsOf: configURL, encoding: .utf8) else { return [] }
        var entries: [ParsedSSHHostEntry] = []
        // ssh's default login user is the local account name, not root.
        let defaultUser = NSUserName()
        var currentAliases: [String] = []
        var hostName = ""
        var user = defaultUser
        var port = 22
        var identityFile: String?
        var aliveInterval = 15
        var aliveCountMax = 6

        func flush() {
            for alias in currentAliases {
                entries.append(ParsedSSHHostEntry(
                    alias: alias,
                    hostName: hostName.isEmpty ? alias : hostName,
                    user: user,
                    port: port,
                    identityFile: identityFile,
                    serverAliveInterval: aliveInterval,
                    serverAliveCountMax: aliveCountMax
                ))
            }
        }

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace || $0 == "=" })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let val = String(parts[1]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "host":
                flush()
                let patterns = val.split(whereSeparator: \.isWhitespace).prefix { !$0.hasPrefix("#") }
                currentAliases = patterns
                    .filter { !$0.hasPrefix("!") && !$0.contains("*") && !$0.contains("?") }
                    .map(String.init)
                hostName = ""
                user = defaultUser
                port = 22
                identityFile = nil
                aliveInterval = 15
                aliveCountMax = 6
            case "match":
                // A Match block starts a new conditional section; do not bleed its options into the previous Host.
                flush()
                currentAliases = []
            case "hostname":
                hostName = val
            case "user":
                user = val
            case "port":
                port = Int(val) ?? 22
            case "identityfile":
                identityFile = expandTilde(unquote(val))
            case "serveraliveinterval":
                aliveInterval = Int(val) ?? 15
            case "serveralivecountmax":
                aliveCountMax = Int(val) ?? 6
            default:
                break
            }
        }
        flush()
        return entries
    }

    /// Exports ONLY public keys (`.pub` & optional `-cert.pub`) to `~/.keysentry/pub/` and writes `~/.ssh/config.d/keysentry.conf` + top-level Include.
    public static func syncManagedConfig(
        keys: [ManagedSSHKey],
        hosts: [ManagedHost],
        gitRoutes: [GitIdentityRoute] = [],
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        pubDirectory: URL = KeySentryPaths.publicKeysDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        // Opt-in: `Host *` makes every ssh connection use KeySentry, silently overriding other agents
        // (1Password, Secretive, gpg-agent, SSH_AUTH_SOCK) and breaking key auth whenever KeySentry isn't running.
        enableGlobalIdentityAgent: Bool = false
    ) throws {
        // Defense in depth: hosts and Git route hostnames are rendered verbatim into ssh_config, so refuse
        // to write anything if any entry could inject directives, even if an upstream entry point forgot to validate.
        for host in hosts {
            try host.validate()
        }
        for route in gitRoutes {
            try route.validate()
        }

        let fm = FileManager.default
        let configDDir = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
        let managedConfURL = configDDir.appendingPathComponent("keysentry.conf")
        // Write through symlinks: dotfile managers (stow, chezmoi, …) often link ~/.ssh/config, and an atomic
        // write to the link path would replace the link with a regular file.
        let mainConfigURL = sshDirectory.appendingPathComponent("config").resolvingSymlinksInPath()

        try fm.createDirectory(at: sshDirectory, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: sshDirectory.path)
        try fm.createDirectory(at: configDDir, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: configDDir.path)
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pubDirectory.path)

        // 1. Sync public key files ONLY (never any private key!)
        let now = Date()
        var pubPathByKeyID: [UUID: URL] = [:]
        var certPathByKeyID: [UUID: URL] = [:]
        var expectedPubFiles = Set<String>()
        for key in keys {
            let pubName = "\(key.id.uuidString).pub"
            let pubURL = pubDirectory.appendingPathComponent(pubName)
            let safePubLine = OpenSSHKeyCodec.sanitizePublicKeyComment(key.publicKeyLine)
            try Data((safePubLine + "\n").utf8).write(to: pubURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: pubURL.path)
            pubPathByKeyID[key.id] = pubURL
            expectedPubFiles.insert(pubName)

            if let cert = key.certificate, !cert.isExpired(at: now), !cert.isNotYetValid(at: now) {
                let certName = "\(key.id.uuidString)-cert.pub"
                let certURL = pubDirectory.appendingPathComponent(certName)
                let safeCertLine = OpenSSHKeyCodec.sanitizePublicKeyComment(cert.rawCertLine)
                try Data((safeCertLine + "\n").utf8).write(to: certURL, options: .atomic)
                try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: certURL.path)
                certPathByKeyID[key.id] = certURL
                expectedPubFiles.insert(certName)
            }
        }
        // Remove stale .pub and expired/detached -cert.pub files no longer referenced by active keys.
        if let existing = try? fm.contentsOfDirectory(at: pubDirectory, includingPropertiesForKeys: nil) {
            for file in existing where !expectedPubFiles.contains(file.lastPathComponent) {
                try? fm.removeItem(at: file)
            }
        }

        // 2. Render ~/.ssh/config.d/keysentry.conf
        var lines: [String] = [
            managedHeader,
            "# 所有私钥仅存于 KeySentry 加密保险库，磁盘仅存放公开 .pub 文件",
            "",
        ]

        let socketPath = quoteIfNeeded(agentSocketURL.path)
        let routedHosts = Set(
            gitRoutes
                .filter { pubPathByKeyID[$0.keyID] != nil }
                .map(\.normalizedHost)
        )

        func appendIdentity(for host: ManagedHost) {
            lines.append("    IdentityAgent \(socketPath)")
            if let kid = host.keyID, let pubURL = pubPathByKeyID[kid] {
                lines.append("    IdentityFile \(quoteIfNeeded(pubURL.path))")
                if let certURL = certPathByKeyID[kid] {
                    lines.append("    CertificateFile \(quoteIfNeeded(certURL.path))")
                }
                lines.append("    IdentitiesOnly yes")
            }
        }

        // For hosts with dynamic Git path routes, let KeySentry's agent choose the single matching identity
        // per `git-upload-pack` / `git-receive-pack` repo path, disable default disk keys (`IdentityFile none`),
        // and disable ControlMaster so different orgs on the same host never reuse a multiplexed SSH session.
        func appendRoutedGitIdentity() {
            lines.append("    IdentityAgent \(socketPath)")
            lines.append("    IdentityFile none")
            lines.append("    IdentitiesOnly no")
            lines.append("    ControlMaster no")
            lines.append("    ControlPath none")
        }

        for host in hosts {
            lines.append("Host \(host.alias)")
            lines.append("    HostName \(host.hostName)")
            lines.append("    User \(host.user)")
            if host.port != 22 {
                lines.append("    Port \(host.port)")
            }
            if routedHosts.contains(host.alias.lowercased()) {
                appendRoutedGitIdentity()
            } else {
                appendIdentity(for: host)
            }
            if host.serverAliveInterval > 0 {
                lines.append("    ServerAliveInterval \(host.serverAliveInterval)")
                lines.append("    ServerAliveCountMax \(max(1, host.serverAliveCountMax))")
            }
            let extra = host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines)
            if !extra.isEmpty {
                for extraLine in extra.components(separatedBy: .newlines) {
                    let t = extraLine.trimmingCharacters(in: .whitespaces)
                    if !t.isEmpty { lines.append("    \(t)") }
                }
            }
            lines.append("")
        }

        // Git remotes often use the server address directly. Keep address-only blocks limited to
        // identity routing, and let aliases or dynamic Git path routes distinguish multiple accounts on one address.
        let aliases = Set(hosts.map { $0.alias.lowercased() })
        let hostsByAddress = Dictionary(grouping: hosts) { $0.hostName.lowercased() }
        for host in hosts {
            let address = host.hostName.lowercased()
            guard !aliases.contains(address), !routedHosts.contains(address), hostsByAddress[address]?.count == 1 else { continue }
            lines.append("Host \(host.hostName)")
            appendIdentity(for: host)
            lines.append("")
        }

        for routedHost in routedHosts.sorted() where !aliases.contains(routedHost) {
            lines.append("# Git 路径动态路由（按仓库路径自动选键，免主机别名）")
            lines.append("Host \(routedHost)")
            appendRoutedGitIdentity()
            lines.append("")
        }

        if enableGlobalIdentityAgent {
            lines.append("Host *")
            lines.append("    IdentityAgent \(socketPath)")
            lines.append("")
        }

        let rendered = lines.joined(separator: "\n")
        try Data(rendered.utf8).write(to: managedConfURL, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: managedConfURL.path)

        // 3. Ensure top-level Include in ~/.ssh/config (idempotent, non-destructive, ignores commented-out lines)
        let includeLine = "Include \(quoteIfNeeded(managedConfURL.path))"
        var existingConfig = (try? String(contentsOf: mainConfigURL, encoding: .utf8)) ?? ""
        if !hasActiveInclude(in: existingConfig, managedPath: managedConfURL.path) {
            if existingConfig.isEmpty {
                existingConfig = "\(includeLine)\n"
            } else {
                existingConfig = "\(includeLine)\n\n\(existingConfig)"
            }
            try Data(existingConfig.utf8).write(to: mainConfigURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: mainConfigURL.path)
        }
    }

    public static func isTakeoverEnabled(sshDirectory: URL = KeySentryPaths.sshDirectory) -> Bool {
        let managedConfURL = sshDirectory.appendingPathComponent("config.d/keysentry.conf")
        let mainConfigURL = sshDirectory.appendingPathComponent("config")
        guard FileManager.default.fileExists(atPath: managedConfURL.path),
              let content = try? String(contentsOf: mainConfigURL, encoding: .utf8) else {
            return false
        }
        return hasActiveInclude(in: content, managedPath: managedConfURL.path)
    }

    private static func hasActiveInclude(in configContent: String, managedPath: String) -> Bool {
        for rawLine in configContent.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let keyword = line.prefix { !$0.isWhitespace && $0 != "=" }.lowercased()
            if keyword == "include", line.contains(managedPath) {
                return true
            }
        }
        return false
    }

    /// Cleanly removes KeySentry's Include line and managed config file without touching user's own config.
    public static func disableTakeover(sshDirectory: URL = KeySentryPaths.sshDirectory) throws {
        let managedConfURL = sshDirectory.appendingPathComponent("config.d/keysentry.conf")
        let mainConfigURL = sshDirectory.appendingPathComponent("config").resolvingSymlinksInPath() // see syncManagedConfig
        if let content = try? String(contentsOf: mainConfigURL, encoding: .utf8) {
            let filtered = content
                .components(separatedBy: .newlines)
                .filter { !$0.contains(managedConfURL.path) }
                .joined(separator: "\n")
                .trimmingCharacters(in: .newlines)
            let final = filtered.isEmpty ? "" : filtered + "\n"
            try Data(final.utf8).write(to: mainConfigURL, options: .atomic)
        }
        try? FileManager.default.removeItem(at: managedConfURL)
    }

    // MARK: - Conflict detection

    private static let knownAgentSockets: [(name: String, relativePath: String)] = [
        ("1Password", "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
        ("Secretive", "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"),
        ("gpg-agent", ".gnupg/S.gpg-agent.ssh"),
    ]

    private static let shellStartupFiles = [
        ".zshenv", ".zprofile", ".zshrc", ".bash_profile", ".bashrc", ".profile", ".config/fish/config.fish",
    ]

    /// Finds agent configuration that KeySentry's `IdentityAgent` lines would silently override.
    ///
    /// OpenSSH uses the first value it reads, and KeySentry's `Include` is the first line of `~/.ssh/config`, so its
    /// `IdentityAgent` wins over the user's own `IdentityAgent` directives and over `SSH_AUTH_SOCK`. Reported:
    /// `IdentityAgent` in `~/.ssh/config` and the files it includes (except KeySentry's own), well-known agent
    /// sockets present on disk, and `SSH_AUTH_SOCK` assignments in shell startup files. Read-only, best effort.
    public static func detectAgentConflicts(
        homeDirectory: URL = KeySentryPaths.homeDirectory,
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) -> [AgentConflict] {
        var conflicts: [AgentConflict] = []
        let home = homeDirectory.path
        func display(_ path: String) -> String {
            path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
        }
        func expand(_ path: String) -> String {
            path.hasPrefix("~/") ? home + path.dropFirst(1) : path
        }
        let managedConf = sshDirectory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        let ourSocket = agentSocketURL.standardizedFileURL.path
        var visited = Set<String>()

        func scanConfig(_ url: URL, depth: Int) {
            let path = url.resolvingSymlinksInPath().path
            guard depth <= 4, path != managedConf, visited.insert(path).inserted,
                  let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
            var block: String?
            for (index, rawLine) in text.components(separatedBy: .newlines).enumerated() {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                let keyword = String(line.prefix { !$0.isWhitespace && $0 != "=" }).lowercased()
                let value = line.dropFirst(keyword.count)
                    .trimmingCharacters(in: CharacterSet.whitespaces.union(CharacterSet(charactersIn: "=")))
                switch keyword {
                case "host", "match":
                    block = line
                case "include":
                    for token in splitSSHConfigTokens(value) {
                        let raw = expand(token)
                        let pattern = raw.hasPrefix("/") ? raw : sshDirectory.appendingPathComponent(raw).path
                        for match in globPaths(pattern) {
                            scanConfig(URL(fileURLWithPath: match), depth: depth + 1)
                        }
                    }
                case "identityagent":
                    let unquoted = unquote(value)
                    if unquoted.lowercased() == "none" { continue }
                    let agent = expand(unquoted)
                    if URL(fileURLWithPath: agent).standardizedFileURL.path == ourSocket { continue }
                    conflicts.append(AgentConflict(
                        location: "\(display(path)):\(index + 1)",
                        detail: "\(block ?? "全局设置") 指定了 IdentityAgent \(value)"
                    ))
                default:
                    break
                }
            }
        }
        scanConfig(sshDirectory.appendingPathComponent("config"), depth: 0)

        for agent in knownAgentSockets {
            let socket = homeDirectory.appendingPathComponent(agent.relativePath).path
            if FileManager.default.fileExists(atPath: socket) {
                conflicts.append(AgentConflict(location: display(socket), detail: "检测到 \(agent.name) SSH Agent，正在为部分连接提供密钥"))
            }
        }

        for file in shellStartupFiles {
            let url = homeDirectory.appendingPathComponent(file)
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            for (index, rawLine) in text.components(separatedBy: .newlines).enumerated() {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                guard isSSHAuthSockAssignment(line) else { continue }
                conflicts.append(AgentConflict(
                    location: "\(display(url.path)):\(index + 1)",
                    detail: "Shell 启动文件设置了 SSH_AUTH_SOCK（\(line)）"
                ))
            }
        }
        return conflicts
    }

    private static func isSSHAuthSockAssignment(_ trimmedLine: String) -> Bool {
        guard !trimmedLine.isEmpty, !trimmedLine.hasPrefix("#") else { return false }
        // Strip inline comments only outside quotes (simple split is fine for startup lines).
        let code = trimmedLine.split(separator: "#", maxSplits: 1).first.map(String.init) ?? trimmedLine
        let tokens = code.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let first = tokens.first else { return false }
        // POSIX/zsh/bash: `SSH_AUTH_SOCK=...` or `export SSH_AUTH_SOCK=...` or `typeset -x SSH_AUTH_SOCK=...`
        if first.hasPrefix("SSH_AUTH_SOCK=") { return true }
        if (first == "export" || first == "typeset" || first == "declare"),
           tokens.dropFirst().contains(where: { $0.hasPrefix("SSH_AUTH_SOCK=") }) {
            return true
        }
        // fish: `set -gx SSH_AUTH_SOCK ...` / csh: `setenv SSH_AUTH_SOCK ...`
        if first == "set" || first == "setenv" {
            let nonFlagTokens = tokens.dropFirst().filter { !$0.hasPrefix("-") }
            if nonFlagTokens.first == "SSH_AUTH_SOCK" { return true }
        }
        return false
    }

    /// Splits whitespace-separated tokens while preserving quoted segments (e.g. `Include "my dir/*.conf"`).
    private static func splitSSHConfigTokens(_ value: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var inQuotes = false
        for ch in value {
            if ch == "\"" {
                inQuotes.toggle()
            } else if ch.isWhitespace && !inQuotes {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { tokens.append(current) }
        return tokens
    }

    private static func unquote(_ value: String) -> String {
        let t = value.trimmingCharacters(in: .whitespaces)
        if t.count >= 2, (t.hasPrefix("\"") && t.hasSuffix("\"")) || (t.hasPrefix("'") && t.hasSuffix("'")) {
            return String(t.dropFirst().dropLast())
        }
        return t
    }

    private static func globPaths(_ pattern: String) -> [String] {
        var result = glob_t()
        defer { globfree(&result) }
        guard glob(pattern, 0, nil, &result) == 0 else { return [] }
        return (0..<Int(result.gl_pathc)).compactMap { i in
            result.gl_pathv[i].flatMap { String(cString: $0) }
        }
    }

    private static func quoteIfNeeded(_ path: String) -> String {
        path.contains(" ") ? "\"\(path)\"" : path
    }

    private static func expandTilde(_ path: String) -> String {
        if path.hasPrefix("~/") {
            return KeySentryPaths.homeDirectory.appendingPathComponent(String(path.dropFirst(2))).path
        }
        return path
    }
}
