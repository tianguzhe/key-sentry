import Foundation
import KeySentryCore

public struct ParsedSSHHostEntry: Sendable, Equatable, Identifiable {
    public var id: String { alias }
    public var alias: String
    public var hostName: String
    public var user: String
    public var port: Int
    public var identityFile: String?
    public var identityFiles: [String]
    public var serverAliveInterval: Int
    public var serverAliveCountMax: Int

    public init(
        alias: String,
        hostName: String,
        user: String = "root",
        port: Int = 22,
        identityFile: String? = nil,
        serverAliveInterval: Int = 15,
        serverAliveCountMax: Int = 6,
        identityFiles: [String]? = nil
    ) {
        self.alias = alias
        self.hostName = hostName
        self.user = user
        self.port = port
        self.identityFiles = identityFiles ?? [identityFile].compactMap { $0 }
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

public struct SSHAgentConfiguration: Sendable, Equatable {
    public enum Selection: Sendable, Equatable {
        case keySentry, environment, disabled, other(String), dynamic
    }

    public let selection: Selection
    public let includesManagedConfig: Bool
    public let identityFiles: [String]
}

/// Manages non-intrusive `~/.ssh/config.d/keysentry.conf` + single `Include` line + `.pub`-only exports.
public enum SSHConfigManager {
    private static let managedHeader = "# Managed by KeySentry — 请勿手工修改本文件（卸载时直接删除即可）"

    public static func parseExistingHosts(from configURL: URL = KeySentryPaths.sshConfigURL) -> [ParsedSSHHostEntry] {
        (try? readExistingHosts(from: configURL)) ?? []
    }

    /// Inspects declarative options without evaluating Match exec or contacting a server.
    public static func agentConfiguration(
        for alias: String,
        configURL: URL = KeySentryPaths.sshConfigURL,
        systemConfig: URL? = URL(fileURLWithPath: "/etc/ssh/ssh_config"),
        socketURL: URL = KeySentryPaths.agentSocketURL
    ) throws -> SSHAgentConfiguration {
        var records = try configRecords(from: configURL, includeManaged: true)
        if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
        let managed = configURL.deletingLastPathComponent().appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath()
        let includesManaged = records.contains { $0.file?.resolvingSymlinksInPath() == managed }
        let active = records.filter { $0.applies(to: alias) }
        let identities = active.filter { $0.keyword == "identityfile" }.compactMap(\.values.first).map(expandTilde)
        let agent = active.first { $0.keyword == "identityagent" }?.values.first
        let dynamic = records.contains { record in
            let staticScopes = record.scopes.filter { !$0.isEmpty }
            let possible = ConfigRecord(keyword: record.keyword, values: record.values, scopes: staticScopes)
            guard possible.applies(to: alias) else { return false }
            return (record.keyword == "identityagent" && record.scopes.contains([]))
                || (record.keyword == "canonicalizehostname" && record.values.first?.lowercased() != "no")
                || (record.keyword == "include" && record.values.contains { $0.contains("%") || $0.contains("$") })
        }

        let selection: SSHAgentConfiguration.Selection
        if dynamic {
            selection = .dynamic
        } else if let agent, agent.lowercased() == "none" {
            selection = .disabled
        } else if let agent, URL(fileURLWithPath: expandTilde(agent)).standardizedFileURL.path == socketURL.standardizedFileURL.path {
            selection = .keySentry
        } else if let agent, agent != "SSH_AUTH_SOCK" {
            selection = agent.contains("$") || agent.contains("%") ? .dynamic : .other(agent)
        } else {
            selection = .environment
        }
        return SSHAgentConfiguration(selection: selection, includesManagedConfig: includesManaged, identityFiles: identities)
    }

    public static func readExistingHosts(from configURL: URL = KeySentryPaths.sshConfigURL) throws -> [ParsedSSHHostEntry] {
        try readExistingHosts(from: configURL, includeManaged: true)
    }

    /// Read literal aliases and evaluate declarative Host patterns in file order. Never execute Match exec.
    public static func readExistingHosts(from configURL: URL, includeManaged: Bool) throws -> [ParsedSSHHostEntry] {
        let records = try configRecords(from: configURL, includeManaged: includeManaged)
        return parsedHosts(records)
    }

    /// A display hint only. Leave the endpoint unknown if runtime rules can change the destination.
    public static func approvalHost(for alias: String, from configURL: URL = KeySentryPaths.sshConfigURL,
                                    systemConfig: URL? = URL(fileURLWithPath: "/etc/ssh/ssh_config")) -> ParsedSSHHostEntry? {
        do {
            var records = try configRecords(from: configURL, includeManaged: true)
            if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
            for record in records {
                let possible = ConfigRecord(keyword: record.keyword, values: record.values, scopes: record.scopes.filter { !$0.isEmpty })
                guard possible.applies(to: alias) else { continue }
                if record.keyword == "include" && record.values.contains(where: { $0.contains("%") || $0.contains("$") }) { return nil }
                if record.keyword == "canonicalizehostname", record.values.first?.lowercased() != "no" { return nil }
                if ["hostname", "user", "port"].contains(record.keyword), record.scopes.contains([]) { return nil }
            }
            guard let entry = parsedHosts(records).first(where: { $0.alias.caseInsensitiveCompare(alias) == .orderedSame }),
                  !entry.hostName.contains("%"), !entry.hostName.contains("$"), (1...65535).contains(entry.port) else { return nil }
            return entry
        } catch { return nil }
    }

    private static func parsedHosts(_ records: [ConfigRecord]) -> [ParsedSSHHostEntry] {
        var seen = Set<String>()
        let aliases = records.filter { $0.keyword == "host" }.flatMap(\.values).filter { alias in
            !alias.isEmpty && !alias.hasPrefix("!") && !alias.contains("*") && !alias.contains("?")
                && seen.insert(alias.lowercased()).inserted
        }
        return aliases.compactMap { alias in
            let active = records.filter { $0.applies(to: alias) }
            guard active.contains(where: { $0.keyword == "host" && $0.values.contains(where: { $0.caseInsensitiveCompare(alias) == .orderedSame }) }) else { return nil }
            func first(_ keyword: String) -> String? {
                active.first { $0.keyword == keyword }?.values.first
            }
            let identities = active.filter { $0.keyword == "identityfile" }.compactMap { $0.values.first }.map(expandTilde)
            return ParsedSSHHostEntry(alias: alias, hostName: first("hostname")?.replacingOccurrences(of: "%h", with: alias) ?? alias,
                                      user: first("user") ?? NSUserName(), port: first("port").map { Int($0) ?? 0 } ?? 22,
                                      identityFile: identities.first, serverAliveInterval: first("serveraliveinterval").flatMap(Int.init) ?? 0,
                                      serverAliveCountMax: first("serveralivecountmax").flatMap(Int.init) ?? 3,
                                      identityFiles: identities)
        }
    }

    private struct ConfigRecord {
        let keyword: String
        let values: [String]
        let scopes: [[String]]
        var file: URL?
        var line: Int = 0

        func applies(to alias: String) -> Bool {
            scopes.allSatisfy { patterns in
                var positive = false
                for raw in patterns {
                    let negated = raw.hasPrefix("!")
                    let pattern = negated ? String(raw.dropFirst()) : raw
                    if fnmatch(pattern.lowercased(), alias.lowercased(), 0) == 0 {
                        if negated { return false }
                        positive = true
                    }
                }
                return positive
            }
        }
    }

    private static func configRecords(from url: URL, includeManaged: Bool) throws -> [ConfigRecord] {
        let directory = url.deletingLastPathComponent()
        let managed = directory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        var records: [ConfigRecord] = []
        var stack = Set<String>()
        func read(_ file: URL, enclosing: [[String]]) throws {
            let path = file.resolvingSymlinksInPath().path
            guard (includeManaged || path != managed), stack.count < 16, stack.insert(path).inserted else { return }
            defer { stack.remove(path) }
            var scopes = enclosing
            for (index, raw) in try readMainConfig(file).split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
                let line = raw.drop(while: \.isWhitespace)
                let name = line.prefix { !$0.isWhitespace && $0 != "=" }
                guard !name.isEmpty, !name.hasPrefix("#") else { continue }
                let values = configTokens(line[name.endIndex...].drop { $0.isWhitespace || $0 == "=" }).map(\.value)
                let keyword = name.lowercased()
                switch keyword {
                case "host":
                    scopes = enclosing + [values]
                case "match":
                    // Conditional runtime settings are left to OpenSSH when the host is taken over.
                    scopes = values.map({ $0.lowercased() }) == ["all"] ? enclosing : enclosing + [[]]
                case "include":
                    for token in values {
                        let expanded = expandTilde(token)
                        let pattern = expanded.hasPrefix("/") ? expanded : directory.appendingPathComponent(expanded).path
                        for match in globPaths(pattern) { try read(URL(fileURLWithPath: match), enclosing: scopes) }
                    }
                default: break
                }
                records.append(ConfigRecord(keyword: keyword, values: values, scopes: scopes, file: file, line: index + 1))
            }
        }
        try read(url, enclosing: [])
        return records
    }

    static func weakAlgorithmFindings(from config: URL) throws -> [RiskFinding] {
        let signatureOptions: Set<String> = ["hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
                                              "hostbasedacceptedalgorithms", "hostbasedkeytypes", "casignaturealgorithms"]
        let signatureAlgorithms: Set<String> = ["ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"]
        return try configRecords(from: config, includeManaged: true).compactMap { record in
            let weak: Set<String>
            if signatureOptions.contains(record.keyword) { weak = signatureAlgorithms }
            else if record.keyword == "kexalgorithms" { weak = ["diffie-hellman-group1-sha1"] }
            else { return nil }
            guard let file = record.file, let list = record.values.first, !list.hasPrefix("-") else { return nil }
            let names = list.drop(while: { $0 == "+" || $0 == "^" }).split(separator: ",")
            let matched = names.map(String.init).filter(weak.contains)
            guard !matched.isEmpty else { return nil }
            return RiskFinding(severity: .critical, category: .weakSSHConfig,
                               title: "\(file.lastPathComponent) 第 \(record.line) 行列入了传统算法",
                               detail: "\(record.keyword) \(list)",
                               recommendation: "请核对适用主机并移除 \(matched.joined(separator: "、"))。", targetPath: file.path)
        }
    }

    public static func publicIdentityReferences(from configURL: URL) -> [String: Set<String>] {
        (try? identityReferences(from: configURL, includeManaged: true)) ?? [:]
    }

    private static func identityReferences(from configURL: URL, includeManaged: Bool) throws -> [String: Set<String>] {
        let records = try configRecords(from: configURL, includeManaged: includeManaged)
        var references: [String: Set<String>] = [:]
        for record in records where record.keyword == "identityfile" || record.keyword == "certificatefile" {
            guard let token = record.values.first else { continue }
            let path = URL(fileURLWithPath: expandTilde(token)).resolvingSymlinksInPath().path
            let scope = record.scopes.map { $0.isEmpty ? "Match 条件" : $0.joined(separator: " ") }.joined(separator: " / ")
            references[path, default: []].insert(scope.isEmpty ? "全局配置" : scope)
        }
        return references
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
        var destinations: [String: String] = [:]
        for host in hosts {
            try host.validate()
            let alias = host.alias.lowercased()
            if let other = destinations[alias] { throw HostValidationError.duplicateAlias(host.alias, other) }
            destinations[alias] = "\(host.user)@\(host.hostName):\(host.port)"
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

        let existingConfig = try readMainConfig(mainConfigURL)
        let sourceAliases: Set<String>
        if hosts.contains(where: { $0.inheritsSSHConfig == true }) {
            sourceAliases = Set(try readExistingHosts(from: sshDirectory.appendingPathComponent("config"), includeManaged: false).map { $0.alias.lowercased() })
        } else {
            sourceAliases = []
        }
        func inherits(_ host: ManagedHost) -> Bool {
            host.inheritsSSHConfig == true && sourceAliases.contains(host.alias.lowercased())
        }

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
        // Only prune our generated filenames. A user-owned config can still point at a former managed public key.
        if let existing = try? fm.contentsOfDirectory(at: pubDirectory, includingPropertiesForKeys: [.isRegularFileKey]),
           let referenced = try? identityReferences(from: sshDirectory.appendingPathComponent("config"), includeManaged: false) {
            for file in existing where !expectedPubFiles.contains(file.lastPathComponent) {
                let name = file.lastPathComponent
                let suffix = name.hasSuffix("-cert.pub") ? "-cert.pub" : ".pub"
                guard name.hasSuffix(suffix), UUID(uuidString: String(name.dropLast(suffix.count))) != nil,
                      (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                      referenced[file.resolvingSymlinksInPath().path] == nil else { continue }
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
            if inherits(host) {
                // Leave username, port, address, keepalives and unbound identities to the original SSH rules.
                if routedHosts.contains(host.alias.lowercased()) { appendRoutedGitIdentity() }
                else if host.keyID != nil { appendIdentity(for: host) }
                lines.append("")
                continue
            }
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
            guard !(inherits(host) && host.keyID == nil), !aliases.contains(address), !routedHosts.contains(address), hostsByAddress[address]?.count == 1 else { continue }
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
        if !hasActiveInclude(in: existingConfig, managedPath: managedConfURL.path) {
            let prefix = includeLine + "\n"
            try Data((prefix + existingConfig).utf8).write(to: mainConfigURL, options: .atomic)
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

    private static func readMainConfig(_ url: URL) throws -> String {
        do {
            return try String(contentsOf: url, encoding: .utf8)
        } catch CocoaError.fileReadNoSuchFile {
            return ""
        } catch {
            throw VaultError.ioFailed("无法读取现有 SSH 配置 \(url.path)：\(error.localizedDescription)")
        }
    }

    private static func hasActiveInclude(in content: String, managedPath: String) -> Bool {
        for line in content.split(whereSeparator: \.isNewline) {
            if removingInclude(from: line, managedPath: managedPath) != nil { return true }
            let keyword = line.drop(while: \.isWhitespace).prefix { !$0.isWhitespace && $0 != "=" }.lowercased()
            if keyword == "host" || keyword == "match" { break }
        }
        return false
    }

    // Keep raw ranges so unrelated paths, quoting, whitespace and inline comments survive edits.
    private static func removingInclude(from line: Substring, managedPath: String) -> String? {
        let trimmed = line.drop(while: \.isWhitespace)
        let keyword = trimmed.prefix { !$0.isWhitespace && $0 != "=" }
        guard keyword.lowercased() == "include" else { return nil }
        let tokens = configTokens(trimmed[keyword.endIndex...].drop { $0.isWhitespace || $0 == "=" })
        let sshDirectory = URL(fileURLWithPath: managedPath).deletingLastPathComponent().deletingLastPathComponent()
        let matches = tokens.filter { token in
            let path = expandTilde(token.value)
            return path.hasPrefix("/") ? path == managedPath : sshDirectory.appendingPathComponent(path).path == managedPath
        }
        guard !matches.isEmpty else { return nil }
        if matches.count == tokens.count, let last = tokens.last {
            let tail = line[last.range.upperBound...].drop(while: \.isWhitespace)
            return tail.isEmpty ? "" : String(line.prefix(while: \.isWhitespace)) + tail
        }
        var edited = line
        for token in matches.reversed() {
            edited.removeSubrange(token.range)
        }
        return String(edited)
    }

    public static func disableTakeover(sshDirectory: URL = KeySentryPaths.sshDirectory) throws {
        let managed = sshDirectory.appendingPathComponent("config.d/keysentry.conf")
        let main = sshDirectory.appendingPathComponent("config").resolvingSymlinksInPath()
        let content = try readMainConfig(main)
        var remaining = content[...]
        var output = ""
        while !remaining.isEmpty {
            let end = remaining.firstIndex(where: \.isNewline) ?? remaining.endIndex
            let next = end == remaining.endIndex ? end : remaining.index(after: end)
            let line = remaining[..<end]
            if let edited = removingInclude(from: line, managedPath: managed.path) {
                if !edited.isEmpty { output += edited + remaining[end..<next] }
            } else {
                output += remaining[..<next]
            }
            remaining = remaining[next...]
        }
        if output != content { try Data(output.utf8).write(to: main, options: .atomic) }
        do {
            try FileManager.default.removeItem(at: managed)
        } catch CocoaError.fileNoSuchFile {
            // Already disabled.
        }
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
                    for token in configTokens(value[...]) {
                        let raw = expand(token.value)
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

    private static func configTokens(_ text: Substring) -> [(value: String, range: Range<String.Index>)] {
        var tokens: [(String, Range<String.Index>)] = []
        var rest = text
        while true {
            rest = rest.drop(while: \.isWhitespace)
            guard let first = rest.first, first != "#" else { return tokens }
            let start = rest.startIndex
            var value = ""
            var quote: Character?
            while let ch = rest.first {
                if quote == nil && ch.isWhitespace { break }
                rest = rest.dropFirst()
                if ch == quote {
                    quote = nil
                } else if quote == nil && (ch == "\"" || ch == "'") {
                    quote = ch
                } else if ch == "\\", let escaped = rest.first, ["\"", "'", "\\"].contains(escaped) {
                    value.append(escaped)
                    rest = rest.dropFirst()
                } else {
                    value.append(ch)
                }
            }
            guard quote == nil else { return [] }
            tokens.append((value, start..<rest.startIndex))
        }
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
