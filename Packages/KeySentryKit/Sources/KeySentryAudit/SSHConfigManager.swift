import CryptoKit
import Darwin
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
        self.identityFiles = identityFiles ?? [identityFile].compactMap(\.self)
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
    public var sourceURL: URL?

    public init(location: String, detail: String, sourceURL: URL? = nil) {
        self.location = location
        self.detail = detail
        self.sourceURL = sourceURL
    }
}

public struct SSHAgentConfiguration: Sendable, Equatable {
    public enum ManagedFile: Sendable, Equatable {
        case missing, owned, foreign
    }

    public enum Selection: Sendable, Equatable {
        case keySentry, environment, disabled, other(String), dynamic
    }

    public let selection: Selection
    public let managedFile: ManagedFile
    public var managedConfigExists: Bool { managedFile == .owned }
    public let includesManagedConfig: Bool
    public let identityFiles: [String]
}

/// Generates KeySentry's configuration and public selectors. The user controls inclusion in their SSH config.
public enum SSHConfigManager {
    static let maxConfigFileBytes = 1_048_576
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
        let sshDirectory = configURL.deletingLastPathComponent()
        let directory = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
        let managed = directory.appendingPathComponent("keysentry.conf")
        let managedFile: SSHAgentConfiguration.ManagedFile
        do {
            try validateManagedDirectory(sshDirectory)
            try validateManagedDirectory(directory)
            managedFile = try ownedManagedConfig(at: managed) ? .owned : .missing
        } catch {
            managedFile = .foreign
        }
        let managedPath = managed.resolvingSymlinksInPath().path
        var includesManaged = false
        var records = try configRecords(from: configURL, includeManaged: true) { file, scopes in
            let include = ConfigRecord(keyword: "include", values: [], scopes: scopes)
            if managedFile == .owned, file.path == managedPath, include.applies(to: alias) { includesManaged = true }
        }
        if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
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

        let selection: SSHAgentConfiguration.Selection = if dynamic {
            .dynamic
        } else if let agent, agent.lowercased() == "none" {
            .disabled
        } else if let agent, URL(fileURLWithPath: expandTilde(agent)).standardizedFileURL.path == socketURL.standardizedFileURL.path {
            .keySentry
        } else if let agent, agent != "SSH_AUTH_SOCK" {
            agent.contains("$") || agent.contains("%") ? .dynamic : .other(agent)
        } else {
            .environment
        }
        return SSHAgentConfiguration(selection: selection, managedFile: managedFile,
                                     includesManagedConfig: includesManaged, identityFiles: identities)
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
                                    systemConfig: URL? = URL(fileURLWithPath: "/etc/ssh/ssh_config"),
                                    allowLiteralDestination: Bool = false) -> ParsedSSHHostEntry?
    {
        do {
            var records = try configRecords(from: configURL, includeManaged: true)
            if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
            for record in records {
                let possible = ConfigRecord(keyword: record.keyword, values: record.values, scopes: record.scopes.filter { !$0.isEmpty })
                guard possible.applies(to: alias) else { continue }
                if record.keyword == "include", record.values.contains(where: { $0.contains("%") || $0.contains("$") }) { return nil }
                if record.keyword == "canonicalizehostname", record.values.first?.lowercased() != "no" { return nil }
                if ["hostname", "user", "port"].contains(record.keyword), record.scopes.contains([]) { return nil }
            }
            let declared = parsedHosts(records).first { $0.alias.caseInsensitiveCompare(alias) == .orderedSame }
            guard let entry = declared ?? (allowLiteralDestination ? parsedHost(alias, active: records.filter { $0.applies(to: alias) }) : nil),
                  !entry.hostName.contains("%"), !entry.hostName.contains("$"), (1 ... 65535).contains(entry.port) else { return nil }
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
            return parsedHost(alias, active: active)
        }
    }

    private static func parsedHost(_ alias: String, active: [ConfigRecord]) -> ParsedSSHHostEntry {
        func first(_ keyword: String) -> String? {
            active.first { $0.keyword == keyword }?.values.first
        }
        let identities = active.filter { $0.keyword == "identityfile" }.compactMap(\.values.first).map(expandTilde)
        return ParsedSSHHostEntry(alias: alias, hostName: first("hostname")?.replacingOccurrences(of: "%h", with: alias) ?? alias,
                                  user: first("user") ?? NSUserName(), port: first("port").map { Int($0) ?? 0 } ?? 22,
                                  identityFile: identities.first, serverAliveInterval: first("serveraliveinterval").flatMap(Int.init) ?? 0,
                                  serverAliveCountMax: first("serveralivecountmax").flatMap(Int.init) ?? 3,
                                  identityFiles: identities)
    }

    private struct ConfigRecord: Encodable {
        let keyword: String
        let values: [String]
        let scopes: [[String]]
        var file: URL?
        var line: Int = 0

        func possiblyApplies(to alias: String) -> Bool {
            ConfigRecord(keyword: keyword, values: values, scopes: scopes.filter { !$0.isEmpty }).applies(to: alias)
        }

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

    private static func configRecords(from url: URL, includeManaged: Bool,
                                      onRead: (URL, [[String]]) -> Void = { _, _ in }) throws -> [ConfigRecord]
    {
        let directory = url.deletingLastPathComponent()
        let managed = directory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        var records: [ConfigRecord] = []
        var stack = Set<String>()
        func read(_ file: URL, enclosing: [[String]]) throws {
            let path = file.resolvingSymlinksInPath().path
            guard includeManaged || path != managed, stack.count < 16, stack.insert(path).inserted else { return }
            defer { stack.remove(path) }
            var scopes = enclosing
            let contents = try readMainConfig(file)
            onRead(URL(fileURLWithPath: path), enclosing)
            for (index, raw) in contents.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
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
                    scopes = values.map { $0.lowercased() } == ["all"] ? enclosing : enclosing + [[]]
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
        let signatureOptions: Set = ["hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
                                     "hostbasedacceptedalgorithms", "hostbasedkeytypes", "casignaturealgorithms"]
        let signatureAlgorithms: Set = ["ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"]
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
        return identityReferences(from: records)
    }

    private static func identityReferences(from records: [ConfigRecord]) -> [String: Set<String>] {
        var references: [String: Set<String>] = [:]
        for record in records where record.keyword == "identityfile" || record.keyword == "certificatefile" {
            guard let token = record.values.first else { continue }
            let path = URL(fileURLWithPath: expandTilde(token)).resolvingSymlinksInPath().path
            let scope = record.scopes.map { $0.isEmpty ? "Match 条件" : $0.joined(separator: " ") }.joined(separator: " / ")
            references[path, default: []].insert(scope.isEmpty ? "全局配置" : scope)
        }
        return references
    }

    /// Include lines that load the managed snippet from inside a Host or conditional Match block. ssh only applies
    /// them to that block, so every other connection silently bypasses KeySentry; the result names the line to move.
    /// Placements that apply to every host (top of file, `Host *`, after `Match all`) are not reported.
    public static func misplacedManagedIncludes(sshDirectory: URL = KeySentryPaths.sshDirectory) -> [AgentConflict] {
        let managed = sshDirectory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        guard let records = try? configRecords(from: sshDirectory.appendingPathComponent("config"), includeManaged: false) else {
            return []
        }
        let home = KeySentryPaths.homeDirectory.path
        return records.compactMap { record -> AgentConflict? in
            guard record.keyword == "include", let file = record.file,
                  // Same test as `agentConfiguration`: does the line apply to an arbitrary destination?
                  !ConfigRecord(keyword: record.keyword, values: [], scopes: record.scopes).applies(to: ""),
                  record.values.contains(where: { token in
                      let expanded = expandTilde(token)
                      let pattern = expanded.hasPrefix("/") ? expanded : sshDirectory.appendingPathComponent(expanded).path
                      return globPaths(pattern).contains { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path == managed }
                  }) else { return nil }
            let block = record.scopes.last.map { $0.isEmpty ? "Match 条件块内，只在条件满足时生效" : "「Host \($0.joined(separator: " "))」段内，只对这些主机生效" } ?? ""
            let path = file.path
            let shown = path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
            return AgentConflict(location: "\(shown):\(record.line)", detail: "Include 位于\(block)。请把它移到文件开头。",
                                 sourceURL: file)
        }
    }

    public static func managedIncludeDirective(sshDirectory: URL = KeySentryPaths.sshDirectory) -> String {
        "Include \(quoteIfNeeded(sshDirectory.appendingPathComponent("config.d/keysentry.conf").path))"
    }

    public static func hasWildcardManagedInclude(sshDirectory: URL = KeySentryPaths.sshDirectory) throws -> Bool {
        let records = try configRecords(from: sshDirectory.appendingPathComponent("config"), includeManaged: false)
        return hasWildcardManagedInclude(in: records, sshDirectory: sshDirectory)
    }

    /// Whether an Include of the managed snippet applies to every host. Unlike `managedConfigStatus`, this looks only
    /// at the line itself, so it also recognizes one whose snippet has not been generated yet.
    static func hasGlobalManagedInclude(sshDirectory: URL) throws -> Bool {
        let managed = sshDirectory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        let global = try configRecords(from: sshDirectory.appendingPathComponent("config"), includeManaged: false)
            .filter { $0.keyword == "include" && $0.applies(to: "") }
        return hasWildcardManagedInclude(in: global, sshDirectory: sshDirectory) || global.flatMap(\.values).contains { token in
            let expanded = expandTilde(token)
            let path = expanded.hasPrefix("/") ? expanded : sshDirectory.path + "/" + expanded
            return URL(fileURLWithPath: path).resolvingSymlinksInPath().path == managed
        }
    }

    private static func hasWildcardManagedInclude(in records: [ConfigRecord], sshDirectory: URL) -> Bool {
        let managed = sshDirectory.appendingPathComponent("config.d/keysentry.conf").resolvingSymlinksInPath().path
        return records.filter { $0.keyword == "include" }.flatMap(\.values).contains { token in
            guard token.contains(where: { "*?[".contains($0) }) else { return false }
            let expanded = expandTilde(token)
            let path = expanded.hasPrefix("/") ? expanded : sshDirectory.path + "/" + expanded
            guard let wildcard = path.firstIndex(where: { "*?[".contains($0) }),
                  let slash = path[..<wildcard].lastIndex(of: "/") else { return false }
            let parent = URL(fileURLWithPath: String(path[...slash]), isDirectory: true).resolvingSymlinksInPath()
            let pattern = parent.appendingPathComponent(String(path[path.index(after: slash)...])).path
            return fnmatch(pattern, managed, FNM_PATHNAME) == 0
        }
    }

    /// Directives in the user's or system ssh config that would override per-route key selection, keyed by host,
    /// so the UI can point at the exact file and line to change.
    public static func gitRoutingConflicts(hosts: Set<String>,
                                           configURL: URL = KeySentryPaths.sshConfigURL) throws -> [String: [AgentConflict]]
    {
        guard !hosts.isEmpty else { return [:] }
        let records = try userAndSystemRecords(from: configURL)
        let home = KeySentryPaths.homeDirectory.path
        var result: [String: [AgentConflict]] = [:]
        for host in hosts {
            let conflicts = gitRoutingConflictRecords(for: host, in: records).map { record in
                let path = record.file?.path ?? ""
                let shown = path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
                return AgentConflict(location: "\(shown):\(record.line)",
                                     detail: ([record.keyword] + record.values).joined(separator: " "), sourceURL: record.file)
            }
            if !conflicts.isEmpty { result[host] = conflicts }
        }
        return result
    }

    /// Captures the parsed configuration used by migration verification. Reading it never evaluates Match exec.
    public static func migrationConfigurationFingerprint(
        from configURL: URL = KeySentryPaths.sshConfigURL,
        systemConfig: URL? = URL(fileURLWithPath: "/etc/ssh/ssh_config"),
        preserving source: URL? = nil
    ) throws -> String {
        var records = try configRecords(from: configURL, includeManaged: true)
        if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
        let sourcePath = source?.resolvingSymlinksInPath().path
        for record in records {
            if record.keyword == "include", record.values.contains(where: { $0.contains("%") || $0.contains("$") }) {
                throw VaultError.ioFailed("存在动态 Include，无法确认原私钥可安全移除。")
            }
            if let sourcePath, record.keyword == "identityfile", let token = record.values.first,
               token.contains("%") || token.contains("$") ||
               URL(fileURLWithPath: expandTilde(token)).resolvingSymlinksInPath().path == sourcePath
            {
                throw VaultError.ioFailed("SSH 配置仍可能引用此私钥。请先更新对应的 IdentityFile。")
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let data = try encoder.encode(records)
        return Data(SHA256.hash(data: data)).base64EncodedString()
    }

    /// Reads only host trust options for isolated SSH probes. No command-bearing options are copied.
    public static func hostTrustArguments(
        for alias: String,
        configURL: URL = KeySentryPaths.sshConfigURL,
        systemConfig: URL? = URL(fileURLWithPath: "/etc/ssh/ssh_config")
    ) throws -> [String] {
        var records = try configRecords(from: configURL, includeManaged: true)
        if let systemConfig { records += try configRecords(from: systemConfig, includeManaged: true) }
        let relevant = Set(["userknownhostsfile", "globalknownhostsfile", "hostkeyalias", "knownhostscommand"])
        guard !records.contains(where: {
            $0.possiblyApplies(to: alias) &&
                ((relevant.contains($0.keyword) && $0.scopes.contains([])) ||
                    ($0.keyword == "include" && $0.values.contains { $0.contains("%") || $0.contains("$") }))
        }) else {
            throw VaultError.ioFailed("主机信任来源依赖动态 SSH 配置，请使用「测试当前 SSH 配置」。")
        }
        let active = records.filter { $0.applies(to: alias) }
        if let command = active.first(where: { $0.keyword == "knownhostscommand" }),
           command.values.first?.lowercased() != "none"
        {
            throw VaultError.ioFailed("此主机使用 KnownHostsCommand，请使用「测试当前 SSH 配置」。")
        }
        return ["userknownhostsfile", "globalknownhostsfile", "hostkeyalias"].flatMap { keyword -> [String] in
            guard let record = active.first(where: { $0.keyword == keyword }), !record.values.isEmpty else { return [] }
            let quoted = record.values.map { value in
                let replacement = "$1" + NSRegularExpression.escapedTemplate(for: alias)
                let resolved = value.replacingOccurrences(of: "(?<!%)((?:%%)*)%n", with: replacement, options: .regularExpression)
                return "\"" + resolved.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
            }
            return ["-o", "\(keyword)=\(quoted.joined(separator: " "))"]
        }
    }

    private static func userAndSystemRecords(from configURL: URL) throws -> [ConfigRecord] {
        try configRecords(from: configURL, includeManaged: false)
            + configRecords(from: URL(fileURLWithPath: "/etc/ssh/ssh_config"), includeManaged: true)
    }

    private static func hasGitRoutingConflict(for host: String, in records: [ConfigRecord]) -> Bool {
        !gitRoutingConflictRecords(for: host, in: records).isEmpty
    }

    private static func gitRoutingConflictRecords(for host: String, in records: [ConfigRecord]) -> [ConfigRecord] {
        records.filter { record in
            guard record.possiblyApplies(to: host) else { return false }
            switch record.keyword {
            case "identityagent", "identityfile", "identitiesonly", "certificatefile": return true
            case "controlpath": return record.values.first?.lowercased() != "none"
            case "controlmaster": return !["no", "false"].contains(record.values.first?.lowercased() ?? "")
            case "include": return record.values.contains { $0.contains("%") || $0.contains("$") }
            default: return false
            }
        }
    }

    /// Exports only public keys and updates KeySentry's owned snippet.
    public static func syncManagedConfig(
        keys: [ManagedSSHKey],
        hosts: [ManagedHost],
        gitRoutes: [GitIdentityRoute] = [],
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        pubDirectory: URL = KeySentryPaths.publicKeysDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        // Opt-in: `Host *` makes every ssh connection use KeySentry, silently overriding other agents
        // (1Password, Secretive, gpg-agent, SSH_AUTH_SOCK) and breaking key auth whenever KeySentry isn't running.
        enableGlobalIdentityAgent: Bool = false,
        allowWildcardActivation: Bool = false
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
        try validateManagedDirectory(sshDirectory)
        try validateManagedDirectory(configDDir)
        let owned = try ownedManagedConfig(at: managedConfURL)
        let userConfig = sshDirectory.appendingPathComponent("config")
        let userRecords = try configRecords(from: userConfig, includeManaged: false)
        if !owned && !allowWildcardActivation && hasWildcardManagedInclude(in: userRecords, sshDirectory: sshDirectory) {
            throw VaultError.ioFailed("现有 SSH 配置会通过通配 Include 立即载入此文件。请在 Agent 设置中确认启用。")
        }
        let systemRecords = try configRecords(from: URL(fileURLWithPath: "/etc/ssh/ssh_config"), includeManaged: true)
        let effectiveRecords = userRecords + systemRecords
        let dynamicIncludes = userRecords.filter { record in
            record.keyword == "include" && record.values.contains { $0.contains("%") || $0.contains("$") }
        }
        if enableGlobalIdentityAgent,
           !dynamicIncludes.isEmpty || userRecords.contains(where: { $0.keyword == "identityagent" && $0.scopes.contains([]) })
        {
            throw VaultError.ioFailed("现有 SSH 配置含运行时 Agent 规则，无法安全设置默认 Agent。")
        }
        let sourceAliases = Set(parsedHosts(userRecords).map { $0.alias.lowercased() })
        func inherits(_ host: ManagedHost) -> Bool {
            sourceAliases.contains(host.alias.lowercased())
        }
        func settingsAlreadySet(for target: String) -> Set<String> {
            Set(userRecords.compactMap { record in
                let scope = ConfigRecord(keyword: record.keyword, values: record.values, scopes: record.scopes.filter { !$0.isEmpty })
                return scope.applies(to: target) ? record.keyword : nil
            })
        }
        func hasDynamicInclude(for target: String) -> Bool {
            dynamicIncludes.contains { record in
                let scope = ConfigRecord(keyword: record.keyword, values: record.values, scopes: record.scopes.filter { !$0.isEmpty })
                return scope.applies(to: target)
            }
        }

        try fm.createDirectory(at: sshDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: configDDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pubDirectory.path)

        // 1. Sync public key files ONLY (never any private key!)
        let now = Date()
        var pubPathByKeyID: [UUID: URL] = [:]
        var certPathByKeyID: [UUID: URL] = [:]
        var expectedPubFiles = Set<String>()
        for key in keys {
            let pubName = "\(key.id.uuidString).pub"
            let pubURL = pubDirectory.appendingPathComponent(pubName)
            let safePubLine = OpenSSHKeyCodec.sanitizePublicKeyComment(key.publicKeyLine)
            try AtomicFileWriter.write(Data((safePubLine + "\n").utf8), to: pubURL, permissions: 0o644)
            pubPathByKeyID[key.id] = pubURL
            expectedPubFiles.insert(pubName)

            if let cert = key.certificate, !cert.isExpired(at: now), !cert.isNotYetValid(at: now) {
                let certName = "\(key.id.uuidString)-cert.pub"
                let certURL = pubDirectory.appendingPathComponent(certName)
                let safeCertLine = OpenSSHKeyCodec.sanitizePublicKeyComment(cert.rawCertLine)
                try AtomicFileWriter.write(Data((safeCertLine + "\n").utf8), to: certURL, permissions: 0o644)
                certPathByKeyID[key.id] = certURL
                expectedPubFiles.insert(certName)
            }
        }
        // Only prune our generated filenames. A user-owned config can still point at a former managed public key.
        let referenced = identityReferences(from: userRecords)
        if let existing = try? fm.contentsOfDirectory(at: pubDirectory, includingPropertiesForKeys: [.isRegularFileKey]) {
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
        let blockedRoutes = routedHosts.filter { Self.hasGitRoutingConflict(for: $0, in: effectiveRecords) }

        func appendIdentity(for host: ManagedHost, settings: Set<String>) {
            guard !settings.contains("identityagent") else { return }
            lines.append("    IdentityAgent \(socketPath)")
            if !settings.contains("identityfile"), let kid = host.keyID, let pubURL = pubPathByKeyID[kid] {
                lines.append("    IdentityFile \(quoteIfNeeded(pubURL.path))")
                if !settings.contains("certificatefile"), let certURL = certPathByKeyID[kid] {
                    lines.append("    CertificateFile \(quoteIfNeeded(certURL.path))")
                }
                if !settings.contains("identitiesonly") { lines.append("    IdentitiesOnly yes") }
            }
        }

        // For hosts with dynamic Git path routes, let KeySentry's agent choose the single matching identity
        // per `git-upload-pack` / `git-receive-pack` repo path, disable default disk keys (`IdentityFile none`),
        // and disable ControlMaster so different orgs on the same host never reuse a multiplexed SSH session.
        func appendRoutedGitIdentity(for target: String) {
            guard !blockedRoutes.contains(target) else {
                lines.append("    # KeySentry 路由暂停，现有 SSH 设置与独立选键冲突")
                return
            }
            lines.append("    IdentityAgent \(socketPath)")
            lines.append("    IdentityFile none")
            lines.append("    IdentitiesOnly no")
            lines.append("    ControlMaster no")
            lines.append("    ControlPath none")
        }

        func appendAliasBlock(for host: ManagedHost) {
            let settings = settingsAlreadySet(for: host.alias)
            lines.append("Host \(host.alias)")
            if inherits(host) {
                // Leave username, port, address, keepalives and unbound identities to the original SSH rules.
                if routedHosts.contains(host.alias.lowercased()) { appendRoutedGitIdentity(for: host.alias.lowercased()) }
                else if host.keyID != nil { appendIdentity(for: host, settings: settings) }
                lines.append("")
                return
            }
            if !settings.contains("hostname") { lines.append("    HostName \(host.hostName)") }
            if !settings.contains("user") { lines.append("    User \(host.user)") }
            if host.port != 22, !settings.contains("port") {
                lines.append("    Port \(host.port)")
            }
            if routedHosts.contains(host.alias.lowercased()) {
                appendRoutedGitIdentity(for: host.alias.lowercased())
            } else {
                appendIdentity(for: host, settings: settings)
            }
            if host.serverAliveInterval > 0 {
                if !settings.contains("serveraliveinterval") { lines.append("    ServerAliveInterval \(host.serverAliveInterval)") }
                if !settings.contains("serveralivecountmax") { lines.append("    ServerAliveCountMax \(max(1, host.serverAliveCountMax))") }
            }
            let extra = host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines)
            if !extra.isEmpty {
                for extraLine in extra.components(separatedBy: .newlines) {
                    let t = extraLine.trimmingCharacters(in: .whitespaces)
                    let option = t.prefix { !$0.isWhitespace && $0 != "=" }.lowercased()
                    if !t.isEmpty, !settings.contains(option) { lines.append("    \(t)") }
                }
            }
            lines.append("")
        }

        // Each managed host is rendered as one titled group: its alias block, then (when unambiguous) the block
        // for its bare address, because Git remotes often use the server address directly. Address blocks only
        // route the identity. Hosts are literal, non-overlapping patterns, so grouping does not change matching.
        let keysByID = Dictionary(keys.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let aliases = Set(hosts.map { $0.alias.lowercased() })
        let hostsByAddress = Dictionary(grouping: hosts) { $0.hostName.lowercased() }

        func identitySummary(for host: ManagedHost) -> String {
            if routedHosts.contains(host.alias.lowercased()) { return "密钥按 Git 路径路由选择" }
            guard let id = host.keyID, let key = keysByID[id] else { return "密钥由 Agent 自动选择" }
            return "密钥 \(commentText(key.name))（\(key.algorithm.displayName)）"
        }

        if !hosts.isEmpty {
            lines.append(sectionTitle("受管主机"))
            lines.append("")
        }
        for host in hosts {
            if !hasDynamicInclude(for: host.alias) {
                let target = inherits(host) ? "沿用 ~/.ssh/config 中的连接参数" : "\(host.user)@\(host.hostName):\(host.port)"
                lines.append("# \(host.alias) · \(target) · \(identitySummary(for: host))")
                appendAliasBlock(for: host)
            }
            let address = host.hostName.lowercased()
            if !(inherits(host) && host.keyID == nil), !aliases.contains(address), !routedHosts.contains(address),
               !hasDynamicInclude(for: address), hostsByAddress[address]?.count == 1
            {
                lines.append("# ↳ 直接用地址连接时，同样走 KeySentry")
                lines.append("Host \(host.hostName)")
                appendIdentity(for: host, settings: settingsAlreadySet(for: host.hostName))
                lines.append("")
            }
        }

        let routedOnly = routedHosts.sorted().filter { !aliases.contains($0) && !hasDynamicInclude(for: $0) }
        if !routedOnly.isEmpty {
            lines.append(sectionTitle("Git 路径动态路由"))
            lines.append("")
        }
        for routedHost in routedOnly {
            lines.append("# \(routedHost) · 按仓库路径自动选键，免主机别名")
            lines.append("Host \(routedHost)")
            appendRoutedGitIdentity(for: routedHost)
            lines.append("")
        }

        if enableGlobalIdentityAgent {
            // Apply the fallback on the final pass, after the user's normal IdentityAgent settings.
            let excluded = blockedRoutes.sorted().map { "!\($0)" }
            let targets = (["*"] + excluded).joined(separator: ",")
            lines.append(sectionTitle("默认 Agent"))
            lines.append("# 未指定 Agent 的连接最后回退到 KeySentry")
            lines.append(excluded.isEmpty ? "Match final" : "Match final originalhost \(targets)")
            lines.append("    IdentityAgent \(socketPath)")
            lines.append("")
        }

        let rendered = lines.joined(separator: "\n")
        try validateManagedDirectory(configDDir)
        _ = try ownedManagedConfig(at: managedConfURL)
        try AtomicFileWriter.write(Data(rendered.utf8), to: managedConfURL, permissions: 0o600)
    }

    /// `# ── 标题 ───…` padded to a fixed display width (CJK counts as two columns) so section rules line up.
    private static func sectionTitle(_ title: String) -> String {
        let prefix = "# ── \(title) "
        let width = prefix.unicodeScalars.reduce(0) { $0 + ($1.isASCII ? 1 : 2) }
        return prefix + String(repeating: "─", count: max(4, 64 - width))
    }

    /// User-entered names (keys) end up in comments; a newline there would start a new ssh_config directive.
    private static func commentText(_ text: String) -> String {
        String(text.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) || CharacterSet.newlines.contains($0) ? " " : Character($0) })
    }

    public static func isTakeoverEnabled(sshDirectory: URL = KeySentryPaths.sshDirectory) -> Bool {
        managedConfigStatus(sshDirectory: sshDirectory).included
    }

    public static func managedConfigStatus(sshDirectory: URL = KeySentryPaths.sshDirectory) -> (available: Bool, included: Bool) {
        let directory = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
        let managed = directory.appendingPathComponent("keysentry.conf")
        do {
            try validateManagedDirectory(sshDirectory)
            try validateManagedDirectory(directory)
            guard try ownedManagedConfig(at: managed) else { return (false, false) }
        } catch {
            return (false, false)
        }
        let config = try? agentConfiguration(for: "", configURL: sshDirectory.appendingPathComponent("config"), systemConfig: nil)
        return (true, config?.includesManagedConfig == true)
    }

    private static func readMainConfig(_ url: URL) throws -> String {
        do {
            let file = try KeyFileSnapshot.read(at: url, limit: maxConfigFileBytes)
            guard let text = String(data: file.data, encoding: .utf8) else {
                throw CocoaError(.fileReadInapplicableStringEncoding)
            }
            return text
        } catch let error as POSIXError where error.code == .ENOENT {
            return ""
        } catch {
            throw VaultError.ioFailed("无法读取现有 SSH 配置 \(url.path)：\(error.localizedDescription)")
        }
    }

    static func validateManagedDirectory(_ url: URL) throws {
        var info = stat()
        guard lstat(url.path, &info) != 0 else {
            guard info.st_mode & S_IFMT == S_IFDIR else {
                throw VaultError.ioFailed("无法在符号链接或非目录路径下管理 SSH 配置：\(url.path)")
            }
            return
        }
        if errno != ENOENT { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    /// A regular file with our header is the only existing snippet we may replace or remove.
    private static func ownedManagedConfig(at url: URL) throws -> Bool {
        var info = stat()
        if lstat(url.path, &info) != 0 {
            if errno == ENOENT { return false }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1,
              (try? readMainConfig(url).split(whereSeparator: \.isNewline).first) == Substring(managedHeader)
        else {
            throw VaultError.ioFailed("此文件不属于 KeySentry，已保留：\(url.path)")
        }
        return true
    }

    public static func disableTakeover(sshDirectory: URL = KeySentryPaths.sshDirectory) throws {
        let directory = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
        try validateManagedDirectory(sshDirectory)
        try validateManagedDirectory(directory)
        let managed = directory.appendingPathComponent("keysentry.conf")
        if try ownedManagedConfig(at: managed) {
            try FileManager.default.removeItem(at: managed)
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

    /// Reports existing IdentityAgent directives, known socket paths, and shell startup assignments.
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
            guard depth <= 4, visited.count < 128, path != managedConf, visited.insert(path).inserted,
                  let data = try? KeyFileSnapshot.read(at: URL(fileURLWithPath: path), limit: maxConfigFileBytes).data,
                  let text = String(data: data, encoding: .utf8) else { return }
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
                        detail: "\(block ?? "全局设置") 指定了 IdentityAgent \(value)",
                        sourceURL: URL(fileURLWithPath: path)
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
            guard let data = try? KeyFileSnapshot.read(at: url, limit: maxConfigFileBytes).data,
                  let text = String(data: data, encoding: .utf8) else { continue }
            for (index, rawLine) in text.components(separatedBy: .newlines).enumerated() {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                guard isSSHAuthSockAssignment(line) else { continue }
                conflicts.append(AgentConflict(
                    location: "\(display(url.path)):\(index + 1)",
                    detail: "Shell 启动文件设置了 SSH_AUTH_SOCK（\(line)）",
                    sourceURL: url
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
        if first == "export" || first == "typeset" || first == "declare",
           tokens.dropFirst().contains(where: { $0.hasPrefix("SSH_AUTH_SOCK=") })
        {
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
                } else if quote == nil, ch == "\"" || ch == "'" {
                    quote = ch
                } else if ch == "\\", let escaped = rest.first, ["\"", "'", "\\"].contains(escaped) {
                    value.append(escaped)
                    rest = rest.dropFirst()
                } else {
                    value.append(ch)
                }
            }
            guard quote == nil else { return [] }
            tokens.append((value, start ..< rest.startIndex))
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
        return (0 ..< Int(result.gl_pathc)).compactMap { i in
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
