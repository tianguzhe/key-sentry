import Foundation
import KeySentryCore

public struct RemoteSSHAuditReport: Sendable, Equatable {
    public var hostAlias: String
    public var checkedAt: Date
    public var passwordAuthentication: String
    public var permitRootLogin: String
    public var pubkeyAuthentication: String
    public var maxAuthTries: String
    public var findings: [RiskFinding]
    public var hardeningSnippet: String

    public init(
        hostAlias: String,
        checkedAt: Date = Date(),
        passwordAuthentication: String,
        permitRootLogin: String,
        pubkeyAuthentication: String,
        maxAuthTries: String,
        findings: [RiskFinding],
        hardeningSnippet: String
    ) {
        self.hostAlias = hostAlias
        self.checkedAt = checkedAt
        self.passwordAuthentication = passwordAuthentication
        self.permitRootLogin = permitRootLogin
        self.pubkeyAuthentication = pubkeyAuthentication
        self.maxAuthTries = maxAuthTries
        self.findings = findings
        self.hardeningSnippet = hardeningSnippet
    }
}

public enum RemoteSSHError: Error, LocalizedError, Sendable {
    case commandFailed(String)
    case knownHostsChanged
    case unreadableKnownHosts

    public var errorDescription: String? {
        switch self {
        case .commandFailed(let msg): return "远端 SSH 执行失败：\(msg)"
        case .knownHostsChanged: return "known_hosts 已发生变化，请刷新后重试。"
        case .unreadableKnownHosts: return "无法读取 known_hosts 的文本内容。"
        }
    }
}

public struct KnownHostTarget: Sendable, Equatable, Identifiable {
    public var id: String { "\(user)@\(host):\(port)" }
    public var address: String { port == 22 ? host : "[\(host)]:\(port)" }
    public var host: String
    public var port: Int
    public var user: String
    public var isGitService: Bool
    public var sourceLabel: String

    public init(host: String, port: Int = 22, user: String = "root", isGitService: Bool = false, sourceLabel: String = "known_hosts") {
        self.host = host
        self.port = port
        self.user = user
        self.isGitService = isGitService
        self.sourceLabel = sourceLabel
    }
}

public struct SSHConnectivityResult: Sendable, Equatable {
    public var succeeded: Bool
    public var target: String
    public var keyName: String
    public var matchedKeyID: UUID?
    public var summary: String
    public var rawOutput: String

    public init(
        succeeded: Bool,
        target: String,
        keyName: String,
        matchedKeyID: UUID? = nil,
        summary: String,
        rawOutput: String
    ) {
        self.succeeded = succeeded
        self.target = target
        self.keyName = keyName
        self.matchedKeyID = matchedKeyID
        self.summary = summary
        self.rawOutput = rawOutput
    }
}

public enum RemoteSSHTools {
    /// Parses unhashed hosts from `~/.ssh/known_hosts` and merges user/port hints from `~/.ssh/config`.
    public static func discoverKnownHostTargets(
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        includeConfigOnlyTargets: Bool = true
    ) -> [KnownHostTarget] {
        let configHosts = SSHConfigManager.parseExistingHosts(from: sshDirectory.appendingPathComponent("config"))
        var userHintByHost: [String: String] = [:]
        for h in configHosts {
            userHintByHost[h.hostName.lowercased()] = h.user
            userHintByHost[h.alias.lowercased()] = h.user
        }

        var targets: [KnownHostTarget] = []
        var seen: Set<String> = []

        func addTarget(host: String, port: Int, source: String) {
            let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanHost.isEmpty,
                  !cleanHost.hasPrefix("|"),
                  !cleanHost.hasPrefix("!"),
                  !cleanHost.contains("*"),
                  !cleanHost.contains("?") else { return }
            let lower = cleanHost.lowercased()
            let isGit = lower.contains("github.com")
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
            let user = isGit ? "git" : (userHintByHost[lower] ?? "root")
            let dedupKey = "\(lower):\(port)"
            guard !seen.contains(dedupKey) else { return }
            seen.insert(dedupKey)
            targets.append(KnownHostTarget(
                host: cleanHost,
                port: port,
                user: user,
                isGitService: isGit,
                sourceLabel: source
            ))
        }

        // First include known_hosts entries
        let knownURL = sshDirectory.appendingPathComponent("known_hosts")
        if let text = try? String(contentsOf: knownURL, encoding: .utf8) {
            for rawLine in text.components(separatedBy: .newlines) {
                guard let hostField = knownHostField(in: rawLine) else { continue }
                for token in rawLine[hostField].split(separator: ",") {
                    if let entry = parseKnownHost(token) {
                        addTarget(host: entry.host, port: entry.port, source: "known_hosts")
                    }
                }
            }
        }

        if includeConfigOnlyTargets {
            for h in configHosts {
                addTarget(host: h.hostName, port: h.port, source: "config")
            }
        }

        // Put Git hosting targets first, then hosts sorted alphabetically
        return targets.sorted { a, b in
            if a.isGitService != b.isGitService { return a.isGitService }
            return a.host < b.host
        }
    }

    /// Removes only exact, unhashed host-key entries for the selected address and port.
    @discardableResult
    public static func removeKnownHost(
        _ target: KnownHostTarget,
        sshDirectory: URL = KeySentryPaths.sshDirectory
    ) throws -> Bool {
        let url = sshDirectory.appendingPathComponent("known_hosts").resolvingSymlinksInPath()
        let original: Data
        do {
            original = try Data(contentsOf: url)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return false
        }
        guard let text = String(data: original, encoding: .utf8) else {
            throw RemoteSSHError.unreadableKnownHosts
        }
        var changed = false
        let updated = text.utf8.split(separator: 0x0A, omittingEmptySubsequences: false).compactMap { bytes -> String? in
            var line = String(decoding: bytes, as: UTF8.self)
            guard let field = knownHostField(in: line) else { return line }
            let entries = line[field].split(separator: ",", omittingEmptySubsequences: false)
            let remaining = entries.filter { token in
                guard let entry = parseKnownHost(token) else { return true }
                return !(entry.port == target.port && entry.host.lowercased() == target.host.lowercased())
            }
            guard remaining.count != entries.count else { return line }
            changed = true
            guard !remaining.isEmpty else { return nil }
            line.replaceSubrange(field, with: remaining.joined(separator: ","))
            return line
        }
        guard changed else { return false }
        guard try Data(contentsOf: url) == original else { throw RemoteSSHError.knownHostsChanged }
        try Data(updated.joined(separator: "\n").utf8).write(to: url, options: .atomic)
        return true
    }

    private static func knownHostField(in line: String) -> Range<String.Index>? {
        guard let start = line.firstIndex(where: { !$0.isWhitespace }),
              !["#", "@", "|"].contains(line[start]),
              let end = line[start...].firstIndex(where: \.isWhitespace),
              !line[end...].allSatisfy(\.isWhitespace) else { return nil }
        return start..<end
    }

    private static func parseKnownHost(_ token: Substring) -> (host: String, port: Int)? {
        guard !token.isEmpty else { return nil }
        guard token.hasPrefix("[") else { return (String(token), 22) }
        guard let closing = token.firstIndex(of: "]") else { return nil }
        let host = token[token.index(after: token.startIndex)..<closing]
        let suffix = token[token.index(after: closing)...]
        guard !host.isEmpty, suffix.hasPrefix(":"), let port = Int(suffix.dropFirst()),
              (1...65_535).contains(port) else { return nil }
        return (String(host), port)
    }

    /// Automatically probes vault keys in small batches (<= 4 per SSH connection) using KeySentry Agent
    /// and identifies which exact key in the vault authenticates against the target.
    public static func autoMatchKeyAuthentication(
        keys: [ManagedSSHKey],
        user: String,
        host: String,
        port: Int = 22,
        isGitService: Bool = true,
        pubDirectory: URL = KeySentryPaths.publicKeysDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) async throws -> SSHConnectivityResult {
        guard !keys.isEmpty else {
            return SSHConnectivityResult(
                succeeded: false,
                target: "\(user)@\(host):\(port)",
                keyName: "无",
                summary: "保险库中暂无可测试的密钥",
                rawOutput: ""
            )
        }

        let fm = FileManager.default
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)

        // Prioritize category-relevant keys first (e.g., git keys for Git services)
        let orderedKeys = keys.sorted { a, b in
            let aMatch = isGitService ? (a.category == .git) : (a.category == .vps || a.category == .work)
            let bMatch = isGitService ? (b.category == .git) : (b.category == .vps || b.category == .work)
            if aMatch != bMatch { return aMatch }
            return a.name < b.name
        }

        // Ensure .pub files exist
        var pubURLByID: [UUID: URL] = [:]
        for key in orderedKeys {
            let pubURL = pubDirectory.appendingPathComponent("\(key.id.uuidString).pub")
            try Data((key.publicKeyLine + "\n").utf8).write(to: pubURL, options: .atomic)
            pubURLByID[key.id] = pubURL
        }

        let batchSize = 4
        var lastErrorOutput = ""
        for start in stride(from: 0, to: orderedKeys.count, by: batchSize) {
            let batch = Array(orderedKeys[start..<min(start + batchSize, orderedKeys.count)])
            var args = [
                "-F", "/dev/null",
                "-T",
                "-v",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=\(agentSocketURL.path)",
                "-p", "\(port)",
            ]
            for key in batch {
                if let url = pubURLByID[key.id] {
                    args.append(contentsOf: ["-i", url.path])
                }
            }
            // "--" ends option parsing: user/host may come from known_hosts or imported bundles, and a
            // value like "-oProxyCommand=..." would otherwise be parsed by ssh as an option (local RCE).
            args.append(contentsOf: ["--", "\(user)@\(host)"])
            if !isGitService {
                args.append("hostname")
            }

            let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
            let acceptedFP = extractAcceptedKeyFingerprint(from: res.stderr)
            let matchedKey = acceptedFP.flatMap { fp in batch.first(where: { $0.fingerprintSHA256 == fp }) }
            let cleanBanner = stripSSHDebugLines(from: [res.stdout, res.stderr].filter { !$0.isEmpty }.joined(separator: "\n"))

            let eval = evaluateConnectivityOutput(
                target: "\(user)@\(host):\(port)",
                keyName: matchedKey?.name ?? (batch.count == 1 ? batch[0].name : "自动匹配"),
                matchedKeyID: matchedKey?.id ?? (batch.count == 1 ? batch[0].id : nil),
                exitCode: res.exitCode,
                stdout: res.stdout,
                stderr: cleanBanner,
                rawVerboseStderr: res.stderr,
                isGitService: isGitService
            )
            if eval.succeeded {
                var enriched = eval
                if let matchedKey {
                    enriched.matchedKeyID = matchedKey.id
                    enriched.keyName = matchedKey.name
                    enriched.summary = "已自动命中密钥「\(matchedKey.name)」· \(eval.summary)"
                }
                return enriched
            }
            lastErrorOutput = cleanBanner.isEmpty ? res.stderr : cleanBanner
            // Abort early if network/DNS itself is unreachable
            let lower = lastErrorOutput.lowercased()
            if lower.contains("could not resolve hostname") || lower.contains("operation timed out") || lower.contains("connection refused") {
                break
            }
        }

        return SSHConnectivityResult(
            succeeded: false,
            target: "\(user)@\(host):\(port)",
            keyName: "全部 \(orderedKeys.count) 把密钥",
            matchedKeyID: nil,
            summary: "已自动尝试保险库全部 \(orderedKeys.count) 把密钥，均未通过认证",
            rawOutput: lastErrorOutput
        )
    }

    public static func extractAcceptedKeyFingerprint(from sshVerboseOutput: String) -> String? {
        // Matches: debug1: Server accepts key: /path/to/key ED25519 SHA256:xxxx ...
        for line in sshVerboseOutput.components(separatedBy: .newlines) {
            guard line.localizedCaseInsensitiveContains("Server accepts key:") else { continue }
            for token in line.split(whereSeparator: { $0.isWhitespace }) {
                if token.hasPrefix("SHA256:") {
                    return String(token)
                }
            }
        }
        return nil
    }

    private static func stripSSHDebugLines(from text: String) -> String {
        text.components(separatedBy: .newlines)
            .filter { line in
                let t = line.trimmingCharacters(in: .whitespaces)
                return !t.hasPrefix("debug1:")
                    && !t.hasPrefix("debug2:")
                    && !t.hasPrefix("debug3:")
                    && !t.hasPrefix("OpenSSH_")
                    && !t.hasPrefix("Authenticated to ")
                    && !t.hasPrefix("Transferred: ")
                    && !t.hasPrefix("** ")
            }
            .joined(separator: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Tests a specific vault key against GitHub/GitLab/Gitee/Bitbucket or any custom SSH server,
    /// strictly isolating to KeySentry's Agent + exported `.pub` file (ignoring any plaintext files in ~/.ssh/).
    public static func testKeyAuthentication(
        key: ManagedSSHKey,
        user: String,
        host: String,
        port: Int = 22,
        isGitService: Bool = true,
        pubDirectory: URL = KeySentryPaths.publicKeysDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) async throws -> SSHConnectivityResult {
        let fm = FileManager.default
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)
        let pubURL = pubDirectory.appendingPathComponent("\(key.id.uuidString).pub")
        try Data((key.publicKeyLine + "\n").utf8).write(to: pubURL, options: .atomic)

        var args = [
            "-F", "/dev/null",
            "-T",
            "-v",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=\(agentSocketURL.path)",
            "-i", pubURL.path,
            "-p", "\(port)",
            "--", // see autoMatchKeyAuthentication: destination must never be parsed as an option
            "\(user)@\(host)",
        ]
        if !isGitService {
            args.append("hostname")
        }

        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
        let cleanBanner = stripSSHDebugLines(from: [res.stdout, res.stderr].filter { !$0.isEmpty }.joined(separator: "\n"))
        return evaluateConnectivityOutput(
            target: "\(user)@\(host):\(port)",
            keyName: key.name,
            matchedKeyID: key.id,
            exitCode: res.exitCode,
            stdout: res.stdout,
            stderr: cleanBanner,
            rawVerboseStderr: res.stderr,
            isGitService: isGitService
        )
    }

    public static func evaluateConnectivityOutput(
        target: String,
        keyName: String,
        matchedKeyID: UUID? = nil,
        exitCode: Int32,
        stdout: String,
        stderr: String,
        rawVerboseStderr: String = "",
        isGitService: Bool
    ) -> SSHConnectivityResult {
        let combined = [stdout, stderr].filter { !$0.isEmpty }.joined(separator: "\n")
        let lower = combined.lowercased()
        let verboseLower = rawVerboseStderr.lowercased()

        // Canonical OpenSSH proof that publickey authentication succeeded at SSH transport layer
        let openSSHPublicKeyAuthenticated = verboseLower.contains("authenticated to ")
            && (verboseLower.contains("using \"publickey\"") || verboseLower.contains("with partial success"))

        let gitSuccessMarkers = [
            "successfully authenticated",
            "welcome to gitlab",
            "authenticated via ssh key",
            "does not provide shell access",
            "shell access is disabled",
            "welcome to gitea",
            "welcome to forgejo",
            "logged in as",
        ]
        let hasGitSuccess = gitSuccessMarkers.contains { lower.contains($0) }
        let hasAuthFailure = lower.contains("permission denied")
            || lower.contains("authentication failed")
            || lower.contains("could not resolve hostname")
            || lower.contains("connection refused")
            || lower.contains("operation timed out")
            || lower.contains("connection timed out")
            || lower.contains("connection reset")

        if openSSHPublicKeyAuthenticated && !hasAuthFailure {
            let firstLine = combined.components(separatedBy: .newlines).first(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
            let summary: String
            if let firstLine, hasGitSuccess {
                summary = "公钥认证通过：\(firstLine)"
            } else if let firstLine {
                summary = "SSH 公钥认证已通过（服务端未开放 Shell，回显：\(firstLine)）"
            } else {
                summary = "SSH 公钥认证已通过"
            }
            return SSHConnectivityResult(
                succeeded: true,
                target: target,
                keyName: keyName,
                matchedKeyID: matchedKeyID,
                summary: summary,
                rawOutput: combined.isEmpty ? "OpenSSH 已确认通过 publickey 认证" : combined
            )
        }

        if hasGitSuccess && !hasAuthFailure {
            let firstLine = combined.components(separatedBy: .newlines).first(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }) ?? "认证通过"
            return SSHConnectivityResult(
                succeeded: true,
                target: target,
                keyName: keyName,
                matchedKeyID: matchedKeyID,
                summary: "Git 托管认证通过：\(firstLine)",
                rawOutput: combined
            )
        }

        if exitCode == 0 && !hasAuthFailure {
            let detail = combined.isEmpty ? "握手与认证正常" : combined
            return SSHConnectivityResult(
                succeeded: true,
                target: target,
                keyName: keyName,
                matchedKeyID: matchedKeyID,
                summary: isGitService ? "认证通过：\(detail)" : "SSH 登录验证通过（\(detail)）",
                rawOutput: combined
            )
        }

        let errMsg = combined.isEmpty ? "连接失败（退出码 \(exitCode)）" : combined
        return SSHConnectivityResult(
            succeeded: false,
            target: target,
            keyName: keyName,
            matchedKeyID: nil,
            summary: "认证或连接失败（退出码 \(exitCode)）",
            rawOutput: errMsg
        )
    }

    /// Quotes an arbitrary string for safe single-quoted POSIX shell embedding.
    private static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func sanitizeSingleLinePublicKey(_ publicKeyLine: String) throws -> String {
        let trimmed = publicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.unicodeScalars.allSatisfy({ !CharacterSet.newlines.contains($0) && !CharacterSet.controlCharacters.contains($0) }) else {
            throw RemoteSSHError.commandFailed("公钥内容为空或包含非法换行/控制字符")
        }
        return trimmed
    }

    /// Generates a safe copy-pasteable command to deploy a public key to any remote server.
    public static func deployCommandSnippet(publicKeyLine: String, user: String, host: String, port: Int = 22) -> String {
        let safePub = OpenSSHKeyCodec.sanitizePublicKeyComment(publicKeyLine)
        let safeUser = OpenSSHKeyCodec.sanitizePublicKeyComment(user)
        let safeHost = OpenSSHKeyCodec.sanitizePublicKeyComment(host)
        let quotedPub = shellSingleQuote(safePub)
        let remoteCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -Fqx \(quotedPub) ~/.ssh/authorized_keys || printf '%s\\n' \(quotedPub) >> ~/.ssh/authorized_keys)"
        let safePort = (1...65_535).contains(port) ? port : 22
        let portFlag = safePort == 22 ? "" : "-p \(safePort) "
        // Both destination and remote command are POSIX single-quoted so arbitrary characters (including quotes
        // in a key comment) can never break out into the local shell.
        let destination = shellSingleQuote("\(safeUser)@\(safeHost)")
        return "ssh \(portFlag)-- \(destination) \(shellSingleQuote(remoteCmd))"
    }

    /// Executes one-click public key deployment over an existing SSH authentication method (e.g. KeySentry Agent or current SSH session).
    public static func deployPublicKey(
        publicKeyLine: String,
        user: String,
        host: String,
        port: Int = 22,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) async throws -> String {
        let safePub = try sanitizeSingleLinePublicKey(publicKeyLine)
        guard (1...65_535).contains(port) else {
            throw RemoteSSHError.commandFailed("端口号 \(port) 超出合法范围（1–65535）")
        }
        guard !user.isEmpty, !host.isEmpty,
              user.unicodeScalars.allSatisfy({ !CharacterSet.newlines.contains($0) && !CharacterSet.controlCharacters.contains($0) }),
              host.unicodeScalars.allSatisfy({ !CharacterSet.newlines.contains($0) && !CharacterSet.controlCharacters.contains($0) }) else {
            throw RemoteSSHError.commandFailed("用户名或主机地址包含非法字符")
        }
        let quotedPub = shellSingleQuote(safePub)
        let remoteCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -Fqx \(quotedPub) ~/.ssh/authorized_keys && echo ALREADY_EXISTS || (printf '%s\\n' \(quotedPub) >> ~/.ssh/authorized_keys && echo DEPLOYED))"
        let args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=accept-new",
            "-p", "\(port)",
            "--", // see autoMatchKeyAuthentication
            "\(user)@\(host)",
            remoteCmd,
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
        guard res.exitCode == 0 else {
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "退出码 \(res.exitCode)" : res.stderr)
        }
        return res.stdout.contains("ALREADY_EXISTS") ? "公钥已存在于目标服务器" : "公钥已成功部署到目标服务器"
    }

    /// Verifies that the KeySentry SSH Agent can authenticate against a managed host alias.
    public static func verifyHostConnectivity(
        alias: String,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) async throws -> String {
        let args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "--", // see autoMatchKeyAuthentication
            alias,
            "hostname",
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
        guard res.exitCode == 0 else {
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "连接失败（退出码 \(res.exitCode)）" : res.stderr)
        }
        return res.stdout
    }

    /// Runs a read-only `sshd -T` audit against a managed host to detect password auth, weak KEX/ciphers, and root login risks.
    public static func auditRemoteSSHD(
        hostAlias: String,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL
    ) async throws -> RemoteSSHAuditReport {
        let remoteCmd = "(sshd -T 2>/dev/null || grep -hEv '^#|^$' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null) | head -n 200"
        let args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "--", // see autoMatchKeyAuthentication
            hostAlias,
            remoteCmd,
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
        guard res.exitCode == 0, !res.stdout.isEmpty else {
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "无法读取远端 sshd 配置" : res.stderr)
        }
        return parseSSHDOutput(hostAlias: hostAlias, output: res.stdout)
    }

    public static func parseSSHDOutput(hostAlias: String, output: String) -> RemoteSSHAuditReport {
        var settings: [String: String] = [:]
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { continue }
            let parts = trimmed.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            if settings[key] == nil {
                settings[key] = String(parts[1]).lowercased()
            }
        }

        let pwdAuth = settings["passwordauthentication"] ?? "unknown"
        let rootLogin = settings["permitrootlogin"] ?? "unknown"
        let pubkeyAuth = settings["pubkeyauthentication"] ?? "yes"
        let maxTries = settings["maxauthtries"] ?? "6"
        let kex = settings["kexalgorithms"] ?? ""
        let ciphers = settings["ciphers"] ?? ""
        let hostKeyAlgs = settings["hostkeyalgorithms"] ?? ""

        var findings: [RiskFinding] = []
        if pwdAuth == "yes" {
            findings.append(RiskFinding(
                severity: .critical,
                category: .remoteSSHD,
                title: "[\(hostAlias)] 远端仍开启 SSH 密码登录",
                detail: "PasswordAuthentication 为 yes，公网爆破脚本可持续尝试登录。",
                recommendation: "确认公钥登录无误后，设置 PasswordAuthentication no 并重载 sshd。"
            ))
        }
        if rootLogin == "yes" {
            findings.append(RiskFinding(
                severity: .warning,
                category: .remoteSSHD,
                title: "[\(hostAlias)] 允许 Root 密码登录（PermitRootLogin yes）",
                detail: "允许 root 直接使用密码认证风险较高。",
                recommendation: "建议改为 PermitRootLogin prohibit-password（仅允许私钥）。"
            ))
        }
        if pubkeyAuth == "no" {
            findings.append(RiskFinding(
                severity: .critical,
                category: .remoteSSHD,
                title: "[\(hostAlias)] 远端禁用了公钥认证",
                detail: "PubkeyAuthentication 为 no，无法使用 KeySentry 托管登录。",
                recommendation: "请开启 PubkeyAuthentication yes。"
            ))
        }
        if let tries = Int(maxTries), tries > 4 {
            findings.append(RiskFinding(
                severity: .info,
                category: .remoteSSHD,
                title: "[\(hostAlias)] MaxAuthTries 偏高（\(tries)）",
                detail: "单连接允许尝试次数较多。",
                recommendation: "建议将 MaxAuthTries 调低至 3 或 4。"
            ))
        }
        if kex.contains("diffie-hellman-group1-sha1") || ciphers.contains("3des-cbc") || ciphers.contains("arcfour") || hostKeyAlgs.contains("ssh-dss") {
            findings.append(RiskFinding(
                severity: .critical,
                category: .remoteSSHD,
                title: "[\(hostAlias)] 远端 sshd 允许弱加密算法",
                detail: "检测到 SHA-1 / 3DES / RC4 / DSA 等已废弃算法。",
                recommendation: "在 sshd_config 中移除弱 KEX/Cipher 并仅保留现代算法。"
            ))
        }

        let hardeningSnippet = """
        # 确认 KeySentry 公钥已能正常登录 \(hostAlias) 后再执行：
        cat << 'EOF' | sudo tee /etc/ssh/sshd_config.d/99-keysentry-hardening.conf
        PubkeyAuthentication yes
        PasswordAuthentication no
        KbdInteractiveAuthentication no
        PermitRootLogin prohibit-password
        MaxAuthTries 4
        EOF
        sudo sshd -t && (sudo systemctl reload ssh || sudo systemctl reload sshd)
        """

        return RemoteSSHAuditReport(
            hostAlias: hostAlias,
            passwordAuthentication: pwdAuth,
            permitRootLogin: rootLogin,
            pubkeyAuthentication: pubkeyAuth,
            maxAuthTries: maxTries,
            findings: findings,
            hardeningSnippet: hardeningSnippet
        )
    }

    private static func runSSH(
        arguments: [String],
        agentSocketURL: URL
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        var env = ProcessInfo.processInfo.environment
        if FileManager.default.fileExists(atPath: agentSocketURL.path) {
            env["SSH_AUTH_SOCK"] = agentSocketURL.path
        }
        let environment = env
        // Runs on a GCD thread because ProcessRunner blocks; never block the cooperative pool.
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    // ConnectTimeout only bounds the TCP connect; this bounds auth prompts and remote commands.
                    let out = try ProcessRunner.run("/usr/bin/ssh", arguments: arguments, environment: environment, timeout: 60)
                    continuation.resume(returning: (
                        out.exitCode,
                        out.stdout.trimmingCharacters(in: .whitespacesAndNewlines),
                        out.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    ))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
