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
    public var fromConfigFile = false
    public var incomplete = false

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
    /// `endpoint` is resolved only for host-identity failures, where it seeds the fingerprint comparison.
    case connectionFailed(SSHFailureReason, details: String, endpoint: KnownHostEndpoint?)
    case knownHostsChanged
    case knownHostsBusy

    public var errorDescription: String? {
        switch self {
        case let .commandFailed(msg): return "远端 SSH 执行失败：\(msg)"
        case let .connectionFailed(reason, details, _):
            return details.isEmpty ? reason.message : "\(reason.message)\n\(details)"
        case .knownHostsChanged: return "known_hosts 已发生变化，请刷新后重试。"
        case .knownHostsBusy: return "另一项 known_hosts 修改正在进行，请稍后重试。"
        }
    }
}

/// Why an `ssh` run failed, recognized from OpenSSH's client messages so the UI can name the cause and the fix.
public enum SSHFailureReason: Sendable, Equatable {
    /// No saved key for this host and port: a first connection, not a changed key.
    case hostUnknown
    case hostKeyChanged
    case hostKeyAlgorithmMismatch(serverOffers: String)
    case nameResolution
    case connectionRefused
    case timedOut
    /// Closed before authentication. A 198.18.0.0/15 peer means a local proxy answered DNS with a Fake-IP.
    case connectionClosed(viaProxyFakeIP: Bool)
    case publicKeyRejected

    /// Host-identity failures are the ones a fingerprint comparison can explain.
    public var involvesHostIdentity: Bool { self == .hostUnknown || self == .hostKeyChanged }

    /// Every reason except a rejected key stops ssh before any user key is tried, so trying more keys is pointless.
    public var precedesAuthentication: Bool { self != .publicKeyRejected }

    public var message: String {
        switch self {
        case .hostUnknown: "尚未信任此主机（首次连接），尚未尝试用户密钥"
        case .hostKeyChanged: "主机密钥与本机记录不一致，尚未尝试用户密钥"
        case let .hostKeyAlgorithmMismatch(offers):
            "主机密钥算法不兼容：服务器只提供 \(offers)，与本机 SSH 配置允许的算法不匹配"
        case .nameResolution: "无法解析主机名，请检查地址拼写或 DNS 设置"
        case .connectionRefused: "连接被拒绝：该端口没有开放，或服务器上的 sshd 未运行"
        case .timedOut: "连接超时：网络不通，或被防火墙拦截"
        case .connectionClosed(true):
            "连接在认证前被关闭：目标被解析为代理 Fake-IP（198.18.0.0/15），请检查本机代理的规则或 DNS"
        case .connectionClosed(false): "连接在认证前被服务器关闭：可能是防火墙、fail2ban 或 sshd 的访问限制"
        case .publicKeyRejected: "服务器拒绝了公钥：公钥可能尚未部署到服务器，或登录用户名不正确"
        }
    }
}

public struct KnownHostTarget: Sendable, Equatable, Identifiable {
    public var id: String { "\(alias ?? "")|\(user)@\(host):\(port)" }
    public var alias: String?
    public var address: String { port == 22 ? host : "[\(host)]:\(port)" }
    public var host: String
    public var port: Int
    public var user: String
    public var isGitService: Bool
    public var sourceLabel: String

    public init(host: String, port: Int = 22, user: String = "root", isGitService: Bool = false, sourceLabel: String = "known_hosts", alias: String? = nil) {
        self.alias = alias
        self.host = host
        self.port = port
        self.user = user
        self.isGitService = isGitService
        self.sourceLabel = sourceLabel
    }
}

public struct KnownHostKeyComparison: Sendable {
    public enum Status: String, Sendable {
        case matches = "指纹匹配"
        case different = "同算法指纹不同"
        case unknown = "本机没有同算法记录"
        case notObserved = "本次未探测到该算法"
        case revoked = "命中已撤销密钥"
        case policy = "需要另行核对信任规则"
    }

    public struct Key: Identifiable, Sendable {
        public let algorithm: String
        public let fingerprint: String
        public let status: Status
        public var id: String { "\(algorithm)|\(fingerprint)|\(status.rawValue)" }
    }

    public let endpoint: KnownHostEndpoint
    public let remoteKeys: [Key]
    public let localKeys: [Key]
    /// Saved host-key lines that name this endpoint exactly and disagree with what it presents now, i.e. the
    /// records to drop once the new key is verified out of band. Empty when the endpoint presents a revoked key:
    /// removing records must never be offered as a way around an explicit revocation.
    public let staleRecordIDs: Set<KnownHostRecord.ID>
    /// Addresses of saved host keys for the same host on other ports. OpenSSH trusts each host *and* port
    /// separately, so these explain why a host the user has "already trusted" still fails on this port.
    public let otherPortAddresses: [String]
}

public struct SSHConnectivityResult: Sendable, Equatable {
    public var succeeded: Bool
    public var target: String
    public var keyName: String
    public var matchedKeyID: UUID?
    public var summary: String
    public var rawOutput: String
    public var verifiedHostKeyFingerprint: String?
    public var failureReason: SSHFailureReason?

    public init(
        succeeded: Bool,
        target: String,
        keyName: String,
        matchedKeyID: UUID? = nil,
        summary: String,
        rawOutput: String,
        verifiedHostKeyFingerprint: String? = nil,
        failureReason: SSHFailureReason? = nil
    ) {
        self.succeeded = succeeded
        self.target = target
        self.keyName = keyName
        self.matchedKeyID = matchedKeyID
        self.summary = summary
        self.rawOutput = rawOutput
        self.verifiedHostKeyFingerprint = verifiedHostKeyFingerprint
        self.failureReason = failureReason
    }
}

public enum RemoteSSHTools {
    /// Use the user's existing trust records as read-only input to an SSH check.
    static let readOnlyHostTrustOptions = [
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "CheckHostIP=no",
    ]

    /// Observe the endpoint's public host keys without attempting user authentication.
    public static func compareKnownHostKeys(
        at endpoint: KnownHostEndpoint, in file: KnownHostsFile
    ) throws -> KnownHostKeyComparison {
        let result = try ProcessRunner.run("/usr/bin/ssh-keyscan",
                                           arguments: ["-T", "5", "-p", String(endpoint.port), "--", endpoint.host], timeout: 10)
        let comparison = compareKnownHostKeys(at: endpoint, local: file.records, scanOutput: result.stdout)
        guard !comparison.remoteKeys.isEmpty else {
            let details = result.stderr.split(whereSeparator: \.isNewline)
                .filter { !$0.hasPrefix("#") }.prefix(2).joined(separator: "\n")
            throw RemoteSSHError.commandFailed(details.isEmpty
                ? "未收到主机密钥，请检查地址、端口或网络。" : "未收到主机密钥。\n\(details)")
        }
        return comparison
    }

    static func compareKnownHostKeys(at endpoint: KnownHostEndpoint, local records: [KnownHostRecord],
                                     scanOutput: String) -> KnownHostKeyComparison
    {
        let local = records.filter { $0.applies(to: endpoint) && $0.fingerprint != nil }
        var scanned = Set<String>()
        let observed = KnownHostsFile.parse(Data(scanOutput.utf8)).filter {
            $0.kind == .hostKey && $0.applies(to: endpoint) && $0.fingerprint.map { scanned.insert($0).inserted } == true
        }
        let savedKeys = local.filter { $0.kind == .hostKey }
        let revoked = local.filter { $0.kind == .revoked }

        let remoteKeys: [KnownHostKeyComparison.Key] = observed.compactMap { key in
            guard let fingerprint = key.fingerprint else { return nil }
            let peers = savedKeys.filter { $0.keyType == key.keyType }
            let status: KnownHostKeyComparison.Status
            if revoked.contains(where: { $0.fingerprint == fingerprint }) {
                status = .revoked
            } else if peers.contains(where: { $0.fingerprint == fingerprint }) {
                status = .matches
            } else {
                status = peers.isEmpty ? .unknown : .different
            }
            return .init(algorithm: key.keyType, fingerprint: fingerprint, status: status)
        }
        var shown = Set<String>()
        var stale = Set<KnownHostRecord.ID>()
        let localKeys: [KnownHostKeyComparison.Key] = local.compactMap { key in
            guard let fingerprint = key.fingerprint else { return nil }
            let peers = observed.filter { $0.keyType == key.keyType }
            let status: KnownHostKeyComparison.Status
            if key.kind == .revoked {
                status = peers.contains(where: { $0.fingerprint == fingerprint }) ? .revoked : .policy
            } else if key.kind != .hostKey {
                status = .policy
            } else if revoked.contains(where: { $0.fingerprint == fingerprint }) {
                status = .revoked
            } else if peers.contains(where: { $0.fingerprint == fingerprint }) {
                status = .matches
            } else {
                status = peers.isEmpty ? .notObserved : .different
            }
            if status == .different && key.namesExactly(endpoint) { stale.insert(key.id) }
            let item = KnownHostKeyComparison.Key(algorithm: key.keyType, fingerprint: fingerprint, status: status)
            return shown.insert(item.id).inserted ? item : nil
        }
        let presentsRevokedKey = remoteKeys.contains { $0.status == .revoked }
        return KnownHostKeyComparison(endpoint: endpoint, remoteKeys: remoteKeys, localKeys: localKeys,
                                      staleRecordIDs: presentsRevokedKey ? [] : stale,
                                      otherPortAddresses: otherPortAddresses(of: endpoint, in: records))
    }

    private static func otherPortAddresses(of endpoint: KnownHostEndpoint, in records: [KnownHostRecord]) -> [String] {
        // A hashed name reveals nothing until a guess matches it; only the default port is worth guessing.
        let defaultPort = KnownHostEndpoint(host: endpoint.host).flatMap { $0 == endpoint ? nil : $0 }
        let addresses = records.filter { $0.kind == .hostKey || $0.kind == .certificate }.flatMap { record in
            record.hosts.compactMap { pattern -> String? in
                if pattern.hasPrefix("|1|") {
                    guard let defaultPort, KnownHostRecord.pattern(pattern, namesExactly: defaultPort) else { return nil }
                    return defaultPort.address
                }
                guard let named = KnownHostEndpoint(recordHost: pattern), named.host == endpoint.host,
                      named.port != endpoint.port else { return nil }
                return named.address
            }
        }
        return Set(addresses).sorted()
    }

    /// Parses unhashed hosts from `~/.ssh/known_hosts` and merges user/port hints from `~/.ssh/config`.
    public static func discoverKnownHostTargets(
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        includeConfigOnlyTargets: Bool = true
    ) -> [KnownHostTarget] {
        let configHosts = SSHConfigManager.parseExistingHosts(from: sshDirectory.appendingPathComponent("config"))
        let byHost = Dictionary(grouping: configHosts) { $0.hostName.lowercased() }
        var targets: [KnownHostTarget] = []
        var seen: Set<String> = []

        func addTarget(host: String, port: Int, source: String, entry: ParsedSSHHostEntry? = nil) {
            guard !host.isEmpty, !host.hasPrefix("|"), !host.hasPrefix("!"), !host.contains("*"), !host.contains("?") else { return }
            let login = entry?.user ?? (GitHostCatalog.isGitService(host: host) ? "git" : "root")
            let target = KnownHostTarget(host: host.lowercased(), port: port, user: login,
                                         isGitService: GitHostCatalog.isGitService(host: host, user: login),
                                         sourceLabel: source, alias: entry?.alias)
            if seen.insert(target.id).inserted { targets.append(target) }
        }

        // First include hosts that have a saved host key; CA and revocation markers do not name a reachable server.
        let records = (try? KnownHostsFile.load(from: sshDirectory.appendingPathComponent("known_hosts")).records) ?? []
        for record in records where record.kind == .hostKey || record.kind == .certificate {
            for endpoint in record.hosts.compactMap(KnownHostEndpoint.init(recordHost:)) {
                let accounts = byHost[endpoint.host]?.filter { $0.port == endpoint.port } ?? []
                if accounts.isEmpty { addTarget(host: endpoint.host, port: endpoint.port, source: "known_hosts") }
                for account in accounts {
                    addTarget(host: endpoint.host, port: endpoint.port, source: "known_hosts", entry: account)
                }
            }
        }

        if includeConfigOnlyTargets {
            for h in configHosts {
                addTarget(host: h.hostName, port: h.port, source: "config", entry: h)
            }
        }

        // Put Git hosting targets first, then hosts sorted alphabetically
        return targets.sorted { a, b in
            if a.isGitService != b.isGitService { return a.isGitService }
            return (a.host, a.port, a.user, a.alias ?? "") < (b.host, b.port, b.user, b.alias ?? "")
        }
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
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        configurationAlias: String? = nil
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
        let trust = try SSHConfigManager.hostTrustArguments(for: configurationAlias ?? host)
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
            try AtomicFileWriter.write(Data((key.publicKeyLine + "\n").utf8), to: pubURL, permissions: 0o644)
            pubURLByID[key.id] = pubURL
        }

        let batchSize = 4
        var lastErrorOutput = ""
        for start in stride(from: 0, to: orderedKeys.count, by: batchSize) {
            let batch = Array(orderedKeys[start ..< min(start + batchSize, orderedKeys.count)])
            var args = [
                "-F", "/dev/null",
                "-T",
                "-v",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=10",
                "-o", "PreferredAuthentications=publickey",
                "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=\(agentSocketURL.path)",
                "-p", "\(port)",
            ] + readOnlyHostTrustOptions + trust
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
            let acceptedFP = authenticatedKeyFingerprint(from: res.stderr)
            let matchedKey = acceptedFP.flatMap { fp in batch.first(where: { $0.fingerprintSHA256 == fp }) }
            let cleanBanner = stripSSHDebugLines(from: [res.stdout, res.stderr].filter { !$0.isEmpty }.joined(separator: "\n"))
            if let failure = failureReason(in: res.stderr), failure.precedesAuthentication {
                return SSHConnectivityResult(succeeded: false, target: "\(user)@\(host):\(port)", keyName: "自动匹配",
                                             summary: failure.message, rawOutput: cleanBanner, failureReason: failure)
            }

            let eval = evaluateConnectivityOutput(
                target: "\(user)@\(host):\(port)",
                keyName: matchedKey?.name ?? "自动匹配",
                matchedKeyID: matchedKey?.id,
                exitCode: res.exitCode,
                stdout: res.stdout,
                stderr: stripSSHDebugLines(from: res.stderr),
                rawVerboseStderr: res.stderr,
                isGitService: isGitService
            )
            if eval.succeeded {
                if let matchedKey {
                    var enriched = eval
                    enriched.summary = "已自动命中密钥「\(matchedKey.name)」· \(eval.summary)"
                    return enriched
                }
                // Some clients omit the fingerprint or authenticate with a certificate. Isolate each identity
                // before offering to bind a host to a specific key.
                for key in batch {
                    let result = try await testKeyAuthentication(key: key, user: user, host: host, port: port,
                                                                 isGitService: isGitService, pubDirectory: pubDirectory,
                                                                 agentSocketURL: agentSocketURL, configurationAlias: configurationAlias)
                    if result.succeeded { return result }
                }
            }
            lastErrorOutput = cleanBanner.isEmpty ? res.stderr : cleanBanner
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

    static func failureReason(in stderr: String) -> SSHFailureReason? {
        guard !stderr.split(whereSeparator: \.isNewline).contains(where: isCompletedPublicKeyAuth) else { return nil }
        let text = stderr.lowercased()
        // Host identity first: ssh aborts there, so any later text cannot be the cause.
        if text.contains("remote host identification has changed") || text.contains("has changed and you have requested strict checking") {
            return .hostKeyChanged
        }
        if text.contains("host key verification failed") { return .hostUnknown }
        if text.contains("no matching host key type found") {
            let offers = text.range(of: "their offer: ").map { text[$0.upperBound...].prefix { !$0.isNewline } } ?? ""
            return .hostKeyAlgorithmMismatch(serverOffers: offers.isEmpty ? "未知算法" : String(offers))
        }
        if text.contains("could not resolve hostname") { return .nameResolution }
        if text.contains("connection refused") { return .connectionRefused }
        if text.contains("operation timed out") || text.contains("connection timed out") { return .timedOut }
        if text.contains("permission denied (publickey") { return .publicKeyRejected }
        if ["connection closed by ", "connection reset by ", "kex_exchange_identification"].contains(where: text.contains) {
            return .connectionClosed(viaProxyFakeIP: connectedPeers(in: text).contains(where: isProxyFakeIP))
        }
        return nil
    }

    /// Addresses ssh reports for the peer. "closed by remote host" names none, so every mention is collected,
    /// including the `-v` line "connecting to <host> [<address>]".
    private static func connectedPeers(in text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).compactMap { line -> String? in
            for marker in ["connection closed by ", "connection reset by "] {
                if let range = line.range(of: marker) {
                    return String(line[range.upperBound...].prefix { !$0.isWhitespace })
                }
            }
            guard line.contains("connecting to "), let open = line.lastIndex(of: "["), let close = line.lastIndex(of: "]"),
                  open < close else { return nil }
            return String(line[line.index(after: open) ..< close])
        }
    }

    /// 198.18.0.0/15 is reserved for benchmarking (RFC 2544); proxies with Fake-IP DNS hand out addresses from it.
    private static func isProxyFakeIP(_ address: String) -> Bool {
        let octets = address.split(separator: ".").compactMap { UInt8($0) }
        return octets.count == 4 && octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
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

    private static func isCompletedPublicKeyAuth(_ line: Substring) -> Bool {
        let text = line.hasPrefix("debug1: ") ? line.dropFirst(8) : line
        return (text.hasPrefix("Authenticated to ") && text.hasSuffix(" using \"publickey\"."))
            || text == "Authentication succeeded (publickey)."
    }

    /// Only associate the current offer with the local client's completed authentication event.
    public static func authenticatedKeyFingerprint(from stderr: String) -> String? {
        var candidate: String?
        for line in stderr.split(whereSeparator: \.isNewline) {
            if isCompletedPublicKeyAuth(line) { return candidate }
            if line.hasPrefix("Authenticated to ") || line.hasPrefix("debug1: Authenticated to ") { return nil }
            if line.hasPrefix("debug1: Server accepts key:") {
                candidate = extractAcceptedKeyFingerprint(from: String(line))
            } else if line.hasPrefix("debug1: Offering public key:") || line.hasPrefix("sign_and_send_pubkey:")
                || line.hasPrefix("debug1: Authentications that can continue:")
            {
                candidate = nil
            }
        }
        return nil
    }

    /// The host key logged by OpenSSH before it confirmed authentication with the expected user key.
    private static func verifiedHostKeyFingerprint(from stderr: String) -> String? {
        guard authenticatedKeyFingerprint(from: stderr) != nil else { return nil }
        var serverKey: String?
        for line in stderr.split(whereSeparator: \.isNewline) {
            if isCompletedPublicKeyAuth(line) { return serverKey }
            if line.hasPrefix("debug1: Server host key: ") {
                serverKey = line.split(whereSeparator: \.isWhitespace).last
                    .flatMap { $0.hasPrefix("SHA256:") ? String($0) : nil }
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
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        configurationAlias: String? = nil,
        onLaunch: (@Sendable (Int32) -> Void)? = nil
    ) async throws -> SSHConnectivityResult {
        let fm = FileManager.default
        let trust = try SSHConfigManager.hostTrustArguments(for: configurationAlias ?? host)
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)
        let pubURL = pubDirectory.appendingPathComponent("\(key.id.uuidString).pub")
        try AtomicFileWriter.write(Data((key.publicKeyLine + "\n").utf8), to: pubURL, permissions: 0o644)

        var args = [
            "-F", "/dev/null",
            "-T",
            "-v",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "PreferredAuthentications=publickey",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=\(agentSocketURL.path)",
            "-i", pubURL.path,
            "-p", "\(port)",
        ] + readOnlyHostTrustOptions + trust
        // Destination must never be parsed as an option.
        args += ["--", "\(user)@\(host)"]
        if !isGitService {
            args.append("hostname")
        }

        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL, onLaunch: onLaunch)
        return evaluateBoundKeyAuthentication(key: key, target: "\(user)@\(host):\(port)", exitCode: res.exitCode,
                                              stdout: res.stdout, stderr: res.stderr, isGitService: isGitService)
    }

    static func evaluateBoundKeyAuthentication(key: ManagedSSHKey, target: String, exitCode: Int32,
                                               stdout: String, stderr: String, isGitService: Bool) -> SSHConnectivityResult
    {
        let cleanBanner = stripSSHDebugLines(from: [stdout, stderr].filter { !$0.isEmpty }.joined(separator: "\n"))
        if let failure = failureReason(in: stderr) {
            return SSHConnectivityResult(succeeded: false, target: target, keyName: key.name,
                                         summary: failure.message, rawOutput: cleanBanner, failureReason: failure)
        }
        guard stderr.split(whereSeparator: \.isNewline).contains(where: isCompletedPublicKeyAuth) else {
            return SSHConnectivityResult(succeeded: false, target: target, keyName: key.name,
                                         summary: "未能确认指定密钥完成公钥认证", rawOutput: cleanBanner)
        }
        if let authenticated = authenticatedKeyFingerprint(from: stderr), authenticated != key.fingerprintSHA256 {
            return SSHConnectivityResult(succeeded: false, target: target, keyName: key.name,
                                         summary: "实际认证指纹与绑定密钥不一致", rawOutput: cleanBanner)
        }
        return evaluateConnectivityOutput(
            target: target,
            keyName: key.name,
            matchedKeyID: key.id,
            exitCode: exitCode,
            stdout: stdout,
            stderr: stripSSHDebugLines(from: stderr),
            rawVerboseStderr: stderr,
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

        // Canonical OpenSSH proof that publickey authentication succeeded at SSH transport layer
        let openSSHPublicKeyAuthenticated = rawVerboseStderr.split(whereSeparator: \.isNewline).contains(where: isCompletedPublicKeyAuth)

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

        if openSSHPublicKeyAuthenticated {
            let output = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            let summary: String
            if isGitService {
                summary = "Git 公钥认证通过"
            } else if exitCode != 0 {
                summary = "公钥认证通过；远端命令 hostname 未成功（退出码 \(exitCode)）"
            } else if !output.isEmpty {
                summary = "公钥认证通过 · 远端主机名 \(output)"
            } else {
                summary = "公钥认证通过 · 远端命令未返回主机名"
            }
            return SSHConnectivityResult(
                succeeded: true,
                target: target,
                keyName: keyName,
                matchedKeyID: matchedKeyID,
                summary: summary,
                rawOutput: combined.isEmpty ? "OpenSSH 已确认通过 publickey 认证" : combined,
                verifiedHostKeyFingerprint: matchedKeyID == nil ? nil : verifiedHostKeyFingerprint(from: rawVerboseStderr)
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
        let reason = failureReason(in: combined)
        return SSHConnectivityResult(
            succeeded: false,
            target: target,
            keyName: keyName,
            matchedKeyID: nil,
            summary: reason?.message ?? "认证或连接失败（退出码 \(exitCode)）",
            rawOutput: errMsg,
            failureReason: reason
        )
    }

    /// Quotes an arbitrary string for safe single-quoted POSIX shell embedding.
    private static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func sanitizeSingleLinePublicKey(_ publicKeyLine: String) throws -> String {
        let trimmed = publicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.unicodeScalars.allSatisfy({ !CharacterSet.newlines.contains($0) && !CharacterSet.controlCharacters.contains($0) })
        else {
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
        let portFlag = port == 22 ? "" : "-p \(port) "
        // Both destination and remote command are POSIX single-quoted so arbitrary characters (including quotes
        // in a key comment) can never break out into the local shell.
        let destination = shellSingleQuote("\(safeUser)@\(safeHost)")
        return "ssh \(portFlag)-- \(destination) \(shellSingleQuote(remoteCmd))"
    }

    /// Remote shell command that revokes one public key from `~/.ssh/authorized_keys`: every line carrying the key's
    /// base64 blob is removed (with or without options), other lines are untouched, and the original is kept as
    /// `authorized_keys.keysentry-bak`. It does nothing when the key is absent, so re-running keeps that backup.
    static func revokeRemoteCommand(publicKeyLine: String) -> String {
        let blob = publicKeyLine.split(whereSeparator: \.isWhitespace).dropFirst().first.map(String.init) ?? ""
        // An empty or odd pattern would make `grep -vF` drop every line, locking the user out of the server.
        let base64 = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        guard blob.count >= 32, blob.unicodeScalars.allSatisfy(base64.contains) else {
            return "echo '无效的公钥，未做任何修改' >&2; exit 1"
        }
        let key = shellSingleQuote(blob)
        return [
            #"f="$HOME/.ssh/authorized_keys""#,
            #"[ -f "$f" ] || { echo "没有 authorized_keys，无需撤销"; exit 0; }"#,
            #"n=$(grep -cF -- \#(key) "$f" || true)"#,
            #"[ "$n" -gt 0 ] || { echo "未找到旧公钥，无需撤销"; exit 0; }"#,
            #"cp -p "$f" "$f.keysentry-bak""#,
            #"{ grep -vF -- \#(key) "$f.keysentry-bak" || true; } > "$f.keysentry-tmp""#,
            #"chmod 600 "$f.keysentry-tmp""#,
            #"mv "$f.keysentry-tmp" "$f""#,
            #"echo "已移除 $n 行旧公钥，原文件备份为 $f.keysentry-bak""#,
        ].joined(separator: " && ")
    }

    /// Copy-pasteable command that revokes `publicKeyLine` on a server; run it while another key still logs in.
    public static func revokeCommandSnippet(publicKeyLine: String, user: String, host: String, port: Int = 22) -> String {
        let destination = shellSingleQuote("\(OpenSSHKeyCodec.sanitizePublicKeyComment(user))@\(OpenSSHKeyCodec.sanitizePublicKeyComment(host))")
        let portFlag = port == 22 ? "" : "-p \(port) "
        return "ssh \(portFlag)-- \(destination) \(shellSingleQuote(revokeRemoteCommand(publicKeyLine: publicKeyLine)))"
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
        guard (1 ... 65535).contains(port) else {
            throw RemoteSSHError.commandFailed("端口号 \(port) 超出合法范围（1–65535）")
        }
        try ManagedHost(alias: host, hostName: host, user: user, port: port).validate()
        let quotedPub = shellSingleQuote(safePub)
        let remoteCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -Fqx \(quotedPub) ~/.ssh/authorized_keys && echo ALREADY_EXISTS || (printf '%s\\n' \(quotedPub) >> ~/.ssh/authorized_keys && echo DEPLOYED))"
        let args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "-p", "\(port)",
        ] + readOnlyHostTrustOptions + [
            "--",
            "\(user)@\(host)",
            remoteCmd,
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL)
        guard res.exitCode == 0 else {
            if let failure = await connectionFailure(in: res.stderr, endpoint: { KnownHostEndpoint(host: host, port: port) }) {
                throw failure
            }
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "退出码 \(res.exitCode)" : res.stderr)
        }
        return res.stdout.contains("ALREADY_EXISTS") ? "公钥已存在于目标服务器" : "公钥已成功部署到目标服务器"
    }

    /// Verifies that the KeySentry SSH Agent can authenticate against a managed host alias.
    public static func verifyHostConnectivity(
        alias: String,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        diagnosePublicKey: Bool = false,
        expectedAgentFingerprint: String? = nil,
        onLaunch: (@Sendable (Int32) -> Void)? = nil
    ) async throws -> String {
        try ManagedHost(alias: alias, hostName: alias).validate()
        var args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
        ] + readOnlyHostTrustOptions
        if diagnosePublicKey {
            args += ["-v", "-T", "-o", "PreferredAuthentications=publickey", "-o", "ControlPath=none",
                     "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none"]
        }
        args += [
            "--", // see autoMatchKeyAuthentication
            alias,
            "hostname",
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL, onLaunch: onLaunch)
        if let failure = await connectionFailure(in: res.stderr, endpoint: { endpoint(forAlias: alias) }) {
            throw failure
        }
        if diagnosePublicKey {
            if let expectedAgentFingerprint {
                guard authenticatedAgentKeyFingerprint(from: res.stderr) == expectedAgentFingerprint else {
                    throw RemoteSSHError.commandFailed("当前 SSH 配置未验证指定的 Agent 密钥。")
                }
                return expectedAgentFingerprint
            }
            if let fingerprint = authenticatedKeyFingerprint(from: res.stderr) { return fingerprint }
            if res.stderr.split(whereSeparator: \.isNewline).contains(where: isCompletedPublicKeyAuth) {
                return "远端已接受公钥"
            }
            let error = stripSSHDebugLines(from: res.stderr)
            throw RemoteSSHError.commandFailed(error.isEmpty ? "未能确认公钥认证成功" : error)
        }
        guard res.exitCode == 0 else {
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "连接失败（退出码 \(res.exitCode)）" : res.stderr)
        }
        return res.stdout
    }

    /// The most specific error for a failed ssh run, or nil when OpenSSH's output names no known cause.
    /// `endpoint` is only evaluated for host-identity failures, where it seeds the fingerprint comparison.
    private static func connectionFailure(
        in stderr: String, endpoint: @escaping @Sendable () -> KnownHostEndpoint?
    ) async -> RemoteSSHError? {
        guard let reason = failureReason(in: stderr) else { return nil }
        // Resolving an alias reads ~/.ssh config files, so keep it off the caller's actor.
        let resolved = reason.involvesHostIdentity ? await Task.detached(priority: .utility) { endpoint() }.value : nil
        return .connectionFailed(reason, details: stripSSHDebugLines(from: stderr), endpoint: resolved)
    }

    private static func endpoint(forAlias alias: String) -> KnownHostEndpoint? {
        SSHConfigManager.approvalHost(for: alias).flatMap { KnownHostEndpoint(host: $0.hostName, port: $0.port) }
    }

    static func authenticatedAgentKeyFingerprint(from stderr: String) -> String? {
        var candidate: String?
        for line in stderr.split(whereSeparator: \.isNewline) {
            if isCompletedPublicKeyAuth(line) { return candidate }
            if line.hasPrefix("Authenticated to ") || line.hasPrefix("debug1: Authenticated to ") { return nil }
            if line.hasPrefix("debug1: Server accepts key:") {
                candidate = line.trimmingCharacters(in: .whitespaces).hasSuffix(" agent")
                    ? extractAcceptedKeyFingerprint(from: String(line)) : nil
            } else if line.hasPrefix("debug1: Offering public key:") || line.contains("sign_and_send_pubkey:")
                || line.hasPrefix("debug1: Authentications that can continue:")
            {
                candidate = nil
            }
        }
        return nil
    }

    /// Runs a read-only `sshd -T` audit against a managed host to detect password auth, weak KEX/ciphers, and root login risks.
    public static func auditRemoteSSHD(
        hostAlias: String,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        onLaunch: (@Sendable (Int32) -> Void)? = nil
    ) async throws -> RemoteSSHAuditReport {
        let remoteCmd = """
        if settings=$(sshd -T 2>/dev/null); then
            printf '%s\\n' KEYSENTRY_EFFECTIVE "$settings"
        else
            printf '%s\\n' KEYSENTRY_FILE
            cat /etc/ssh/sshd_config 2>/dev/null
        fi
        """
        let args = [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
        ] + readOnlyHostTrustOptions + [
            "--",
            hostAlias,
            remoteCmd,
        ]
        let res = try await runSSH(arguments: args, agentSocketURL: agentSocketURL, onLaunch: onLaunch)
        guard res.exitCode == 0, !res.stdout.isEmpty else {
            if let failure = await connectionFailure(in: res.stderr, endpoint: { endpoint(forAlias: hostAlias) }) {
                throw failure
            }
            throw RemoteSSHError.commandFailed(res.stderr.isEmpty ? "无法读取远端 sshd 配置" : res.stderr)
        }
        let lines = res.stdout.split(separator: "\n", maxSplits: 1)
        guard lines.count == 2, ["KEYSENTRY_EFFECTIVE", "KEYSENTRY_FILE"].contains(String(lines[0])) else {
            throw RemoteSSHError.commandFailed("未能取得 sshd 设置")
        }
        return parseSSHDOutput(hostAlias: hostAlias, output: String(lines[1]), fromConfigFile: lines[0] == "KEYSENTRY_FILE")
    }

    public static func parseSSHDOutput(hostAlias: String, output: String, fromConfigFile: Bool = false) -> RemoteSSHAuditReport {
        var settings: [String: String] = [:]
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let parts = trimmed.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            if fromConfigFile && key == "match" { break }
            if settings[key] == nil {
                settings[key] = String(parts[1]).lowercased()
            }
        }

        let pwdAuth = settings["passwordauthentication"] ?? "未能确认"
        let rootLogin = settings["permitrootlogin"] ?? "未能确认"
        let pubkeyAuth = settings["pubkeyauthentication"] ?? "未能确认"
        let maxTries = settings["maxauthtries"] ?? "未能确认"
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

        var report = RemoteSSHAuditReport(
            hostAlias: hostAlias,
            passwordAuthentication: pwdAuth,
            permitRootLogin: rootLogin,
            pubkeyAuthentication: pubkeyAuth,
            maxAuthTries: maxTries,
            findings: findings,
            hardeningSnippet: hardeningSnippet
        )
        report.fromConfigFile = fromConfigFile
        report.incomplete = fromConfigFile || [pwdAuth, rootLogin, pubkeyAuth, maxTries].contains("未能确认")
            || kex.isEmpty || ciphers.isEmpty || hostKeyAlgs.isEmpty
        return report
    }

    private static func runSSH(
        arguments: [String],
        agentSocketURL: URL,
        onLaunch: (@Sendable (Int32) -> Void)? = nil
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        var env = ProcessInfo.processInfo.environment
        env["LC_ALL"] = "C"
        if FileManager.default.fileExists(atPath: agentSocketURL.path) {
            env["SSH_AUTH_SOCK"] = agentSocketURL.path
        }
        let environment = env
        // Runs on a GCD thread because ProcessRunner blocks; never block the cooperative pool.
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    // ConnectTimeout only bounds the TCP connect; this bounds auth prompts and remote commands.
                    let out = try ProcessRunner.run("/usr/bin/ssh", arguments: arguments, environment: environment, timeout: 60, onLaunch: onLaunch)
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
