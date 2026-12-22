import Foundation
import KeySentryCore

public enum SSHRequestKind: Sendable {
    case gitPush, gitFetch, gitTest, git, login, remoteCommand, transfer, unknown
}

public struct AgentCallerInfo: Sendable, Equatable {
    public var pid: Int32
    public var processName: String
    public var executablePath: String
    public var parentChain: [String]
    public var sourceApplication: String?
    public var commandLine: String
    public var intentSummary: String
    public var targetHost: String
    public var targetDetail: String
    public var requestKind: SSHRequestKind = .unknown
    public var originalHost = ""
    /// Normalized Git repository path extracted from `ssh` argv (e.g. "acme/app"), empty if not a Git repo command.
    public var gitRepoPath = ""
    /// The repository exactly as the remote command named it (e.g. "acme/app.git"), for display and audit.
    public var gitRepository = ""
    fileprivate(set) var hasStandardGitArguments = false

    var isLocalGitTransport: Bool {
        hasStandardGitArguments && executablePath == "/usr/bin/ssh"
            && verifiedIdentity?.identifier == "com.apple.ssh"
            && parentChain.dropFirst().first == "git"
            && (requestKind == .gitFetch || requestKind == .gitPush)
            && !originalHost.isEmpty && !gitRepoPath.isEmpty
    }

    /// True when the caller explicitly passed `-i <file>` or `-o IdentityFile=<file>` (not `none`), so dynamic
    /// Git routing should defer to the caller's explicit key selection (e.g. KeySentry's own connectivity tests).
    public var hasExplicitIdentityFlag = false
    /// Human-readable matched Git route pattern (e.g. "github.com/acme"), populated by the agent coordinator.
    public var matchedGitRoute: String?
    public var usesDefaultDestinationConfig = true
    public var requestedPort: Int?
    public var requestedUser: String?
    public var signingUser: String?
    /// SHA-256 fingerprint of the destination host key proven via session-bind; empty if the client did not bind.
    /// Unlike `targetHost` (parsed from spoofable argv) this is cryptographically verified.
    public var boundHostKeyFingerprint: String = ""
    /// True if the request arrived through a forwarded agent channel (i.e. was initiated by a remote host).
    public var isForwarded: Bool = false
    public var verifiedIdentity: SigningCallerIdentity?
    public var signingPurpose: SigningPurpose = .other

    public var chainDescription: String {
        parentChain.isEmpty ? processName : parentChain.joined(separator: " ← ")
    }

    public init(
        pid: Int32,
        processName: String,
        executablePath: String,
        parentChain: [String],
        commandLine: String = "",
        intentSummary: String = "SSH 签名请求",
        targetHost: String = "",
        targetDetail: String = ""
    ) {
        self.pid = pid
        self.processName = processName
        self.executablePath = executablePath
        self.parentChain = parentChain
        self.commandLine = commandLine
        self.intentSummary = intentSummary
        self.targetHost = targetHost
        self.targetDetail = targetDetail
    }
}

public enum ProcessInspector {
    public static func inspect(socketFD: Int32) -> AgentCallerInfo {
        inspect(snapshot: LocalProcessInspector.inspect(socketFD: socketFD))
    }

    public static func inspect(pid: Int32) -> AgentCallerInfo {
        inspect(snapshot: LocalProcessInspector.inspect(pid: pid))
    }

    public static func inspect(snapshot: LocalProcessSnapshot) -> AgentCallerInfo {
        guard snapshot.pid > 0 else {
            return AgentCallerInfo(
                pid: snapshot.pid,
                processName: snapshot.processName,
                executablePath: snapshot.executablePath,
                parentChain: snapshot.parentChain
            )
        }
        // Request classification looks for transfer tools (scp/rsync) anywhere in the chain; keep it to the
        // ancestors it always saw so the longer search for the source app cannot change how a request is read.
        let parsed = parseRequest(
            argv: snapshot.arguments,
            parentChain: Array(snapshot.parentChain.prefix(snapshot.classificationCount))
        )
        var caller = AgentCallerInfo(
            pid: snapshot.pid,
            processName: snapshot.processName,
            executablePath: snapshot.executablePath,
            parentChain: snapshot.parentChain,
            commandLine: snapshot.commandLine,
            intentSummary: parsed.intentSummary,
            targetHost: parsed.targetHost,
            targetDetail: parsed.targetDetail
        )
        caller.sourceApplication = snapshot.sourceApplication
        caller.hasStandardGitArguments = standardGitArguments(snapshot.arguments, parsed: parsed)
        caller.verifiedIdentity = snapshot.verifiedIdentity
        caller.requestKind = parsed.kind
        caller.originalHost = parsed.originalHost
        caller.gitRepoPath = parsed.gitRepoPath
        caller.gitRepository = parsed.gitRepository
        caller.hasExplicitIdentityFlag = parsed.hasExplicitIdentityFlag
        caller.usesDefaultDestinationConfig = parsed.usesDefaultConfig
        caller.requestedPort = parsed.port
        caller.requestedUser = parsed.user
        return caller
    }

    /// Parents always recorded, and the window request classification uses.
    static var classificationDepth: Int { LocalProcessInspector.classificationDepth }
    /// Hard cap on the walk while no `.app` has been found yet.
    static var sourceApplicationSearchDepth: Int { LocalProcessInspector.sourceApplicationSearchDepth }

    static func ancestry(
        of pid: Int32,
        name: String,
        path: String,
        parentOf: (Int32) -> Int32,
        describe: (Int32) -> (name: String, path: String)
    ) -> (chain: [String], classificationCount: Int, sourceApplication: String?) {
        LocalProcessInspector.ancestry(
            of: pid,
            name: name,
            path: path,
            parentOf: parentOf,
            describe: describe
        )
    }

    /// Splits what people paste into a host field — `user@host[:port]`, `ssh://user@host:port` or a whole
    /// `ssh [-p N] [-l user] user@host` command — into its parts. Returns nil for a plain host (bare IPv6 included)
    /// so typing is never interrupted.
    public static func parseDestinationInput(_ input: String) -> (user: String?, host: String, port: Int?)? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("ssh ") {
            let caller = inspect(argv: text.split(whereSeparator: \.isWhitespace).map(String.init), parentChain: ["ssh"])
            guard !caller.originalHost.isEmpty else { return nil }
            return (caller.requestedUser, caller.originalHost, caller.requestedPort)
        }
        guard text.contains("@") || text.lowercased().hasPrefix("ssh://") else { return nil }
        return SigningAuditEntry.parseLoginTarget(text)
    }

    /// Parses ssh argv & parent chain into structured caller details (unit-testable without inspecting a live PID).
    public static func inspect(argv: [String], parentChain: [String]) -> AgentCallerInfo {
        let parsed = parseRequest(argv: argv, parentChain: parentChain)
        let name = argv.first.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
        var caller = AgentCallerInfo(
            pid: 0,
            processName: name.isEmpty ? "ssh" : name,
            executablePath: argv.first ?? "",
            parentChain: parentChain,
            commandLine: argv.joined(separator: " "),
            intentSummary: parsed.intentSummary,
            targetHost: parsed.targetHost,
            targetDetail: parsed.targetDetail
        )
        caller.hasStandardGitArguments = standardGitArguments(argv, parsed: parsed)
        caller.requestKind = parsed.kind
        caller.originalHost = parsed.originalHost
        caller.gitRepoPath = parsed.gitRepoPath
        caller.gitRepository = parsed.gitRepository
        caller.hasExplicitIdentityFlag = parsed.hasExplicitIdentityFlag
        caller.usesDefaultDestinationConfig = parsed.usesDefaultConfig
        caller.requestedPort = parsed.port
        caller.requestedUser = parsed.user
        return caller
    }

    /// Display classification accepts substrings. Authorization requires Git's entire argv shape,
    /// including a single quoted pack command and no arbitrary SSH options or shell suffixes.
    private static func standardGitArguments(_ argv: [String], parsed: ParsedRequest) -> Bool {
        guard parsed.kind == .gitPush || parsed.kind == .gitFetch,
              parsed.user == nil || parsed.user == "git",
              !parsed.gitRepository.isEmpty, !parsed.gitRepository.hasPrefix("-"),
              !parsed.gitRepository.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
              parsed.gitRepository.allSatisfy({ $0.isLetter || $0.isNumber || "/._-+".contains($0) })
        else { return false }
        let command = parsed.kind == .gitPush ? "git-receive-pack" : "git-upload-pack"
        var args = argv.dropFirst()
        while args.count > 2 {
            switch args.removeFirst() {
            case "-4", "-6": continue
            case "-o": guard args.popFirst() == "SendEnv=GIT_PROTOCOL" else { return false }
            case "-p": guard let raw = args.popFirst(), let port = UInt16(raw), port > 0 else { return false }
            default: return false
            }
        }
        guard args.count == 2, let host = args.first, !host.hasPrefix("-") else { return false }
        return args.last == "\(command) '\(parsed.gitRepository)'"
    }

    private struct ParsedRequest {
        var kind: SSHRequestKind
        var intentSummary: String
        var targetHost: String
        var targetDetail: String
        var originalHost: String
        var gitRepoPath: String
        var gitRepository: String
        var hasExplicitIdentityFlag: Bool
        var port: Int?
        var user: String?
        var usesDefaultConfig: Bool
    }

    private static func parseRequest(
        argv: [String], parentChain: [String]
    ) -> ParsedRequest {
        guard !argv.isEmpty else {
            return ParsedRequest(
                kind: .unknown,
                intentSummary: "SSH 签名请求",
                targetHost: "",
                targetDetail: "",
                originalHost: "",
                gitRepoPath: "",
                gitRepository: "",
                hasExplicitIdentityFlag: false,
                port: nil, user: nil, usesDefaultConfig: false
            )
        }

        // Single-letter OpenSSH options that take an argument (either separate or glued, e.g. -lroot / -p2222 / -4l root).
        let optsWithArgChars: Set<Character> = [
            "B", "b", "c", "D", "E", "e", "F", "I", "i", "J",
            "L", "l", "m", "O", "o", "P", "p", "Q", "R", "S", "W", "w",
        ]

        var loginUserFromFlag: String?
        var portFromFlag: String?
        var hasNoTTYFlag = false
        var hasExplicitIdentityFlag = false
        var positional: [String] = []
        var usesDefaultConfig = true

        var i = 1
        while i < argv.count {
            let arg = argv[i]
            // Once destination (first positional arg) is seen, OpenSSH treats all remaining argv elements
            // strictly as the remote command — never as local ssh options (prevents remote `-i` / `-p` spoofing).
            if !positional.isEmpty {
                positional.append(contentsOf: argv[i...])
                break
            }
            if arg == "--" {
                positional.append(contentsOf: argv[(i + 1)...])
                break
            }
            if arg.hasPrefix("-"), arg.count >= 2 {
                let chars = Array(arg.dropFirst())
                var consumedNextArg = false
                for idx in chars.indices {
                    let ch = chars[idx]
                    if optsWithArgChars.contains(ch) {
                        let inlineVal = idx + 1 < chars.count ? String(chars[(idx + 1)...]) : nil
                        let optVal: String?
                        if let inlineVal, !inlineVal.isEmpty {
                            optVal = inlineVal
                        } else if i + 1 < argv.count {
                            optVal = argv[i + 1]
                            consumedNextArg = true
                        } else {
                            optVal = nil
                        }
                        if ch == "F" || ch == "P" { usesDefaultConfig = false }
                        if ch == "o", let value = optVal {
                            let keyword = value.trimmingCharacters(in: .whitespaces).prefix { !$0.isWhitespace && $0 != "=" }.lowercased()
                            if ["hostname", "port", "user", "canonicalizehostname", "canonicaldomains", "tag"].contains(keyword) {
                                usesDefaultConfig = false
                            }
                        }
                        if ch == "l", let optVal { loginUserFromFlag = optVal }
                        if ch == "p", let optVal { portFromFlag = optVal }
                        if ch == "i", let optVal, optVal.lowercased() != "none" {
                            hasExplicitIdentityFlag = true
                        }
                        if ch == "o", let optVal {
                            let lowerOpt = optVal.trimmingCharacters(in: .whitespaces).lowercased()
                            if lowerOpt.hasPrefix("identityfile=") || lowerOpt.hasPrefix("identityfile ") {
                                let val = lowerOpt.dropFirst("identityfile".count)
                                    .trimmingCharacters(in: CharacterSet.whitespaces.union(CharacterSet(charactersIn: "=\"'")))
                                if !val.isEmpty, val != "none" {
                                    hasExplicitIdentityFlag = true
                                }
                            }
                        }
                        // Everything after an option-with-arg belongs to its argument, not further flags.
                        break
                    } else if ch == "T" {
                        hasNoTTYFlag = true
                    }
                }
                i += consumedNextArg ? 2 : 1
            } else {
                positional.append(arg)
                i += 1
            }
        }

        let rawDest = positional.first ?? ""
        var targetHost = rawDest
        if let u = loginUserFromFlag, !targetHost.isEmpty, !targetHost.contains("@") {
            targetHost = "\(u)@\(targetHost)"
        }
        if let p = portFromFlag, !targetHost.isEmpty {
            targetHost += ":\(p)"
        }

        let (originalHost, portFromDest) = extractHostAndPort(fromDestination: rawDest)
        let port = portFromFlag.flatMap(Int.init) ?? portFromDest
        let destination = rawDest.lowercased().hasPrefix("ssh://") ? rawDest.dropFirst(6) : rawDest[...]
        let userStart = destination.firstIndex(of: "@").map { String(destination[..<$0]) }
        let requestedUser = loginUserFromFlag ?? userStart

        func request(_ kind: SSHRequestKind, _ summary: String, _ detail: String = "", gitRepoPath: String = "") -> ParsedRequest {
            ParsedRequest(
                kind: kind,
                intentSummary: summary,
                targetHost: targetHost,
                targetDetail: detail,
                originalHost: originalHost,
                gitRepoPath: GitIdentityRoute.normalizeRepoPath(gitRepoPath),
                gitRepository: gitRepoPath,
                hasExplicitIdentityFlag: hasExplicitIdentityFlag,
                port: port, user: requestedUser, usesDefaultConfig: usesDefaultConfig
            )
        }

        let remoteCmd = positional.count > 1 ? positional.dropFirst().joined(separator: " ") : ""
        let lowerCmd = remoteCmd.lowercased()
        let lowerChain = parentChain.map { $0.lowercased() }

        // 1. Git Push (git-receive-pack / git receive-pack)
        if let repo = extractGitRepo(from: remoteCmd, commands: ["git-receive-pack", "git receive-pack"]) {
            return request(.gitPush, "推送代码（git push）", repo.isEmpty ? remoteCmd : "仓库：\(repo)", gitRepoPath: repo)
        }

        // 2. Git Pull / Fetch / Clone / Archive (git-upload-pack / git-upload-archive)
        if let repo = extractGitRepo(from: remoteCmd, commands: ["git-upload-pack", "git upload-pack", "git-upload-archive", "git upload-archive"]) {
            return request(.gitFetch, "拉取代码（git pull / fetch）", repo.isEmpty ? remoteCmd : "仓库：\(repo)", gitRepoPath: repo)
        }

        // 2.5 Git LFS (git-lfs-authenticate <repo> download|upload)
        if lowerCmd.contains("git-lfs-authenticate") {
            let repo = extractGitLFSRepo(from: remoteCmd)
            return request(.git, "Git LFS 传输", repo.isEmpty ? remoteCmd : "仓库：\(repo)", gitRepoPath: repo)
        }

        // 3. File Transfer (scp / sftp / rsync)
        if lowerChain.contains(where: { $0.contains("scp") || $0.contains("sftp") || $0.contains("rsync") })
            || lowerCmd.contains("sftp")
            || lowerCmd.contains("scp ")
            || lowerCmd.contains("rsync ")
        {
            return request(.transfer, "文件传输（SCP / SFTP / rsync）", remoteCmd)
        }

        // 4. Git connectivity test (ssh -T git@...)
        if hasNoTTYFlag, remoteCmd.isEmpty, targetHost.lowercased().hasPrefix("git@") || lowerChain.contains("git") {
            return request(.gitTest, "Git SSH 连通测试")
        }

        // 5. Generic git parent without explicit pack command
        if lowerChain.contains("git") {
            return request(.git, "Git SSH 操作", remoteCmd)
        }

        // 6. VPS / Server SSH login or remote command
        if !remoteCmd.isEmpty {
            return request(.remoteCommand, "连接服务器并执行命令", remoteCmd)
        }
        return targetHost.isEmpty ? request(.unknown, "SSH 签名请求") : request(.login, "连接服务器（SSH 登录）")
    }

    private static func extractHostAndPort(fromDestination rawDest: String) -> (host: String, port: Int?) {
        guard !rawDest.isEmpty else { return ("", nil) }
        var rest = rawDest
        if rest.lowercased().hasPrefix("ssh://") {
            rest = String(rest.dropFirst("ssh://".count))
            if let slashIdx = rest.firstIndex(of: "/") {
                rest = String(rest[..<slashIdx])
            }
        }
        if let atIdx = rest.firstIndex(of: "@") {
            rest = String(rest[rest.index(after: atIdx)...])
        }
        if rest.hasPrefix("["), let close = rest.firstIndex(of: "]") {
            let host = String(rest[rest.index(after: rest.startIndex) ..< close])
            let after = rest[rest.index(after: close)...]
            if after.hasPrefix(":"), let p = Int(after.dropFirst()) {
                return (host, p)
            }
            return (host, nil)
        }
        let parts = rest.split(separator: ":", maxSplits: 1)
        if parts.count == 2, let p = Int(parts[1]) {
            return (String(parts[0]), p)
        }
        return (rest, nil)
    }

    private static func extractGitRepo(from remoteCmd: String, commands: [String]) -> String? {
        for command in commands {
            guard let range = remoteCmd.range(of: command, options: .caseInsensitive) else { continue }
            var remainder = remoteCmd[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            // Skip any leading options passed to git-upload-pack / git-receive-pack (e.g. `--stateless-rpc`).
            while remainder.hasPrefix("-") {
                guard let spaceIdx = remainder.firstIndex(where: \.isWhitespace) else {
                    remainder = ""
                    break
                }
                remainder = remainder[spaceIdx...].trimmingCharacters(in: .whitespacesAndNewlines)
            }
            return remainder.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "'\"")))
        }
        return nil
    }

    private static func extractGitLFSRepo(from remoteCmd: String) -> String {
        guard let range = remoteCmd.range(of: "git-lfs-authenticate", options: .caseInsensitive) else { return "" }
        let remainder = remoteCmd[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !remainder.isEmpty else { return "" }
        // `git-lfs-authenticate <repo> <download|upload> [...]`: extract the first shell-quoted or whitespace-delimited token.
        let firstChar = remainder.first
        if firstChar == "'" || firstChar == "\"" {
            let inner = remainder.dropFirst()
            if let endQuote = inner.firstIndex(of: firstChar!) {
                return String(inner[..<endQuote])
            }
            return String(inner)
        }
        if let spaceIdx = remainder.firstIndex(where: \.isWhitespace) {
            return String(remainder[..<spaceIdx])
        }
        return remainder
    }
}

extension ProcessInspector {
    /// Describes the program behind a connection to the age service.
    ///
    /// Normally the peer is KeySentry's own plugin, which lives inside `KeySentry.app`. Tracing from it like any other
    /// client would attribute every request to KeySentry itself, and the app declines unlock prompts from its own
    /// tooling, so the source app and command line come from its parent (`age`). A peer that was not launched the way
    /// age launches plugins is described as itself; its parent would only hide who is really asking.
    ///
    /// Only `verifiedIdentity` is proven. Everything else is display information a local process could influence.
    static func inspectAgePlugin(socketFD: Int32) -> AgentCallerInfo {
        let peer = LocalProcessInspector.inspect(socketFD: socketFD)
        let isPlugin = peer.arguments.dropFirst().contains("--age-plugin=identity-v1")
        let parentPID = isPlugin ? LocalProcessInspector.parentPID(of: peer.pid) : 0
        // An orphaned plugin is re-parented to launchd, which says nothing about who started it.
        let parent = parentPID > 1 ? LocalProcessInspector.inspect(pid: parentPID) : nil
        var caller = AgentCallerInfo(
            pid: peer.pid,
            processName: peer.processName,
            executablePath: peer.executablePath,
            parentChain: isPlugin ? [peer.processName] + (parent?.parentChain ?? []) : peer.parentChain,
            commandLine: isPlugin ? parent?.commandLine ?? "" : peer.commandLine,
            intentSummary: AuditEventKind.ageDecrypt.label
        )
        caller.sourceApplication = isPlugin ? parent?.sourceApplication : peer.sourceApplication
        caller.verifiedIdentity = peer.verifiedIdentity
        return caller
    }
}
