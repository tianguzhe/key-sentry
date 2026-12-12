import Darwin
import Foundation
import KeySentryCore
import Security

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
        var pid: pid_t = 0
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        let hasToken = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        guard rc == 0, pid > 0 else {
            return AgentCallerInfo(
                pid: -1,
                processName: "未知进程",
                executablePath: "",
                parentChain: ["未知进程"]
            )
        }
        var caller = inspect(pid: pid)
        if hasToken, tokenSize == MemoryLayout<audit_token_t>.size {
            caller.verifiedIdentity = verifiedIdentity(for: &token)
        }
        return caller
    }

    private static func verifiedIdentity(for token: inout audit_token_t) -> SigningCallerIdentity? {
        // Verify the connecting process, not an executable found at a path or an ancestor's signature.
        let auditToken = withUnsafeBytes(of: &token) { Data($0) }
        var code: SecCode?
        var staticCode: SecStaticCode?
        var requirement: SecRequirement?
        var information: CFDictionary?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: auditToken] as CFDictionary, [], &code) == errSecSuccess,
              let code,
              SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let details = information as? [String: Any],
              let identifier = details[kSecCodeInfoIdentifier as String] as? String,
              let codeHash = details[kSecCodeInfoUnique as String] as? Data,
              !codeHash.isEmpty else { return nil }
        return SigningCallerIdentity(
            identifier: identifier,
            teamIdentifier: details[kSecCodeInfoTeamIdentifier as String] as? String,
            codeHash: codeHash
        )
    }

    public static func inspect(pid: Int32) -> AgentCallerInfo {
        let path = executablePath(for: pid)
        let name = path.isEmpty ? processNameFallback(for: pid) : URL(fileURLWithPath: path).lastPathComponent
        let argv = processArguments(for: pid)

        let ancestry = ancestry(
            of: pid,
            name: name,
            path: path,
            parentOf: parentPID(of:),
            describe: { pid in
                let path = executablePath(for: pid)
                return (path.isEmpty ? processNameFallback(for: pid) : URL(fileURLWithPath: path).lastPathComponent, path)
            }
        )
        let chain = ancestry.chain
        let sourceApplication = ancestry.sourceApplication

        // Request classification looks for transfer tools (scp/rsync) anywhere in the chain; keep it to the
        // ancestors it always saw so the longer search for the source app cannot change how a request is read.
        let parsed = parseRequest(argv: argv, parentChain: Array(chain.prefix(ancestry.classificationCount)))
        var caller = AgentCallerInfo(
            pid: pid,
            processName: name.isEmpty ? "PID \(pid)" : name,
            executablePath: path,
            parentChain: chain,
            commandLine: argv.joined(separator: " "),
            intentSummary: parsed.intentSummary,
            targetHost: parsed.targetHost,
            targetDetail: parsed.targetDetail
        )
        caller.sourceApplication = sourceApplication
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
    static let classificationDepth = 4
    /// Hard cap on the walk while no `.app` has been found yet. A terminal adds several hops before the app
    /// (`ssh ← git ← git ← zsh ← login ← Ghostty`), which the classification window alone cannot reach.
    static let sourceApplicationSearchDepth = 12

    /// Walks from `pid` towards launchd, leaf first. Collects at least `classificationDepth` parents, then keeps going
    /// only until the first `.app` bundle is found, so the source shown (and used for unlock-prompt quieting) is the
    /// app the user works in rather than `login` or a shell.
    static func ancestry(
        of pid: Int32,
        name: String,
        path: String,
        parentOf: (Int32) -> Int32,
        describe: (Int32) -> (name: String, path: String)
    ) -> (chain: [String], classificationCount: Int, sourceApplication: String?) {
        var sourceApplication = applicationName(from: path)
        var chain: [String] = [name]
        // Entries gathered within the first `classificationDepth` hops; nameless (exited) parents are skipped,
        // so this is counted rather than derived from the depth.
        var classificationCount: Int?
        var cursor = parentOf(pid)
        var hops = 0
        while cursor > 1, hops < classificationDepth || (sourceApplication == nil && hops < sourceApplicationSearchDepth) {
            let parent = describe(cursor)
            if sourceApplication == nil { sourceApplication = applicationName(from: parent.path) }
            if !parent.name.isEmpty {
                chain.append(parent.name)
            }
            let next = parentOf(cursor)
            if next == cursor { break }
            cursor = next
            hops += 1
            if hops == classificationDepth { classificationCount = chain.count }
        }
        return (chain, classificationCount ?? chain.count, sourceApplication)
    }

    private static func applicationName(from executablePath: String) -> String? {
        guard let bundle = executablePath.split(separator: "/").first(where: { $0.hasSuffix(".app") }) else { return nil }
        return String(bundle.dropLast(4))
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

    /// Reads full argv array of a local process via Darwin `KERN_PROCARGS2` sysctl.
    private static func processArguments(for pid: Int32) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0,
              size > MemoryLayout<Int32>.size,
              size <= 1_048_576
        else {
            return []
        }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return []
        }

        let argc: Int32 = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        guard argc > 0, argc < 256 else { return [] }

        var idx = MemoryLayout<Int32>.size
        // Skip exec_path (NUL-terminated)
        while idx < size, buffer[idx] != 0 { idx += 1 }
        // Skip trailing NUL padding after exec_path
        while idx < size, buffer[idx] == 0 { idx += 1 }

        var args: [String] = []
        args.reserveCapacity(Int(argc))
        while idx < size, args.count < Int(argc) {
            let start = idx
            while idx < size, buffer[idx] != 0 { idx += 1 }
            let slice = buffer[start ..< idx]
            if let str = String(bytes: slice, encoding: .utf8) {
                args.append(str)
            }
            idx += 1
        }
        return args
    }

    private static func executablePath(for pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard ret > 0 else { return "" }
        let bytes = buffer.prefix(Int(ret)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func parentPID(of pid: Int32) -> Int32 {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size else { return 0 }
        return Int32(info.pbi_ppid)
    }

    private static func processNameFallback(for pid: Int32) -> String {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size else { return "PID \(pid)" }
        let name = withUnsafePointer(to: info.pbi_comm) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { cstr in
                String(cString: cstr)
            }
        }
        return name.isEmpty ? "PID \(pid)" : name
    }
}
