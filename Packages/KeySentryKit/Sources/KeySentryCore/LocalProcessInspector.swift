import Darwin
import Foundation
import Security

/// OS-level snapshot of a local process and its ancestry, independent of any specific protocol (SSH, MCP, etc.).
public struct LocalProcessSnapshot: Sendable, Equatable {
    public var pid: Int32
    /// Process start timestamp (`kp_proc` / `pbi_start_tvsec`), useful for distinguishing PID reuse across sessions.
    public var startTimeSeconds: UInt64?
    public var processName: String
    public var executablePath: String
    public var arguments: [String]
    /// Process names ordered leaf → root (e.g. `["ssh", "git", "zsh", "login", "ghostty"]`).
    public var parentChain: [String]
    /// Number of leading elements in `parentChain` gathered within `classificationDepth` hops.
    public var classificationCount: Int
    /// First `.app` bundle name observed while walking ancestors, if any.
    public var sourceApplication: String?
    /// Verified code-signing identity of the directly connected peer (from `LOCAL_PEERTOKEN`), never an ancestor.
    public var verifiedIdentity: SigningCallerIdentity?

    public var chainDescription: String {
        parentChain.isEmpty ? processName : parentChain.joined(separator: " ← ")
    }

    public var commandLine: String {
        arguments.joined(separator: " ")
    }

    public init(
        pid: Int32,
        startTimeSeconds: UInt64? = nil,
        processName: String,
        executablePath: String,
        arguments: [String] = [],
        parentChain: [String],
        classificationCount: Int? = nil,
        sourceApplication: String? = nil,
        verifiedIdentity: SigningCallerIdentity? = nil
    ) {
        self.pid = pid
        self.startTimeSeconds = startTimeSeconds
        self.processName = processName
        self.executablePath = executablePath
        self.arguments = arguments
        self.parentChain = parentChain
        self.classificationCount = classificationCount ?? parentChain.count
        self.sourceApplication = sourceApplication
        self.verifiedIdentity = verifiedIdentity
    }
}

/// Generic macOS local process inspector using `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, `libproc`, and `KERN_PROCARGS2`.
/// Shared by SSH Agent, future credential brokers (`ks-mcp`), and any local Unix-socket service.
public enum LocalProcessInspector {
    /// Parents always recorded, and the window request classification uses.
    public static let classificationDepth = 4
    /// Hard cap on the walk while no `.app` has been found yet. A terminal adds several hops before the app
    /// (`ssh ← git ← git ← zsh ← login ← Ghostty`), which the classification window alone cannot reach.
    public static let sourceApplicationSearchDepth = 12

    public static func inspect(socketFD: Int32) -> LocalProcessSnapshot {
        var pid: pid_t = 0
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        let hasToken = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        guard rc == 0, pid > 0 else {
            return LocalProcessSnapshot(
                pid: -1,
                processName: "未知进程",
                executablePath: "",
                parentChain: ["未知进程"]
            )
        }
        var snapshot = inspect(pid: pid)
        if hasToken, tokenSize == MemoryLayout<audit_token_t>.size {
            snapshot.verifiedIdentity = verifiedIdentity(for: &token)
        }
        return snapshot
    }

    public static func inspect(
        pid: Int32,
        classificationDepth: Int = LocalProcessInspector.classificationDepth,
        sourceApplicationSearchDepth: Int = LocalProcessInspector.sourceApplicationSearchDepth
    ) -> LocalProcessSnapshot {
        let path = executablePath(for: pid)
        let bsdInfo = bsdInfo(for: pid)
        let name = path.isEmpty ? processNameFallback(for: pid, bsdInfo: bsdInfo) : URL(fileURLWithPath: path).lastPathComponent
        let argv = processArguments(for: pid)

        let walked = ancestry(
            of: pid,
            name: name,
            path: path,
            classificationDepth: classificationDepth,
            sourceApplicationSearchDepth: sourceApplicationSearchDepth,
            parentOf: parentPID(of:),
            describe: { ancestorPID in
                let ancestorPath = executablePath(for: ancestorPID)
                let ancestorName = ancestorPath.isEmpty
                    ? processNameFallback(for: ancestorPID)
                    : URL(fileURLWithPath: ancestorPath).lastPathComponent
                return (ancestorName, ancestorPath)
            }
        )

        return LocalProcessSnapshot(
            pid: pid,
            startTimeSeconds: bsdInfo?.pbi_start_tvsec,
            processName: name.isEmpty ? "PID \(pid)" : name,
            executablePath: path,
            arguments: argv,
            parentChain: walked.chain,
            classificationCount: walked.classificationCount,
            sourceApplication: walked.sourceApplication
        )
    }

    /// Walks from `pid` towards launchd, leaf first. Collects at least `classificationDepth` parents, then keeps going
    /// only until the first `.app` bundle is found, so the source shown (and used for unlock-prompt quieting) is the
    /// app the user works in rather than `login` or a shell.
    public static func ancestry(
        of pid: Int32,
        name: String,
        path: String,
        classificationDepth: Int = LocalProcessInspector.classificationDepth,
        sourceApplicationSearchDepth: Int = LocalProcessInspector.sourceApplicationSearchDepth,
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

    public static func applicationName(from executablePath: String) -> String? {
        guard let bundle = executablePath.split(separator: "/").first(where: { $0.hasSuffix(".app") }) else { return nil }
        return String(bundle.dropLast(4))
    }

    /// Verifies the connecting process via its kernel `audit_token_t`, never an executable path or ancestor signature.
    public static func verifiedIdentity(for token: inout audit_token_t) -> SigningCallerIdentity? {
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

    /// Reads full argv array of a local process via Darwin `KERN_PROCARGS2` sysctl.
    public static func processArguments(for pid: Int32) -> [String] {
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

        return parseArguments(buffer, size: size)
    }

    static func parseArguments(_ buffer: [UInt8], size: Int) -> [String] {
        guard size > MemoryLayout<Int32>.size, size <= buffer.count else { return [] }
        let argc: Int32 = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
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
            // Dropping a malformed argument would shift option positions and could read environment
            // strings as arguments. Never use a partial argv to authorize background Git.
            guard idx < size, let str = String(bytes: buffer[start ..< idx], encoding: .utf8) else { return [] }
            args.append(str)
            idx += 1
        }
        return args.count == Int(argc) ? args : []
    }

    public static func executablePath(for pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard ret > 0 else { return "" }
        let bytes = buffer.prefix(Int(ret)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    public static func parentPID(of pid: Int32) -> Int32 {
        guard let info = bsdInfo(for: pid) else { return 0 }
        return Int32(info.pbi_ppid)
    }

    private static func bsdInfo(for pid: Int32) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size else { return nil }
        return info
    }

    private static func processNameFallback(for pid: Int32, bsdInfo existing: proc_bsdinfo? = nil) -> String {
        guard let info = existing ?? bsdInfo(for: pid) else { return "PID \(pid)" }
        let name = withUnsafePointer(to: info.pbi_comm) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { cstr in
                String(cString: cstr)
            }
        }
        return name.isEmpty ? "PID \(pid)" : name
    }
}
