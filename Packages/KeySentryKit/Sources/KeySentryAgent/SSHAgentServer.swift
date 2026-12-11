import Darwin
import Foundation
import KeySentryCore

public struct SigningApprovalRequest: Sendable, Identifiable {
    public let id: UUID
    public let keyID: UUID
    public let keyName: String
    public let keyAlgorithm: String
    public let keyFingerprint: String
    public let caller: AgentCallerInfo
    public let policy: ApprovalPolicy
    public let requestedAt: Date

    public init(
        id: UUID = UUID(),
        keyID: UUID,
        keyName: String,
        keyAlgorithm: String,
        keyFingerprint: String,
        caller: AgentCallerInfo,
        policy: ApprovalPolicy,
        requestedAt: Date = Date()
    ) {
        self.id = id
        self.keyID = keyID
        self.keyName = keyName
        self.keyAlgorithm = keyAlgorithm
        self.keyFingerprint = keyFingerprint
        self.caller = caller
        self.policy = policy
        self.requestedAt = requestedAt
    }
}

public enum SigningApprovalOutcome: Sendable {
    case approveOnce
    case approveForMinutes(Int)
    case deny
}

public enum SSHAgentError: Error, LocalizedError, Sendable {
    case socketPathTooLong
    case socketCreateFailed(Int32)
    case socketBindFailed(Int32)
    case socketListenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong: return "Agent Socket 路径超过 Unix 套接字长度限制"
        case .socketCreateFailed(let e): return "创建 Unix Socket 失败（errno \(e)）"
        case .socketBindFailed(let e): return "绑定 Agent Socket 失败（errno \(e)）"
        case .socketListenFailed(let e): return "监听 Agent Socket 失败（errno \(e)）"
        }
    }
}

/// Thread-safe state actor backing the SSH Agent.
public actor SSHAgentCoordinator {
    /// Scope of a time-limited approval: the key, the calling program and the destination. The destination is the
    /// host key proven via session-bind when available, otherwise the argv-derived target (best effort for
    /// clients without session-bind). Without the destination, approving `/usr/bin/ssh` once would silently
    /// cover every ssh invocation to any server for the whole window.
    private struct CacheKey: Hashable {
        let keyID: UUID
        let callerPath: String
        let destination: String
    }

    private var keys: [ManagedSSHKey] = []
    private var gitRoutes: [GitIdentityRoute] = []
    private var isUnlocked: Bool = false
    private var approvalCache: [CacheKey: Date] = [:]
    /// Prompts currently on screen per cache key; parallel requests for the same scope wait for the first answer
    /// instead of stacking duplicate dialogs (e.g. `git fetch --all`).
    private var inflightApprovals: [CacheKey: Task<SigningApprovalOutcome?, Never>] = [:]

    private var approvalHandler: (@Sendable (SigningApprovalRequest) async -> SigningApprovalOutcome)?
    private var auditHandler: (@Sendable (SigningAuditEntry) async -> Void)?

    public init() {}

    public func setHandlers(
        approval: (@Sendable (SigningApprovalRequest) async -> SigningApprovalOutcome)?,
        audit: (@Sendable (SigningAuditEntry) async -> Void)?
    ) {
        self.approvalHandler = approval
        self.auditHandler = audit
    }

    public func updateKeys(
        _ keys: [ManagedSSHKey],
        unlocked: Bool,
        gitRoutes: [GitIdentityRoute] = []
    ) {
        self.keys = unlocked ? keys : []
        self.gitRoutes = unlocked ? gitRoutes : []
        self.isUnlocked = unlocked
        if !unlocked {
            self.approvalCache.removeAll()
        }
    }

    public func clearApprovalCache() {
        self.approvalCache.removeAll()
    }

    /// Resolves the dynamic Git identity route matching `caller` (if any).
    /// Callers that explicitly passed `-i <file>` on the command line bypass dynamic routing so explicit
    /// key testing (`RemoteSSHTools`) and manual `ssh -i` overrides continue to work as requested.
    public func matchedGitRoute(for caller: AgentCallerInfo) -> GitIdentityRoute? {
        guard isUnlocked,
              !caller.hasExplicitIdentityFlag,
              !caller.originalHost.isEmpty,
              !gitRoutes.isEmpty else {
            return nil
        }
        let activeKeyIDs = Set(keys.map(\.id))
        let activeRoutes = gitRoutes.filter { activeKeyIDs.contains($0.keyID) }
        return GitIdentityRoute.match(
            host: caller.originalHost,
            repoPath: caller.gitRepoPath,
            in: activeRoutes
        )
    }

    public func advertisedIdentities(for caller: AgentCallerInfo? = nil) -> [(blob: Data, comment: String)] {
        guard isUnlocked else { return [] }
        let candidateKeys: [ManagedSSHKey]
        if let caller, !caller.hasExplicitIdentityFlag, !caller.originalHost.isEmpty, !gitRoutes.isEmpty {
            if let route = matchedGitRoute(for: caller),
               let routedKey = keys.first(where: { $0.id == route.keyID }) {
                candidateKeys = [routedKey]
            } else {
                // If this host has Git path routes configured (without a default fallback), restrict
                // advertised keys to the unique keys configured for this host so unrelated VPS/other-platform
                // keys are never leaked to GitHub/GitLab or trigger MaxAuthTries failures.
                let targetHost = GitIdentityRoute.normalizeHost(caller.originalHost)
                let hostKeyIDs = Set(gitRoutes.filter { $0.normalizedHost == targetHost }.map(\.keyID))
                let hostKeys = keys.filter { hostKeyIDs.contains($0.id) }
                candidateKeys = hostKeys.isEmpty ? keys : hostKeys
            }
        } else {
            candidateKeys = keys
        }
        let now = Date()
        var list: [(Data, String)] = []
        for key in candidateKeys {
            if let cert = key.certificate, !cert.isExpired(at: now), !cert.isNotYetValid(at: now) {
                list.append((cert.rawCertBlob, "\(key.name) (cert)"))
            }
            list.append((key.publicKeyBlob, key.comment.isEmpty ? key.name : key.comment))
        }
        return list
    }

    /// Decides and performs one sign request.
    ///
    /// - Parameter bindings: verified session-bind records of the client connection, oldest first.
    /// - Returns: the SSH signature blob, or nil if denied or failed (always audited when a key matched).
    ///
    /// Rules (mirroring OpenSSH ssh-agent plus KeySentry approval policies):
    /// - If the connection is bound, the request must be for the most recent bound session, and that session must
    ///   not be a forwarding hop; otherwise it is refused without prompting.
    /// - Requests through a forwarded agent always prompt: no cache, no auto-approve, no "approve for N minutes".
    /// - The actor is re-entrant across the approval await, so the vault state and key are re-checked afterwards.
    public func handleSignRequest(
        keyBlob: Data,
        dataToSign: Data,
        flags: UInt32,
        caller: AgentCallerInfo,
        bindings: [SessionBinding] = []
    ) async -> Data? {
        guard isUnlocked else {
            await emitAudit(
                keyID: nil,
                keyName: "（已锁定）",
                fingerprint: SSHFingerprint.sha256(of: keyBlob),
                caller: caller,
                decision: .deniedLocked
            )
            return nil
        }

        guard let matched = keys.first(where: {
            $0.publicKeyBlob == keyBlob || $0.certificate?.rawCertBlob == keyBlob
        }) else {
            return nil
        }

        // Reject signing with an expired or not-yet-valid certificate even if a client asks for its blob directly.
        if let cert = matched.certificate, cert.rawCertBlob == keyBlob {
            let now = Date()
            if cert.isExpired(at: now) || cert.isNotYetValid(at: now) {
                await emitAudit(
                    keyID: matched.id,
                    keyName: matched.name,
                    fingerprint: matched.fingerprintSHA256,
                    caller: caller,
                    decision: .failed
                )
                return nil
            }
        }

        // Enrich caller info with RFC 4252 SSH login username if targetHost didn't already include user@
        var enrichedCaller = caller
        if let authUser = ProcessInspector.extractSSHAuthUsername(from: dataToSign),
           !authUser.isEmpty {
            enrichedCaller.signingUser = authUser
            if enrichedCaller.targetHost.isEmpty {
                enrichedCaller.targetHost = "\(authUser)@<目标主机>"
            } else if !enrichedCaller.targetHost.contains("@") {
                enrichedCaller.targetHost = "\(authUser)@\(enrichedCaller.targetHost)"
            }
        }

        if let current = bindings.last {
            guard !current.isForwarding,
                  Self.verifyBoundUserAuthPayload(
                      dataToSign,
                      expectedSessionID: current.sessionID,
                      expectedKeyBlob: keyBlob,
                      expectedHostKeyBlob: current.hostKeyBlob
                  ) else {
                await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .deniedSessionBinding)
                return nil
            }
            enrichedCaller.boundHostKeyFingerprint = current.hostKeyFingerprint
        }
        enrichedCaller.isForwarded = bindings.contains(where: \.isForwarding)

        // Annotate matched Git route for approval UI & audit log, and enforce specific path routes
        // so a client cannot bypass advertised identity filtering to sign with a different org's key.
        if !enrichedCaller.isForwarded, let route = matchedGitRoute(for: enrichedCaller) {
            enrichedCaller.matchedGitRoute = route.displayPattern
            if !route.isHostDefault && matched.id != route.keyID {
                await emitAudit(
                    keyID: matched.id,
                    keyName: matched.name,
                    fingerprint: matched.fingerprintSHA256,
                    caller: enrichedCaller,
                    decision: .failed
                )
                return nil
            }
        }

        // A display placeholder with an auth username does not identify a destination.
        let destination = bindings.last?.hostKeyFingerprint ?? (caller.targetHost.isEmpty ? "" : enrichedCaller.targetHost)
        let cacheKey = CacheKey(
            keyID: matched.id,
            callerPath: enrichedCaller.executablePath.isEmpty ? enrichedCaller.processName : enrichedCaller.executablePath,
            destination: destination
        )
        let cacheable: Bool
        // Never cache when destination is unknown (empty): otherwise unrelated targets without session-bind
        // or argv host would share one approval window.
        if case .approveForMinutes = matched.approvalPolicy, !enrichedCaller.isForwarded, !destination.isEmpty {
            cacheable = true
        } else {
            cacheable = false
        }

        let decision: SigningDecision
        if matched.approvalPolicy == .autoWhileUnlocked && !enrichedCaller.isForwarded {
            decision = .approvedAuto
        } else {
            if cacheable {
                while let pending = inflightApprovals[cacheKey] {
                    _ = await pending.value
                }
                // Re-check vault state after waiting so a lock during another prompt never opens a fresh dialog.
                guard isUnlocked else {
                    await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .deniedLocked)
                    return nil
                }
            }
            if cacheable, let expiry = approvalCache[cacheKey], expiry > Date() {
                decision = .approvedCached
            } else {
                // Only offer "approve for N minutes" when the policy allows caching for this request.
                let offeredPolicy = cacheable ? matched.approvalPolicy : .alwaysAsk
                // The prompt task is actor-isolated and settles the shared state itself (clears the in-flight entry,
                // records the cache) before completing. If the requester did it after `await prompt.value`, waiters
                // in the loop above would see a completed task, never suspend, and spin on the actor forever.
                let prompt = Task { () -> SigningApprovalOutcome? in
                    let outcome = await self.requestApproval(for: matched, caller: enrichedCaller, policy: offeredPolicy)
                    if cacheable {
                        self.inflightApprovals[cacheKey] = nil
                        if case .approveForMinutes(let mins)? = outcome {
                            self.approvalCache[cacheKey] = Date().addingTimeInterval(Double(max(1, mins)) * 60)
                        }
                    }
                    return outcome
                }
                if cacheable { inflightApprovals[cacheKey] = prompt }
                let outcome = await prompt.value

                switch outcome {
                case nil, .deny?:
                    await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .deniedByUser)
                    return nil
                case .approveOnce?:
                    decision = .approvedOnce
                case .approveForMinutes?:
                    decision = .approvedOnce
                }
            }
        }

        // The vault may have been locked, the key deleted, or its Git path route changed while the prompt was open.
        guard isUnlocked, let signingKey = keys.first(where: { $0.id == matched.id }) else {
            await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .deniedLocked)
            return nil
        }
        if !enrichedCaller.isForwarded,
           let postPromptRoute = matchedGitRoute(for: enrichedCaller),
           !postPromptRoute.isHostDefault,
           postPromptRoute.keyID != signingKey.id {
            await emitAudit(keyID: matched.id, keyName: matched.name, fingerprint: matched.fingerprintSHA256, caller: enrichedCaller, decision: .failed)
            return nil
        }

        do {
            let signatureBlob = try OpenSSHKeyCodec.signInMemory(
                unencryptedOpenSSHPEM: signingKey.privateKeyOpenSSH,
                dataToSign: dataToSign,
                flags: flags
            )
            await emitAudit(
                keyID: matched.id,
                keyName: matched.name,
                fingerprint: matched.fingerprintSHA256,
                caller: enrichedCaller,
                decision: decision
            )
            return signatureBlob
        } catch {
            await emitAudit(
                keyID: matched.id,
                keyName: matched.name,
                fingerprint: matched.fingerprintSHA256,
                caller: enrichedCaller,
                decision: .failed
            )
            return nil
        }
    }

    /// Verifies that a sign request on a session-bound connection is an RFC 4252 `publickey` or OpenSSH
    /// `publickey-hostbound-v00@openssh.com` userauth request bound to the expected session ID, key/certificate blob,
    /// and (for hostbound auth) server host key blob.
    private static func verifyBoundUserAuthPayload(
        _ dataToSign: Data,
        expectedSessionID: Data,
        expectedKeyBlob: Data,
        expectedHostKeyBlob: Data
    ) -> Bool {
        var r = SSHWireReader(dataToSign)
        guard let sessionID = try? r.readData(), sessionID == expectedSessionID,
              let msgType = try? r.readByte(), msgType == 50, // SSH_MSG_USERAUTH_REQUEST
              (try? r.readString()) != nil, // username
              let service = try? r.readString(), service == "ssh-connection",
              let method = try? r.readString(),
              let hasSignature = try? r.readByte(), hasSignature == 1,
              (try? r.readString()) != nil, // public key algorithm name
              let payloadKeyBlob = try? r.readData(), payloadKeyBlob == expectedKeyBlob else {
            return false
        }
        switch method {
        case "publickey":
            return r.remaining == 0
        case "publickey-hostbound-v00@openssh.com":
            guard let hostKeyBlob = try? r.readData(), hostKeyBlob == expectedHostKeyBlob, r.remaining == 0 else {
                return false
            }
            return true
        default:
            return false
        }
    }

    private func requestApproval(
        for key: ManagedSSHKey,
        caller: AgentCallerInfo,
        policy: ApprovalPolicy
    ) async -> SigningApprovalOutcome? {
        guard let approvalHandler else { return .deny }
        let req = SigningApprovalRequest(
            keyID: key.id,
            keyName: key.name,
            keyAlgorithm: key.algorithm.displayName,
            keyFingerprint: key.fingerprintSHA256,
            caller: caller,
            policy: policy
        )
        return await approvalHandler(req)
    }

    private func emitAudit(
        keyID: UUID?,
        keyName: String,
        fingerprint: String,
        caller: AgentCallerInfo,
        decision: SigningDecision
    ) async {
        guard let auditHandler else { return }
        let detailChain = [
            caller.isForwarded ? "⚠️ 来自 Agent 转发" : nil,
            caller.intentSummary,
            caller.targetHost.isEmpty ? nil : caller.targetHost,
            caller.targetDetail.isEmpty ? nil : caller.targetDetail,
            caller.matchedGitRoute.map { "路由：\($0)" },
            caller.boundHostKeyFingerprint.isEmpty ? nil : "主机密钥 \(caller.boundHostKeyFingerprint)",
            caller.chainDescription,
        ].compactMap { $0 }.joined(separator: " · ")

        let entry = SigningAuditEntry(
            keyID: keyID,
            keyName: keyName,
            keyFingerprint: fingerprint,
            callerProcess: caller.processName,
            callerPath: caller.commandLine.isEmpty ? caller.executablePath : caller.commandLine,
            callerChain: detailChain,
            callerPID: caller.pid,
            decision: decision,
            targetHost: caller.targetHost.isEmpty ? nil : caller.targetHost
        )
        await auditHandler(entry)
    }
}

/// Native macOS Unix Domain Socket SSH Agent Server (RFC draft-miller-ssh-agent).
public final class SSHAgentServer: @unchecked Sendable {
    private static let msgFailure: UInt8 = 5
    private static let msgRequestIdentities: UInt8 = 11
    private static let msgIdentitiesAnswer: UInt8 = 12
    private static let msgSignRequest: UInt8 = 13
    private static let msgSignResponse: UInt8 = 14
    private static let msgSuccess: UInt8 = 6
    private static let msgExtension: UInt8 = 27
    private static let maxConcurrentClients = 64

    public let socketURL: URL
    public let coordinator: SSHAgentCoordinator

    private let lock = NSLock()
    private var socketLease: ExclusiveFileLease?
    private var ownedSocket: stat?
    private var serverFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private let clients = DispatchGroup()
    private var activeClientFDs: Set<Int32> = []
    private let queue = DispatchQueue(label: "app.keysentry.ssh-agent", qos: .userInitiated, attributes: .concurrent)

    public init(socketURL: URL = KeySentryPaths.agentSocketURL, coordinator: SSHAgentCoordinator = SSHAgentCoordinator()) {
        self.socketURL = socketURL
        self.coordinator = coordinator
    }

    public var isRunning: Bool {
        lock.withLock { serverFD >= 0 }
    }

    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        if serverFD >= 0 { return }

        let dir = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let path = socketURL.path
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < maxLen else {
            throw SSHAgentError.socketPathTooLong
        }

        let lease = try ExclusiveFileLease(for: socketURL)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SSHAgentError.socketCreateFailed(errno) }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (i, b) in pathBytes.enumerated() {
                rawBuf[i] = b
            }
            rawBuf[pathBytes.count] = 0
        }

        // Older agents may not participate in the sidecar lock. Only reclaim a refused socket of the same owner.
        var existing = stat()
        if lstat(path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFSOCK, existing.st_uid == geteuid() else {
                close(fd)
                throw SSHAgentError.socketBindFailed(EADDRINUSE)
            }
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            guard probe >= 0 else { let code = errno; close(fd); throw SSHAgentError.socketCreateFailed(code) }
            _ = fcntl(probe, F_SETFL, O_NONBLOCK)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            let code = errno
            close(probe)
            var current = stat()
            guard rc < 0, code == ECONNREFUSED, lstat(path, &current) == 0,
                  current.st_dev == existing.st_dev, current.st_ino == existing.st_ino, unlink(path) == 0 else {
                close(fd)
                throw VaultError.inUse
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            close(fd)
            throw SSHAgentError.socketBindFailed(err)
        }

        // Restrict socket strictly to current user (0600)
        chmod(path, 0o600)

        guard listen(fd, 64) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SSHAgentError.socketListenFailed(err)
        }

        // Prevent SIGPIPE from crashing the app if a client disconnects abruptly
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        // Non-blocking listen socket so accept() drains cleanly without stalling the dispatch source on client RST.
        let fdFlags = fcntl(fd, F_GETFL, 0)
        if fdFlags >= 0 {
            _ = fcntl(fd, F_SETFL, fdFlags | O_NONBLOCK)
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.acceptIncoming(serverFD: fd)
        }
        source.setCancelHandler {
            close(fd)
        }

        var bound = stat()
        if lstat(path, &bound) == 0 { ownedSocket = bound }
        socketLease = lease
        serverFD = fd
        acceptSource = source
        source.resume()
    }

    public func stop() {
        let sourceToCancel = lock.withLock {
            let source = acceptSource
            acceptSource = nil
            serverFD = -1
            // A descriptor cannot be unregistered, closed and reused during shutdown.
            for fd in activeClientFDs { _ = Darwin.shutdown(fd, SHUT_RDWR) }
            var current = stat()
            if let ownedSocket, lstat(socketURL.path, &current) == 0,
               current.st_dev == ownedSocket.st_dev, current.st_ino == ownedSocket.st_ino {
                unlink(socketURL.path)
            }
            ownedSocket = nil
            socketLease = nil
            return source
        }
        sourceToCancel?.cancel()
    }

    /// Called after pending prompts have been denied; all sign/audit callbacks finish before returning.
    public func stopAndDrain() async {
        stop()
        await withCheckedContinuation { continuation in
            clients.notify(queue: queue) { continuation.resume() }
        }
    }

    deinit {
        stop()
    }

    private func acceptIncoming(serverFD: Int32) {
        let expectedUID = geteuid()
        while true {
            var clientAddr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    accept(serverFD, sockPtr, &addrLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            // Ensure client socket is blocking (the listener is O_NONBLOCK) and never emits SIGPIPE.
            let cFlags = fcntl(clientFD, F_GETFL, 0)
            if cFlags >= 0 && (cFlags & O_NONBLOCK) != 0 {
                _ = fcntl(clientFD, F_SETFL, cFlags & ~O_NONBLOCK)
            }
            var noSigPipe: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            // Defense in depth beyond 0600 socket permissions: verify peer effective UID matches ours.
            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(clientFD, &peerUID, &peerGID) == 0, peerUID == expectedUID else {
                close(clientFD)
                continue
            }

            let admitted: Bool = lock.withLock {
                guard self.serverFD == serverFD, activeClientFDs.count < Self.maxConcurrentClients else {
                    return false
                }
                clients.enter()
                activeClientFDs.insert(clientFD)
                return true
            }
            guard admitted else {
                close(clientFD)
                continue
            }

            let caller = ProcessInspector.inspect(socketFD: clientFD)
            let coord = self.coordinator
            // One dedicated OS thread per client: the protocol loop blocks in read(), and clients may stay
            // connected indefinitely (ControlMaster, ForwardAgent, idle sockets). Running this on the Swift
            // cooperative pool (only ~CPU-count threads) would let a handful of idle clients starve every
            // actor in the process, including this coordinator, and freeze all signing.
            let thread = Thread { [weak self, clients] in
                defer {
                    self?.unregisterClient(fd: clientFD)
                    close(clientFD)
                    clients.leave()
                }
                Self.serveClient(fd: clientFD, caller: caller, coordinator: coord)
            }
            thread.name = "app.keysentry.ssh-agent.client"
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }

    private func unregisterClient(fd: Int32) {
        lock.withLock {
            _ = activeClientFDs.remove(fd)
        }
    }

    private static func serveClient(fd: Int32, caller: AgentCallerInfo, coordinator: SSHAgentCoordinator) {
        // Session bindings are per connection: OpenSSH binds each agent connection before using it.
        var bindings: [SessionBinding] = []
        while true {
            guard let lenBytes = readExact(fd: fd, count: 4) else { break }
            let msgLen = (UInt32(lenBytes[0]) << 24)
                | (UInt32(lenBytes[1]) << 16)
                | (UInt32(lenBytes[2]) << 8)
                | UInt32(lenBytes[3])
            guard msgLen >= 1, msgLen <= 1_048_576 else { break }
            guard let body = readExact(fd: fd, count: Int(msgLen)) else { break }

            let msgType = body[0]
            let payload = Data(body.dropFirst())
            let response: Data

            switch msgType {
            case msgRequestIdentities:
                let identities = runBlocking { await coordinator.advertisedIdentities(for: caller) }
                var w = SSHWireWriter()
                w.writeByte(msgIdentitiesAnswer)
                w.writeUInt32(UInt32(identities.count))
                for item in identities {
                    w.writeData(item.blob)
                    w.writeString(item.comment)
                }
                response = w.data

            case msgSignRequest:
                var r = SSHWireReader(payload)
                if let keyBlob = try? r.readData(),
                   let dataToSign = try? r.readData(),
                   let flags = try? r.readUInt32(),
                   case let currentBindings = bindings,
                   let sigBlob = runBlocking({
                       await coordinator.handleSignRequest(
                           keyBlob: keyBlob,
                           dataToSign: dataToSign,
                           flags: flags,
                           caller: caller,
                           bindings: currentBindings
                       )
                   }) {
                    var w = SSHWireWriter()
                    w.writeByte(msgSignResponse)
                    w.writeData(sigBlob)
                    response = w.data
                } else {
                    response = Data([msgFailure])
                }

            case msgExtension:
                var r = SSHWireReader(payload)
                // OpenSSH PROTOCOL.agent: once a connection has been bound with isForwarding == false
                // (an authentication session), no further session-bind messages are permitted on it.
                let alreadyBoundNonForwarding = bindings.contains(where: { !$0.isForwarding })
                if !alreadyBoundNonForwarding,
                   (try? r.readString()) == SessionBinding.extensionName,
                   bindings.count < SessionBinding.maxBindingsPerConnection,
                   let binding = SessionBinding.parseAndVerify(&r) {
                    bindings.append(binding)
                    response = Data([msgSuccess])
                } else {
                    response = Data([msgFailure])
                }

            default:
                response = Data([msgFailure])
            }

            if !writePacket(fd: fd, payload: response) {
                break
            }
        }
    }

    /// Bridges a client thread into the async coordinator. Blocking on the semaphore is safe only because
    /// callers run on the dedicated client threads created in `acceptIncoming`, never on the cooperative pool.
    /// The wait is unbounded on purpose: a sign request may sit on a user approval prompt, which is always
    /// resolved (approve/deny/close, or deny-on-lock).
    private static func runBlocking<T: Sendable>(_ operation: @escaping @Sendable () async -> T) -> T {
        let box = BlockingResultBox<T>()
        let done = DispatchSemaphore(value: 0)
        Task {
            box.set(await operation())
            done.signal()
        }
        done.wait()
        return box.take()
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var total = 0
        while total < count {
            let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: total), count - total)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            total += n
        }
        return Data(buffer)
    }

    private static func writePacket(fd: Int32, payload: Data) -> Bool {
        var framed = SSHWireWriter()
        framed.writeData(payload)
        let bytes = Array(framed.data)
        var written = 0
        while written < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: written), bytes.count - written)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            written += n
        }
        return true
    }
}

private final class BlockingResultBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }

    /// Only called after the producing task has signalled, so the value is always present.
    func take() -> T {
        lock.withLock { value! }
    }
}
