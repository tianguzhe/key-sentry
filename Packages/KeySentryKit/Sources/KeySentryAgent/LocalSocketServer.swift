import Darwin
import Foundation
import KeySentryCore

/// Owner-only Unix domain socket server shared by the SSH agent and the age decryption service: exclusive
/// ownership of the path, same-user peers only, bounded concurrency and one blocking thread per client.
final class LocalSocketServer: @unchecked Sendable {
    private static let maxConcurrentClients = 64

    let socketURL: URL

    private let lock = NSLock()
    private var socketLease: ExclusiveFileLease?
    private var ownedSocket: stat?
    private var serverFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private let clients = DispatchGroup()
    private var activeClientFDs: Set<Int32> = []
    private let label: String
    private let queue: DispatchQueue
    private let serve: @Sendable (Int32) -> Void

    /// - Parameter serve: Handles one accepted client on a dedicated thread, where blocking is safe. The descriptor
    ///   is closed when it returns.
    init(socketURL: URL, label: String, serve: @escaping @Sendable (Int32) -> Void) {
        self.socketURL = socketURL
        self.label = label
        self.serve = serve
        queue = DispatchQueue(label: label, qos: .userInitiated, attributes: .concurrent)
    }

    var isRunning: Bool {
        lock.withLock { serverFD >= 0 }
    }

    func start() throws {
        lock.lock()
        defer { lock.unlock() }
        if serverFD >= 0 { return }

        let dir = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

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
        guard Self.setCloseOnExec(fd) else {
            let code = errno
            close(fd)
            throw SSHAgentError.socketCreateFailed(code)
        }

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
                  current.st_dev == existing.st_dev, current.st_ino == existing.st_ino, unlink(path) == 0
            else {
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

        // Restrict socket strictly to current user (0600); fail closed if the mode cannot be enforced.
        guard chmod(path, 0o600) == 0 else {
            let err = errno
            close(fd)
            unlink(path)
            throw SSHAgentError.socketBindFailed(err)
        }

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

    func stop() {
        let sourceToCancel = lock.withLock {
            let source = acceptSource
            acceptSource = nil
            serverFD = -1
            // A descriptor cannot be unregistered, closed and reused during shutdown.
            for fd in activeClientFDs { _ = Darwin.shutdown(fd, SHUT_RDWR) }
            var current = stat()
            if let ownedSocket, lstat(socketURL.path, &current) == 0,
               current.st_dev == ownedSocket.st_dev, current.st_ino == ownedSocket.st_ino
            {
                unlink(socketURL.path)
            }
            ownedSocket = nil
            socketLease = nil
            return source
        }
        sourceToCancel?.cancel()
    }

    /// Called after pending prompts have been denied; all sign/audit callbacks finish before returning.
    func stopAndDrain() async {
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

            guard Self.setCloseOnExec(clientFD) else {
                close(clientFD)
                continue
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

            // One dedicated OS thread per client: the protocol loop blocks in read(), and clients may stay
            // connected indefinitely (ControlMaster, ForwardAgent, idle sockets). Running this on the Swift
            // cooperative pool (only ~CPU-count threads) would let a handful of idle clients starve every
            // actor in the process, including the coordinators, and freeze all signing.
            let thread = Thread { [weak self, clients, serve] in
                defer {
                    self?.unregisterClient(fd: clientFD)
                    close(clientFD)
                    clients.leave()
                }
                serve(clientFD)
            }
            thread.name = "\(label).client"
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }

    private func unregisterClient(fd: Int32) {
        lock.withLock {
            _ = activeClientFDs.remove(fd)
        }
    }

    private static func setCloseOnExec(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFD, 0)
        guard flags >= 0 else { return false }
        return fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0
    }

    /// Bridges a client thread into the async coordinator. Blocking on the semaphore is safe only because
    /// callers run on the dedicated client threads created in `acceptIncoming`, never on the cooperative pool.
    static func runBlocking<T: Sendable>(
        watching fd: Int32? = nil, _ operation: @escaping @Sendable () async -> T
    ) -> T {
        let peerEvents = fd.map { watchPeer($0) } ?? -1
        let box = BlockingResultBox<T>()
        let done = DispatchSemaphore(value: 0)
        let task = Task {
            await box.set(operation())
            done.signal()
        }
        if peerEvents >= 0 {
            defer { close(peerEvents) }
            while done.wait(timeout: .now() + .milliseconds(100)) == .timedOut {
                var event = kevent()
                var now = timespec()
                let count = kevent(peerEvents, nil, 0, &event, 1, &now)
                if (count == 1 && event.flags & UInt16(EV_EOF | EV_ERROR) != 0) || (count < 0 && errno != EINTR) {
                    task.cancel()
                    done.wait()
                    break
                }
            }
            return box.take()
        }
        done.wait()
        return box.take()
    }

    /// Watch EOF without consuming a subsequent request from the connection's protocol stream.
    private static func watchPeer(_ fd: Int32) -> Int32 {
        let events = kqueue()
        guard events >= 0 else { return -1 }
        var change = kevent(
            ident: UInt(fd), filter: Int16(EVFILT_READ), flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0, data: 0, udata: nil
        )
        guard kevent(events, &change, 1, nil, 0, nil) == 0 else {
            close(events)
            return -1
        }
        return events
    }

    static func readExact(fd: Int32, count: Int) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var total = 0
        while total < count {
            let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: total), count - total)
            }
            if n <= 0 {
                if n < 0, errno == EINTR { continue }
                return nil
            }
            total += n
        }
        return Data(buffer)
    }

    static func writePacket(fd: Int32, payload: Data) -> Bool {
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
                if n < 0, errno == EINTR { continue }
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
        lock.withLock {
            guard let value else {
                preconditionFailure("BlockingResultBox was read before its producer completed")
            }
            return value
        }
    }
}
