import Darwin
import Foundation

/// The plugin's side of `AgeAgentProtocol`.
public enum AgeAgentClient {
    public enum Failure: Error, Equatable, Sendable, LocalizedError {
        case notRunning
        case requestTooLarge
        case disconnected
        case invalidResponse
        /// `cancelFD` became readable or was closed: age itself has gone away.
        case cancelled

        public var errorDescription: String? {
            switch self {
            case .notRunning: "KeySentry 未运行，请先启动 KeySentry"
            case .requestTooLarge: "解密请求过大，KeySentry 无法处理"
            case .disconnected: "KeySentry 已断开连接，请重试"
            case .invalidResponse: "无法识别 KeySentry 的响应，请确认插件与 KeySentry 版本一致"
            case .cancelled: "解密已取消"
            }
        }
    }

    /// Sends one request and blocks until KeySentry answers. There is no client-side timeout: KeySentry bounds both
    /// the unlock and the approval wait, and closes the connection when it quits.
    ///
    /// - Parameter cancelFD: Descriptor watched while waiting (the plugin's stdin). Without it, a plugin whose age
    ///   process was killed would leave its approval prompt on screen until it times out.
    public static func send(_ request: AgeDecryptRequest, to socketURL: URL = AgeAgentProtocol.socketURL,
                            cancelFD: Int32? = nil) throws -> AgeDecryptResponse
    {
        let payload = try JSONEncoder().encode(request)
        guard payload.count <= AgeAgentProtocol.maxFrameSize else { throw Failure.requestTooLarge }
        let fd = try connect(to: socketURL.path)
        defer { close(fd) }
        try writeAll(AgeAgentProtocol.frame(payload), to: fd)
        let header = try readExact(4, from: fd, cancelFD: cancelFD)
        guard let length = AgeAgentProtocol.payloadLength(header) else { throw Failure.invalidResponse }
        let body = try readExact(length, from: fd, cancelFD: cancelFD)
        guard let response = try? JSONDecoder().decode(AgeDecryptResponse.self, from: body) else {
            throw Failure.invalidResponse
        }
        return response
    }

    private static func connect(to path: String) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw Failure.notRunning }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.notRunning }
        // Report a dropped connection as an error to age instead of dying from SIGPIPE.
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else {
            close(fd)
            throw Failure.notRunning
        }
        return fd
    }

    private static func writeAll(_ data: Data, to fd: Int32) throws {
        var remaining = data[...]
        while !remaining.isEmpty {
            let count = remaining.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { throw Failure.disconnected }
            remaining = remaining.dropFirst(count)
        }
    }

    private static func readExact(_ count: Int, from fd: Int32, cancelFD: Int32?) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: min(count, 65536))
        defer { buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        while data.count < count {
            // poll ignores negative descriptors, so -1 stands for "nothing to watch".
            var events = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                          pollfd(fd: cancelFD ?? -1, events: Int16(POLLIN), revents: 0)]
            if poll(&events, 2, -1) < 0 {
                if errno == EINTR { continue }
                throw Failure.disconnected
            }
            // age sends nothing while it waits for the plugin, so any event on its pipe means it is gone.
            if events[0].revents == 0, events[1].revents != 0 { throw Failure.cancelled }
            guard events[0].revents != 0 else { continue }
            let received = read(fd, &buffer, min(buffer.count, count - data.count))
            if received < 0, errno == EINTR { continue }
            guard received > 0 else { throw Failure.disconnected }
            data.append(contentsOf: buffer[..<received])
        }
        return data
    }
}
