import Foundation
import KeySentryAgeWire

/// Serves decryption requests from `age-plugin-keysentry` on `~/.keysentry/age.sock`.
public final class AgeAgentServer: Sendable {
    public let coordinator: AgeAgentCoordinator
    private let server: LocalSocketServer

    public init(socketURL: URL = AgeAgentProtocol.socketURL, coordinator: AgeAgentCoordinator = AgeAgentCoordinator()) {
        self.coordinator = coordinator
        server = LocalSocketServer(socketURL: socketURL, label: "app.keysentry.age-agent") { fd in
            Self.serveClient(fd: fd, coordinator: coordinator)
        }
    }

    public var socketURL: URL { server.socketURL }
    public var isRunning: Bool { server.isRunning }

    public func start() throws { try server.start() }
    public func stop() { server.stop() }
    public func stopAndDrain() async { await server.stopAndDrain() }

    private static func serveClient(fd: Int32, coordinator: AgeAgentCoordinator) {
        guard let header = LocalSocketServer.readExact(fd: fd, count: 4),
              let length = AgeAgentProtocol.payloadLength(header),
              let body = LocalSocketServer.readExact(fd: fd, count: length) else { return }
        let response: AgeDecryptResponse
        if let request = try? JSONDecoder().decode(AgeDecryptRequest.self, from: body),
           request.version == AgeAgentProtocol.version
        {
            let caller = ProcessInspector.inspectAgePlugin(socketFD: fd)
            // Watching the socket withdraws the prompt as soon as age goes away (e.g. Ctrl-C).
            response = LocalSocketServer.runBlocking(watching: fd) { await coordinator.handle(request, caller: caller) }
        } else {
            response = .failure("age-plugin-keysentry 与 KeySentry 版本不一致，请使用 KeySentry 自带的插件")
        }
        guard let payload = try? JSONEncoder().encode(response) else { return }
        _ = LocalSocketServer.writePacket(fd: fd, payload: payload)
    }
}
