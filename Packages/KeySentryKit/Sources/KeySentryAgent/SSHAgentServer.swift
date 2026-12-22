import Foundation
import KeySentryCore

/// Native macOS Unix Domain Socket SSH Agent Server (RFC draft-miller-ssh-agent).
public final class SSHAgentServer: Sendable {
    private static let msgFailure: UInt8 = 5
    private static let msgRequestIdentities: UInt8 = 11
    private static let msgIdentitiesAnswer: UInt8 = 12
    private static let msgSignRequest: UInt8 = 13
    private static let msgSignResponse: UInt8 = 14
    private static let msgSuccess: UInt8 = 6
    private static let msgExtension: UInt8 = 27

    public let coordinator: SSHAgentCoordinator
    private let server: LocalSocketServer

    public init(socketURL: URL = KeySentryPaths.agentSocketURL, coordinator: SSHAgentCoordinator = SSHAgentCoordinator()) {
        self.coordinator = coordinator
        server = LocalSocketServer(socketURL: socketURL, label: "app.keysentry.ssh-agent") { fd in
            Self.serveClient(fd: fd, caller: ProcessInspector.inspect(socketFD: fd), coordinator: coordinator)
        }
    }

    public var socketURL: URL { server.socketURL }
    public var isRunning: Bool { server.isRunning }

    public func start() throws { try server.start() }
    public func stop() { server.stop() }

    /// Called after pending prompts have been denied; all sign/audit callbacks finish before returning.
    public func stopAndDrain() async { await server.stopAndDrain() }

    private static func serveClient(fd: Int32, caller: AgentCallerInfo, coordinator: SSHAgentCoordinator) {
        // Session bindings are per connection: OpenSSH binds each agent connection before using it.
        var bindings: [SessionBinding] = []
        while true {
            guard let lenBytes = LocalSocketServer.readExact(fd: fd, count: 4) else { break }
            let msgLen = (UInt32(lenBytes[0]) << 24)
                | (UInt32(lenBytes[1]) << 16)
                | (UInt32(lenBytes[2]) << 8)
                | UInt32(lenBytes[3])
            guard msgLen >= 1, msgLen <= 1_048_576, let body = LocalSocketServer.readExact(fd: fd, count: Int(msgLen)) else { break }

            let msgType = body[0]
            let payload = Data(body.dropFirst())
            let response: Data

            switch msgType {
            case msgRequestIdentities:
                let currentBindings = bindings
                // Watching the socket ends the unlock wait as soon as the client gives up (e.g. Ctrl-C).
                let identities = LocalSocketServer.runBlocking(watching: fd) {
                    _ = await coordinator.awaitUnlock(for: caller, bindings: currentBindings)
                    return await coordinator.advertisedIdentities(for: caller, bindings: currentBindings)
                }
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
                   let flags = try? r.readUInt32(), r.remaining == 0,
                   case let currentBindings = bindings,
                   let sigBlob = LocalSocketServer.runBlocking(watching: fd, {
                       await coordinator.handleSignRequest(
                           keyBlob: keyBlob,
                           dataToSign: dataToSign,
                           flags: flags,
                           caller: caller,
                           bindings: currentBindings
                       )
                   })
                {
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
                   let binding = SessionBinding.parseAndVerify(&r)
                {
                    bindings.append(binding)
                    response = Data([msgSuccess])
                } else {
                    response = Data([msgFailure])
                }

            default:
                response = Data([msgFailure])
            }

            if !LocalSocketServer.writePacket(fd: fd, payload: response) {
                break
            }
        }
    }
}
