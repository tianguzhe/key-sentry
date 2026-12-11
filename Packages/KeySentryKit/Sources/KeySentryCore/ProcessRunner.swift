import Foundation

public enum ProcessRunnerError: Error, LocalizedError, Sendable, Equatable {
    case timedOut(seconds: TimeInterval)

    public var errorDescription: String? {
        switch self {
        case .timedOut(let seconds): return "外部命令执行超时（\(Int(seconds.rounded(.up))) 秒），已强制终止"
        }
    }
}

/// Runs short-lived helper tools (`ssh`, `ssh-keygen`) with bounded runtime.
public enum ProcessRunner {
    public struct Output: Sendable {
        public var exitCode: Int32
        /// Raw (untrimmed) output.
        public var stdout: String
        public var stderr: String
    }

    /// Runs `executable` and returns its exit code and output.
    ///
    /// - Both pipes are drained concurrently while the child runs: waiting for exit first deadlocks as soon
    ///   as the child fills a pipe buffer (~64 KiB, e.g. `ssh -v`).
    /// - The child gets SIGTERM at `timeout`, then SIGKILL 2 s later. `ConnectTimeout` alone does not bound a
    ///   hung remote command.
    /// - Throws: `ProcessRunnerError.timedOut` if the deadline is hit, or the launch error from `Process.run()`.
    public static func run(
        _ executable: String,
        arguments: [String],
        environment: [String: String]? = nil,
        timeout: TimeInterval,
        onLaunch: (@Sendable (Int32) -> Void)? = nil
    ) throws -> Output {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        if let environment { proc.environment = environment }
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        proc.standardInput = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exited.signal() }

        try proc.run()
        onLaunch?(proc.processIdentifier)

        let outBox = DataBox()
        let errBox = DataBox()
        let readers = DispatchGroup()
        DispatchQueue.global(qos: .userInitiated).async(group: readers) {
            outBox.set(outPipe.fileHandleForReading.readDataToEndOfFile())
        }
        DispatchQueue.global(qos: .userInitiated).async(group: readers) {
            errBox.set(errPipe.fileHandleForReading.readDataToEndOfFile())
        }

        if exited.wait(timeout: .now() + timeout) == .timedOut {
            proc.terminate()
            if exited.wait(timeout: .now() + 2) == .timedOut {
                kill(proc.processIdentifier, SIGKILL)
                exited.wait()
            }
            // Grandchildren (e.g. a ProxyCommand) may still hold the pipes open; don't wait for them forever.
            _ = readers.wait(timeout: .now() + 2)
            throw ProcessRunnerError.timedOut(seconds: timeout)
        }
        _ = readers.wait(timeout: .now() + 5)
        return Output(
            exitCode: proc.terminationStatus,
            stdout: String(decoding: outBox.get(), as: UTF8.self),
            stderr: String(decoding: errBox.get(), as: UTF8.self)
        )
    }
}

private final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ newValue: Data) { lock.withLock { data = newValue } }
    func get() -> Data { lock.withLock { data } }
}
