import Foundation

@MainActor
public final class VaultIdleLock {
    private var task: Task<Void, Never>?

    public init() {}

    public func schedule(after delay: Duration?, lock: @escaping @MainActor () async -> Void) {
        cancel()
        guard let delay, delay > .zero else { return }
        task = Task { [weak self] in
            do {
                try await ContinuousClock().sleep(for: delay)
                try Task.checkCancellation()
                self?.task = nil
                await lock()
            } catch is CancellationError {
                // An explicit action or the end of the unlock session replaced the deadline.
            } catch {
                assertionFailure("Unexpected clock error: \(error)")
            }
        }
    }

    public func cancel() {
        task?.cancel()
        task = nil
    }
}
