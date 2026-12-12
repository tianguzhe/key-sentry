import Foundation

@MainActor
public final class VaultIdleLock {
    private var task: Task<Void, Never>?

    public init() {}

    /// Replaces any pending deadline. Both callbacks belong to this schedule only: rescheduling or `cancel()`
    /// before they run means neither fires.
    /// - Parameters:
    ///   - delay: Time until `lock` runs; `nil` or zero disables the idle lock.
    ///   - warnBefore: Lead time for `warn`. A lead longer than `delay` warns immediately instead of never, so a
    ///     short idle setting still gets its notice.
    ///   - warn: Called once before `lock`, e.g. to let the user keep the vault open.
    public func schedule(
        after delay: Duration?,
        warnBefore: Duration = .zero,
        warn: (@MainActor () -> Void)? = nil,
        lock: @escaping @MainActor () async -> Void
    ) {
        cancel()
        guard let delay, delay > .zero else { return }
        task = Task { [weak self] in
            do {
                let clock = ContinuousClock()
                let deadline = clock.now.advanced(by: delay)
                if let warn, warnBefore > .zero {
                    try await clock.sleep(until: deadline.advanced(by: .zero - min(warnBefore, delay)))
                    try Task.checkCancellation()
                    warn()
                }
                try await clock.sleep(until: deadline)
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
