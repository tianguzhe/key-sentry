import Foundation

/// Consecutive audit entries that differ only in time, shown as one row ("拉取代码 · 18 次") so that routine background
/// traffic does not bury refusals and unfamiliar programs. Presentation only: stored entries are never merged.
public struct SigningAuditRun: Sendable, Identifiable {
    /// Newest first, never empty.
    public let entries: [SigningAuditEntry]
    /// The oldest entry's ID, so a run keeps its identity while new entries join at the front.
    public var id: UUID { entries[entries.count - 1].id }
    public var latest: SigningAuditEntry { entries[0] }
    public var oldest: SigningAuditEntry { entries[entries.count - 1] }

    /// Everything that identifies a request apart from its time and process ID.
    private struct Signature: Equatable {
        let eventKind: AuditEventKind
        let keyID: UUID?
        let keyFingerprint: String
        let decision: SigningDecision
        let purpose: SigningPurpose?
        let caller: SigningCallerIdentity?
        let detail: SigningAuditDetail
    }

    /// Nil for entries that always keep their own row: refusals, forwarded requests, and approvals the user gave by
    /// hand, each of which is an event worth seeing on its own.
    private static func signature(of entry: SigningAuditEntry) -> Signature? {
        guard entry.decision == .approvedAuto || entry.decision == .approvedCached else { return nil }
        let detail = entry.parsedDetail
        guard !detail.isForwarded else { return nil }
        return Signature(eventKind: entry.eventKind, keyID: entry.keyID, keyFingerprint: entry.keyFingerprint,
                         decision: entry.decision, purpose: entry.purpose, caller: entry.verifiedCaller, detail: detail)
    }

    /// Groups neighbouring entries, never across a day boundary.
    /// - Parameters:
    ///   - entries: newest first, as stored.
    ///   - limit: stops after this many runs, so a short list does not have to read the whole log.
    public static func runs(from entries: some Sequence<SigningAuditEntry>, limit: Int = .max,
                            calendar: Calendar = .current) -> [SigningAuditRun]
    {
        guard limit > 0 else { return [] }
        var runs: [SigningAuditRun] = []
        var current: [SigningAuditEntry] = []
        var currentSignature: Signature?
        for entry in entries {
            let signature = signature(of: entry)
            if let last = current.last, let signature, signature == currentSignature,
               calendar.isDate(last.timestamp, inSameDayAs: entry.timestamp)
            {
                current.append(entry)
                continue
            }
            if !current.isEmpty {
                runs.append(SigningAuditRun(entries: current))
                if runs.count == limit { return runs }
            }
            current = [entry]
            currentSignature = signature
        }
        if !current.isEmpty { runs.append(SigningAuditRun(entries: current)) }
        return runs
    }
}
