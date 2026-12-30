import Foundation

/// The signing log in memory, split the way it is stored: one encrypted file per day, so saving a new entry rewrites
/// only today's file.
///
/// Entries belong to the day they were saved. Later days therefore always hold later links of the hash chain, and
/// dropping the oldest day only shortens the chain from its start, which verification accepts.
struct DailyAuditLog {
    struct Day {
        /// `yyyy-MM-dd` in local time; sorts chronologically and names the file.
        let name: String
        /// Newest first.
        var entries: [SigningAuditEntry]
        /// Size when stored. May be too high after entries were removed, never too low.
        var bytes: Int

        init(name: String, entries: [SigningAuditEntry], bytes: Int) {
            self.name = name
            self.entries = entries
            self.bytes = bytes
        }

        init(name: String, entries: [SigningAuditEntry]) throws {
            try self.init(name: name, entries: entries, bytes: DailyAuditLog.encode(entries).count)
        }
    }

    /// Newest first.
    var days: [Day] = []
    var head: (sequence: UInt64, hash: String) = (0, AuditChainLink.genesisHash)
    /// Every entry found on disk when the log was loaded, including those dropped since because they expired. Tells
    /// which entries of a leftover journal were saved before.
    var loadedIDs: Set<UUID> = []

    /// Newest first.
    var entries: [SigningAuditEntry] { days.flatMap(\.entries) }

    /// Puts `entries` (newest first) on top of today's file.
    mutating func add(_ entries: [SigningAuditEntry], now: Date) throws {
        let today = Self.dayName(now)
        // The clock was set back if later days exist. Folding them into today keeps the files in chain order.
        let current = days.prefix { $0.name >= today }
        var day = try Day(name: today, entries: entries)
        day.entries += current.flatMap(\.entries)
        day.bytes += current.reduce(0) { $0 + $1.bytes }
        days = [day] + days.dropFirst(current.count)
        try dropExpired(now: now)
    }

    /// Drops whole days that are too old or exceed the limits on entries and size, then trims the newest day if it
    /// exceeds them on its own.
    mutating func dropExpired(now: Date) throws {
        let oldest = Self.oldestKeptDay(now: now), newest = days.first?.name
        var count = 0, bytes = 0
        days = Array(days.prefix { day in
            count += day.entries.count
            bytes += day.bytes
            let fits = count <= VaultStore.maxAuditLogEntries && bytes <= VaultStore.maxAuditLogBytes
            return day.name >= oldest && (fits || day.name == newest)
        })
        guard var day = days.first else { return }
        day.entries = Array(day.entries.prefix(VaultStore.maxAuditLogEntries))
        if day.bytes > VaultStore.maxAuditLogBytes {
            day = try Day(name: day.name, entries: Self.newestWithinSizeLimit(day.entries))
        }
        days[0] = day
    }

    /// The newest of `entries` (newest first) that fit into `VaultStore.maxAuditLogBytes`.
    static func newestWithinSizeLimit(_ entries: [SigningAuditEntry]) throws -> [SigningAuditEntry] {
        var bytes = 0
        return try Array(entries.prefix { entry in
            bytes += try encode([entry]).count
            return bytes <= VaultStore.maxAuditLogBytes
        })
    }

    /// Splits a log that was stored as a whole (newest first) by the day each entry was recorded.
    static func splitting(_ entries: [SigningAuditEntry], now: Date) throws -> [Day] {
        let today = dayName(now)
        var days: [(name: String, entries: [SigningAuditEntry])] = []
        for entry in entries.reversed() {
            // Never before the previous entry's day, so a past clock change cannot put days out of chain order.
            let name = max(days.last?.name ?? "", min(dayName(entry.timestamp), today))
            if days.last?.name != name { days.append((name, [])) }
            days[days.count - 1].entries.append(entry)
        }
        return try days.reversed().map { try Day(name: $0.name, entries: $0.entries.reversed()) }
    }

    /// The encoding used on disk.
    static func encode(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(value)
    }

    static func dayName(_ date: Date) -> String {
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    static func oldestKeptDay(now: Date) -> String {
        dayName(calendar.date(byAdding: .day, value: 1 - VaultStore.auditLogRetentionDays, to: now) ?? now)
    }

    private static var calendar: Calendar { Calendar(identifier: .gregorian) }
}
