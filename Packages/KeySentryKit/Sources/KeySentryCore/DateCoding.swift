import Foundation

/// Date format for every JSON document KeySentry writes: ISO 8601 in UTC with exactly three fractional digits, e.g.
/// `2026-01-01T00:00:00.123Z` — the same text JavaScript's `Date.prototype.toISOString()` produces, so other platforms
/// read and write it natively.
///
/// Why not Foundation's `.iso8601`: it drops sub-second precision, while the audit hash chain hashes milliseconds, so an
/// entry reloaded from disk no longer matched its own hash.
///
/// Constraints:
/// - The milliseconds come from `AuditChainHasher.timestampMillis` (rounded), the exact value the chain hashes.
///   `Date.ISO8601FormatStyle(includingFractionalSeconds:)` truncates instead (.1236 s → ".123"), which would
///   reintroduce the mismatch, so the fraction is formatted here.
/// - Decoding also accepts the older whole-second form and explicit UTC offsets.
/// - Frozen formats keep `.iso8601`: the v1/v2 envelope container and its AAD must stay byte-identical to what older
///   releases wrote.
enum KeySentryDateCoding {
    private static let wholeSeconds = Date.ISO8601FormatStyle(timeZone: TimeZone(identifier: "UTC")!)
    private static let parser = Date.ISO8601FormatStyle(
        includingFractionalSeconds: true,
        timeZone: TimeZone(identifier: "UTC")!
    )

    static func string(from date: Date) -> String {
        let millis = AuditChainHasher.timestampMillis(for: date)
        var (seconds, fraction) = millis.quotientAndRemainder(dividingBy: 1000)
        if fraction < 0 { // floor division for dates before 1970
            seconds -= 1
            fraction += 1000
        }
        let base = wholeSeconds.format(Date(timeIntervalSince1970: TimeInterval(seconds))) // "…:SSZ"
        return base.dropLast() + String(format: ".%03lldZ", fraction)
    }

    static func date(from string: String) -> Date? {
        try? parser.parse(string)
    }
}

extension JSONEncoder.DateEncodingStrategy {
    /// See `KeySentryDateCoding`.
    static var iso8601Milliseconds: Self {
        .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(KeySentryDateCoding.string(from: date))
        }
    }
}

extension JSONDecoder.DateDecodingStrategy {
    /// See `KeySentryDateCoding`. Accepts both millisecond and older whole-second ISO 8601 strings.
    static var iso8601Milliseconds: Self {
        .custom { decoder in
            let container = try decoder.singleValueContainer()
            let text = try container.decode(String.self)
            guard let date = KeySentryDateCoding.date(from: text) else {
                throw DecodingError.dataCorruptedError(in: container, debugDescription: "不是有效的 ISO 8601 时间：\(text)")
            }
            return date
        }
    }
}
