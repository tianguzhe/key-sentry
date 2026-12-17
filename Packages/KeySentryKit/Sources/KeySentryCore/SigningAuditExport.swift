import Foundation

public enum SigningAuditExport: String, Sendable {
    case csv
    case json

    public func encode(_ entries: [SigningAuditEntry]) throws -> Data {
        switch self {
        case .json:
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            return try encoder.encode(entries)
        case .csv:
            let date = ISO8601DateFormatter()
            date.formatOptions.insert(.withFractionalSeconds)
            let header = "时间,事件类型,密钥,指纹,签名用途,结果,进程,进程 ID,已验证代码身份,目标,详细信息,命令"
            let rows = entries.map { entry in
                [
                    date.string(from: entry.timestamp), entry.eventKind.label, entry.keyName, entry.keyFingerprint,
                    entry.purpose?.label ?? "", entry.decision.label, entry.callerProcess,
                    String(entry.callerPID), entry.verifiedCaller?.label ?? "",
                    entry.resolvedTargetHost ?? "", entry.callerChain, entry.callerPath,
                ].map(Self.csvCell).joined(separator: ",")
            }
            return Data(([header] + rows).joined(separator: "\r\n").appending("\r\n").utf8)
        }
    }

    private static func csvCell(_ value: String) -> String {
        // A spreadsheet must open user-controlled names and commands as text, even after leading whitespace.
        let first = value.drop(while: \.isWhitespace).first
        let needsTextPrefix = first.map { "=+-@＝＋－＠".contains($0) } ?? false
        let escaped = value.replacingOccurrences(of: "\"", with: "\"\"")
        return "\"\(needsTextPrefix ? "'" : "")\(escaped)\""
    }
}
