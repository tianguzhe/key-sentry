import Foundation

public enum GitRouteValidationError: Error, LocalizedError, Sendable, Equatable {
    case invalidHost(String)
    case invalidPathPrefix(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidHost(value):
            "Git 主机「\(value)」不合法（请填写域名或 IP，如 github.com，不能含空白、路径或通配符）"
        case let .invalidPathPrefix(value):
            "仓库路径前缀「\(value)」不合法（请填写组织名或 组织/仓库，如 my-org 或 my-org/repo，留空表示该主机默认密钥）"
        }
    }
}

/// Routes SSH Git operations on a shared host (e.g. `github.com`) to a specific vault key based on
/// the repository namespace/path (`owner`, `group/subgroup`, or `owner/repo`), eliminating SSH host aliases.
public struct GitIdentityRoute: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: UUID
    /// Canonical host name (e.g. "github.com", "gitlab.com"). Rendered into `Host <host>` in managed ssh_config.
    public var host: String
    /// Repository path prefix without leading/trailing slashes or `.git` (e.g. "acme", "acme/team", "acme/app").
    /// Empty string means the default fallback key for this host (used for unmatched repos and `ssh -T`).
    public var pathPrefix: String
    public var keyID: UUID
    public var notes: String
    public var createdAt: Date

    private enum CodingKeys: String, CodingKey {
        case id, host, pathPrefix, keyID, notes, createdAt
    }

    public init(
        id: UUID = UUID(),
        host: String,
        pathPrefix: String = "",
        keyID: UUID,
        notes: String = "",
        createdAt: Date = Date()
    ) {
        self.id = id
        self.host = Self.normalizeHost(host)
        self.pathPrefix = Self.normalizePathPrefix(pathPrefix)
        self.keyID = keyID
        self.notes = notes
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        host = try Self.normalizeHost(c.decode(String.self, forKey: .host))
        pathPrefix = try Self.normalizePathPrefix(c.decodeIfPresent(String.self, forKey: .pathPrefix) ?? "")
        keyID = try c.decode(UUID.self, forKey: .keyID)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
    }

    public var normalizedHost: String { Self.normalizeHost(host) }
    public var normalizedPathPrefix: String { Self.normalizePathPrefix(pathPrefix) }
    public var isHostDefault: Bool { normalizedPathPrefix.isEmpty }

    /// Canonical uniqueness key so duplicate rules on the same `(host, pathPrefix)` update in place.
    public var routeKey: String {
        "\(normalizedHost)/\(normalizedPathPrefix)"
    }

    public var displayPattern: String {
        isHostDefault ? "\(normalizedHost)（默认兜底）" : "\(normalizedHost)/\(normalizedPathPrefix)"
    }

    private static let forbiddenHostChars = CharacterSet.whitespacesAndNewlines
        .union(.controlCharacters)
        .union(CharacterSet(charactersIn: "\"'\\#*?!,/:@"))

    private static let forbiddenPathChars = CharacterSet.whitespacesAndNewlines
        .union(.controlCharacters)
        .union(CharacterSet(charactersIn: "\"'\\#*?!:"))

    public static func normalizeHost(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// Normalizes a repo path or route prefix: trims quotes/slashes, strips trailing `/*` and `.git`, lowercases.
    public static func normalizePathPrefix(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("/") { s.removeFirst() }
        while s.hasSuffix("/*") { s.removeLast(2) }
        while s.hasSuffix("/") { s.removeLast() }
        if s.lowercased().hasSuffix(".git") {
            s = String(s.dropLast(4))
        }
        while s.hasSuffix("/") { s.removeLast() }
        return s.lowercased()
    }

    /// Normalizes an incoming git remote repo path from `ssh` argv (e.g. `'/Acme/Repo.git'` -> `acme/repo`).
    public static func normalizeRepoPath(_ raw: String) -> String {
        normalizePathPrefix(raw)
    }

    /// Convenience parser for user input: accepts `org`, `org/repo`, `github.com/org/repo`,
    /// `git@github.com:org/repo.git`, or `https://github.com/org/repo.git`.
    public static func parseRuleInput(_ raw: String, fallbackHost: String) -> (host: String, pathPrefix: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        guard !trimmed.isEmpty else {
            return (normalizeHost(fallbackHost), "")
        }

        // URL form: https://github.com/org/repo.git, https://github.com/org?tab=repositories,
        // https://github.com, or ssh://git@github.com:22/org/repo.git
        if let schemeRange = trimmed.range(of: "://") {
            var afterScheme = String(trimmed[schemeRange.upperBound...])
            if let qIdx = afterScheme.firstIndex(where: { $0 == "?" || $0 == "#" }) {
                afterScheme = String(afterScheme[..<qIdx])
            }
            if let slashIdx = afterScheme.firstIndex(of: "/") {
                let authority = String(afterScheme[..<slashIdx])
                let path = String(afterScheme[slashIdx...])
                let hostPart = stripUserAndPort(from: authority)
                if !hostPart.isEmpty {
                    return (normalizeHost(hostPart), normalizePathPrefix(path))
                }
            } else {
                let hostPart = stripUserAndPort(from: afterScheme)
                if !hostPart.isEmpty {
                    return (normalizeHost(hostPart), "")
                }
            }
        }

        // SCP-style git remote: git@github.com:org/repo.git
        if let colonIdx = trimmed.firstIndex(of: ":"), !trimmed[..<colonIdx].contains("/") {
            let lhs = String(trimmed[..<colonIdx])
            let rhs = String(trimmed[trimmed.index(after: colonIdx)...])
            let hostPart = stripUserAndPort(from: lhs)
            if !hostPart.isEmpty {
                return (normalizeHost(hostPart), normalizePathPrefix(rhs))
            }
        }

        // Host-prefixed shorthand: github.com/org or github.com/org/repo (first segment looks like a domain)
        if let slashIdx = trimmed.firstIndex(of: "/") {
            let first = String(trimmed[..<slashIdx])
            let rest = String(trimmed[trimmed.index(after: slashIdx)...])
            if first.contains("."), !first.hasPrefix("."), !first.hasSuffix(".") {
                return (normalizeHost(first), normalizePathPrefix(rest))
            }
        }

        return (normalizeHost(fallbackHost), normalizePathPrefix(trimmed))
    }

    /// An explicit URL port is a presentation hint; Git identity routes match across ports.
    public static func explicitPort(in input: String) -> Int? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        guard text.contains("://") else { return nil }
        return URLComponents(string: text)?.port
    }

    private static func stripUserAndPort(from authority: String) -> String {
        let withoutUser = authority.split(separator: "@", maxSplits: 1).last.map(String.init) ?? authority
        if withoutUser.hasPrefix("["), let close = withoutUser.firstIndex(of: "]") {
            return String(withoutUser[withoutUser.index(after: withoutUser.startIndex) ..< close])
        }
        return withoutUser.split(separator: ":", maxSplits: 1).first.map(String.init) ?? withoutUser
    }

    /// Validates fields before persistence or rendering `Host <host>` into `~/.ssh/config.d/keysentry.conf`.
    public func validate() throws {
        let h = normalizedHost
        guard !h.isEmpty,
              !h.hasPrefix("-"),
              h.unicodeScalars.allSatisfy({ !Self.forbiddenHostChars.contains($0) })
        else {
            throw GitRouteValidationError.invalidHost(host)
        }
        let p = normalizedPathPrefix
        if !p.isEmpty {
            guard p.unicodeScalars.allSatisfy({ !Self.forbiddenPathChars.contains($0) }) else {
                throw GitRouteValidationError.invalidPathPrefix(pathPrefix)
            }
            let segments = p.split(separator: "/", omittingEmptySubsequences: false)
            guard segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
                throw GitRouteValidationError.invalidPathPrefix(pathPrefix)
            }
        }
    }

    /// Resolves the best matching route for `(host, repoPath)`.
    /// Specificity order: deepest path segment match (`org/repo` > `org/sub` > `org`) > host default (`pathPrefix == ""`).
    /// Matches on `/` boundaries so `acme` matches `acme/app` but never `acme-corp/app`.
    public static func match(
        host: String,
        repoPath: String,
        in routes: [GitIdentityRoute]
    ) -> GitIdentityRoute? {
        let targetHost = normalizeHost(host)
        guard !targetHost.isEmpty else { return nil }
        let hostRoutes = routes.filter { $0.normalizedHost == targetHost }
        guard !hostRoutes.isEmpty else { return nil }

        let normalizedRepo = normalizeRepoPath(repoPath)
        if !normalizedRepo.isEmpty {
            var best: GitIdentityRoute?
            var bestSegments = 0
            var bestLength = 0
            for route in hostRoutes where !route.isHostDefault {
                let prefix = route.normalizedPathPrefix
                guard normalizedRepo == prefix || normalizedRepo.hasPrefix(prefix + "/") else {
                    continue
                }
                let segments = prefix.split(separator: "/").count
                if segments > bestSegments || (segments == bestSegments && prefix.count > bestLength) {
                    best = route
                    bestSegments = segments
                    bestLength = prefix.count
                }
            }
            if let best {
                return best
            }
        }
        return hostRoutes.first(where: \.isHostDefault)
    }
}
