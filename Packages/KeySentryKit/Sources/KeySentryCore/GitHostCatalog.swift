import Foundation

/// Shared catalog of well-known Git SSH hosting providers used across host discovery, reverse lookup,
/// and rotation progress suggestions.
public enum GitHostCatalog {
    public struct Preset: Sendable, Equatable, Identifiable {
        public var id: String { host }
        public let alias: String
        public let label: String
        public let host: String
        public let keywords: [String]

        public init(alias: String, label: String, host: String, keywords: [String]) {
            self.alias = alias
            self.label = label
            self.host = host
            self.keywords = keywords
        }
    }

    public static let presets: [Preset] = [
        Preset(alias: "github", label: "GitHub (github.com)", host: "github.com", keywords: ["github", "gh_", "gh-"]),
        Preset(alias: "codeup", label: "阿里云效 Codeup (codeup.aliyun.com)", host: "codeup.aliyun.com", keywords: ["codeup", "aliyun"]),
        Preset(alias: "gitlab", label: "GitLab (gitlab.com)", host: "gitlab.com", keywords: ["gitlab"]),
        Preset(alias: "gitee", label: "Gitee (gitee.com)", host: "gitee.com", keywords: ["gitee"]),
        Preset(alias: "bitbucket", label: "Bitbucket (bitbucket.org)", host: "bitbucket.org", keywords: ["bitbucket"]),
        Preset(alias: "codeberg", label: "Codeberg (codeberg.org)", host: "codeberg.org", keywords: ["codeberg"]),
    ]

    /// Where a user removes an SSH key from a hosted Git account.
    public struct SSHKeySettingsGuide: Sendable, Equatable {
        public let url: URL?
        public let instruction: String
    }

    /// Only links confirmed to exist (checked against each site's 404 behavior in 2026-12); GitLab's URL could not
    /// be confirmed that way, so it gets its documented menu path instead.
    public static func sshKeySettings(forHost host: String) -> SSHKeySettingsGuide? {
        switch host.lowercased() {
        case "github.com", "ssh.github.com":
            SSHKeySettingsGuide(url: URL(string: "https://github.com/settings/keys"), instruction: "GitHub → Settings → SSH and GPG keys")
        case "bitbucket.org":
            SSHKeySettingsGuide(url: URL(string: "https://bitbucket.org/account/settings/ssh-keys/"), instruction: "Bitbucket → Personal settings → SSH keys")
        case "codeberg.org":
            SSHKeySettingsGuide(url: URL(string: "https://codeberg.org/user/settings/keys"), instruction: "Codeberg → Settings → SSH / GPG Keys")
        case "gitee.com":
            SSHKeySettingsGuide(url: URL(string: "https://gitee.com/profile/sshkeys"), instruction: "Gitee → 设置 → SSH 公钥")
        case "gitlab.com":
            SSHKeySettingsGuide(url: nil, instruction: "GitLab：头像 → Edit profile → Access → SSH keys")
        default:
            nil
        }
    }

    public static func isGitService(host: String, user: String = "") -> Bool {
        let lower = host.lowercased()
        return user.lowercased() == "git"
            || lower.contains("github.com")
            || lower.contains("gitlab.")
            || lower.contains("gitee.com")
            || lower.contains("bitbucket.org")
            || lower.contains("codeberg.org")
            || lower.contains("codeup.aliyun.com")
            || lower.contains("coding.net")
            || lower.contains("gitcode.")
            || lower.contains("git.code.tencent.com")
            || lower.contains("dev.azure.com")
            || lower.hasPrefix("git.")
    }

    public static func inferredPresets(matching text: String) -> [Preset] {
        let lower = text.lowercased()
        return presets.filter { preset in
            preset.keywords.contains { lower.contains($0) }
        }
    }

    public static func suggestedAlias(forHost host: String) -> String {
        let lower = host.lowercased()
        if let preset = presets.first(where: { $0.host == lower }) {
            return preset.alias
        }
        let cleaned = lower
            .replacingOccurrences(of: ".com", with: "")
            .replacingOccurrences(of: ".", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "_-"))
        return cleaned.isEmpty ? "host" : cleaned
    }
}
