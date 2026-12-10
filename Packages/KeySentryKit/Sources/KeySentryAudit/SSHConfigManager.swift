import Foundation
import KeySentryCore

public struct ParsedSSHHostEntry: Sendable, Equatable, Identifiable {
    public var id: String { alias }
    public var alias: String
    public var hostName: String
    public var user: String
    public var port: Int
    public var identityFile: String?
    public var serverAliveInterval: Int
    public var serverAliveCountMax: Int

    public init(
        alias: String,
        hostName: String,
        user: String = "root",
        port: Int = 22,
        identityFile: String? = nil,
        serverAliveInterval: Int = 15,
        serverAliveCountMax: Int = 6
    ) {
        self.alias = alias
        self.hostName = hostName
        self.user = user
        self.port = port
        self.identityFile = identityFile
        self.serverAliveInterval = serverAliveInterval
        self.serverAliveCountMax = serverAliveCountMax
    }
}

/// Manages non-intrusive `~/.ssh/config.d/keysentry.conf` + single `Include` line + `.pub`-only exports.
public enum SSHConfigManager {
    private static let managedHeader = "# Managed by KeySentry — 请勿手工修改本文件（卸载时直接删除即可）"

    public static func parseExistingHosts(from configURL: URL = KeySentryPaths.sshConfigURL) -> [ParsedSSHHostEntry] {
        guard let text = try? String(contentsOf: configURL, encoding: .utf8) else { return [] }
        var entries: [ParsedSSHHostEntry] = []
        // ssh's default login user is the local account name, not root.
        let defaultUser = NSUserName()
        var currentAlias: String?
        var hostName = ""
        var user = defaultUser
        var port = 22
        var identityFile: String?
        var aliveInterval = 15
        var aliveCountMax = 6

        func flush() {
            guard let alias = currentAlias, !alias.isEmpty, alias != "*", !alias.contains("*") else { return }
            let resolvedHost = hostName.isEmpty ? alias : hostName
            entries.append(ParsedSSHHostEntry(
                alias: alias,
                hostName: resolvedHost,
                user: user,
                port: port,
                identityFile: identityFile,
                serverAliveInterval: aliveInterval,
                serverAliveCountMax: aliveCountMax
            ))
        }

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace || $0 == "=" })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let val = String(parts[1]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "host":
                flush()
                currentAlias = val.split(separator: " ").first.map(String.init)
                hostName = ""
                user = defaultUser
                port = 22
                identityFile = nil
                aliveInterval = 15
                aliveCountMax = 6
            case "hostname":
                hostName = val
            case "user":
                user = val
            case "port":
                port = Int(val) ?? 22
            case "identityfile":
                identityFile = expandTilde(val)
            case "serveraliveinterval":
                aliveInterval = Int(val) ?? 15
            case "serveralivecountmax":
                aliveCountMax = Int(val) ?? 6
            default:
                break
            }
        }
        flush()
        return entries
    }

    /// Exports ONLY public keys (`.pub` & optional `-cert.pub`) to `~/.keysentry/pub/` and writes `~/.ssh/config.d/keysentry.conf` + top-level Include.
    public static func syncManagedConfig(
        keys: [ManagedSSHKey],
        hosts: [ManagedHost],
        sshDirectory: URL = KeySentryPaths.sshDirectory,
        pubDirectory: URL = KeySentryPaths.publicKeysDirectory,
        agentSocketURL: URL = KeySentryPaths.agentSocketURL,
        enableGlobalIdentityAgent: Bool = true
    ) throws {
        // Defense in depth: hosts are rendered verbatim into ssh_config, so refuse to write anything
        // if any host could inject directives, even if an upstream entry point forgot to validate.
        for host in hosts {
            try host.validate()
        }

        let fm = FileManager.default
        let configDDir = sshDirectory.appendingPathComponent("config.d", isDirectory: true)
        let managedConfURL = configDDir.appendingPathComponent("keysentry.conf")
        // Write through symlinks: dotfile managers (stow, chezmoi, …) often link ~/.ssh/config, and an atomic
        // write to the link path would replace the link with a regular file.
        let mainConfigURL = sshDirectory.appendingPathComponent("config").resolvingSymlinksInPath()

        try fm.createDirectory(at: sshDirectory, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: sshDirectory.path)
        try fm.createDirectory(at: configDDir, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: configDDir.path)
        try fm.createDirectory(at: pubDirectory, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pubDirectory.path)

        // 1. Sync public key files ONLY (never any private key!)
        let activeKeyIDs = Set(keys.map { $0.id.uuidString })
        if let existing = try? fm.contentsOfDirectory(at: pubDirectory, includingPropertiesForKeys: nil) {
            for file in existing {
                let stem = file.lastPathComponent
                    .replacingOccurrences(of: "-cert.pub", with: "")
                    .replacingOccurrences(of: ".pub", with: "")
                if !activeKeyIDs.contains(stem) {
                    try? fm.removeItem(at: file)
                }
            }
        }

        var pubPathByKeyID: [UUID: URL] = [:]
        var certPathByKeyID: [UUID: URL] = [:]
        for key in keys {
            let pubURL = pubDirectory.appendingPathComponent("\(key.id.uuidString).pub")
            try Data((key.publicKeyLine + "\n").utf8).write(to: pubURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: pubURL.path)
            pubPathByKeyID[key.id] = pubURL

            if let cert = key.certificate, !cert.isExpired() {
                let certURL = pubDirectory.appendingPathComponent("\(key.id.uuidString)-cert.pub")
                try Data((cert.rawCertLine + "\n").utf8).write(to: certURL, options: .atomic)
                try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: certURL.path)
                certPathByKeyID[key.id] = certURL
            }
        }

        // 2. Render ~/.ssh/config.d/keysentry.conf
        var lines: [String] = [
            managedHeader,
            "# 所有私钥仅存于 KeySentry 加密保险库，磁盘仅存放公开 .pub 文件",
            "",
        ]

        let socketPath = quoteIfNeeded(agentSocketURL.path)

        for host in hosts {
            lines.append("Host \(host.alias)")
            lines.append("    HostName \(host.hostName)")
            lines.append("    User \(host.user)")
            if host.port != 22 {
                lines.append("    Port \(host.port)")
            }
            lines.append("    IdentityAgent \(socketPath)")
            if let kid = host.keyID, let pubURL = pubPathByKeyID[kid] {
                lines.append("    IdentityFile \(quoteIfNeeded(pubURL.path))")
                if let certURL = certPathByKeyID[kid] {
                    lines.append("    CertificateFile \(quoteIfNeeded(certURL.path))")
                }
                lines.append("    IdentitiesOnly yes")
            }
            if host.serverAliveInterval > 0 {
                lines.append("    ServerAliveInterval \(host.serverAliveInterval)")
                lines.append("    ServerAliveCountMax \(max(1, host.serverAliveCountMax))")
            }
            let extra = host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines)
            if !extra.isEmpty {
                for extraLine in extra.components(separatedBy: .newlines) {
                    let t = extraLine.trimmingCharacters(in: .whitespaces)
                    if !t.isEmpty { lines.append("    \(t)") }
                }
            }
            lines.append("")
        }

        if enableGlobalIdentityAgent {
            lines.append("Host *")
            lines.append("    IdentityAgent \(socketPath)")
            lines.append("")
        }

        let rendered = lines.joined(separator: "\n")
        try Data(rendered.utf8).write(to: managedConfURL, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: managedConfURL.path)

        // 3. Ensure top-level Include in ~/.ssh/config (idempotent, non-destructive)
        let includeLine = "Include \(quoteIfNeeded(managedConfURL.path))"
        var existingConfig = (try? String(contentsOf: mainConfigURL, encoding: .utf8)) ?? ""
        if !existingConfig.contains(managedConfURL.path) {
            if existingConfig.isEmpty {
                existingConfig = "\(includeLine)\n"
            } else {
                existingConfig = "\(includeLine)\n\n\(existingConfig)"
            }
            try Data(existingConfig.utf8).write(to: mainConfigURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: mainConfigURL.path)
        }
    }

    public static func isTakeoverEnabled(sshDirectory: URL = KeySentryPaths.sshDirectory) -> Bool {
        let managedConfURL = sshDirectory.appendingPathComponent("config.d/keysentry.conf")
        let mainConfigURL = sshDirectory.appendingPathComponent("config")
        guard FileManager.default.fileExists(atPath: managedConfURL.path),
              let content = try? String(contentsOf: mainConfigURL, encoding: .utf8) else {
            return false
        }
        return content.contains(managedConfURL.path)
    }

    /// Cleanly removes KeySentry's Include line and managed config file without touching user's own config.
    public static func disableTakeover(sshDirectory: URL = KeySentryPaths.sshDirectory) throws {
        let managedConfURL = sshDirectory.appendingPathComponent("config.d/keysentry.conf")
        let mainConfigURL = sshDirectory.appendingPathComponent("config").resolvingSymlinksInPath() // see syncManagedConfig
        if let content = try? String(contentsOf: mainConfigURL, encoding: .utf8) {
            let filtered = content
                .components(separatedBy: .newlines)
                .filter { !$0.contains(managedConfURL.path) }
                .joined(separator: "\n")
                .trimmingCharacters(in: .newlines)
            let final = filtered.isEmpty ? "" : filtered + "\n"
            try Data(final.utf8).write(to: mainConfigURL, options: .atomic)
        }
        try? FileManager.default.removeItem(at: managedConfURL)
    }

    private static func quoteIfNeeded(_ path: String) -> String {
        path.contains(" ") ? "\"\(path)\"" : path
    }

    private static func expandTilde(_ path: String) -> String {
        if path.hasPrefix("~/") {
            return KeySentryPaths.homeDirectory.appendingPathComponent(String(path.dropFirst(2))).path
        }
        return path
    }
}
