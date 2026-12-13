import Foundation

public enum KeySentryPaths {
    public static var homeDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
    }

    public static var baseDirectory: URL {
        homeDirectory.appendingPathComponent(".keysentry", isDirectory: true)
    }

    public static var vaultFileURL: URL {
        baseDirectory.appendingPathComponent("vault.ks")
    }

    public static var agentSocketURL: URL {
        baseDirectory.appendingPathComponent("agent.sock")
    }

    public static var publicKeysDirectory: URL {
        baseDirectory.appendingPathComponent("pub", isDirectory: true)
    }

    public static var sshDirectory: URL {
        homeDirectory.appendingPathComponent(".ssh", isDirectory: true)
    }

    public static var sshConfigURL: URL {
        sshDirectory.appendingPathComponent("config")
    }

    public static var sshConfigDDirectory: URL {
        sshDirectory.appendingPathComponent("config.d", isDirectory: true)
    }
}
