import Foundation
import KeySentryAudit
import KeySentryCore
import XCTest

final class SSHIncludeInstallerTests: XCTestCase {
    private var root: URL!
    private var ssh: URL { root.appendingPathComponent(".ssh", isDirectory: true) }
    private var config: URL { ssh.appendingPathComponent("config") }

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent("ks-include-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: ssh, withIntermediateDirectories: true)
        try SSHConfigManager.syncManagedConfig(keys: [], hosts: [ManagedHost(alias: "box", hostName: "box.invalid")], sshDirectory: ssh,
                                               pubDirectory: root.appendingPathComponent("pub"),
                                               agentSocketURL: root.appendingPathComponent("agent.sock"))
    }

    override func tearDown() { try? FileManager.default.removeItem(at: root) }

    private func write(_ text: String, permissions: Int = 0o644) throws {
        try Data(text.utf8).write(to: config)
        try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: config.path)
    }

    private func text(_ url: URL) throws -> String { try String(contentsOf: url, encoding: .utf8) }
    private func mode(_ url: URL) throws -> Int { try XCTUnwrap(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int) }
    private func isIncluded() -> Bool { SSHConfigManager.managedConfigStatus(sshDirectory: ssh).included }

    func testInstallBacksUpKeepsPermissionsAndRemovalRestoresEveryByte() throws {
        let original = "Host old\r\n  User me\n\n# 注释 without newline"
        try write(original)
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        XCTAssertEqual(try text(config), original, "planning must not write")

        let backup = try XCTUnwrap(SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh))
        XCTAssertEqual(try text(backup), original)
        XCTAssertEqual(try mode(backup), 0o600)
        XCTAssertEqual(try text(config), plan.changedText + "\n" + original)
        XCTAssertEqual(try mode(config), 0o644)
        XCTAssertTrue(isIncluded())
        // OpenSSH itself must accept the result and still see the user's own block.
        let resolved = try ProcessRunner.run("/usr/bin/ssh", arguments: ["-G", "-F", config.path, "old"], timeout: 5)
        XCTAssertEqual(resolved.exitCode, 0, resolved.stderr)
        XCTAssertTrue(resolved.stdout.contains("user me\n"))

        XCTAssertNil(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        let removal = try XCTUnwrap(SSHConfigManager.planIncludeRemoval(sshDirectory: ssh))
        try SSHConfigManager.applyIncludeChange(removal, sshDirectory: ssh)
        XCTAssertEqual(try text(config), original)
        XCTAssertFalse(isIncluded())
    }

    func testMissingFileIsCreatedPrivately() throws {
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        XCTAssertTrue(plan.createsFile)
        XCTAssertNil(try SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh))
        XCTAssertEqual(try mode(config), 0o600)
        XCTAssertTrue(isIncluded())
    }

    func testRefusesWhenTheFileChangedAfterThePreview() throws {
        try write("Host a\n")
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        try write("Host b\n")
        XCTAssertThrowsError(try SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh))
        XCTAssertEqual(try text(config), "Host b\n")
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: ssh.path).contains { $0.contains("backup") })
    }

    /// The added line pushes this file past the size KeySentry is willing to read, so the result cannot be verified.
    func testRestoresTheFileWhenTheResultCannotBeRead() throws {
        let original = String(repeating: "#", count: 1_048_575) + "\n"
        try write(original)
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        XCTAssertThrowsError(try SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh))
        XCTAssertTrue(try text(config) == original, "the original file must be back")
    }

    func testSymlinkedConfigStaysALink() throws {
        let real = root.appendingPathComponent("dotfiles-config")
        try Data("Host a\n".utf8).write(to: real)
        try FileManager.default.createSymbolicLink(at: config, withDestinationURL: real)
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        XCTAssertEqual(plan.fileURL.path, real.path)
        try SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: config.path), real.path)
        XCTAssertTrue(try text(real).hasPrefix(plan.changedText))
        XCTAssertTrue(isIncluded())
    }

    func testFilesManagedByOtherToolsAreRefused() throws {
        try write("Host a\n", permissions: 0o444)
        XCTAssertThrowsError(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        try FileManager.default.removeItem(at: config)
        try write("Host a\n")
        try FileManager.default.linkItem(at: config, to: root.appendingPathComponent("hardlink"))
        XCTAssertThrowsError(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        try FileManager.default.removeItem(at: config)
        try FileManager.default.createSymbolicLink(at: config, withDestinationURL: root.appendingPathComponent("missing"))
        XCTAssertThrowsError(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
    }

    func testExistingIncludesAreRecognizedByScope() throws {
        for line in ["Include config.d/keysentry.conf", "Include config.d/*.conf", "Host *\n  Include config.d/keysentry.conf"] {
            try write(line + "\n")
            XCTAssertNil(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh), line)
            XCTAssertNil(try SSHConfigManager.planIncludeRemoval(sshDirectory: ssh), "the user's own line is not ours to remove")
        }
        // Inside a Host block it only covers that host, so the global line is still needed.
        try write("Host a\n  Include config.d/keysentry.conf\n")
        let plan = try XCTUnwrap(SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
        try SSHConfigManager.applyIncludeChange(plan, sshDirectory: ssh)
        XCTAssertTrue(isIncluded())
    }

    func testIncludeIsRecognizedBeforeTheSnippetExists() throws {
        try SSHConfigManager.disableTakeover(sshDirectory: ssh)
        try write("Include config.d/keysentry.conf\n")
        XCTAssertNil(try SSHConfigManager.planIncludeInstall(sshDirectory: ssh))
    }
}
