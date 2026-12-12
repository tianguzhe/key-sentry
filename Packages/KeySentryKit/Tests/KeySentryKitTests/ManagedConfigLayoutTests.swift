import Foundation
import KeySentryAudit
import KeySentryCore
import XCTest

/// Layout of `~/.ssh/config.d/keysentry.conf`: one titled group per host, alias block followed by its address block.
final class ManagedConfigLayoutTests: XCTestCase {
    private func render(keys: [ManagedSSHKey], hosts: [ManagedHost]) throws -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ks-conf-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let sshDir = dir.appendingPathComponent(".ssh", isDirectory: true)
        try SSHConfigManager.syncManagedConfig(keys: keys, hosts: hosts, sshDirectory: sshDir,
                                               pubDirectory: dir.appendingPathComponent("pub"),
                                               agentSocketURL: dir.appendingPathComponent("agent.sock"))
        return try String(contentsOf: sshDir.appendingPathComponent("config.d/keysentry.conf"), encoding: .utf8)
    }

    private func key(named name: String) throws -> ManagedSSHKey {
        let generated = try OpenSSHKeyCodec.generateEd25519()
        return ManagedSSHKey(name: name, algorithm: generated.algorithm, fingerprintSHA256: generated.fingerprintSHA256,
                             publicKeyLine: generated.publicKeyLine, publicKeyBlob: generated.publicKeyBlob,
                             privateKeyOpenSSH: generated.normalizedOpenSSHPEM, approvalPolicy: .alwaysAsk)
    }

    func testAliasAndAddressBlocksAreGroupedUnderATitle() throws {
        let vps = try key(named: "racknerd_vps")
        let hosts = [
            ManagedHost(alias: "hk", hostName: "154.3.37.150", user: "root", port: 22222, keyID: vps.id),
            ManagedHost(alias: "us", hostName: "104.223.115.118", user: "root", port: 22, keyID: vps.id),
        ]
        let lines = try render(keys: [vps], hosts: hosts).components(separatedBy: "\n")

        func index(of line: String) throws -> Int { try XCTUnwrap(lines.firstIndex(of: line), line) }
        let hkTitle = try index(of: "# hk · root@154.3.37.150:22222 · 密钥 racknerd_vps（Ed25519）")
        let hkAlias = try index(of: "Host hk")
        let hkAddress = try index(of: "Host 154.3.37.150")
        let usAlias = try index(of: "Host us")
        let usAddress = try index(of: "Host 104.223.115.118")
        // Title, alias block, then that host's own address block, before the next host starts.
        XCTAssertEqual(hkAlias, hkTitle + 1)
        XCTAssertLessThan(hkAlias, hkAddress)
        XCTAssertLessThan(hkAddress, usAlias)
        XCTAssertLessThan(usAlias, usAddress)
        XCTAssertTrue(lines[0].hasPrefix("# Managed by KeySentry"), "ownership header must stay on the first line")
    }

    func testKeyNameCannotInjectDirectivesThroughComment() throws {
        let hostile = try key(named: "evil\nHost *\n    ProxyCommand touch /tmp/pwned")
        let rendered = try render(keys: [hostile], hosts: [ManagedHost(alias: "box", hostName: "box.invalid", keyID: hostile.id)])
        let directives = rendered.components(separatedBy: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        XCTAssertFalse(directives.contains { $0.lowercased().hasPrefix("proxycommand") }, rendered)
        XCTAssertFalse(directives.contains("Host *"), rendered)
    }
}
