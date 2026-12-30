import Foundation
import KeySentryAgeWire
@testable import KeySentryCore
import XCTest

final class AgeIdentityVaultTests: XCTestCase {
    private let master = "Master#Password2026"
    private let exportPassword = "Export#StrongPass99"

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("age-vault-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    // MARK: - Model

    func testGenerateDerivesRecipientAndHandle() throws {
        let a = try ManagedAgeIdentity.generate(name: "工作文档")
        let b = try ManagedAgeIdentity.generate(name: "工作文档")
        XCTAssertEqual(a.seed.count, 32)
        XCTAssertNotEqual(a.seed, b.seed)
        XCTAssertTrue(a.recipient.hasPrefix("age1pq1"))
        XCTAssertEqual(try AgeKeyEncoding.decodePQRecipient(a.recipient), try AgePQ.publicKey(seed: a.seed))
        XCTAssertEqual(try AgeKeyEncoding.decodePluginHandle(a.pluginHandle), a.id)
        XCTAssertEqual(a.origin, .generated)
        XCTAssertEqual(a.approvalPolicy, .alwaysAsk)

        var tampered = a
        tampered.recipient = b.recipient
        XCTAssertEqual(try tampered.revalidated().recipient, a.recipient)
    }

    // MARK: - Payload versioning

    func testPayloadVersionTracksAgeIdentities() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let plain = VaultPayload()
        let plainJSON = try JSONSerialization.jsonObject(with: encoder.encode(plain)) as? [String: Any]
        XCTAssertEqual(plainJSON?["version"] as? Int, 1, "没有 age 密钥时保持版本 1，旧版仍能打开")
        XCTAssertNil(plainJSON?["ageIdentities"])

        let identity = try ManagedAgeIdentity.generate(name: "a")
        let withAge = VaultPayload(ageIdentities: [identity])
        let data = try encoder.encode(withAge)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        XCTAssertEqual(json?["version"] as? Int, 2, "含 age 密钥时写版本 2，让旧版拒绝打开而不是静默丢弃")
        XCTAssertEqual(try decoder.decode(VaultPayload.self, from: data).ageIdentities, [identity])

        // Pre-age payloads (no field) still decode; versions above what this build knows are refused.
        let legacy = Data(#"{"version":1,"keys":[],"hosts":[]}"#.utf8)
        XCTAssertEqual(try decoder.decode(VaultPayload.self, from: legacy).ageIdentities, [])
        XCTAssertThrowsError(try decoder.decode(VaultPayload.self, from: Data(#"{"version":3}"#.utf8)))
    }

    func testBackupBookkeepingCoversAgeIdentities() throws {
        let identity = try ManagedAgeIdentity.generate(name: "a")
        var payload = VaultPayload(ageIdentities: [identity])
        XCTAssertEqual(payload.ageIdentitiesMissingFromBackup.map(\.id), [identity.id])
        payload.recordBackup(of: payload.allKeyIDs, at: Date())
        XCTAssertTrue(payload.ageIdentitiesMissingFromBackup.isEmpty)
    }

    // MARK: - Vault persistence and backups

    func testIdentitiesPersistAcrossLockAndRestoreFromBackup() async throws {
        let dir = try makeTempDir()
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: master)
        // The vault stores dates as millisecond ISO 8601 strings; a whole-second date survives the round trip exactly.
        let identity = try ManagedAgeIdentity(name: "工作文档", seed: VaultCrypto.randomBytes(32),
                                              createdAt: Date(timeIntervalSince1970: 1_766_300_000),
                                              origin: .imported(fileName: "key.txt"))
        _ = try await store.update { $0.ageIdentities.append(identity) }

        await store.lock()
        let reopened = try await store.unlock(masterPassword: master)
        XCTAssertEqual(reopened.ageIdentities, [identity])

        let bundle = dir.appendingPathComponent("b.keysentry")
        try await store.exportEncryptedBundle(to: bundle, exportPassword: exportPassword)
        let newMac = VaultStore(vaultURL: dir.appendingPathComponent("new.ks"), kdfParameters: .fastForTests)
        let restored = try await newMac.restoreNewVaultWithReport(from: bundle, exportPassword: exportPassword,
                                                                  newMasterPassword: "NewMac#MasterPass")
        XCTAssertEqual(restored.payload.ageIdentities, [identity], "ID 必须保持不变，否则已导出的句柄文件会失效")
        XCTAssertEqual(restored.report.addedAgeIdentities, 1)
        XCTAssertTrue(restored.payload.ageIdentitiesMissingFromBackup.isEmpty)
    }

    func testImportMergesValidatesAndDeduplicates() async throws {
        let dir = try makeTempDir()
        let good = try ManagedAgeIdentity.generate(name: "good")
        let shared = try ManagedAgeIdentity.generate(name: "shared")
        var spoofed = try ManagedAgeIdentity.generate(name: "spoofed")
        spoofed.recipient = good.recipient // crafted bundle: displays one recipient, decrypts for another
        var broken = try ManagedAgeIdentity.generate(name: "broken")
        broken.seed = broken.seed.prefix(31)

        let source = VaultStore(vaultURL: dir.appendingPathComponent("src.ks"), kdfParameters: .fastForTests)
        _ = try await source.createNew(masterPassword: master)
        _ = try await source.update { [good, shared, spoofed, broken] in
            $0.ageIdentities = [good, shared, spoofed, broken]
        }
        let bundle = dir.appendingPathComponent("b.keysentry")
        try await source.exportEncryptedBundle(to: bundle, exportPassword: exportPassword)

        let target = VaultStore(vaultURL: dir.appendingPathComponent("dst.ks"), kdfParameters: .fastForTests)
        _ = try await target.createNew(masterPassword: master)
        var localShared = shared
        localShared.name = "本机名称"
        _ = try await target.update { [localShared] in $0.ageIdentities = [localShared] }

        let report = try await target.importEncryptedBundleWithReport(from: bundle, exportPassword: exportPassword)
        XCTAssertEqual(report.addedAgeIdentities, 2)
        XCTAssertEqual(report.duplicateAgeIdentities, ["shared"])
        XCTAssertEqual(report.failedAgeIdentities.count, 1)
        XCTAssertTrue(report.summary.contains("age 密钥：成功 2，重复 1，失败 1"))

        let merged = try await target.currentPayload().ageIdentities
        XCTAssertEqual(merged.map(\.name), ["本机名称", "good", "spoofed"])
        let spoofedMerged = try XCTUnwrap(merged.first { $0.name == "spoofed" })
        XCTAssertEqual(spoofedMerged.recipient, try spoofed.revalidated().recipient, "公钥必须由 seed 重新推导")
        XCTAssertNotEqual(spoofedMerged.recipient, good.recipient)
    }

    func testSelectiveExportOmitsUnselectedAgeIdentities() async throws {
        let dir = try makeTempDir()
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: master)
        let kept = try ManagedAgeIdentity.generate(name: "kept")
        let other = try ManagedAgeIdentity.generate(name: "other")
        _ = try await store.update { [kept, other] in $0.ageIdentities = [kept, other] }

        let bundle = dir.appendingPathComponent("partial.keysentry")
        let exportedIDs = try await store.exportEncryptedBundle(to: bundle, exportPassword: exportPassword, selectedKeyIDs: [kept.id])
        XCTAssertEqual(exportedIDs, [kept.id])
        let newMac = VaultStore(vaultURL: dir.appendingPathComponent("new.ks"), kdfParameters: .fastForTests)
        let restored = try await newMac.restoreNewVaultWithReport(from: bundle, exportPassword: exportPassword,
                                                                  newMasterPassword: "NewMac#MasterPass")
        XCTAssertEqual(restored.payload.ageIdentities.map(\.id), [kept.id])
    }
}
