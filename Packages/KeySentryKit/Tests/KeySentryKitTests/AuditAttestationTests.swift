import CryptoKit
import Foundation
import KeySentryCore
import XCTest

final class AuditAttestationTests: XCTestCase {
    private func makeTempDir(_ label: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("keysentry-\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func makeEntry(
        index: Int,
        timestamp: Date,
        eventKind: AuditEventKind = .sshSigning,
        decision: SigningDecision = .approvedOnce,
        targetHost: String? = "root@prod.example",
        callerPath: String = "/usr/bin/ssh root@prod.example"
    ) -> SigningAuditEntry {
        SigningAuditEntry(
            timestamp: timestamp,
            eventKind: eventKind,
            keyID: nil,
            keyName: "prod-key-\(index)",
            keyFingerprint: "SHA256:fp-\(index)",
            callerProcess: eventKind == .secretBroker ? "ks-mcp" : "ssh",
            callerPath: callerPath,
            callerChain: "ssh ← zsh · \(callerPath)",
            callerPID: Int32(200 + index),
            decision: decision,
            targetHost: targetHost,
            purpose: eventKind == .sshSigning ? .sshLogin : nil,
            verifiedCaller: SigningCallerIdentity(identifier: "com.apple.openssh", teamIdentifier: "APPLE", codeHash: Data([0xAA, 0xBB]))
        )
    }

    func testAuditChainStampsSequentialLinksAndSurvivesRollingWindowTruncation() async throws {
        let dir = try makeTempDir("audit-chain-rolling")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")

        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let total = VaultStore.maxAuditLogEntries + 30
        let initialBatch = (0 ..< total).map { i in
            makeEntry(index: i, timestamp: base.addingTimeInterval(TimeInterval(i)))
        }
        _ = try await store.appendAuditEntries(initialBatch)

        let report1 = try await store.verifyAuditChain()
        XCTAssertTrue(report1.isValid)
        XCTAssertTrue(report1.isTruncatedWindow)
        XCTAssertEqual(report1.chainedEntries, VaultStore.maxAuditLogEntries)
        XCTAssertEqual(report1.firstSequence, 31)
        XCTAssertEqual(report1.lastSequence, UInt64(total))

        // Lock, unlock, and append two more entries; sequence numbers must continue monotonically.
        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        let nextBatch = [
            makeEntry(index: total, timestamp: base.addingTimeInterval(TimeInterval(total))),
            // Simulate a backward NTP clock step; chain ordering must still follow sequence monotonically.
            makeEntry(index: total + 1, timestamp: base.addingTimeInterval(TimeInterval(total - 60))),
        ]
        _ = try await store.appendAuditEntries(nextBatch)

        let report2 = try await store.verifyAuditChain()
        XCTAssertTrue(report2.isValid)
        XCTAssertEqual(report2.firstSequence, 33)
        XCTAssertEqual(report2.lastSequence, UInt64(total + 2))
    }

    func testAuditChainDetectsTamperingDeletionAndUnchainedInjection() throws {
        let vaultID = UUID()
        let base = Date(timeIntervalSince1970: 1_750_000_000)
        var e1 = makeEntry(index: 1, timestamp: base, decision: .deniedByUser)
        var e2 = makeEntry(index: 2, timestamp: base.addingTimeInterval(5))
        var e3 = makeEntry(index: 3, timestamp: base.addingTimeInterval(10))

        e1.chainLink = try AuditChainHasher.makeLink(for: e1, vaultID: vaultID, sequence: 1, previousHash: AuditChainLink.genesisHash)
        e2.chainLink = try AuditChainHasher.makeLink(for: e2, vaultID: vaultID, sequence: 2, previousHash: XCTUnwrap(e1.chainLink?.entryHash))
        e3.chainLink = try AuditChainHasher.makeLink(for: e3, vaultID: vaultID, sequence: 3, previousHash: XCTUnwrap(e2.chainLink?.entryHash))

        // Baseline valid chain (newest first).
        XCTAssertTrue(AuditChainHasher.verify(entries: [e3, e2, e1], vaultID: vaultID).isValid)

        // 1. Tamper with decision on e1.
        var tampered = e1
        tampered.decision = .approvedOnce
        let tamperReport = AuditChainHasher.verify(entries: [e3, e2, tampered], vaultID: vaultID)
        XCTAssertFalse(tamperReport.isValid)
        XCTAssertTrue(tamperReport.issues.contains(.entryHashMismatch(entryID: e1.id, sequence: 1)))

        // 2. Delete middle entry e2.
        let deletionReport = AuditChainHasher.verify(entries: [e3, e1], vaultID: vaultID)
        XCTAssertFalse(deletionReport.isValid)
        XCTAssertTrue(deletionReport.issues.contains(.sequenceGap(entryID: e3.id, expected: 2, actual: 3)))
        XCTAssertTrue(deletionReport.issues.contains(.brokenPreviousHash(entryID: e3.id, sequence: 3)))

        // 3. Inject an unchained entry after chained entries.
        let unchainedNew = makeEntry(index: 4, timestamp: base.addingTimeInterval(15))
        let injectionReport = AuditChainHasher.verify(entries: [unchainedNew, e3, e2, e1], vaultID: vaultID)
        XCTAssertFalse(injectionReport.isValid)
        XCTAssertTrue(injectionReport.issues.contains(.unchainedEntryAfterChain(entryID: unchainedNew.id)))
    }

    func testAuditChainAllowsLegacyUnchainedPrefixOnMigration() async throws {
        let dir = try makeTempDir("audit-chain-legacy")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests, now: { Date(timeIntervalSince1970: 1_750_000_000) })
        _ = try await store.createNew(masterPassword: "Master#Password2026")

        let base = Date(timeIntervalSince1970: 1_750_000_000)
        let legacyEntry = makeEntry(index: 1, timestamp: base)
        let recoveredEntry = makeEntry(index: 2, timestamp: base.addingTimeInterval(10))

        _ = try await store.update { $0.auditLog = [legacyEntry] }
        try await store.writeAuditJournal([recoveredEntry])

        await store.lock()
        _ = try await store.unlock(masterPassword: "Master#Password2026")
        _ = try await store.loadAndMigrateAuditLog()

        let report = try await store.verifyAuditChain()
        XCTAssertTrue(report.isValid)
        XCTAssertEqual(report.legacyUnchainedEntries, 1)
        XCTAssertEqual(report.chainedEntries, 1)
        XCTAssertEqual(report.firstSequence, 1)
        XCTAssertEqual(report.lastSequence, 1)
    }

    func testRedactedAttestationReceiptOmitsSecretsAndVerifiesExternally() async throws {
        let dir = try makeTempDir("audit-attestation")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Master#Password2026")

        let signingKey = P256.Signing.PrivateKey()
        let provider = AuditAttestationKeyProvider.software(signingKey)
        let secretToken = "ghp_SuperSecretTokenValue987654321"
        let sensitiveCommand = "/usr/bin/ssh -i /private/secret-key -o SetEnv=TOKEN=\(secretToken) root@prod.example"
        let entry = makeEntry(
            index: 1,
            timestamp: Date(timeIntervalSince1970: 1_750_000_000),
            eventKind: .secretBroker,
            targetHost: "api.github.com",
            callerPath: sensitiveCommand
        )
        let persisted = try await store.appendAuditEntries([entry])
        let storedEntry = try XCTUnwrap(persisted.first)

        let policyDigest = AuditAttestationReceipt.commitment(for: Data("policy-v1".utf8))
        let requestDigest = AuditAttestationReceipt.commitment(for: Data("{\"title\":\"demo\"}".utf8))
        let receipt = try await store.issueAttestationReceipt(
            for: storedEntry,
            policyDigest: policyDigest,
            requestDigest: requestDigest,
            provider: provider
        )
        let pubInfo = try await store.attestationPublicKey(provider: provider)
        XCTAssertFalse(pubInfo.isHardwareBacked)
        XCTAssertEqual(pubInfo.publicKeyX963, signingKey.publicKey.x963Representation)

        // Serialized receipt must not leak command line arguments or tokens.
        let encoded = try receipt.encodePrettyJSON()
        let encodedText = String(decoding: encoded, as: UTF8.self)
        let claimsText = String(decoding: receipt.claimsJSON, as: UTF8.self)
        XCTAssertFalse(encodedText.contains(secretToken))
        XCTAssertFalse(encodedText.contains("/private/secret-key"))
        XCTAssertFalse(claimsText.contains(secretToken))
        XCTAssertFalse(claimsText.contains("/private/secret-key"))

        // Decode and verify with pinned public key.
        let decoded = try AuditAttestationReceipt.decode(from: encoded)
        let claims = try decoded.verify(expectedPublicKeyX963: pubInfo.publicKeyX963)
        XCTAssertEqual(claims.eventID, storedEntry.id)
        XCTAssertEqual(claims.eventKind, .secretBroker)
        XCTAssertEqual(claims.targetSummary, "api.github.com")
        XCTAssertEqual(claims.verifiedCallerIdentifier, "com.apple.openssh")
        XCTAssertEqual(claims.verifiedCallerTeamID, "APPLE")
        XCTAssertEqual(claims.policyDigest, policyDigest)
        XCTAssertEqual(claims.requestDigest, requestDigest)
        XCTAssertEqual(claims.chainSequence, 1)
        XCTAssertEqual(claims.chainEntryHash, storedEntry.chainLink?.entryHash)

        // External verification directly via exported PEM public key.
        let pemKey = try P256.Signing.PublicKey(pemRepresentation: pubInfo.publicKeyPEM)
        let derSig = try P256.Signing.ECDSASignature(derRepresentation: decoded.signatureDER)
        XCTAssertTrue(pemKey.isValidSignature(derSig, for: AuditAttestationReceipt.signingInput(for: decoded.claimsJSON)))

        // Reject wrong expected public key.
        let otherKey = P256.Signing.PrivateKey().publicKey.x963Representation
        XCTAssertThrowsError(try decoded.verify(expectedPublicKeyX963: otherKey)) { error in
            XCTAssertEqual(error as? AuditAttestationError, .untrustedSigner)
        }

        // Reject tampered claims bytes.
        var tamperedClaims = decoded.claimsJSON
        tamperedClaims[0] ^= 0x01
        let tamperedReceipt = AuditAttestationReceipt(
            version: decoded.version,
            algorithm: decoded.algorithm,
            signerKeyID: decoded.signerKeyID,
            signerPublicKeyX963: decoded.signerPublicKeyX963,
            claimsJSON: tamperedClaims,
            signatureDER: decoded.signatureDER
        )
        XCTAssertThrowsError(try tamperedReceipt.verify(expectedPublicKeyX963: pubInfo.publicKeyX963)) { error in
            XCTAssertEqual(error as? AuditAttestationError, .invalidSignature)
        }
    }

    func testChangeMasterPasswordPreservesAttestationSignerAndProtectsKeyFile() async throws {
        let dir = try makeTempDir("audit-attestation-rekey")
        let store = VaultStore(vaultURL: dir.appendingPathComponent("vault.ks"), kdfParameters: .fastForTests)
        _ = try await store.createNew(masterPassword: "Old#Password2026")

        let provider = AuditAttestationKeyProvider.software(P256.Signing.PrivateKey())
        let pubBefore = try await store.attestationPublicKey(provider: provider)
        let entry = makeEntry(index: 1, timestamp: Date(timeIntervalSince1970: 1_750_000_000))
        _ = try await store.appendAuditEntries([entry])

        XCTAssertThrowsError(try store.validateExportDestination(store.attestationKeyURL)) { error in
            XCTAssertEqual(error as? VaultError, .protectedDestination)
        }

        try await store.changeMasterPassword(currentPassword: "Old#Password2026", newPassword: "New#Password2026")
        await store.lock()
        _ = try await store.unlock(masterPassword: "New#Password2026")

        let pubAfter = try await store.attestationPublicKey(provider: provider)
        XCTAssertEqual(pubAfter.keyID, pubBefore.keyID)
        XCTAssertEqual(pubAfter.publicKeyX963, pubBefore.publicKeyX963)
        let chain = try await store.verifyAuditChain()
        XCTAssertTrue(chain.isValid)
        XCTAssertEqual(chain.chainedEntries, 1)
    }
}
