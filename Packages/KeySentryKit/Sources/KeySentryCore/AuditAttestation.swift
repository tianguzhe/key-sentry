import CryptoKit
import Foundation
import Security

// MARK: - Tamper-Evident Audit Hash Chain

/// Cryptographic link binding a persisted `SigningAuditEntry` into its vault's sequential hash chain.
public struct AuditChainLink: Codable, Sendable, Equatable {
    /// 64 lowercase zero hex characters used as `previousHash` for sequence 1.
    public static let genesisHash = String(repeating: "0", count: 64)

    public let sequence: UInt64
    public let previousHash: String
    public let entryHash: String

    public init(sequence: UInt64, previousHash: String, entryHash: String) {
        self.sequence = sequence
        self.previousHash = previousHash
        self.entryHash = entryHash
    }
}

public enum AuditChainVerificationIssue: Sendable, Equatable {
    case unchainedEntryAfterChain(entryID: UUID)
    case invalidHashFormat(entryID: UUID, sequence: UInt64)
    case invalidGenesisLink(entryID: UUID)
    case sequenceGap(entryID: UUID, expected: UInt64, actual: UInt64)
    case brokenPreviousHash(entryID: UUID, sequence: UInt64)
    case entryHashMismatch(entryID: UUID, sequence: UInt64)
}

public struct AuditChainVerificationReport: Sendable, Equatable {
    public let isValid: Bool
    public let totalEntries: Int
    public let chainedEntries: Int
    public let legacyUnchainedEntries: Int
    /// True when rolling retention dropped earlier entries and verification started at `firstSequence > 1`.
    public let isTruncatedWindow: Bool
    public let firstSequence: UInt64?
    public let lastSequence: UInt64?
    public let headHash: String?
    public let issues: [AuditChainVerificationIssue]
}

public enum AuditChainHasher {
    private static let domainSeparator = Data("KeySentry-AuditChain-v1\n".utf8)

    private struct CanonicalRecord: Encodable {
        let version: Int
        let vaultID: String
        let sequence: UInt64
        let previousHash: String
        let eventID: String
        let timestampMillis: Int64
        let eventKind: String
        let keyID: String?
        let keyName: String
        let keyFingerprint: String
        let callerProcess: String
        let callerPID: Int32
        let decision: String
        let targetHost: String?
        let purpose: String?
        let verifiedCallerIdentifier: String?
        let verifiedCallerTeamID: String?
        let verifiedCallerCodeHashHex: String?
        let isForwarded: Bool
        let actionKind: String?
    }

    public static func timestampMillis(for date: Date) -> Int64 {
        Int64((date.timeIntervalSince1970 * 1000).rounded())
    }

    /// Computes the deterministic SHA-256 hex digest of an audit entry at `(sequence, previousHash)`.
    public static func computeEntryHash(
        for entry: SigningAuditEntry,
        vaultID: UUID,
        sequence: UInt64,
        previousHash: String
    ) throws -> String {
        let record = CanonicalRecord(
            version: 1,
            vaultID: vaultID.uuidString,
            sequence: sequence,
            previousHash: previousHash,
            eventID: entry.id.uuidString,
            timestampMillis: timestampMillis(for: entry.timestamp),
            eventKind: entry.eventKind.rawValue,
            keyID: entry.keyID?.uuidString,
            keyName: entry.keyName,
            keyFingerprint: entry.keyFingerprint,
            callerProcess: entry.callerProcess,
            callerPID: entry.callerPID,
            decision: entry.decision.rawValue,
            targetHost: entry.targetHost,
            purpose: entry.purpose?.rawValue,
            verifiedCallerIdentifier: entry.verifiedCaller?.identifier,
            verifiedCallerTeamID: entry.verifiedCaller?.teamIdentifier,
            verifiedCallerCodeHashHex: entry.verifiedCaller.map { hexString($0.codeHash) },
            isForwarded: entry.context?.isForwarded ?? false,
            actionKind: entry.context?.actionKind.rawValue
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payload = try encoder.encode(record)
        var hasher = SHA256()
        hasher.update(data: domainSeparator)
        hasher.update(data: payload)
        return hexString(Data(hasher.finalize()))
    }

    public static func makeLink(
        for entry: SigningAuditEntry,
        vaultID: UUID,
        sequence: UInt64,
        previousHash: String
    ) throws -> AuditChainLink {
        let entryHash = try computeEntryHash(for: entry, vaultID: vaultID, sequence: sequence, previousHash: previousHash)
        return AuditChainLink(sequence: sequence, previousHash: previousHash, entryHash: entryHash)
    }

    /// Verifies a newest-first list of audit entries for sequential continuity and tamper resistance.
    public static func verify(entries newestFirst: [SigningAuditEntry], vaultID: UUID) -> AuditChainVerificationReport {
        var issues: [AuditChainVerificationIssue] = []
        var chainedCount = 0
        var legacyUnchainedCount = 0
        var isTruncatedWindow = false
        var firstSequence: UInt64?
        var previousLink: AuditChainLink?

        for entry in newestFirst.reversed() {
            guard let link = entry.chainLink else {
                if previousLink != nil {
                    issues.append(.unchainedEntryAfterChain(entryID: entry.id))
                } else {
                    legacyUnchainedCount += 1
                }
                continue
            }

            chainedCount += 1
            if !isValidSHA256Hex(link.previousHash) || !isValidSHA256Hex(link.entryHash) {
                issues.append(.invalidHashFormat(entryID: entry.id, sequence: link.sequence))
            }

            if let prev = previousLink {
                let expectedSequence = prev.sequence + 1
                if link.sequence != expectedSequence {
                    issues.append(.sequenceGap(entryID: entry.id, expected: expectedSequence, actual: link.sequence))
                }
                if link.previousHash != prev.entryHash {
                    issues.append(.brokenPreviousHash(entryID: entry.id, sequence: link.sequence))
                }
            } else {
                firstSequence = link.sequence
                if link.sequence == 1 {
                    if link.previousHash != AuditChainLink.genesisHash {
                        issues.append(.invalidGenesisLink(entryID: entry.id))
                    }
                } else if link.sequence > 1 {
                    isTruncatedWindow = true
                    if link.previousHash == AuditChainLink.genesisHash {
                        issues.append(.brokenPreviousHash(entryID: entry.id, sequence: link.sequence))
                    }
                } else {
                    issues.append(.sequenceGap(entryID: entry.id, expected: 1, actual: link.sequence))
                }
            }

            if let recomputed = try? computeEntryHash(
                for: entry,
                vaultID: vaultID,
                sequence: link.sequence,
                previousHash: link.previousHash
            ) {
                if recomputed != link.entryHash {
                    issues.append(.entryHashMismatch(entryID: entry.id, sequence: link.sequence))
                }
            } else {
                issues.append(.entryHashMismatch(entryID: entry.id, sequence: link.sequence))
            }

            previousLink = link
        }

        return AuditChainVerificationReport(
            isValid: issues.isEmpty,
            totalEntries: newestFirst.count,
            chainedEntries: chainedCount,
            legacyUnchainedEntries: legacyUnchainedCount,
            isTruncatedWindow: isTruncatedWindow,
            firstSequence: firstSequence,
            lastSequence: previousLink?.sequence,
            headHash: previousLink?.entryHash,
            issues: issues
        )
    }

    static func isValidSHA256Hex(_ value: String) -> Bool {
        guard value.count == 64 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "0" && scalar <= "9") || (scalar >= "a" && scalar <= "f")
        }
    }

    static func hexString(_ data: Data) -> String {
        var result = String()
        result.reserveCapacity(data.count * 2)
        for byte in data {
            let hi = Int(byte >> 4)
            let lo = Int(byte & 0x0F)
            result.append(Self.hexDigits[hi])
            result.append(Self.hexDigits[lo])
        }
        return result
    }

    private static let hexDigits: [Character] = Array("0123456789abcdef")
}

// MARK: - Redacted Signed Attestation Receipts

public enum AuditAttestationError: Error, LocalizedError, Sendable, Equatable {
    case unsupportedVersion(Int)
    case unsupportedAlgorithm(String)
    case invalidPublicKey
    case signerKeyIDMismatch
    case untrustedSigner
    case invalidSignature
    case malformedClaims
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case let .unsupportedVersion(v): "不支持的审计回执版本：\(v)"
        case let .unsupportedAlgorithm(a): "不支持的审计回执签名算法：\(a)"
        case .invalidPublicKey: "审计回执中的验证公钥无效"
        case .signerKeyIDMismatch: "审计回执中的公钥标识与公钥不匹配"
        case .untrustedSigner: "审计回执的签名公钥与预期设备公钥不一致"
        case .invalidSignature: "审计回执签名校验失败，内容可能已被篡改"
        case .malformedClaims: "审计回执声明数据损坏"
        case let .signingFailed(msg): "签发审计回执失败：\(msg)"
        }
    }
}

/// Strictly redacted claims included in a signed attestation receipt.
/// Intentionally omits private keys, tokens, full command lines, raw process chains, and request/response bodies.
public struct AuditAttestationClaims: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public let version: Int
    public let issuedAt: Date
    public let vaultID: UUID
    public let eventID: UUID
    public let eventTimestampMillis: Int64
    public let eventKind: AuditEventKind
    public let decision: SigningDecision
    public let credentialLabel: String
    public let credentialFingerprint: String?
    public let purpose: SigningPurpose?
    public let actionKind: SigningAuditActionKind
    public let isForwarded: Bool
    /// Concise destination (host / repository / origin), never raw CLI arguments or query strings.
    public let targetSummary: String?
    public let verifiedCallerIdentifier: String?
    public let verifiedCallerTeamID: String?
    /// Optional SHA-256 commitment of the matched policy (proves policy version without disclosing policy rules).
    public let policyDigest: String?
    /// Optional SHA-256 commitment of the request payload (proves request binding without disclosing plaintext).
    public let requestDigest: String?
    public let chainSequence: UInt64?
    public let chainEntryHash: String?

    public init(
        entry: SigningAuditEntry,
        vaultID: UUID,
        issuedAt: Date = Date(),
        policyDigest: String? = nil,
        requestDigest: String? = nil
    ) {
        let detail = entry.parsedDetail
        version = Self.currentVersion
        self.issuedAt = issuedAt
        self.vaultID = vaultID
        eventID = entry.id
        eventTimestampMillis = AuditChainHasher.timestampMillis(for: entry.timestamp)
        eventKind = entry.eventKind
        decision = entry.decision
        credentialLabel = entry.keyName
        let fp = entry.keyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
        credentialFingerprint = fp.isEmpty ? nil : fp
        purpose = entry.purpose
        actionKind = detail.actionKind
        isForwarded = detail.isForwarded
        targetSummary = detail.primaryTarget
        verifiedCallerIdentifier = entry.verifiedCaller?.identifier
        verifiedCallerTeamID = entry.verifiedCaller?.teamIdentifier
        self.policyDigest = policyDigest
        self.requestDigest = requestDigest
        chainSequence = entry.chainLink?.sequence
        chainEntryHash = entry.chainLink?.entryHash
    }
}

/// Exportable public verification key for a vault's audit attestation signer.
public struct AuditAttestationPublicKeyInfo: Sendable, Equatable {
    public let keyID: String
    public let publicKeyX963: Data
    public let publicKeyPEM: String
    public let isHardwareBacked: Bool

    public init(keyID: String, publicKeyX963: Data, publicKeyPEM: String, isHardwareBacked: Bool) {
        self.keyID = keyID
        self.publicKeyX963 = publicKeyX963
        self.publicKeyPEM = publicKeyPEM
        self.isHardwareBacked = isHardwareBacked
    }
}

/// Self-contained, externally verifiable attestation receipt signed over the verbatim canonical `claimsJSON` bytes.
public struct AuditAttestationReceipt: Codable, Sendable, Equatable {
    public static let currentVersion = 1
    public static let algorithmName = "ES256"
    static let signatureDomainSeparator = Data("KeySentry-AuditAttestation-v1\n".utf8)

    public let version: Int
    public let algorithm: String
    public let signerKeyID: String
    public let signerPublicKeyX963: Data
    /// Exact canonical UTF-8 JSON bytes signed by the attesting key; verified verbatim without re-serializing.
    public let claimsJSON: Data
    public let signatureDER: Data

    public init(
        version: Int = AuditAttestationReceipt.currentVersion,
        algorithm: String = AuditAttestationReceipt.algorithmName,
        signerKeyID: String,
        signerPublicKeyX963: Data,
        claimsJSON: Data,
        signatureDER: Data
    ) {
        self.version = version
        self.algorithm = algorithm
        self.signerKeyID = signerKeyID
        self.signerPublicKeyX963 = signerPublicKeyX963
        self.claimsJSON = claimsJSON
        self.signatureDER = signatureDER
    }

    public static func keyID(for publicKeyX963: Data) -> String {
        AuditChainHasher.hexString(Data(SHA256.hash(data: publicKeyX963)))
    }

    public static func signingInput(for claimsJSON: Data) -> Data {
        signatureDomainSeparator + claimsJSON
    }

    /// Computes a `sha256:<hex>` commitment suitable for `policyDigest` or `requestDigest`.
    public static func commitment(for data: Data) -> String {
        "sha256:" + AuditChainHasher.hexString(Data(SHA256.hash(data: data)))
    }

    /// Verifies the receipt's signature and returns the decoded redacted claims.
    /// Pass `expectedPublicKeyX963` (the pinned KeySentry device public key) whenever verifying untrusted receipts.
    public func verify(expectedPublicKeyX963: Data? = nil) throws -> AuditAttestationClaims {
        guard version == Self.currentVersion else {
            throw AuditAttestationError.unsupportedVersion(version)
        }
        guard algorithm == Self.algorithmName else {
            throw AuditAttestationError.unsupportedAlgorithm(algorithm)
        }
        let publicKey: P256.Signing.PublicKey
        do {
            publicKey = try P256.Signing.PublicKey(x963Representation: signerPublicKeyX963)
        } catch {
            throw AuditAttestationError.invalidPublicKey
        }
        guard signerKeyID == Self.keyID(for: signerPublicKeyX963) else {
            throw AuditAttestationError.signerKeyIDMismatch
        }
        if let expectedPublicKeyX963, expectedPublicKeyX963 != signerPublicKeyX963 {
            throw AuditAttestationError.untrustedSigner
        }
        let signature: P256.Signing.ECDSASignature
        do {
            signature = try P256.Signing.ECDSASignature(derRepresentation: signatureDER)
        } catch {
            throw AuditAttestationError.invalidSignature
        }
        guard publicKey.isValidSignature(signature, for: Self.signingInput(for: claimsJSON)) else {
            throw AuditAttestationError.invalidSignature
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let claims: AuditAttestationClaims
        do {
            claims = try decoder.decode(AuditAttestationClaims.self, from: claimsJSON)
        } catch {
            throw AuditAttestationError.malformedClaims
        }
        guard claims.version == AuditAttestationClaims.currentVersion else {
            throw AuditAttestationError.unsupportedVersion(claims.version)
        }
        return claims
    }

    public func encodePrettyJSON() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(self)
    }

    public static func decode(from data: Data) throws -> AuditAttestationReceipt {
        try JSONDecoder().decode(AuditAttestationReceipt.self, from: data)
    }
}

/// Encrypted sidecar payload holding the vault's audit attestation signing key reference.
struct AuditAttestationKeyRecord: Codable, Sendable, Equatable {
    enum StorageKind: String, Codable, Sendable {
        case secureEnclave
        case software
    }

    static let currentVersion = 1

    let version: Int
    let vaultID: UUID
    let kind: StorageKind
    /// `SecureEnclave.P256.Signing.PrivateKey.dataRepresentation` for `.secureEnclave`,
    /// or `P256.Signing.PrivateKey.rawRepresentation` for `.software`.
    let keyData: Data
    let publicKeyX963: Data
}

/// Creates and uses the P-256 signing key for redacted audit attestation receipts.
/// Production prefers a non-exportable Secure Enclave key and falls back cleanly to a vault-encrypted software P-256
/// key on Macs/environments without enclave signing access; tests inject deterministic software keys.
public struct AuditAttestationKeyProvider: Sendable {
    let createKey: @Sendable (_ vaultID: UUID) throws -> AuditAttestationKeyRecord
    let sign: @Sendable (_ data: Data, _ record: AuditAttestationKeyRecord) throws -> Data

    public static let automatic = AuditAttestationKeyProvider(
        createKey: { vaultID in
            if SecureEnclave.isAvailable {
                var error: Unmanaged<CFError>?
                if let access = SecAccessControlCreateWithFlags(
                       nil,
                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                       [.privateKeyUsage],
                       &error
                   ),
                   let enclaveKey = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
                {
                    return AuditAttestationKeyRecord(
                        version: AuditAttestationKeyRecord.currentVersion,
                        vaultID: vaultID,
                        kind: .secureEnclave,
                        keyData: enclaveKey.dataRepresentation,
                        publicKeyX963: enclaveKey.publicKey.x963Representation
                    )
                }
            }
            let softwareKey = P256.Signing.PrivateKey()
            return AuditAttestationKeyRecord(
                version: AuditAttestationKeyRecord.currentVersion,
                vaultID: vaultID,
                kind: .software,
                keyData: softwareKey.rawRepresentation,
                publicKeyX963: softwareKey.publicKey.x963Representation
            )
        },
        sign: { data, record in
            switch record.kind {
            case .secureEnclave:
                do {
                    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: record.keyData)
                    return try key.signature(for: data).derRepresentation
                } catch {
                    throw AuditAttestationError.signingFailed(error.localizedDescription)
                }
            case .software:
                do {
                    let key = try P256.Signing.PrivateKey(rawRepresentation: record.keyData)
                    return try key.signature(for: data).derRepresentation
                } catch {
                    throw AuditAttestationError.signingFailed(error.localizedDescription)
                }
            }
        }
    )

    public static func software(_ key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) -> AuditAttestationKeyProvider {
        AuditAttestationKeyProvider(
            createKey: { vaultID in
                AuditAttestationKeyRecord(
                    version: AuditAttestationKeyRecord.currentVersion,
                    vaultID: vaultID,
                    kind: .software,
                    keyData: key.rawRepresentation,
                    publicKeyX963: key.publicKey.x963Representation
                )
            },
            sign: { data, record in
                do {
                    let signer = try P256.Signing.PrivateKey(rawRepresentation: record.keyData)
                    return try signer.signature(for: data).derRepresentation
                } catch {
                    throw AuditAttestationError.signingFailed(error.localizedDescription)
                }
            }
        )
    }

    static func issueReceipt(
        for claims: AuditAttestationClaims,
        using record: AuditAttestationKeyRecord,
        provider: AuditAttestationKeyProvider
    ) throws -> AuditAttestationReceipt {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let claimsJSON = try encoder.encode(claims)
        let signatureDER = try provider.sign(AuditAttestationReceipt.signingInput(for: claimsJSON), record)
        return AuditAttestationReceipt(
            version: AuditAttestationReceipt.currentVersion,
            algorithm: AuditAttestationReceipt.algorithmName,
            signerKeyID: AuditAttestationReceipt.keyID(for: record.publicKeyX963),
            signerPublicKeyX963: record.publicKeyX963,
            claimsJSON: claimsJSON,
            signatureDER: signatureDER
        )
    }
}
