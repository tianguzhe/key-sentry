import CryptoKit
import Darwin
import Foundation

private struct AuditJournalPayload: Codable, Sendable {
    let version: Int
    let vaultID: UUID
    let entries: [SigningAuditEntry]
}

private struct AuditLogPayload: Codable, Sendable {
    let version: Int
    let vaultID: UUID
    let entries: [SigningAuditEntry]
    let lastSequence: UInt64?
    let headHash: String?
}

/// The two on-disk envelope families: v1/v2 JSON (`VaultEnvelope`) and the portable binary v3 (`VaultEnvelopeV3`,
/// spec: docs/design/envelope-format-v3.md).
private enum EnvelopeFormat {
    case legacyJSON
    case v3
}

/// One encrypted file as read from disk. Readers dispatch on each file's own format, so a vault and its sidecars stay
/// readable when an interrupted migration leaves them in different formats.
private enum StoredEnvelope {
    case legacy(VaultEnvelope)
    case v3(VaultEnvelopeV3.Parsed)

    var format: EnvelopeFormat {
        switch self {
        case .legacy: .legacyJSON
        case .v3: .v3
        }
    }

    var vaultID: UUID {
        switch self {
        case let .legacy(envelope): envelope.vaultID
        case let .v3(parsed): parsed.header.vaultID
        }
    }

    var salt: Data {
        switch self {
        case let .legacy(envelope): envelope.salt
        case let .v3(parsed): parsed.header.salt
        }
    }

    var kdf: Argon2Parameters {
        switch self {
        case let .legacy(envelope): envelope.kdf
        case let .v3(parsed): parsed.header.kdf
        }
    }

    var purpose: String {
        switch self {
        case let .legacy(envelope): envelope.purpose
        case let .v3(parsed): parsed.header.purpose
        }
    }

    /// When a `.keysentry` backup was exported; nil if the file does not record it.
    var exportedAt: Date? {
        switch self {
        case let .legacy(envelope): envelope.exportedAt
        case let .v3(parsed):
            parsed.header.createdAt == 0 ? nil : Date(timeIntervalSince1970: TimeInterval(parsed.header.createdAt))
        }
    }
}

/// Everything needed to seal files for one generation of the vault key.
private struct SealContext {
    let key: SymmetricKey
    let salt: Data
    let kdf: Argon2Parameters
    let vaultID: UUID
    let format: EnvelopeFormat
}

public actor VaultStore {
    /// Maximum entries kept in the independent encrypted rolling audit log (`vault.ks.audit-log`).
    public static let maxAuditLogEntries = 2000

    public nonisolated let vaultURL: URL
    public nonisolated let auditLogURL: URL
    public nonisolated let attestationKeyURL: URL
    public let kdfParameters: Argon2Parameters

    private let auditJournalURL: URL
    private let biometricWrapURL: URL
    private var writerLease: ExclusiveFileLease?
    private var vaultID: UUID?
    private var salt: Data?
    private var activeKDF: Argon2Parameters?
    private var activeKey: SymmetricKey?
    /// Format used for every write in this session. A v1/v2 vault keeps writing v1/v2 until a master-password unlock
    /// migrates it: v3 derives from the NFC-normalized password, which a Touch ID session cannot check.
    private var activeFormat: EnvelopeFormat?
    private var payload: VaultPayload?
    private var cachedAuditLog: [SigningAuditEntry]?
    private var cachedAuditChainHead: (sequence: UInt64, hash: String)?
    private var cachedAttestationKey: AuditAttestationKeyRecord?

    /// Why the last attempt to upgrade a v1/v2 vault to v3 failed, or nil. The unlock itself still succeeds and the
    /// next master-password unlock retries, so callers only need to surface this.
    public private(set) var formatMigrationFailure: String?

    public init(vaultURL: URL = KeySentryPaths.vaultFileURL, kdfParameters: Argon2Parameters = .standard) {
        let resolvedVaultURL = vaultURL.resolvingSymlinksInPath().standardizedFileURL
        self.vaultURL = resolvedVaultURL
        auditLogURL = resolvedVaultURL.appendingPathExtension("audit-log")
        attestationKeyURL = resolvedVaultURL.appendingPathExtension("attestation-key")
        self.kdfParameters = kdfParameters
        auditJournalURL = resolvedVaultURL.appendingPathExtension("audit-journal")
        biometricWrapURL = resolvedVaultURL.appendingPathExtension("touchid")
    }

    // MARK: Touch ID unlock

    public var isBiometricUnlockEnabled: Bool {
        FileManager.default.fileExists(atPath: biometricWrapURL.path)
    }

    /// Wraps the vault key to a new Secure Enclave key. Requires an unlocked session *and* the master password,
    /// so a passer-by at an unlocked Mac cannot switch the vault to Touch ID on their own.
    public func enableBiometricUnlock(masterPassword: String, sealer: BiometricKeySealer = .secureEnclave) throws {
        guard isUnlocked else { throw VaultError.locked }
        let stored = try readStored(from: vaultURL)
        let (_, key) = try openStored(stored, password: masterPassword, purpose: "vault")
        let wrap = try BiometricKeyWrap.seal(key, vaultID: stored.vaultID, salt: stored.salt, sealer: sealer)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try AtomicFileWriter.write(encoder.encode(wrap), to: biometricWrapURL, permissions: 0o600)
    }

    public func disableBiometricUnlock() throws {
        guard isBiometricUnlockEnabled else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: biometricWrapURL)
    }

    /// Reads the wrap for the current vault. A wrap made for an earlier master password (different salt) or another
    /// vault is deleted here, before Touch ID is ever shown, and reported as `.invalidated`.
    public func biometricUnlockWrap() throws -> BiometricKeyWrap {
        guard isBiometricUnlockEnabled else { throw BiometricUnlockError.notEnabled }
        let wrap: BiometricKeyWrap
        do {
            wrap = try JSONDecoder().decode(BiometricKeyWrap.self, from: Data(contentsOf: biometricWrapURL))
        } catch {
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        let stored = try readStored(from: vaultURL)
        guard wrap.vaultID == stored.vaultID, wrap.salt == stored.salt else {
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        return wrap
    }

    /// Unlocks with a key recovered through Touch ID. The key is the same Argon2id output the master password
    /// yields, so the session is indistinguishable from a password unlock.
    public func unlock(biometricKey key: SymmetricKey) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let stored = try readStored(from: vaultURL)
        let opened: VaultPayload
        do {
            opened = try Self.decodePayload(openStored(stored, key: key, purpose: "vault"))
        } catch VaultError.invalidPasswordOrCorrupted {
            // Salt matched but the key does not open the vault: the wrap is not trustworthy, so drop it.
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        vaultID = stored.vaultID
        salt = stored.salt
        activeKDF = stored.kdf
        activeKey = key
        // No password here, so a v1/v2 vault stays v1/v2 until the next master-password unlock migrates it.
        activeFormat = stored.format
        writerLease = lease
        payload = opened
        cachedAuditLog = nil
        cachedAuditChainHead = nil
        cachedAttestationKey = nil
        return opened
    }

    public var isInitialized: Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    public var isUnlocked: Bool {
        activeKey != nil && payload != nil
    }

    /// Persists pending audit entries in a separate envelope so a failed Vault write does not lose them on restart.
    public func writeAuditJournal(_ entries: [SigningAuditEntry]) throws {
        let context = try sessionContext()
        guard entries.count <= 1000 else {
            throw VaultError.ioFailed("待保存的签名审计记录过多")
        }
        guard !entries.isEmpty else {
            try clearAuditJournal()
            return
        }
        try writeAuditJournalToDisk(entries, context: context)
    }

    private func writeAuditJournalToDisk(_ entries: [SigningAuditEntry], context: SealContext) throws {
        let payload = AuditJournalPayload(version: 1, vaultID: context.vaultID, entries: entries)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        encoder.outputFormatting = [.sortedKeys]
        try writeSealed(
            seal(encoder.encode(payload), purpose: "audit-journal", context: context),
            to: auditJournalURL,
            allowProtectedInternal: true
        )
    }

    public func readAuditJournal() throws -> [SigningAuditEntry] {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return [] }
        let stored = try readStored(from: auditJournalURL)
        guard stored.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计 journal 不属于当前保险库")
        }
        let data = try openStored(stored, key: activeKey, purpose: "audit-journal")
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        let journal = try decoder.decode(AuditJournalPayload.self, from: data)
        guard journal.version == 1, journal.vaultID == vaultID, journal.entries.count <= 1000 else {
            throw VaultError.invalidEnvelope("审计 journal 版本或大小无效")
        }
        return journal.entries
    }

    public func clearAuditJournal() throws {
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: auditJournalURL)
    }

    // MARK: Independent Rolling Audit Log & Tamper-Evident Chain

    /// Reads the independent encrypted rolling audit log (`vault.ks.audit-log`) without touching `vault.ks`.
    public func readAuditLog() throws -> [SigningAuditEntry] {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        if let cachedAuditLog { return cachedAuditLog }
        let loaded = try readAuditLogFromDisk(symmetricKey: activeKey, vaultID: vaultID)
        cachedAuditLog = loaded.entries
        cachedAuditChainHead = loaded.head
        return loaded.entries
    }

    /// Replaces the independent rolling audit log on disk, capping at `maxAuditLogEntries` without rewriting `vault.ks`.
    public func writeAuditLog(_ entries: [SigningAuditEntry]) throws {
        let context = try sessionContext()
        let normalized = Self.mergeAuditEntries([], into: entries)
        let head = Self.deriveChainHead(from: normalized)
        try writeAuditLogToDisk(normalized, head: head, context: context)
        cachedAuditLog = normalized
        cachedAuditChainHead = head
    }

    /// Prepends newly recorded audit entries (ordered oldest → newest) into the rolling encrypted audit log,
    /// stamping each new entry with a sequential tamper-evident `AuditChainLink` without re-encrypting `vault.ks`.
    @discardableResult
    public func appendAuditEntries(_ newEntries: [SigningAuditEntry]) throws -> [SigningAuditEntry] {
        let context = try sessionContext()
        let existing = try readAuditLog()
        guard !newEntries.isEmpty else { return existing }
        let (stamped, nextHead) = try stampChainLinks(
            on: newEntries,
            vaultID: context.vaultID,
            existingNewestFirst: existing,
            startingHead: cachedAuditChainHead ?? Self.deriveChainHead(from: existing)
        )
        let merged = Self.mergeAuditEntries(stamped, into: existing)
        try writeAuditLogToDisk(merged, head: nextHead, context: context)
        cachedAuditLog = merged
        cachedAuditChainHead = nextHead
        return merged
    }

    public func clearAuditLog() throws {
        cachedAuditLog = nil
        cachedAuditChainHead = nil
        guard FileManager.default.fileExists(atPath: auditLogURL.path) else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: auditLogURL)
    }

    /// Verifies the sequential hash chain of the rolling audit log for this vault.
    public func verifyAuditChain() throws -> AuditChainVerificationReport {
        guard let vaultID else { throw VaultError.locked }
        let entries = try readAuditLog()
        return AuditChainHasher.verify(entries: entries, vaultID: vaultID)
    }

    // MARK: Redacted Signed Attestation Receipts

    /// Returns the vault's public P-256 verification key for audit attestation receipts (creating the signing key on first use).
    public func attestationPublicKey(provider: AuditAttestationKeyProvider = .automatic) throws -> AuditAttestationPublicKeyInfo {
        let record = try loadOrCreateAttestationKey(provider: provider)
        let publicKey = try P256.Signing.PublicKey(x963Representation: record.publicKeyX963)
        return AuditAttestationPublicKeyInfo(
            keyID: AuditAttestationReceipt.keyID(for: record.publicKeyX963),
            publicKeyX963: record.publicKeyX963,
            publicKeyPEM: publicKey.pemRepresentation,
            isHardwareBacked: record.kind == .secureEnclave
        )
    }

    /// Issues an externally verifiable, redacted ES256 attestation receipt for an audit entry without exposing
    /// private keys, tokens, full command lines, or request bodies.
    public func issueAttestationReceipt(
        for entry: SigningAuditEntry,
        policyDigest: String? = nil,
        requestDigest: String? = nil,
        issuedAt: Date = Date(),
        provider: AuditAttestationKeyProvider = .automatic
    ) throws -> AuditAttestationReceipt {
        guard let vaultID else { throw VaultError.locked }
        let record = try loadOrCreateAttestationKey(provider: provider)
        // Prefer the persisted entry (which carries its stamped chainLink) if available.
        let resolvedEntry = (try? readAuditLog().first(where: { $0.id == entry.id })) ?? entry
        let claims = AuditAttestationClaims(
            entry: resolvedEntry,
            vaultID: vaultID,
            issuedAt: issuedAt,
            policyDigest: policyDigest,
            requestDigest: requestDigest
        )
        return try AuditAttestationKeyProvider.issueReceipt(for: claims, using: record, provider: provider)
    }

    public func clearAttestationKey() throws {
        cachedAttestationKey = nil
        guard FileManager.default.fileExists(atPath: attestationKeyURL.path) else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: attestationKeyURL)
    }

    /// Loads the rolling audit log and performs one-time migration of legacy `VaultPayload.auditLog` entries and
    /// crash-recovery `vault.ks.audit-journal` entries into `vault.ks.audit-log`.
    public func loadAndMigrateAuditLog() throws -> (entries: [SigningAuditEntry], recoveredEntries: [SigningAuditEntry]) {
        guard var current = payload, let activeKey else { throw VaultError.locked }
        let context = try sessionContext()
        let vaultID = context.vaultID
        let loaded = try readAuditLogFromDisk(symmetricKey: activeKey, vaultID: vaultID)
        let stored = loaded.entries
        let journal = try readAuditJournal()
        let legacy = current.auditLog

        let knownIDs = Set(stored.map(\.id)).union(legacy.map(\.id))
        let recovered = journal.filter { !knownIDs.contains($0.id) }
        // Preserve stored entries first, then older legacy entries, then prepend chained recovered journal entries.
        let combinedExisting = Self.mergeAuditEntries([], into: stored + legacy)
        let (stampedRecovered, nextHead) = try stampChainLinks(
            on: recovered,
            vaultID: vaultID,
            existingNewestFirst: combinedExisting,
            startingHead: loaded.head
        )
        let merged = Self.mergeAuditEntries(stampedRecovered, into: combinedExisting)

        let needsAuditLogWrite = !legacy.isEmpty || !stampedRecovered.isEmpty
        if needsAuditLogWrite {
            try writeAuditLogToDisk(merged, head: nextHead, context: context)
        }
        if !journal.isEmpty {
            try clearAuditJournal()
        }
        if !legacy.isEmpty {
            current.auditLog = []
            current.updatedAt = Date()
            try writeSealed(sealPayload(current, context: context))
            payload = current
        }
        cachedAuditLog = merged
        cachedAuditChainHead = nextHead
        return (merged, stampedRecovered)
    }

    private func loadOrCreateAttestationKey(provider: AuditAttestationKeyProvider) throws -> AuditAttestationKeyRecord {
        guard let activeKey else { throw VaultError.locked }
        let context = try sessionContext()
        if let cachedAttestationKey { return cachedAttestationKey }
        if let existing = try readAttestationKeyFromDisk(symmetricKey: activeKey, vaultID: context.vaultID) {
            cachedAttestationKey = existing
            return existing
        }
        let created = try provider.createKey(context.vaultID)
        try writeAttestationKeyToDisk(created, context: context)
        cachedAttestationKey = created
        return created
    }

    private func readAttestationKeyFromDisk(symmetricKey: SymmetricKey, vaultID: UUID) throws -> AuditAttestationKeyRecord? {
        guard FileManager.default.fileExists(atPath: attestationKeyURL.path) else { return nil }
        let stored = try readStored(from: attestationKeyURL)
        guard stored.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计签名密钥不属于当前保险库")
        }
        let data = try openStored(stored, key: symmetricKey, purpose: "attestation-key")
        let record = try JSONDecoder().decode(AuditAttestationKeyRecord.self, from: data)
        guard record.version == AuditAttestationKeyRecord.currentVersion, record.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计签名密钥版本或归属无效")
        }
        return record
    }

    private func writeAttestationKeyToDisk(_ record: AuditAttestationKeyRecord, context: SealContext) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try writeSealed(
            seal(encoder.encode(record), purpose: "attestation-key", context: context),
            to: attestationKeyURL,
            allowProtectedInternal: true
        )
    }

    private func readAuditLogFromDisk(
        symmetricKey: SymmetricKey,
        vaultID: UUID
    ) throws -> (entries: [SigningAuditEntry], head: (sequence: UInt64, hash: String)) {
        guard FileManager.default.fileExists(atPath: auditLogURL.path) else {
            return ([], (0, AuditChainLink.genesisHash))
        }
        let stored = try readStored(from: auditLogURL)
        guard stored.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计日志不属于当前保险库")
        }
        let data = try openStored(stored, key: symmetricKey, purpose: "audit-log")
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        let log = try decoder.decode(AuditLogPayload.self, from: data)
        guard log.version == 1, log.vaultID == vaultID, log.entries.count <= Self.maxAuditLogEntries else {
            throw VaultError.invalidEnvelope("审计日志版本或大小无效")
        }
        let derived = Self.deriveChainHead(from: log.entries)
        let head: (sequence: UInt64, hash: String) = if let seq = log.lastSequence, let hash = log.headHash, seq >= derived.sequence {
            (seq, hash)
        } else {
            derived
        }
        return (log.entries, head)
    }

    private func writeAuditLogToDisk(
        _ entries: [SigningAuditEntry],
        head: (sequence: UInt64, hash: String),
        context: SealContext
    ) throws {
        let logPayload = AuditLogPayload(
            version: 1,
            vaultID: context.vaultID,
            entries: Array(entries.prefix(Self.maxAuditLogEntries)),
            lastSequence: head.sequence > 0 ? head.sequence : nil,
            headHash: head.sequence > 0 ? head.hash : nil
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        encoder.outputFormatting = [.sortedKeys]
        try writeSealed(
            seal(encoder.encode(logPayload), purpose: "audit-log", context: context),
            to: auditLogURL,
            allowProtectedInternal: true
        )
    }

    private func stampChainLinks(
        on newChronological: [SigningAuditEntry],
        vaultID: UUID,
        existingNewestFirst: [SigningAuditEntry],
        startingHead: (sequence: UInt64, hash: String)
    ) throws -> (entries: [SigningAuditEntry], head: (sequence: UInt64, hash: String)) {
        var existingIDs = Set(existingNewestFirst.map(\.id))
        var sequence = startingHead.sequence
        var previousHash = sequence > 0 ? startingHead.hash : AuditChainLink.genesisHash
        var result: [SigningAuditEntry] = []
        result.reserveCapacity(newChronological.count)
        for var entry in newChronological {
            guard existingIDs.insert(entry.id).inserted else { continue }
            if entry.chainLink == nil {
                sequence += 1
                let link = try AuditChainHasher.makeLink(
                    for: entry,
                    vaultID: vaultID,
                    sequence: sequence,
                    previousHash: previousHash
                )
                entry.chainLink = link
                previousHash = link.entryHash
            } else if let existingLink = entry.chainLink, existingLink.sequence > sequence {
                sequence = existingLink.sequence
                previousHash = existingLink.entryHash
            }
            result.append(entry)
        }
        return (result, (sequence, previousHash))
    }

    private static func deriveChainHead(from entriesNewestFirst: [SigningAuditEntry]) -> (sequence: UInt64, hash: String) {
        if let link = entriesNewestFirst.compactMap(\.chainLink).max(by: { $0.sequence < $1.sequence }) {
            return (link.sequence, link.entryHash)
        }
        return (0, AuditChainLink.genesisHash)
    }

    private static func mergeAuditEntries(_ newChronological: [SigningAuditEntry], into existingNewestFirst: [SigningAuditEntry]) -> [SigningAuditEntry] {
        var seen = Set<UUID>()
        var chained: [SigningAuditEntry] = []
        var unchained: [SigningAuditEntry] = []
        for entry in newChronological.reversed() + existingNewestFirst where seen.insert(entry.id).inserted {
            if entry.chainLink != nil {
                chained.append(entry)
            } else {
                unchained.append(entry)
            }
        }
        // Chained entries stay strictly ordered by sequence descending so wall-clock adjustments cannot break chain order.
        chained.sort { ($0.chainLink?.sequence ?? 0) > ($1.chainLink?.sequence ?? 0) }
        unchained.sort { $0.timestamp > $1.timestamp }
        var combined = chained + unchained
        if combined.count > Self.maxAuditLogEntries {
            combined.removeSubrange(Self.maxAuditLogEntries...)
        }
        return combined
    }

    public func createNew(masterPassword: String) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        guard !isInitialized else { throw VaultError.alreadyExists }
        try clearAuditJournal()
        try clearAuditLog()
        try clearAttestationKey()
        try disableBiometricUnlock()
        let id = UUID()
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultEnvelopeV3.deriveMasterKey(password: masterPassword, salt: salt, kdf: kdfParameters)
        let initial = VaultPayload()
        let context = SealContext(key: key, salt: salt, kdf: kdfParameters, vaultID: id, format: .v3)
        try writeSealed(sealPayload(initial, context: context))
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        activeFormat = .v3
        writerLease = lease
        payload = initial
        cachedAuditLog = []
        cachedAuditChainHead = (0, AuditChainLink.genesisHash)
        cachedAttestationKey = nil
        return initial
    }

    /// Unlocks with the master password and, for a v1/v2 vault, upgrades it to v3 (see `migrateToV3IfNeeded`).
    /// A failed upgrade does not fail the unlock; it is reported through `formatMigrationFailure`.
    public func unlock(masterPassword: String) throws -> VaultPayload {
        let opened = try unlockWithoutMigration(masterPassword: masterPassword)
        migrateToV3IfNeeded(masterPassword: masterPassword)
        return payload ?? opened
    }

    private func unlockWithoutMigration(masterPassword: String) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let stored = try readStored(from: vaultURL)
        let (data, key) = try openStored(stored, password: masterPassword, purpose: "vault")
        let opened = try Self.decodePayload(data)
        vaultID = stored.vaultID
        salt = stored.salt
        activeKDF = stored.kdf
        activeKey = key
        activeFormat = stored.format
        writerLease = lease
        payload = opened
        cachedAuditLog = nil
        cachedAuditChainHead = nil
        cachedAttestationKey = nil
        return opened
    }

    /// Upgrades a v1/v2 vault and its sidecar files to v3 (spec §7.2, "P2 迁移规则"). Must run in a master-password
    /// session: v3 derives from NFC(password), and only the password tells whether that equals the old raw bytes.
    /// - Password already NFC (all ASCII passwords): same key and salt, files are rewritten as v3, Touch ID stays valid.
    /// - Otherwise: re-keyed with a new salt like a password change, which invalidates the Touch ID wrap.
    /// Files are replaced one by one, so a failure can leave a mix of v2 and v3 files; readers dispatch per file, and the
    /// next master-password unlock finishes the job.
    private func migrateToV3IfNeeded(masterPassword: String) {
        guard activeFormat == .legacyJSON, let activeKey, let salt, let vaultID else { return }
        do {
            try VaultEnvelopeV3.requirePortablePassword(masterPassword)
            if VaultEnvelopeV3.isNFC(masterPassword) {
                let kdf = activeKDF ?? kdfParameters
                try resealSession(
                    to: SealContext(key: activeKey, salt: salt, kdf: kdf, vaultID: vaultID, format: .v3),
                    invalidatesBiometric: false
                )
            } else {
                let newSalt = try VaultCrypto.randomBytes(16)
                let newKey = try VaultEnvelopeV3.deriveMasterKey(password: masterPassword, salt: newSalt, kdf: kdfParameters)
                try resealSession(
                    to: SealContext(key: newKey, salt: newSalt, kdf: kdfParameters, vaultID: vaultID, format: .v3),
                    invalidatesBiometric: true
                )
            }
            formatMigrationFailure = nil
        } catch {
            formatMigrationFailure = error.localizedDescription
        }
    }

    public func lock() {
        vaultID = nil
        salt = nil
        activeKDF = nil
        activeKey = nil
        activeFormat = nil
        payload = nil
        cachedAuditLog = nil
        cachedAuditChainHead = nil
        cachedAttestationKey = nil
        writerLease = nil
    }

    public func currentPayload() throws -> VaultPayload {
        guard let payload else { throw VaultError.locked }
        return payload
    }

    public func update(_ transform: @Sendable (inout VaultPayload) throws -> Void) throws -> VaultPayload {
        guard var current = payload else { throw VaultError.locked }
        let context = try sessionContext()
        try transform(&current)
        current.updatedAt = Date()
        try writeSealed(sealPayload(current, context: context))
        payload = current
        return current
    }

    /// Serialize deletion with key removal and vault locking.
    public func removeMigratedFile(at url: URL, snapshot: KeyFileSnapshot, fingerprint: String,
                                   validateConfiguration: @Sendable () throws -> Void = {}) throws
    {
        guard let payload else { throw VaultError.locked }
        guard payload.keys.contains(where: { $0.fingerprintSHA256 == fingerprint }) else {
            throw VaultError.ioFailed("保险库中未找到对应私钥，已保留原文件")
        }
        try validateConfiguration()
        try snapshot.remove(at: url, fingerprint: fingerprint)
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String) throws {
        // No format migration first: the re-seal below writes v3 anyway.
        _ = try unlockWithoutMigration(masterPassword: currentPassword)
        guard let vaultID else { throw VaultError.locked }
        let newSalt = try VaultCrypto.randomBytes(16)
        let newKey = try VaultEnvelopeV3.deriveMasterKey(password: newPassword, salt: newSalt, kdf: kdfParameters)
        try resealSession(
            to: SealContext(key: newKey, salt: newSalt, kdf: kdfParameters, vaultID: vaultID, format: .v3),
            invalidatesBiometric: true
        )
    }

    /// Rewrites `vault.ks` and every sidecar file under `target` (a new key, a new format, or both). Shared by password
    /// changes and the v1/v2 → v3 migration so both keep the same write order and failure behaviour.
    private func resealSession(to target: SealContext, invalidatesBiometric: Bool) throws {
        guard let current = payload, let oldKey = activeKey, let oldVaultID = vaultID else { throw VaultError.locked }
        // Read every sidecar with the old key first; each reader dispatches on the file's own format.
        let existingAuditLog = try readAuditLog()
        let existingAuditHead = cachedAuditChainHead ?? Self.deriveChainHead(from: existingAuditLog)
        let hadAuditLogFile = FileManager.default.fileExists(atPath: auditLogURL.path)
        let existingJournal = try readAuditJournal()
        let existingAttestationKey = try readAttestationKeyFromDisk(symmetricKey: oldKey, vaultID: oldVaultID)
        try writeSealed(sealPayload(current, context: target))
        // Commit the new vault credentials in memory right after `vault.ks` is replaced so a sidecar I/O failure
        // cannot leave in-memory state out of sync with the newly encrypted vault on disk.
        if invalidatesBiometric { try? disableBiometricUnlock() }
        vaultID = target.vaultID
        salt = target.salt
        activeKDF = target.kdf
        activeKey = target.key
        activeFormat = target.format
        payload = current
        cachedAuditLog = existingAuditLog
        cachedAuditChainHead = existingAuditHead
        cachedAttestationKey = existingAttestationKey
        // Re-seal sidecar encrypted files under the new master key so audit history & signer stay usable after re-unlock.
        if hadAuditLogFile || !existingAuditLog.isEmpty {
            try writeAuditLogToDisk(existingAuditLog, head: existingAuditHead, context: target)
        }
        if let existingAttestationKey {
            try writeAttestationKeyToDisk(existingAttestationKey, context: target)
        }
        if !existingJournal.isEmpty {
            try writeAuditJournalToDisk(existingJournal, context: target)
        }
    }

    public nonisolated func validateExportDestination(_ destination: URL) throws {
        let path = destination.resolvingSymlinksInPath().standardizedFileURL.path
        var item = stat()
        let exists = stat(path, &item) == 0
        for protected in [vaultURL, ExclusiveFileLease.lockURL(for: vaultURL), auditLogURL, auditJournalURL, attestationKeyURL] {
            var original = stat()
            if path == protected.path || (exists && stat(protected.path, &original) == 0
                && original.st_dev == item.st_dev && original.st_ino == item.st_ino)
            {
                throw VaultError.protectedDestination
            }
        }
    }

    /// Exports the entire vault (or selected keys/hosts) as a high-strength `.keysentry` encrypted bundle.
    public func exportEncryptedBundle(
        to destinationURL: URL,
        exportPassword: String,
        selectedKeyIDs: Set<UUID>? = nil
    ) throws {
        guard let current = payload, let vaultID else { throw VaultError.locked }
        try validateExportDestination(destinationURL)
        var exportPayload = current
        exportPayload.verifiedSSHIdentities = []
        if let selectedKeyIDs {
            exportPayload.keys = current.keys.filter { selectedKeyIDs.contains($0.id) }
            exportPayload.hosts = current.hosts.filter { h in
                guard let kid = h.keyID else { return false }
                return selectedKeyIDs.contains(kid)
            }
            exportPayload.gitRoutes = current.gitRoutes.filter { selectedKeyIDs.contains($0.keyID) }
            // A partial export must not carry along age secrets the user did not select.
            exportPayload.ageIdentities = current.ageIdentities.filter { selectedKeyIDs.contains($0.id) }
            exportPayload.auditLog = []
            exportPayload.rotationPlans = current.rotationPlans.filter {
                selectedKeyIDs.contains($0.oldKeyID) && selectedKeyIDs.contains($0.newKeyID)
            }
        } else {
            let rollingAudit = try readAuditLog()
            exportPayload.auditLog = Self.mergeAuditEntries([], into: rollingAudit + current.auditLog)
        }
        // Backups are always v3, independent of the vault's own format (no downgrade path; spec §7.2).
        let exportSalt = try VaultCrypto.randomBytes(16)
        let exportKey = try VaultEnvelopeV3.deriveMasterKey(password: exportPassword, salt: exportSalt, kdf: kdfParameters)
        let bundle = try VaultEnvelopeV3.seal(
            Self.encodePayload(exportPayload),
            masterKey: exportKey,
            salt: exportSalt,
            kdf: kdfParameters,
            vaultID: vaultID,
            purpose: "export",
            createdAt: UInt64(Date().timeIntervalSince1970)
        )
        try writeSealed(bundle, to: destinationURL)
    }

    /// Imports keys and hosts from an encrypted `.keysentry` bundle, deduplicating by SHA-256 fingerprint.
    /// Bundles are untrusted input: keys are re-parsed and self-tested (recomputing public blobs/fingerprints/lines),
    /// and hosts failing `ManagedHost.validate()` are dropped and listed in `BackupImportReport.failedHosts`.
    public func importEncryptedBundleWithReport(from sourceURL: URL, exportPassword: String, localSSHHosts: [ManagedHost] = []) throws -> BackupImportReport {
        guard var current = payload else { throw VaultError.locked }
        let context = try sessionContext()
        let imported = try openBackup(at: sourceURL, password: exportPassword).payload
        var report = BackupImportReport()
        _ = Self.mergeRecords(imported, into: &current, localSSHHosts: localSSHHosts, report: &report)
        current.updatedAt = Date()
        try writeSealed(sealPayload(current, context: context))
        payload = current
        return report
    }

    /// Creates a brand new vault directly from an encrypted `.keysentry` backup (migration to a new Mac).
    /// Keys are re-validated via sign/verify self-test and hosts failing `ManagedHost.validate()` are dropped.
    public func restoreNewVaultWithReport(from sourceURL: URL, exportPassword: String, newMasterPassword: String, localSSHHosts: [ManagedHost] = []) throws -> (payload: VaultPayload, report: BackupImportReport) {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        guard !isInitialized else { throw VaultError.alreadyExists }
        try clearAuditJournal()
        try clearAuditLog()
        try clearAttestationKey()
        try disableBiometricUnlock()
        let (source, sourceVaultID, sourceExportedAt) = try openBackup(at: sourceURL, password: exportPassword)
        let restoredAuditLog = Self.mergeAuditEntries([], into: source.auditLog)
        var restored = source
        restored.keys = []
        restored.hosts = []
        restored.gitRoutes = []
        restored.auditLog = []
        restored.verifiedSSHIdentities = []
        // Re-added below only after validation; never trust the bundle's copy as-is.
        restored.ageIdentities = []
        var report = BackupImportReport()
        let keyIDs = Self.mergeRecords(source, into: &restored, localSSHHosts: localSSHHosts, report: &report)
        let validHostIDs = Set(restored.hosts.map(\.id))
        restored.rotationPlans = restored.rotationPlans.compactMap { plan in
            guard let oldID = keyIDs[plan.oldKeyID], let newID = keyIDs[plan.newKeyID], oldID != newID else {
                return nil
            }
            var copy = plan
            copy.oldKeyID = oldID
            copy.newKeyID = newID
            copy.targets = plan.targets.map { t in
                var tc = t
                if let hid = tc.hostID, !validHostIDs.contains(hid) {
                    tc.hostID = nil
                }
                return tc
            }
            return copy
        }
        // Every restored key came from this bundle, so it is backed up as of the bundle's own export time.
        restored.lastBackupAt = sourceExportedAt ?? Date()
        restored.backedUpKeyIDs = Set(restored.keys.map(\.id)).union(restored.ageIdentities.map(\.id))
        let id = sourceVaultID
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultEnvelopeV3.deriveMasterKey(password: newMasterPassword, salt: salt, kdf: kdfParameters)
        let context = SealContext(key: key, salt: salt, kdf: kdfParameters, vaultID: id, format: .v3)
        try writeSealed(sealPayload(restored, context: context))
        let restoredAuditHead = Self.deriveChainHead(from: restoredAuditLog)
        if !restoredAuditLog.isEmpty {
            try writeAuditLogToDisk(restoredAuditLog, head: restoredAuditHead, context: context)
        }
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        activeFormat = .v3
        writerLease = lease
        payload = restored
        cachedAuditLog = restoredAuditLog
        cachedAuditChainHead = restoredAuditHead
        cachedAttestationKey = nil
        return (restored, report)
    }

    /// Re-parses and self-tests keys coming from an untrusted `.keysentry` bundle so spoofed fingerprints,
    /// mismatched public/private blobs, injected newlines in `publicKeyLine`, or mismatched certs cannot enter the vault.
    private static func mergeRecords(_ source: VaultPayload, into current: inout VaultPayload, localSSHHosts: [ManagedHost], report: inout BackupImportReport) -> [UUID: UUID] {
        var fingerprints: [String: UUID] = [:]
        for key in current.keys { fingerprints[key.fingerprintSHA256] = key.id }
        let originalIDs = Set(current.keys.map(\.id))
        let incomingIDs = Set(source.keys.map(\.id))
        var usedIDs = originalIDs
        var remapped: [UUID: UUID] = [:]
        for rawKey in source.keys {
            let material: ParsedPrivateKeyMaterial
            do { material = try OpenSSHKeyCodec.importPrivateKey(rawKey.privateKeyOpenSSH, passphrase: nil) }
            catch {
                report.failedKeys.append("\(rawKey.name)（\(error.localizedDescription)）")
                continue
            }
            var verifiedCert: CertificateInfo?
            if let cert = rawKey.certificate,
               let parsedCert = try? OpenSSHKeyCodec.parseCertificateLine(cert.rawCertLine),
               parsedCert.innerPublicKeyBlob == material.publicKeyBlob
            {
                verifiedCert = parsedCert.info
            }
            if rawKey.certificate != nil, verifiedCert == nil { report.notes.append("证书校验失败 · " + rawKey.name) }
            if let id = fingerprints[material.fingerprintSHA256] {
                report.duplicateKeys.append(rawKey.name)
                if let existing = current.keys.first(where: { $0.id == id }),
                   let verifiedCert, verifiedCert.rawCertBlob != existing.certificate?.rawCertBlob
                {
                    report.notes.append("「\(existing.name)」的备份证书与本机不同，已保留本机设置。请在密钥详情的「OpenSSH CA 证书」中核对并更新。")
                }
                remapped[rawKey.id] = id
                continue
            }
            let safeComment = OpenSSHKeyCodec.sanitizePublicKeyComment(rawKey.comment.isEmpty ? material.comment : rawKey.comment)
            var copy = rawKey
            copy.comment = safeComment
            copy.algorithm = material.algorithm
            copy.fingerprintSHA256 = material.fingerprintSHA256
            copy.publicKeyBlob = material.publicKeyBlob
            copy.publicKeyLine = OpenSSHKeyCodec.formatPublicKeyLine(
                keyType: material.algorithm.sshKeyType,
                blob: material.publicKeyBlob,
                comment: safeComment
            )
            copy.privateKeyOpenSSH = material.normalizedOpenSSHPEM
            copy.certificate = verifiedCert
            if usedIDs.contains(copy.id) { copy.id = UUID() }
            usedIDs.insert(copy.id)
            fingerprints[material.fingerprintSHA256] = copy.id
            remapped[rawKey.id] = copy.id
            current.keys.append(copy)
            report.addedKeys += 1
        }
        let localByAlias = Dictionary(grouping: localSSHHosts) { $0.alias.lowercased() }
        var conflictingAliases = Set<String>()
        var aliases = Set(current.hosts.map { $0.alias.lowercased() })
        var hostIDs = Set(current.hosts.map(\.id))
        for var host in source.hosts {
            do { try host.validate() }
            catch {
                report.failedHosts.append("\(host.alias)（\(error.localizedDescription)）")
                continue
            }
            let alias = host.alias.lowercased()
            if let local = localByAlias[alias]?.first(where: {
                $0.hostName.caseInsensitiveCompare(host.hostName) != .orderedSame || $0.user != host.user || $0.port != host.port
            }) {
                conflictingAliases.insert(alias)
                report.failedHosts.append("\(host.alias) · 备份 \(host.user)@\(host.hostName):\(host.port)，本机 \(local.user)@\(local.hostName):\(local.port)。已跳过此主机和密钥绑定，请在 SSH 主机页核对。")
                continue
            }
            guard aliases.insert(host.alias.lowercased()).inserted else {
                report.duplicateHosts.append(host.alias)
                continue
            }
            if let original = host.keyID {
                host.keyID = remapped[original] ?? (!incomingIDs.contains(original) && originalIDs.contains(original) ? original : nil)
                if host.keyID == nil { report.notes.append("关联密钥未恢复 · " + host.alias) }
            }
            if hostIDs.contains(host.id) { host.id = UUID() }
            hostIDs.insert(host.id)
            current.hosts.append(host)
            report.addedHosts += 1
        }
        var routeKeys = Set(current.gitRoutes.map(\.routeKey))
        for var route in source.gitRoutes {
            if conflictingAliases.contains(route.normalizedHost) {
                report.notes.append("已跳过同名主机的 Git 路径路由 · " + route.displayPattern)
                continue
            }
            guard (try? route.validate()) != nil,
                  let keyID = remapped[route.keyID] ?? (!incomingIDs.contains(route.keyID) && originalIDs.contains(route.keyID) ? route.keyID : nil),
                  routeKeys.insert(route.routeKey).inserted else { continue }
            route.keyID = keyID
            current.gitRoutes.append(route)
        }
        mergeAgeIdentities(source.ageIdentities, into: &current, report: &report)
        return remapped
    }

    /// Merges age identities from an untrusted bundle: recipients are re-derived from seeds, and duplicates are
    /// detected by recipient so the local copy (and its name and policy) wins.
    ///
    /// IDs are kept whenever possible because the ID is the plugin handle: changing it would break handle files
    /// already exported from the other Mac. A colliding ID with a different key gets a fresh ID and a note.
    private static func mergeAgeIdentities(_ incoming: [ManagedAgeIdentity], into current: inout VaultPayload,
                                           report: inout BackupImportReport)
    {
        var recipients = Set(current.ageIdentities.map(\.recipient))
        var usedIDs = Set(current.ageIdentities.map(\.id)).union(current.keys.map(\.id))
        for raw in incoming {
            let identity: ManagedAgeIdentity
            do { identity = try raw.revalidated() }
            catch {
                report.failedAgeIdentities.append("\(raw.name)（\(error.localizedDescription)）")
                continue
            }
            guard recipients.insert(identity.recipient).inserted else {
                report.duplicateAgeIdentities.append(identity.name)
                continue
            }
            var copy = identity
            if usedIDs.contains(copy.id) {
                copy.id = UUID()
                report.notes.append("「\(copy.name)」的 ID 与本机冲突，已重新分配。从另一台 Mac 导出的句柄文件对它无效，请重新导出。")
            }
            usedIDs.insert(copy.id)
            current.ageIdentities.append(copy)
            report.addedAgeIdentities += 1
        }
    }

    // MARK: Envelope I/O (v1/v2 JSON and v3 binary)

    private func sessionContext() throws -> SealContext {
        guard let activeKey, let salt, let vaultID, let activeFormat else { throw VaultError.locked }
        return SealContext(key: activeKey, salt: salt, kdf: activeKDF ?? kdfParameters, vaultID: vaultID, format: activeFormat)
    }

    /// Seals `plaintext` for `purpose` in the context's format and returns the bytes to write.
    private func seal(_ plaintext: Data, purpose: String, context: SealContext) throws -> Data {
        switch context.format {
        case .v3:
            return try VaultEnvelopeV3.seal(
                plaintext,
                masterKey: context.key,
                salt: context.salt,
                kdf: context.kdf,
                vaultID: context.vaultID,
                purpose: purpose
            )
        case .legacyJSON:
            let envelope = try VaultCrypto.sealDataWithKey(
                plaintext,
                symmetricKey: context.key,
                salt: context.salt,
                vaultID: context.vaultID,
                purpose: purpose,
                kdf: context.kdf
            )
            let encoder = JSONEncoder()
            // Frozen v1/v2 container format (its exportedAt is part of the v2 AAD): keep `.iso8601`.
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            return try encoder.encode(envelope)
        }
    }

    private func sealPayload(_ payload: VaultPayload, context: SealContext) throws -> Data {
        try seal(Self.encodePayload(payload), purpose: "vault", context: context)
    }

    /// Same plaintext encoding as `VaultCrypto.seal`, so v1/v2 and v3 vaults carry identical payload JSON.
    private static func encodePayload(_ payload: VaultPayload) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601Milliseconds
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(payload)
    }

    /// Like `VaultCrypto.openWithKey`, an undecodable payload is reported as an authentication failure.
    private static func decodePayload(_ data: Data) throws -> VaultPayload {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        do {
            return try decoder.decode(VaultPayload.self, from: data)
        } catch {
            throw VaultError.invalidPasswordOrCorrupted
        }
    }

    private func openStored(_ stored: StoredEnvelope, key: SymmetricKey, purpose: String) throws -> Data {
        switch stored {
        case let .legacy(envelope):
            try VaultCrypto.openDataWithKey(envelope: envelope, symmetricKey: key, expectedPurpose: purpose)
        case let .v3(parsed):
            try VaultEnvelopeV3.open(parsed, masterKey: key, expectedPurpose: purpose)
        }
    }

    /// v1/v2 derive from the raw password bytes, v3 from NFC(password); each file is opened by its own rule.
    private func openStored(
        _ stored: StoredEnvelope,
        password: String,
        purpose: String
    ) throws -> (data: Data, key: SymmetricKey) {
        switch stored {
        case let .legacy(envelope):
            return try VaultCrypto.openDataReturningKey(envelope: envelope, password: password, expectedPurpose: purpose)
        case let .v3(parsed):
            let opened = try VaultEnvelopeV3.open(parsed, password: password, expectedPurpose: purpose)
            return (opened.plaintext, opened.masterKey)
        }
    }

    private func writeSealed(_ data: Data, to url: URL? = nil, allowProtectedInternal: Bool = false) throws {
        if let url, !allowProtectedInternal { try validateExportDestination(url) }
        let target = url ?? vaultURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Only tighten directory permissions on our own vault directory; never chmod user-chosen export folders (e.g. ~/Desktop).
        if url == nil || dir.standardizedFileURL == vaultURL.deletingLastPathComponent().standardizedFileURL {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }
        try AtomicFileWriter.write(data, to: target, permissions: 0o600)
    }

    /// Reads one encrypted file and dispatches on its leading bytes: the v3 magic, otherwise v1/v2 JSON.
    private func readStored(from url: URL) throws -> StoredEnvelope {
        let data = try readEnvelopeData(from: url)
        if VaultEnvelopeV3.hasV3Magic(data) {
            return try .v3(VaultEnvelopeV3.parse(data))
        }
        let decoder = JSONDecoder()
        // Frozen v1/v2 container format written by older releases: keep `.iso8601`.
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try .legacy(decoder.decode(VaultEnvelope.self, from: data))
        } catch {
            // The decoder's own message is generic system English; the useful fact is that this is not our format.
            throw VaultError.invalidEnvelope("文件内容不是 KeySentry 格式")
        }
    }

    private func readEnvelopeData(from url: URL) throws -> Data {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw VaultError.vaultNotFound
        }
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw VaultError.ioFailed("无法读取保险库文件（errno \(errno)）") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG,
              info.st_size >= 0,
              info.st_size <= Int64(VaultCrypto.maxEnvelopeBytes)
        else {
            throw VaultError.invalidEnvelope("文件类型或大小超出允许范围")
        }
        let expectedSize = Int(info.st_size)
        var data = Data(capacity: expectedSize)
        while data.count <= expectedSize {
            let count = min(65536, expectedSize - data.count + 1)
            guard let chunk = try handle.read(upToCount: count), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        guard data.count == expectedSize else {
            throw VaultError.ioFailed("保险库文件在读取期间发生变化，请重试")
        }
        return data
    }

    /// Opens a `.keysentry` migration bundle (v1/v2 or v3), naming the usual mistakes (wrong file, wrong password).
    private func openBackup(at url: URL, password: String) throws -> (payload: VaultPayload, vaultID: UUID, exportedAt: Date?) {
        guard FileManager.default.fileExists(atPath: url.path) else { throw VaultError.notABackup(.missing) }
        let stored: StoredEnvelope
        do {
            stored = try readStored(from: url)
        } catch VaultError.invalidEnvelope {
            throw VaultError.notABackup(.foreignFile)
        }
        if case let .legacy(envelope) = stored, envelope.magic != VaultEnvelope.magicHeader {
            throw VaultError.notABackup(.foreignFile)
        }
        guard stored.purpose == "export" else {
            throw VaultError.notABackup(stored.purpose == "vault" ? .vaultFile : .foreignFile)
        }
        do {
            let (data, _) = try openStored(stored, password: password, purpose: "export")
            return try (Self.decodePayload(data), stored.vaultID, stored.exportedAt)
        } catch VaultError.invalidPasswordOrCorrupted {
            throw VaultError.wrongBackupPassword
        }
    }
}
