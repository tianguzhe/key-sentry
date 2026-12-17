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
    private var payload: VaultPayload?
    private var cachedAuditLog: [SigningAuditEntry]?
    private var cachedAuditChainHead: (sequence: UInt64, hash: String)?
    private var cachedAttestationKey: AuditAttestationKeyRecord?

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
        let envelope = try readEnvelope(from: vaultURL)
        let (_, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        let wrap = try BiometricKeyWrap.seal(key, vaultID: envelope.vaultID, salt: envelope.salt, sealer: sealer)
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
        let envelope = try readEnvelope(from: vaultURL)
        guard wrap.vaultID == envelope.vaultID, wrap.salt == envelope.salt else {
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        return wrap
    }

    /// Unlocks with a key recovered through Touch ID. The key is the same Argon2id output the master password
    /// yields, so the session is indistinguishable from a password unlock.
    public func unlock(biometricKey key: SymmetricKey) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let envelope = try readEnvelope(from: vaultURL)
        let opened: VaultPayload
        do {
            opened = try VaultCrypto.openWithKey(envelope: envelope, symmetricKey: key, expectedPurpose: "vault")
        } catch VaultError.invalidPasswordOrCorrupted {
            // Salt matched but the key does not open the vault: the wrap is not trustworthy, so drop it.
            try disableBiometricUnlock()
            throw BiometricUnlockError.invalidated
        }
        vaultID = envelope.vaultID
        salt = envelope.salt
        activeKDF = envelope.kdf
        activeKey = key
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
        guard let activeKey, let salt, let vaultID, let activeKDF else { throw VaultError.locked }
        guard entries.count <= 1000 else {
            throw VaultError.ioFailed("待保存的签名审计记录过多")
        }
        guard !entries.isEmpty else {
            try clearAuditJournal()
            return
        }
        let payload = AuditJournalPayload(version: 1, vaultID: vaultID, entries: entries)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let envelope = try VaultCrypto.sealDataWithKey(
            encoder.encode(payload),
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            purpose: "audit-journal",
            kdf: activeKDF
        )
        try writeEnvelope(envelope, to: auditJournalURL, allowProtectedInternal: true)
    }

    public func readAuditJournal() throws -> [SigningAuditEntry] {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return [] }
        let envelope = try readEnvelope(from: auditJournalURL)
        guard envelope.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计 journal 不属于当前保险库")
        }
        let data = try VaultCrypto.openDataWithKey(
            envelope: envelope,
            symmetricKey: activeKey,
            expectedPurpose: "audit-journal"
        )
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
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
        guard let activeKey, let salt, let vaultID else { throw VaultError.locked }
        let normalized = Self.mergeAuditEntries([], into: entries)
        let head = Self.deriveChainHead(from: normalized)
        try writeAuditLogToDisk(
            normalized,
            head: head,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        cachedAuditLog = normalized
        cachedAuditChainHead = head
    }

    /// Prepends newly recorded audit entries (ordered oldest → newest) into the rolling encrypted audit log,
    /// stamping each new entry with a sequential tamper-evident `AuditChainLink` without re-encrypting `vault.ks`.
    @discardableResult
    public func appendAuditEntries(_ newEntries: [SigningAuditEntry]) throws -> [SigningAuditEntry] {
        guard let activeKey, let salt, let vaultID else { throw VaultError.locked }
        let existing = try readAuditLog()
        guard !newEntries.isEmpty else { return existing }
        let (stamped, nextHead) = try stampChainLinks(
            on: newEntries,
            vaultID: vaultID,
            existingNewestFirst: existing,
            startingHead: cachedAuditChainHead ?? Self.deriveChainHead(from: existing)
        )
        let merged = Self.mergeAuditEntries(stamped, into: existing)
        try writeAuditLogToDisk(
            merged,
            head: nextHead,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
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
        guard var current = payload, let activeKey, let salt, let vaultID else { throw VaultError.locked }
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
            try writeAuditLogToDisk(
                merged,
                head: nextHead,
                symmetricKey: activeKey,
                salt: salt,
                vaultID: vaultID,
                kdf: activeKDF ?? kdfParameters
            )
        }
        if !journal.isEmpty {
            try clearAuditJournal()
        }
        if !legacy.isEmpty {
            current.auditLog = []
            current.updatedAt = Date()
            let envelope = try VaultCrypto.sealWithKey(
                payload: current,
                symmetricKey: activeKey,
                salt: salt,
                vaultID: vaultID,
                kdf: activeKDF ?? kdfParameters
            )
            try writeEnvelope(envelope)
            payload = current
        }
        cachedAuditLog = merged
        cachedAuditChainHead = nextHead
        return (merged, stampedRecovered)
    }

    private func loadOrCreateAttestationKey(provider: AuditAttestationKeyProvider) throws -> AuditAttestationKeyRecord {
        guard let activeKey, let salt, let vaultID else { throw VaultError.locked }
        if let cachedAttestationKey { return cachedAttestationKey }
        if let existing = try readAttestationKeyFromDisk(symmetricKey: activeKey, vaultID: vaultID) {
            cachedAttestationKey = existing
            return existing
        }
        let created = try provider.createKey(vaultID)
        try writeAttestationKeyToDisk(
            created,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        cachedAttestationKey = created
        return created
    }

    private func readAttestationKeyFromDisk(symmetricKey: SymmetricKey, vaultID: UUID) throws -> AuditAttestationKeyRecord? {
        guard FileManager.default.fileExists(atPath: attestationKeyURL.path) else { return nil }
        let envelope = try readEnvelope(from: attestationKeyURL)
        guard envelope.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计签名密钥不属于当前保险库")
        }
        let data = try VaultCrypto.openDataWithKey(
            envelope: envelope,
            symmetricKey: symmetricKey,
            expectedPurpose: "attestation-key"
        )
        let record = try JSONDecoder().decode(AuditAttestationKeyRecord.self, from: data)
        guard record.version == AuditAttestationKeyRecord.currentVersion, record.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计签名密钥版本或归属无效")
        }
        return record
    }

    private func writeAttestationKeyToDisk(
        _ record: AuditAttestationKeyRecord,
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        kdf: Argon2Parameters
    ) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let envelope = try VaultCrypto.sealDataWithKey(
            encoder.encode(record),
            symmetricKey: symmetricKey,
            salt: salt,
            vaultID: vaultID,
            purpose: "attestation-key",
            kdf: kdf
        )
        try writeEnvelope(envelope, to: attestationKeyURL, allowProtectedInternal: true)
    }

    private func readAuditLogFromDisk(
        symmetricKey: SymmetricKey,
        vaultID: UUID
    ) throws -> (entries: [SigningAuditEntry], head: (sequence: UInt64, hash: String)) {
        guard FileManager.default.fileExists(atPath: auditLogURL.path) else {
            return ([], (0, AuditChainLink.genesisHash))
        }
        let envelope = try readEnvelope(from: auditLogURL)
        guard envelope.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计日志不属于当前保险库")
        }
        let data = try VaultCrypto.openDataWithKey(
            envelope: envelope,
            symmetricKey: symmetricKey,
            expectedPurpose: "audit-log"
        )
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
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
        symmetricKey: SymmetricKey,
        salt: Data,
        vaultID: UUID,
        kdf: Argon2Parameters
    ) throws {
        let logPayload = AuditLogPayload(
            version: 1,
            vaultID: vaultID,
            entries: Array(entries.prefix(Self.maxAuditLogEntries)),
            lastSequence: head.sequence > 0 ? head.sequence : nil,
            headHash: head.sequence > 0 ? head.hash : nil
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        let envelope = try VaultCrypto.sealDataWithKey(
            encoder.encode(logPayload),
            symmetricKey: symmetricKey,
            salt: salt,
            vaultID: vaultID,
            purpose: "audit-log",
            kdf: kdf
        )
        try writeEnvelope(envelope, to: auditLogURL, allowProtectedInternal: true)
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
        let key = try VaultCrypto.deriveKey(password: masterPassword, salt: salt, params: kdfParameters)
        let initial = VaultPayload()
        let envelope = try VaultCrypto.sealWithKey(
            payload: initial,
            symmetricKey: key,
            salt: salt,
            vaultID: id,
            kdf: kdfParameters
        )
        try writeEnvelope(envelope)
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        writerLease = lease
        payload = initial
        cachedAuditLog = []
        cachedAuditChainHead = (0, AuditChainLink.genesisHash)
        cachedAttestationKey = nil
        return initial
    }

    public func unlock(masterPassword: String) throws -> VaultPayload {
        let lease = try writerLease ?? ExclusiveFileLease(for: vaultURL)
        let envelope = try readEnvelope(from: vaultURL)
        let (opened, key) = try VaultCrypto.openReturningKey(envelope: envelope, password: masterPassword, expectedPurpose: "vault")
        vaultID = envelope.vaultID
        salt = envelope.salt
        activeKDF = envelope.kdf
        activeKey = key
        writerLease = lease
        payload = opened
        cachedAuditLog = nil
        cachedAuditChainHead = nil
        cachedAttestationKey = nil
        return opened
    }

    public func lock() {
        vaultID = nil
        salt = nil
        activeKDF = nil
        activeKey = nil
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
        guard var current = payload, let activeKey, let salt, let vaultID else {
            throw VaultError.locked
        }
        try transform(&current)
        current.updatedAt = Date()
        let envelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        try writeEnvelope(envelope)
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
        let current = try unlock(masterPassword: currentPassword)
        guard let oldKey = activeKey, let oldVaultID = vaultID else { throw VaultError.locked }
        let existingAuditLog = try readAuditLog()
        let existingAuditHead = cachedAuditChainHead ?? Self.deriveChainHead(from: existingAuditLog)
        let hadAuditLogFile = FileManager.default.fileExists(atPath: auditLogURL.path)
        let existingJournal = try readAuditJournal()
        let existingAttestationKey = try readAttestationKeyFromDisk(symmetricKey: oldKey, vaultID: oldVaultID)
        let newID = oldVaultID
        let newSalt = try VaultCrypto.randomBytes(16)
        let newKey = try VaultCrypto.deriveKey(password: newPassword, salt: newSalt, params: kdfParameters)
        let envelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: newKey,
            salt: newSalt,
            vaultID: newID,
            kdf: kdfParameters
        )
        try writeEnvelope(envelope)
        // Commit the new vault credentials in memory right after `vault.ks` is replaced so a sidecar I/O failure
        // cannot leave in-memory state out of sync with the newly encrypted vault on disk.
        try? disableBiometricUnlock()
        vaultID = newID
        salt = newSalt
        activeKDF = kdfParameters
        activeKey = newKey
        payload = current
        cachedAuditLog = existingAuditLog
        cachedAuditChainHead = existingAuditHead
        cachedAttestationKey = existingAttestationKey
        // Re-seal sidecar encrypted files under the new master key so audit history & signer stay usable after re-unlock.
        if hadAuditLogFile || !existingAuditLog.isEmpty {
            try writeAuditLogToDisk(
                existingAuditLog,
                head: existingAuditHead,
                symmetricKey: newKey,
                salt: newSalt,
                vaultID: newID,
                kdf: kdfParameters
            )
        }
        if let existingAttestationKey {
            try writeAttestationKeyToDisk(
                existingAttestationKey,
                symmetricKey: newKey,
                salt: newSalt,
                vaultID: newID,
                kdf: kdfParameters
            )
        }
        if !existingJournal.isEmpty {
            let journalPayload = AuditJournalPayload(version: 1, vaultID: newID, entries: existingJournal)
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.sortedKeys]
            let journalEnvelope = try VaultCrypto.sealDataWithKey(
                encoder.encode(journalPayload),
                symmetricKey: newKey,
                salt: newSalt,
                vaultID: newID,
                purpose: "audit-journal",
                kdf: kdfParameters
            )
            try writeEnvelope(journalEnvelope, to: auditJournalURL, allowProtectedInternal: true)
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
            exportPayload.auditLog = []
            exportPayload.rotationPlans = current.rotationPlans.filter {
                selectedKeyIDs.contains($0.oldKeyID) && selectedKeyIDs.contains($0.newKeyID)
            }
        } else {
            let rollingAudit = try readAuditLog()
            exportPayload.auditLog = Self.mergeAuditEntries([], into: rollingAudit + current.auditLog)
        }
        let envelope = try VaultCrypto.seal(
            payload: exportPayload,
            password: exportPassword,
            vaultID: vaultID,
            purpose: "export",
            kdf: kdfParameters
        )
        try writeEnvelope(envelope, to: destinationURL)
    }

    /// Imports keys and hosts from an encrypted `.keysentry` bundle, deduplicating by SHA-256 fingerprint.
    /// Bundles are untrusted input: keys are re-parsed and self-tested (recomputing public blobs/fingerprints/lines),
    /// and hosts failing `ManagedHost.validate()` are dropped and listed in `BackupImportReport.failedHosts`.
    public func importEncryptedBundleWithReport(from sourceURL: URL, exportPassword: String, localSSHHosts: [ManagedHost] = []) throws -> BackupImportReport {
        guard var current = payload, let activeKey, let salt, let vaultID else { throw VaultError.locked }
        let imported = try openBackup(at: sourceURL, password: exportPassword).payload
        var report = BackupImportReport()
        _ = Self.mergeRecords(imported, into: &current, localSSHHosts: localSSHHosts, report: &report)
        current.updatedAt = Date()
        let outEnvelope = try VaultCrypto.sealWithKey(
            payload: current,
            symmetricKey: activeKey,
            salt: salt,
            vaultID: vaultID,
            kdf: activeKDF ?? kdfParameters
        )
        try writeEnvelope(outEnvelope)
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
        restored.backedUpKeyIDs = Set(restored.keys.map(\.id))
        let id = sourceVaultID
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultCrypto.deriveKey(password: newMasterPassword, salt: salt, params: kdfParameters)
        let vaultEnv = try VaultCrypto.sealWithKey(
            payload: restored,
            symmetricKey: key,
            salt: salt,
            vaultID: id,
            kdf: kdfParameters
        )
        try writeEnvelope(vaultEnv)
        let restoredAuditHead = Self.deriveChainHead(from: restoredAuditLog)
        if !restoredAuditLog.isEmpty {
            try writeAuditLogToDisk(
                restoredAuditLog,
                head: restoredAuditHead,
                symmetricKey: key,
                salt: salt,
                vaultID: id,
                kdf: kdfParameters
            )
        }
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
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
        return remapped
    }

    private func writeEnvelope(_ envelope: VaultEnvelope, to url: URL? = nil, allowProtectedInternal: Bool = false) throws {
        if let url, !allowProtectedInternal { try validateExportDestination(url) }
        let target = url ?? vaultURL
        let dir = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Only tighten directory permissions on our own vault directory; never chmod user-chosen export folders (e.g. ~/Desktop).
        if url == nil || dir.standardizedFileURL == vaultURL.deletingLastPathComponent().standardizedFileURL {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(envelope)
        try AtomicFileWriter.write(data, to: target, permissions: 0o600)
    }

    private func readEnvelope(from url: URL) throws -> VaultEnvelope {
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
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(VaultEnvelope.self, from: data)
        } catch {
            // The decoder's own message is generic system English; the useful fact is that this is not our format.
            throw VaultError.invalidEnvelope("文件内容不是 KeySentry 格式")
        }
    }

    /// Opens a `.keysentry` migration bundle, naming the usual mistakes (wrong file, wrong password) precisely.
    private func openBackup(at url: URL, password: String) throws -> (payload: VaultPayload, vaultID: UUID, exportedAt: Date?) {
        guard FileManager.default.fileExists(atPath: url.path) else { throw VaultError.notABackup(.missing) }
        let envelope: VaultEnvelope
        do {
            envelope = try readEnvelope(from: url)
        } catch VaultError.invalidEnvelope {
            throw VaultError.notABackup(.foreignFile)
        }
        guard envelope.magic == VaultEnvelope.magicHeader else { throw VaultError.notABackup(.foreignFile) }
        guard envelope.purpose == "export" else {
            throw VaultError.notABackup(envelope.purpose == "vault" ? .vaultFile : .foreignFile)
        }
        do {
            return try (VaultCrypto.open(envelope: envelope, password: password, expectedPurpose: "export"),
                        envelope.vaultID, envelope.exportedAt)
        } catch VaultError.invalidPasswordOrCorrupted {
            throw VaultError.wrongBackupPassword
        }
    }
}
