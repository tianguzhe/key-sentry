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
    /// Days of signing log kept, today included. Each day is one encrypted file in `auditLogDirectoryURL`.
    public static let auditLogRetentionDays = 15
    /// Limit across all days, so a script that signs in a loop cannot grow the log without bound.
    public static let maxAuditLogEntries = 10000
    /// Size limit across all days. Command lines are recorded in full and can reach 1 MB each. Half of what a file may
    /// hold (`VaultCrypto.maxEnvelopeBytes`) leaves room for the rest of a full backup, and for Base64 in v1/v2 files.
    public static let maxAuditLogBytes = VaultCrypto.maxEnvelopeBytes / 2
    /// Limit for background Git entries kept in memory while the vault is locked.
    public static let maxLockedAuditEntries = 2000

    public nonisolated let vaultURL: URL
    public nonisolated let auditLogDirectoryURL: URL
    public nonisolated let attestationKeyURL: URL
    public let kdfParameters: Argon2Parameters

    /// The whole signing log in one file, as written by releases that did not split it by day.
    private let undividedAuditLogURL: URL
    private let auditJournalURL: URL
    /// Exists only while a password change is in progress, see `resealSession`.
    private let keyChangeDirectoryURL: URL
    private let now: @Sendable () -> Date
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
    private var cachedAuditLog: DailyAuditLog?
    private var cachedAttestationKey: AuditAttestationKeyRecord?

    /// Why the last attempt to upgrade a v1/v2 vault to v3 failed, or nil. The unlock itself still succeeds and the
    /// next master-password unlock retries, so callers only need to surface this.
    public private(set) var formatMigrationFailure: String?

    public init(vaultURL: URL = KeySentryPaths.vaultFileURL, kdfParameters: Argon2Parameters = .standard,
                now: @escaping @Sendable () -> Date = { Date() })
    {
        let resolvedVaultURL = vaultURL.resolvingSymlinksInPath().standardizedFileURL
        self.vaultURL = resolvedVaultURL
        auditLogDirectoryURL = resolvedVaultURL.appendingPathExtension("audit-logs")
        undividedAuditLogURL = resolvedVaultURL.appendingPathExtension("audit-log")
        attestationKeyURL = resolvedVaultURL.appendingPathExtension("attestation-key")
        self.kdfParameters = kdfParameters
        self.now = now
        auditJournalURL = resolvedVaultURL.appendingPathExtension("audit-journal")
        keyChangeDirectoryURL = resolvedVaultURL.appendingPathExtension("key-change")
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
        cachedAttestationKey = nil
        return opened
    }

    public var isInitialized: Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    public var isUnlocked: Bool {
        activeKey != nil && payload != nil
    }

    /// Persists pending audit entries (oldest → newest) in a separate envelope so a failed Vault write does not lose
    /// them on restart. Leaves out only what the log would not keep either: both have the same limits.
    /// - Returns: the size of the journal, which grows with every entry until the log is saved.
    @discardableResult
    public func writeAuditJournal(_ entries: [SigningAuditEntry]) throws -> Int {
        let context = try sessionContext()
        try finishKeyChange()
        let entries = Array(entries.suffix(Self.maxAuditLogEntries))
        guard !entries.isEmpty else {
            try clearAuditJournal()
            return 0
        }
        return try writeAuditJournalToDisk(entries, context: context)
    }

    @discardableResult
    private func writeAuditJournalToDisk(_ entries: [SigningAuditEntry], context: SealContext, staged: Bool = false) throws -> Int {
        func encode(_ entries: [SigningAuditEntry]) throws -> Data {
            try DailyAuditLog.encode(AuditJournalPayload(version: 1, vaultID: context.vaultID, entries: entries))
        }
        var data = try encode(entries)
        if data.count > Self.maxAuditLogBytes {
            data = try encode(DailyAuditLog.newestWithinSizeLimit(entries.reversed()).reversed())
        }
        try writeSidecar(seal(data, purpose: "audit-journal", context: context), to: auditJournalURL, staged: staged)
        return data.count
    }

    public func readAuditJournal() throws -> [SigningAuditEntry] {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        try finishKeyChange()
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return [] }
        let stored = try readStored(from: auditJournalURL)
        guard stored.vaultID == vaultID else {
            throw VaultError.invalidEnvelope("审计 journal 不属于当前保险库")
        }
        let data = try openStored(stored, key: activeKey, purpose: "audit-journal")
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601Milliseconds
        let journal = try decoder.decode(AuditJournalPayload.self, from: data)
        guard journal.version == 1, journal.vaultID == vaultID, journal.entries.count <= Self.maxAuditLogEntries else {
            throw VaultError.invalidEnvelope("审计 journal 版本或大小无效")
        }
        return journal.entries
    }

    public func clearAuditJournal() throws {
        guard FileManager.default.fileExists(atPath: auditJournalURL.path) else { return }
        try OpenSSHKeyCodec.secureDeleteFile(at: auditJournalURL)
    }

    // MARK: Daily Audit Log & Tamper-Evident Chain

    /// The signing log, newest first. Never touches `vault.ks`.
    public func readAuditLog() throws -> [SigningAuditEntry] {
        try loadAuditLog().entries
    }

    /// Saves newly recorded entries (oldest → newest) to today's file and returns the whole log, newest first. Each new
    /// entry gets the next tamper-evident `AuditChainLink`. Neither `vault.ks` nor the files of earlier days are rewritten.
    @discardableResult
    public func appendAuditEntries(_ newEntries: [SigningAuditEntry]) throws -> [SigningAuditEntry] {
        var log = try loadAuditLog()
        try append(newEntries, to: &log)
        return log.entries
    }

    /// - Returns: the entries that were not in the log yet, with their chain links.
    @discardableResult
    private func append(_ newEntries: [SigningAuditEntry], to log: inout DailyAuditLog) throws -> [SigningAuditEntry] {
        let context = try sessionContext()
        let (stamped, head) = try stampChainLinks(on: newEntries, vaultID: context.vaultID,
                                                  existingNewestFirst: log.entries, startingHead: log.head)
        guard !stamped.isEmpty else { return [] }
        let date = now()
        try log.add(stamped.reversed(), now: date)
        log.head = head
        try saveAuditLog(log, writing: [DailyAuditLog.dayName(date)], context: context)
        return stamped
    }

    public func clearAuditLog() throws {
        cachedAuditLog = nil
        for url in try auditLogFiles() + [undividedAuditLogURL] {
            try OpenSSHKeyCodec.secureDeleteFile(at: url)
        }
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

    /// Loads the signing log and moves entries into it that are still elsewhere: in the crash-recovery journal, or in
    /// `VaultPayload.auditLog`, where the first releases kept them.
    public func loadAndMigrateAuditLog() throws -> (entries: [SigningAuditEntry], recoveredEntries: [SigningAuditEntry]) {
        guard var current = payload else { throw VaultError.locked }
        let context = try sessionContext()
        var log = try loadAuditLog()
        let journal = try readAuditJournal()
        var savedIDs = log.loadedIDs.union(current.auditLog.map(\.id))
        if !current.auditLog.isEmpty {
            try addUndividedLog(Self.mergeAuditEntries([], into: current.auditLog), head: (0, AuditChainLink.genesisHash), to: &log)
        }
        savedIDs.formUnion(log.entries.map(\.id))
        let recovered = try append(Self.entriesNotYetSaved(journal, savedIDs: savedIDs), to: &log)
        try clearAuditJournal()
        try OpenSSHKeyCodec.secureDeleteFile(at: undividedAuditLogURL)
        if !current.auditLog.isEmpty {
            current.auditLog = []
            current.updatedAt = Date()
            try writeSealed(sealPayload(current, context: context))
            payload = current
        }
        return (log.entries, recovered)
    }

    /// The entries of a waiting batch (oldest → newest) that the log has not received yet.
    ///
    /// Only for entries that are saved strictly in order: the journal, and the pending entries it is written from.
    /// Everything up to the last one in `savedIDs` was then saved before. Those the log no longer holds were trimmed,
    /// and must not come back as new.
    public static func entriesNotYetSaved(_ batch: [SigningAuditEntry], savedIDs: Set<UUID>) -> [SigningAuditEntry] {
        Array(batch.suffix(from: batch.lastIndex { savedIDs.contains($0.id) }.map { $0 + 1 } ?? 0))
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
        try finishKeyChange()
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

    private func writeAttestationKeyToDisk(_ record: AuditAttestationKeyRecord, context: SealContext, staged: Bool = false) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try writeSidecar(seal(encoder.encode(record), purpose: "attestation-key", context: context), to: attestationKeyURL, staged: staged)
    }

    private func loadAuditLog() throws -> DailyAuditLog {
        guard let activeKey, let vaultID else { throw VaultError.locked }
        if var log = cachedAuditLog {
            // The vault can stay unlocked for days without a new entry. The files are deleted by the next save.
            if let last = log.days.last, last.name < DailyAuditLog.oldestKeptDay(now: now()) {
                try log.dropExpired(now: now())
                cachedAuditLog = log
            }
            return log
        }
        try finishKeyChange()
        var log = DailyAuditLog()
        let hasJournal = FileManager.default.fileExists(atPath: auditJournalURL.path)
        let oldest = DailyAuditLog.oldestKeptDay(now: now())
        for url in try auditLogFiles().reversed() {
            let name = url.deletingPathExtension().lastPathComponent
            guard name >= oldest else {
                // Needed only to recover a journal. A damaged file that is about to be deleted must not block that; at
                // worst, entries appear twice.
                if hasJournal, let file = try? readAuditLogFile(url, symmetricKey: activeKey, vaultID: vaultID) {
                    log.loadedIDs.formUnion(file.entries.map(\.id))
                }
                continue
            }
            let file = try readAuditLogFile(url, symmetricKey: activeKey, vaultID: vaultID)
            // A crash after later days were folded into an earlier one (see `DailyAuditLog.add`) leaves entries in two
            // files. The earlier file holds all of them in order, so it is read first and wins.
            let entries = file.entries.filter { log.loadedIDs.insert($0.id).inserted }
            if !entries.isEmpty { log.days.insert(.init(name: name, entries: entries, bytes: file.bytes), at: 0) }
            if file.head.sequence > log.head.sequence { log.head = file.head }
        }
        try log.dropExpired(now: now())
        if FileManager.default.fileExists(atPath: undividedAuditLogURL.path) {
            let file = try readAuditLogFile(undividedAuditLogURL, symmetricKey: activeKey, vaultID: vaultID)
            log.loadedIDs.formUnion(file.entries.map(\.id))
            try addUndividedLog(file.entries, head: file.head, to: &log)
            // Every day is on disk now. A journal still needs the old file to tell what was saved before, even if the app
            // stops here, so `loadAndMigrateAuditLog` then deletes it after the recovery.
            if !hasJournal { try OpenSSHKeyCodec.secureDeleteFile(at: undividedAuditLogURL) }
        }
        cachedAuditLog = log
        return log
    }

    /// Adds a log that was stored as a whole (newest first), splitting it by day. Entries past the retention are dropped.
    private func addUndividedLog(_ entries: [SigningAuditEntry], head: (sequence: UInt64, hash: String),
                                 to log: inout DailyAuditLog) throws
    {
        var divided = try DailyAuditLog(days: DailyAuditLog.splitting(entries, now: now()), head: head)
        try divided.dropExpired(now: now())
        let ids = Set(entries.map(\.id))
        // Nothing here yet, or only days of this same log because an earlier split was interrupted: start over.
        guard !log.entries.allSatisfy({ ids.contains($0.id) }) else {
            if log.head.sequence > divided.head.sequence { divided.head = log.head }
            divided.loadedIDs = log.loadedIDs
            try saveAuditLog(divided, writing: Set(divided.days.map(\.name)), context: sessionContext())
            log = divided
            return
        }
        // An older release ran again after the split and started a chain of its own. Its links mean nothing in this
        // chain, whatever their numbers, so every entry is linked anew.
        try append(divided.entries.reversed().map { entry in
            var entry = entry
            entry.chainLink = nil
            return entry
        }, to: &log)
    }

    /// Files of the daily log, newest first. Ignores anything else in the folder, such as an abandoned temporary file.
    private nonisolated func auditLogFiles() throws -> [URL] {
        guard try Self.folderExists(auditLogDirectoryURL) else { return [] }
        return try FileManager.default.contentsOfDirectory(atPath: auditLogDirectoryURL.path)
            .filter(Self.isAuditLogFileName)
            .sorted(by: >)
            .map { auditLogDirectoryURL.appendingPathComponent($0) }
    }

    /// Whether one of the app's own folders exists. Throws if anything else is in its place: through a symbolic link,
    /// the app would overwrite and delete files somewhere else, even the signing log itself.
    private static func folderExists(_ url: URL) throws -> Bool {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            guard errno == ENOENT else { throw VaultError.ioFailed("无法访问 \(url.path)（errno \(errno)）") }
            return false
        }
        guard info.st_mode & S_IFMT == S_IFDIR else {
            throw VaultError.ioFailed("\(url.path) 不是真正的文件夹（可能是符号链接），请将它移走后重试")
        }
        return true
    }

    private static func createFolder(_ url: URL) throws {
        guard try !folderExists(url) else { return }
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    private static func isAuditLogFileName(_ name: String) -> Bool {
        name.range(of: #"^\d{4}-\d{2}-\d{2}\.log$"#, options: .regularExpression) != nil
    }

    private func readAuditLogFile(
        _ url: URL,
        symmetricKey: SymmetricKey,
        vaultID: UUID
    ) throws -> (entries: [SigningAuditEntry], head: (sequence: UInt64, hash: String), bytes: Int) {
        let stored = try readStored(from: url)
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
        return (log.entries, head, data.count)
    }

    /// Writes the files of the days in `writing`, then deletes those of days no longer in `log`.
    private func saveAuditLog(_ log: DailyAuditLog, writing: Set<String>, context: SealContext) throws {
        try writeAuditDays(log.days.filter { writing.contains($0.name) }, context: context)
        cachedAuditLog = log
        // The entries are saved. Failing now would make the caller save them again, including those just trimmed.
        try? deleteAuditLogFiles(notIn: log)
    }

    private func writeAuditDays(_ days: [DailyAuditLog.Day], context: SealContext, staged: Bool = false) throws {
        try Self.createFolder(auditLogDirectoryURL)
        for day in days {
            let head = Self.deriveChainHead(from: day.entries)
            let payload = AuditLogPayload(
                version: 1,
                vaultID: context.vaultID,
                entries: day.entries,
                lastSequence: head.sequence > 0 ? head.sequence : nil,
                headHash: head.sequence > 0 ? head.hash : nil
            )
            try writeSidecar(
                seal(DailyAuditLog.encode(payload), purpose: "audit-log", context: context),
                to: auditLogDirectoryURL.appendingPathComponent("\(day.name).log"),
                staged: staged
            )
        }
    }

    private func deleteAuditLogFiles(notIn log: DailyAuditLog) throws {
        let kept = Set(log.days.map(\.name))
        for url in try auditLogFiles() where !kept.contains(url.deletingPathExtension().lastPathComponent) {
            // Callers have already saved what matters, so this must not fail them. The next save tries again.
            try? OpenSSHKeyCodec.secureDeleteFile(at: url)
        }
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
        cachedAuditLog = DailyAuditLog()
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
        let before = current
        try transform(&current)
        current.updatedAt = Date()
        if !current.hasSameBackupContent(as: before) { current.configurationChangedAt = current.updatedAt }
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
    /// changes and the v1/v2 → v3 migration.
    ///
    /// Under a new key, a crash between two files would leave some of them unreadable. The sidecars are therefore first
    /// written to `keyChangeDirectoryURL`; replacing `vault.ks` commits the change, and `finishKeyChange` then puts them
    /// in place, after a restart if need be. A format migration keeps the key, so any mix of files stays readable.
    private func resealSession(to target: SealContext, invalidatesBiometric: Bool) throws {
        guard let current = payload, let oldKey = activeKey, let oldVaultID = vaultID else { throw VaultError.locked }
        // Read every sidecar with the old key first; each reader dispatches on the file's own format.
        let existingAuditLog = try loadAuditLog()
        let journal = try readAuditJournal()
        // What tells saved entries from unsaved ones may be in files that are not converted: expired days, or an old
        // undivided log. So sort them out now.
        let unsavedJournal = Self.entriesNotYetSaved(journal, savedIDs: existingAuditLog.loadedIDs
            .union(existingAuditLog.entries.map(\.id)).union(current.auditLog.map(\.id)))
        let existingAttestationKey = try readAttestationKeyFromDisk(symmetricKey: oldKey, vaultID: oldVaultID)
        func writeSidecars(staged: Bool) throws {
            try writeAuditDays(existingAuditLog.days, context: target, staged: staged)
            if let existingAttestationKey {
                try writeAttestationKeyToDisk(existingAttestationKey, context: target, staged: staged)
            }
            // An empty journal may still be sealed under the old key. When only expired days
            // remain, stage an empty journal as the durable commit witness for their cleanup.
            let needsCleanup = try staged && existingAuditLog.days.isEmpty && existingAttestationKey == nil
                && !auditLogFiles().isEmpty
            if FileManager.default.fileExists(atPath: auditJournalURL.path) || needsCleanup {
                try writeAuditJournalToDisk(unsavedJournal, context: target, staged: staged)
            }
        }
        let changesKey = target.salt != salt
        if changesKey {
            try writeSidecars(staged: true)
        }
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
        cachedAttestationKey = existingAttestationKey
        if changesKey {
            // The new password is already in force, so a failure here must not be reported as a failed change. Every
            // later access to a sidecar tries again and reports the error.
            try? finishKeyChange()
        } else {
            try writeSidecars(staged: false)
        }
    }

    private func writeSidecar(_ data: Data, to url: URL, staged: Bool) throws {
        guard staged else {
            // Otherwise finishing the change later would overwrite this newer file.
            try finishKeyChange()
            return try writeSealed(data, to: url, allowProtectedInternal: true)
        }
        try Self.createFolder(keyChangeDirectoryURL)
        try writeSealed(data, to: keyChangeDirectoryURL.appendingPathComponent(url.lastPathComponent), allowProtectedInternal: true)
    }

    /// Completes or discards a password change that was interrupted. Must run before any sidecar is read or written.
    /// Safe to repeat: the staged files are deleted only after all of them are in place. Touches no other files.
    private func finishKeyChange() throws {
        guard try Self.folderExists(keyChangeDirectoryURL) else { return }
        let names = try FileManager.default.contentsOfDirectory(atPath: keyChangeDirectoryURL.path)
        let staged = names.compactMap { name in
            sidecarURL(named: name).map { (url: keyChangeDirectoryURL.appendingPathComponent(name), target: $0) }
        }
        if !staged.isEmpty {
            let committedSalt = try readStored(from: vaultURL).salt
            guard committedSalt == salt else {
                throw VaultError.ioFailed("主密码修改尚未完成，请锁定后重新解锁")
            }
            // Every password change draws a new random salt, so the salt tells which change a file belongs to. If it is
            // not the one in `vault.ks`, that was never replaced: the old password and the files in place still apply.
            if try staged.allSatisfy({ try readStored(from: $0.url).salt == committedSalt }) {
                // The writer creates missing folders itself, but would also follow a symbolic link.
                try Self.createFolder(auditLogDirectoryURL)
                for file in staged { try AtomicFileWriter.write(Data(contentsOf: file.url), to: file.target) }
                // Logs that were not converted because nothing in them is needed any more. No key opens them now.
                for url in try auditLogFiles() + [undividedAuditLogURL] {
                    guard let log = try? readStored(from: url), log.salt != committedSalt else { continue }
                    try OpenSSHKeyCodec.secureDeleteFile(at: url)
                }
            }
            for file in staged { try FileManager.default.removeItem(at: file.url) }
        }
        // What `AtomicFileWriter` leaves behind when the app stops while a file is being staged.
        for name in names where name.hasPrefix(".") {
            guard let suffix = name.range(of: ".tmp-"), sidecarURL(named: String(name[..<suffix.lowerBound].dropFirst())) != nil
            else { continue }
            try FileManager.default.removeItem(at: keyChangeDirectoryURL.appendingPathComponent(name))
        }
        // Only removes an empty folder; anything still in it is not ours.
        rmdir(keyChangeDirectoryURL.path)
    }

    /// Where a file staged under `name` belongs, or nil if a password change does not stage such a file.
    private func sidecarURL(named name: String) -> URL? {
        if Self.isAuditLogFileName(name) { return auditLogDirectoryURL.appendingPathComponent(name) }
        return [auditJournalURL, attestationKeyURL].first { $0.lastPathComponent == name }
    }

    public nonisolated func validateExportDestination(_ destination: URL) throws {
        let path = destination.resolvingSymlinksInPath().standardizedFileURL.path
        var item = stat()
        let exists = stat(path, &item) == 0
        guard ![auditLogDirectoryURL, keyChangeDirectoryURL].contains(where: { path.hasPrefix($0.path + "/") }) else {
            throw VaultError.protectedDestination
        }
        let protectedURLs = try [vaultURL, ExclusiveFileLease.lockURL(for: vaultURL), auditLogDirectoryURL, undividedAuditLogURL,
                                 auditJournalURL, attestationKeyURL, keyChangeDirectoryURL] + auditLogFiles()
        for protected in protectedURLs {
            var original = stat()
            if path == protected.path || (exists && stat(protected.path, &original) == 0
                && original.st_dev == item.st_dev && original.st_ino == item.st_ino)
            {
                throw VaultError.protectedDestination
            }
        }
    }

    /// Exports the entire vault (or selected keys/hosts) as a high-strength `.keysentry` encrypted bundle.
    /// - Returns: IDs of the SSH keys and age identities in the bundle.
    @discardableResult
    public func exportEncryptedBundle(
        to destinationURL: URL,
        exportPassword: String,
        selectedKeyIDs: Set<UUID>? = nil
    ) throws -> Set<UUID> {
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
            let auditLog = try readAuditLog()
            exportPayload.auditLog = Self.mergeAuditEntries([], into: auditLog + current.auditLog)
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
        return exportPayload.allKeyIDs
    }

    /// Imports keys and hosts from an encrypted `.keysentry` bundle, deduplicating by SHA-256 fingerprint.
    /// Bundles are untrusted input: keys are re-parsed and self-tested (recomputing public blobs/fingerprints/lines),
    /// and hosts failing `ManagedHost.validate()` are dropped and listed in `BackupImportReport.failedHosts`.
    public func importEncryptedBundleWithReport(from sourceURL: URL, exportPassword: String, localSSHHosts: [ManagedHost] = []) throws -> BackupImportReport {
        guard var current = payload else { throw VaultError.locked }
        let context = try sessionContext()
        let imported = try openBackup(at: sourceURL, password: exportPassword).payload
        var report = BackupImportReport()
        let before = current
        _ = Self.mergeRecords(imported, into: &current, localSSHHosts: localSSHHosts, report: &report)
        current.updatedAt = Date()
        if !current.hasSameBackupContent(as: before) { current.configurationChangedAt = current.updatedAt }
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
        restored.configurationChangedAt = nil
        restored.backedUpKeyIDs = restored.allKeyIDs
        let id = sourceVaultID
        let salt = try VaultCrypto.randomBytes(16)
        let key = try VaultEnvelopeV3.deriveMasterKey(password: newMasterPassword, salt: salt, kdf: kdfParameters)
        let context = SealContext(key: key, salt: salt, kdf: kdfParameters, vaultID: id, format: .v3)
        try writeSealed(sealPayload(restored, context: context))
        let auditEntries = Self.mergeAuditEntries([], into: source.auditLog)
        var restoredAuditLog = try DailyAuditLog(days: DailyAuditLog.splitting(auditEntries, now: now()),
                                                 head: Self.deriveChainHead(from: auditEntries))
        try restoredAuditLog.dropExpired(now: now())
        if !restoredAuditLog.days.isEmpty {
            try saveAuditLog(restoredAuditLog, writing: Set(restoredAuditLog.days.map(\.name)), context: context)
        }
        vaultID = id
        self.salt = salt
        activeKDF = kdfParameters
        activeKey = key
        activeFormat = .v3
        writerLease = lease
        payload = restored
        cachedAuditLog = restoredAuditLog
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
                report.failedHosts.append("\(host.alias) · 备份 \(host.user)@\(host.hostName):\(host.port)，本机 \(local.user)@\(local.hostName):\(local.port)。已跳过此主机和密钥绑定，请在「连接」中核对。")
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
        // `readEnvelopeData` refuses larger files, so writing one would lose its content at the next unlock.
        guard data.count <= VaultCrypto.maxEnvelopeBytes else {
            throw VaultError.ioFailed("数据超过 \(VaultCrypto.maxEnvelopeBytes / 1024 / 1024) MB 上限，未写入")
        }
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
