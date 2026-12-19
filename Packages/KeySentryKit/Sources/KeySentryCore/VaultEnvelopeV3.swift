import CryptoKit
import Foundation

/// Envelope format v3. The normative spec is `docs/design/envelope-format-v3.md`; keep the two in sync.
///
/// Why v3 exists: v1/v2 rebuild the AAD on open by re-serializing header fields with Foundation's `JSONEncoder`,
/// so any other platform would have to reproduce that encoder's output byte-for-byte (slash escaping, key order,
/// UUID case, omitted nil keys). v3 is a fixed big-endian binary layout and its AAD is the exact header bytes read
/// from the file — implementations only need to parse, never to re-encode.
///
/// Security constraints:
/// - Every structural check (`parse`) runs before Argon2id, so a crafted file cannot force a large allocation.
/// - Each purpose gets its own AES key via HKDF, so a bug in one purpose's nonce handling cannot affect another.
/// - Passwords are NFC-normalized before UTF-8 encoding so the same password derives the same key on every
///   platform; passwords that cannot be encoded identically everywhere are rejected instead of being repaired.
enum VaultEnvelopeV3 {
    static let magic = Data([0x4B, 0x53, 0x45, 0x4E, 0x56, 0x00, 0x0D, 0x0A]) // "KSENV\0\r\n"
    static let version: UInt16 = 3
    static let kdfArgon2id: UInt8 = 1
    static let aeadAES256GCM: UInt8 = 1
    static let nonceLength = 12
    static let tagLength = 16
    static let saltLengthRange = 16 ... 64
    static let purposeLengthRange = 1 ... 32
    /// Keeps `created_at` exactly representable as a JavaScript `Number`.
    static let maxCreatedAt: UInt64 = (1 << 53) - 1
    /// magic(8) + version(2) + kdf_id(1) + aead_id(1) + m/t/p(12) + vault_id(16) + created_at(8)
    static let fixedFieldsLength = 48
    static let minHeaderLength = fixedFieldsLength + 1 + saltLengthRange.lowerBound + 1 + nonceLength + 1
        + purposeLengthRange.lowerBound
    static let maxEnvelopeBytes = VaultCrypto.maxEnvelopeBytes
    static let hkdfInfoPrefix = "KeySentry/v3/aead/"

    /// Purposes KeySentry may seal (spec §8). Readers only validate the charset, because other products (e.g. a
    /// browser extension using `cookie-sync`) share the format; writers in this app must use a registered value.
    static let registeredPurposes: Set<String> = ["vault", "export", "audit-journal", "audit-log", "attestation-key"]

    struct Header: Equatable, Sendable {
        var kdf: Argon2Parameters
        var vaultID: UUID
        /// Unix seconds; 0 means unset.
        var createdAt: UInt64
        var salt: Data
        var nonce: Data
        var purpose: String
    }

    struct Parsed: Sendable {
        let header: Header
        /// The exact bytes `[0, header_end)` read from the file. This is the AAD — never rebuild it from `header`.
        let authenticatedHeader: Data
        let ciphertext: Data
        let tag: Data
    }

    static func hasV3Magic(_ data: Data) -> Bool {
        data.count >= magic.count && data.prefix(magic.count) == magic
    }

    // MARK: - Parsing and encoding

    /// Spec §6 steps 1–4: validates the whole structure without touching any key material.
    static func parse(_ input: Data) throws -> Parsed {
        guard input.count <= maxEnvelopeBytes else {
            throw formatError("文件超过 \(maxEnvelopeBytes) 字节上限")
        }
        guard input.count >= minHeaderLength + tagLength else { throw formatError("文件过短") }
        let data = Data(input) // rebase so header offsets are absolute indices
        var reader = SSHWireReader(data)

        guard try field(&reader, { try $0.readBytes(magic.count) }) == magic else {
            throw formatError("不是 v3 信封（魔数不匹配）")
        }
        let versionHigh = try field(&reader) { try $0.readByte() }
        let versionLow = try field(&reader) { try $0.readByte() }
        let version = UInt16(versionHigh) << 8 | UInt16(versionLow)
        guard version == Self.version else { throw formatError("不支持的信封版本 \(version)") }
        let kdfID = try field(&reader) { try $0.readByte() }
        guard kdfID == kdfArgon2id else { throw formatError("不支持的 KDF 编号 \(kdfID)") }
        let aeadID = try field(&reader) { try $0.readByte() }
        guard aeadID == aeadAES256GCM else { throw formatError("不支持的 AEAD 编号 \(aeadID)") }

        let kdf = try Argon2Parameters(
            memoryKiB: field(&reader) { try $0.readUInt32() },
            iterations: field(&reader) { try $0.readUInt32() },
            parallelism: field(&reader) { try $0.readUInt32() }
        )
        let vaultID = try uuid(from: field(&reader) { try $0.readBytes(16) })
        let createdAt = try field(&reader) { try $0.readUInt64() }

        // Length bytes are range-checked before their field is read so an oversized length reports the real cause
        // rather than a truncation.
        let saltLength = try Int(field(&reader) { try $0.readByte() })
        guard saltLengthRange.contains(saltLength) else { throw formatError("盐值长度 \(saltLength) 无效") }
        let salt = try field(&reader) { try $0.readBytes(saltLength) }
        let nonceLength = try Int(field(&reader) { try $0.readByte() })
        guard nonceLength == Self.nonceLength else { throw formatError("Nonce 长度 \(nonceLength) 无效") }
        let nonce = try field(&reader) { try $0.readBytes(nonceLength) }
        let purposeLength = try Int(field(&reader) { try $0.readByte() })
        guard purposeLengthRange.contains(purposeLength) else {
            throw formatError("用途字段长度 \(purposeLength) 无效")
        }
        let purposeBytes = try field(&reader) { try $0.readBytes(purposeLength) }

        let header = try Header(
            kdf: kdf,
            vaultID: vaultID,
            createdAt: createdAt,
            salt: salt,
            nonce: nonce,
            purpose: validatedPurpose(purposeBytes)
        )
        try validate(header)

        let headerEnd = reader.offset
        guard data.count - headerEnd >= tagLength else { throw formatError("缺少认证标签") }
        return Parsed(
            header: header,
            authenticatedHeader: Data(data.prefix(headerEnd)),
            ciphertext: data.subdata(in: headerEnd ..< (data.count - tagLength)),
            tag: Data(data.suffix(tagLength))
        )
    }

    static func encodeHeader(_ header: Header) throws -> Data {
        try validate(header)
        let purposeBytes = Data(header.purpose.utf8)
        var out = Data()
        out.reserveCapacity(fixedFieldsLength + 3 + header.salt.count + header.nonce.count + purposeBytes.count)
        out.append(magic)
        appendBigEndian(version, to: &out)
        out.append(kdfArgon2id)
        out.append(aeadAES256GCM)
        appendBigEndian(header.kdf.memoryKiB, to: &out)
        appendBigEndian(header.kdf.iterations, to: &out)
        appendBigEndian(header.kdf.parallelism, to: &out)
        // `uuid_t` is already in RFC 9562 big-endian order (the same order as the textual form).
        withUnsafeBytes(of: header.vaultID.uuid) { out.append(contentsOf: $0) }
        appendBigEndian(header.createdAt, to: &out)
        out.append(UInt8(header.salt.count))
        out.append(header.salt)
        out.append(UInt8(header.nonce.count))
        out.append(header.nonce)
        out.append(UInt8(purposeBytes.count))
        out.append(purposeBytes)
        return out
    }

    /// Constraints shared by readers and writers, so a writer can never emit a header a reader would reject.
    private static func validate(_ header: Header) throws {
        guard saltLengthRange.contains(header.salt.count) else {
            throw formatError("盐值长度 \(header.salt.count) 无效")
        }
        // Reuses the v2 Argon2 bounds (spec §3.1): they also guard against crafted files forcing huge allocations.
        try VaultCrypto.validateKDF(header.kdf, saltLength: header.salt.count)
        guard header.createdAt <= maxCreatedAt else { throw formatError("创建时间超出范围") }
        guard header.nonce.count == nonceLength else { throw formatError("Nonce 长度 \(header.nonce.count) 无效") }
        _ = try validatedPurpose(Data(header.purpose.utf8))
    }

    // MARK: - Key derivation

    /// `K_master = Argon2id(UTF-8(NFC(password)))` (spec §4). Distinct from v1/v2, which use the raw UTF-8 bytes.
    static func deriveMasterKey(password: String, salt: Data, kdf: Argon2Parameters) throws -> SymmetricKey {
        try requirePortablePassword(password)
        guard saltLengthRange.contains(salt.count) else { throw formatError("盐值长度 \(salt.count) 无效") }
        return try VaultCrypto.deriveKey(password: password.precomposedStringWithCanonicalMapping, salt: salt, params: kdf)
    }

    /// `K_aead = HKDF-SHA256(K_master, salt: empty, info: "KeySentry/v3/aead/" + purpose)` (spec §4).
    static func deriveAEADKey(masterKey: SymmetricKey, purpose: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: masterKey,
            salt: Data(),
            info: Data((hkdfInfoPrefix + purpose).utf8),
            outputByteCount: 32
        )
    }

    /// Rejects passwords whose UTF-8 bytes would differ between platforms. Platforms disagree on unpaired UTF-16
    /// surrogates (JS encodes U+FFFD, Java encodes "?"), and Swift silently turns them into U+FFFD when bridging from
    /// `NSString`, so it cannot see them at all. Treating U+FFFD itself as invalid makes every platform reject the same
    /// set of passwords.
    static func requirePortablePassword(_ password: String) throws {
        var iterator = password.utf16.makeIterator()
        while let unit = iterator.next() {
            if unit == 0xFFFD || UTF16.isTrailSurrogate(unit) {
                throw VaultError.invalidPasswordEncoding
            }
            if UTF16.isLeadSurrogate(unit) {
                guard let next = iterator.next(), UTF16.isTrailSurrogate(next) else {
                    throw VaultError.invalidPasswordEncoding
                }
            }
        }
    }

    /// Whether the password's UTF-8 bytes are unchanged by NFC, i.e. v1/v2 (raw bytes) and v3 (NFC bytes) derive
    /// the same key from it. Compares bytes on purpose: Swift's `String ==` uses canonical equivalence, so it would
    /// report "e\u{301}" == "\u{e9}" and hide exactly the difference that matters here.
    static func isNFC(_ password: String) -> Bool {
        Array(password.utf8) == Array(password.precomposedStringWithCanonicalMapping.utf8)
    }

    // MARK: - Seal and open

    /// Seals with a fresh random nonce. Under one `K_aead`, random 96-bit nonces are limited to 2^32 encryptions
    /// (NIST SP 800-38D §8.3); vault saves stay far below that.
    static func seal(
        _ plaintext: Data,
        masterKey: SymmetricKey,
        salt: Data,
        kdf: Argon2Parameters,
        vaultID: UUID,
        purpose: String,
        createdAt: UInt64 = 0
    ) throws -> Data {
        try seal(
            plaintext,
            masterKey: masterKey,
            salt: salt,
            kdf: kdf,
            vaultID: vaultID,
            purpose: purpose,
            createdAt: createdAt,
            fixedNonceForTesting: AES.GCM.Nonce()
        )
    }

    /// Test seam for known-answer vectors only. Production code must call the overload that generates the nonce:
    /// reusing a nonce under the same key breaks AES-GCM confidentiality and authenticity.
    static func seal(
        _ plaintext: Data,
        masterKey: SymmetricKey,
        salt: Data,
        kdf: Argon2Parameters,
        vaultID: UUID,
        purpose: String,
        createdAt: UInt64,
        fixedNonceForTesting nonce: AES.GCM.Nonce
    ) throws -> Data {
        guard registeredPurposes.contains(purpose) else { throw formatError("未登记的用途 \(purpose)") }
        let header = try encodeHeader(Header(
            kdf: kdf,
            vaultID: vaultID,
            createdAt: createdAt,
            salt: salt,
            nonce: Data(nonce),
            purpose: purpose
        ))
        let key = deriveAEADKey(masterKey: masterKey, purpose: purpose)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: header)
        var out = header
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    /// Opens with a cached master key (an unlocked session). Structure is validated before decryption.
    static func open(_ data: Data, masterKey: SymmetricKey, expectedPurpose: String?) throws -> Data {
        try open(parse(data), masterKey: masterKey, expectedPurpose: expectedPurpose)
    }

    /// Opens an envelope that `parse` already validated (callers that need the header before decrypting).
    static func open(_ parsed: Parsed, masterKey: SymmetricKey, expectedPurpose: String?) throws -> Data {
        try requirePurpose(parsed, expectedPurpose)
        return try decrypt(parsed, masterKey: masterKey)
    }

    /// Opens with the password. Spec §6 steps 1–5 (structure and purpose) all run before Argon2id.
    static func open(
        _ data: Data,
        password: String,
        expectedPurpose: String?
    ) throws -> (plaintext: Data, masterKey: SymmetricKey) {
        try open(parse(data), password: password, expectedPurpose: expectedPurpose)
    }

    static func open(
        _ parsed: Parsed,
        password: String,
        expectedPurpose: String?
    ) throws -> (plaintext: Data, masterKey: SymmetricKey) {
        try requirePurpose(parsed, expectedPurpose)
        let masterKey = try deriveMasterKey(password: password, salt: parsed.header.salt, kdf: parsed.header.kdf)
        return try (decrypt(parsed, masterKey: masterKey), masterKey)
    }

    private static func requirePurpose(_ parsed: Parsed, _ expectedPurpose: String?) throws {
        if let expectedPurpose, parsed.header.purpose != expectedPurpose {
            throw formatError("文件用途不匹配（期望 \(expectedPurpose)，实际 \(parsed.header.purpose)）")
        }
    }

    private static func decrypt(_ parsed: Parsed, masterKey: SymmetricKey) throws -> Data {
        let key = deriveAEADKey(masterKey: masterKey, purpose: parsed.header.purpose)
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: parsed.header.nonce),
                ciphertext: parsed.ciphertext,
                tag: parsed.tag
            )
            return try AES.GCM.open(box, using: key, authenticating: parsed.authenticatedHeader)
        } catch {
            // One failure mode for wrong password, tampered header and tampered ciphertext (spec §6).
            throw VaultError.invalidPasswordOrCorrupted
        }
    }

    // MARK: - Helpers

    private static func formatError(_ message: String) -> VaultError {
        .invalidEnvelope(message)
    }

    private static func field<T>(_ reader: inout SSHWireReader, _ read: (inout SSHWireReader) throws -> T) throws -> T {
        do {
            return try read(&reader)
        } catch is SSHWireError {
            throw formatError("头部被截断")
        }
    }

    private static func validatedPurpose(_ bytes: Data) throws -> String {
        guard purposeLengthRange.contains(bytes.count),
              bytes.allSatisfy({ (0x61 ... 0x7A).contains($0) || (0x30 ... 0x39).contains($0) || $0 == 0x2D })
        else {
            throw formatError("用途字段只能包含小写字母、数字和连字符，长度 1–32")
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func uuid(from bytes: Data) -> UUID {
        bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }

    private static func appendBigEndian(_ value: some FixedWidthInteger, to data: inout Data) {
        withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
    }
}
