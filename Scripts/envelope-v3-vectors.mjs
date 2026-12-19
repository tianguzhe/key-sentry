#!/usr/bin/env node
// Independent JavaScript implementation of envelope format v3 (docs/design/envelope-format-v3.md).
// It generates the shared test vectors and cross-checks them, so the Swift implementation is verified against
// code written from the spec in another language with other crypto libraries (Node Argon2 + Web Crypto).
//
// Requires Node with crypto.argon2Sync (Node >= 24.7).
// Usage:
//   node Scripts/envelope-v3-vectors.mjs generate <out.json>
//   node Scripts/envelope-v3-vectors.mjs verify <vectors.json>

import { argon2Sync, webcrypto } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const subtle = webcrypto.subtle;
const MAGIC = Uint8Array.from([0x4b, 0x53, 0x45, 0x4e, 0x56, 0x00, 0x0d, 0x0a]);
const VERSION = 3;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const FIXED_LEN = 48;
const MIN_HEADER_LEN = FIXED_LEN + 1 + 16 + 1 + NONCE_LEN + 1 + 1;
const MAX_ENVELOPE = 64 * 1024 * 1024;
const MAX_CREATED_AT = 2n ** 53n - 1n;

class FormatError extends Error {}
class AuthError extends Error {}
class PasswordError extends Error {}

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

function validateFields({ m, t, p, createdAt, salt, nonce, purpose }) {
  if (salt.length < 16 || salt.length > 64) throw new FormatError("salt length");
  if (m < 8192 || m > 524288) throw new FormatError("argon2 memory");
  if (t < 1 || t > 20) throw new FormatError("argon2 iterations");
  if (p < 1 || p > 16) throw new FormatError("argon2 parallelism");
  if (createdAt > MAX_CREATED_AT) throw new FormatError("created_at");
  if (nonce.length !== NONCE_LEN) throw new FormatError("nonce length");
  if (!/^[a-z0-9-]{1,32}$/.test(purpose)) throw new FormatError("purpose");
}

function encodeHeader(h) {
  validateFields(h);
  const purpose = new TextEncoder().encode(h.purpose);
  const fixed = new DataView(new ArrayBuffer(FIXED_LEN));
  MAGIC.forEach((b, i) => fixed.setUint8(i, b));
  fixed.setUint16(8, VERSION);
  fixed.setUint8(10, 1); // kdf_id: Argon2id
  fixed.setUint8(11, 1); // aead_id: AES-256-GCM
  fixed.setUint32(12, h.m);
  fixed.setUint32(16, h.t);
  fixed.setUint32(20, h.p);
  h.vaultID.forEach((b, i) => fixed.setUint8(24 + i, b));
  fixed.setBigUint64(40, h.createdAt);
  return concat(new Uint8Array(fixed.buffer), [h.salt.length], h.salt, [h.nonce.length], h.nonce,
    [purpose.length], purpose);
}

function parse(bytes) {
  if (bytes.length > MAX_ENVELOPE) throw new FormatError("too large");
  if (bytes.length < MIN_HEADER_LEN + TAG_LEN) throw new FormatError("too short");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (!MAGIC.every((b, i) => bytes[i] === b)) throw new FormatError("magic");
  if (dv.getUint16(8) !== VERSION) throw new FormatError("version");
  if (bytes[10] !== 1) throw new FormatError("kdf_id");
  if (bytes[11] !== 1) throw new FormatError("aead_id");
  let o = FIXED_LEN;
  const take = (n) => {
    if (o + n > bytes.length) throw new FormatError("truncated");
    const s = bytes.slice(o, o + n); o += n; return s;
  };
  const saltLen = take(1)[0];
  if (saltLen < 16 || saltLen > 64) throw new FormatError("salt length");
  const salt = take(saltLen);
  const nonceLen = take(1)[0];
  if (nonceLen !== NONCE_LEN) throw new FormatError("nonce length");
  const nonce = take(nonceLen);
  const purposeLen = take(1)[0];
  if (purposeLen < 1 || purposeLen > 32) throw new FormatError("purpose length");
  const purpose = new TextDecoder().decode(take(purposeLen));
  const header = {
    m: dv.getUint32(12), t: dv.getUint32(16), p: dv.getUint32(20),
    vaultID: bytes.slice(24, 40), createdAt: dv.getBigUint64(40), salt, nonce, purpose,
  };
  validateFields(header);
  if (bytes.length - o < TAG_LEN) throw new FormatError("missing tag");
  return { header, aad: bytes.slice(0, o), ciphertext: bytes.slice(o, bytes.length - TAG_LEN),
    tag: bytes.slice(bytes.length - TAG_LEN) };
}

function requirePortablePassword(password) {
  if (!password.isWellFormed() || password.includes("\uFFFD")) throw new PasswordError("password encoding");
}

function masterKey(password, salt, m, t, p) {
  requirePortablePassword(password);
  const message = new TextEncoder().encode(password.normalize("NFC"));
  return new Uint8Array(argon2Sync("argon2id", { message, nonce: salt, parallelism: p, tagLength: 32, memory: m,
    passes: t }));
}

async function aeadKeyBytes(kMaster, purpose) {
  const ikm = await subtle.importKey("raw", kMaster, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
    info: new TextEncoder().encode(`KeySentry/v3/aead/${purpose}`) }, ikm, 256);
  return new Uint8Array(bits);
}

async function aesKey(raw) {
  return subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function seal({ plaintext, kMaster, header }) {
  const aad = encodeHeader(header);
  const key = await aesKey(await aeadKeyBytes(kMaster, header.purpose));
  // Web Crypto returns ciphertext || tag, which is exactly the v3 body layout.
  const body = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: header.nonce, additionalData: aad,
    tagLength: 128 }, key, plaintext));
  return concat(aad, body);
}

async function open(bytes, password) {
  const parsed = parse(bytes); // every structural check runs before Argon2id
  const { header } = parsed;
  const kMaster = masterKey(password, header.salt, header.m, header.t, header.p);
  const key = await aesKey(await aeadKeyBytes(kMaster, header.purpose));
  try {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: header.nonce, additionalData: parsed.aad,
      tagLength: 128 }, key, concat(parsed.ciphertext, parsed.tag)));
  } catch {
    throw new AuthError("authentication failed");
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Vector definitions. Inputs are fixed so every implementation can reproduce the expected bytes exactly.

const seq = (n, start = 0) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
const utf8 = (s) => new TextEncoder().encode(s);
const FAST = { m: 8192, t: 2, p: 1 };

const POSITIVE_INPUTS = [
  { name: "export-basic", password: "correct horse battery staple", ...FAST, salt: seq(16, 0x10), nonce: seq(12, 0xa0),
    vaultID: unhex("00112233445566778899aabbccddeeff"), createdAt: 1767225600n, purpose: "export",
    plaintext: utf8('{"hello":"KeySentry"}') },
  { name: "vault-empty-plaintext", password: "Master#Password2026", ...FAST, salt: seq(16, 0x20), nonce: seq(12, 0xb0),
    vaultID: unhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), createdAt: 0n, purpose: "vault", plaintext: new Uint8Array(0) },
  { name: "audit-journal-salt-64", password: "Master#Password2026", ...FAST, salt: seq(64, 0x30), nonce: seq(12, 0xc0),
    vaultID: unhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), createdAt: 0n, purpose: "audit-journal",
    plaintext: utf8("journal entry") },
  { name: "audit-log-max-created-at", password: "Master#Password2026", m: 8192, t: 1, p: 2, salt: seq(16, 0x40),
    nonce: seq(12, 0xd0), vaultID: unhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), createdAt: MAX_CREATED_AT,
    purpose: "audit-log", plaintext: utf8("rolling audit") },
  { name: "attestation-key", password: "Master#Password2026", ...FAST, salt: seq(16, 0x50), nonce: seq(12, 0xe0),
    vaultID: unhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), createdAt: 0n, purpose: "attestation-key",
    plaintext: seq(32, 0x01) },
  // NFC and NFD spellings of the same password must derive the same key.
  { name: "non-ascii-password-nfc", password: "caf\u00e9 密码 \u00fc", alternatePasswords: ["cafe\u0301 密码 u\u0308"],
    ...FAST, salt: seq(16, 0x60), nonce: seq(12, 0xf0), vaultID: unhex("00112233445566778899aabbccddeeff"),
    createdAt: 1767225600n, purpose: "export", plaintext: utf8("unicode") },
];

// Passwords every implementation must reject before running Argon2id. Given as UTF-16 code units because a lone
// surrogate cannot be written as valid JSON text for every decoder.
const INVALID_PASSWORDS = [
  { name: "lone-lead-surrogate", utf16: [0x61, 0xd800, 0x62] },
  { name: "lone-trail-surrogate", utf16: [0x61, 0xdc00, 0x62] },
  { name: "replacement-character", utf16: [0x61, 0xfffd, 0x62] },
];

function mutate(bytes, fn) {
  const copy = bytes.slice();
  fn(copy, new DataView(copy.buffer));
  return copy;
}

function negativeVectors(base, password) {
  // Offsets for the 16-byte-salt base vector: salt_len@48, nonce_len@65, purpose_len@78, purpose@79.
  const fmt = (name, envelope) => ({ name, envelope: hex(envelope), error: "format", password });
  const auth = (name, envelope, pw = password) => ({ name, envelope: hex(envelope), error: "auth", password: pw });
  return [
    fmt("bad-magic", mutate(base, (b) => { b[0] ^= 1; })),
    fmt("unknown-version", mutate(base, (b, d) => d.setUint16(8, 4))),
    fmt("kdf-id-zero", mutate(base, (b) => { b[10] = 0; })),
    fmt("unknown-kdf-id", mutate(base, (b) => { b[10] = 2; })),
    fmt("unknown-aead-id", mutate(base, (b) => { b[11] = 2; })),
    fmt("argon2-memory-too-small", mutate(base, (b, d) => d.setUint32(12, 8191))),
    fmt("argon2-memory-too-large", mutate(base, (b, d) => d.setUint32(12, 524289))),
    fmt("argon2-iterations-zero", mutate(base, (b, d) => d.setUint32(16, 0))),
    fmt("argon2-iterations-too-large", mutate(base, (b, d) => d.setUint32(16, 21))),
    fmt("argon2-parallelism-zero", mutate(base, (b, d) => d.setUint32(20, 0))),
    fmt("argon2-parallelism-too-large", mutate(base, (b, d) => d.setUint32(20, 17))),
    fmt("created-at-too-large", mutate(base, (b, d) => d.setBigUint64(40, MAX_CREATED_AT + 1n))),
    fmt("salt-length-too-short", mutate(base, (b) => { b[48] = 15; })),
    fmt("salt-length-too-long", mutate(base, (b) => { b[48] = 65; })),
    fmt("nonce-length-invalid", mutate(base, (b) => { b[65] = 11; })),
    fmt("purpose-length-zero", mutate(base, (b) => { b[78] = 0; })),
    fmt("purpose-length-too-long", mutate(base, (b) => { b[78] = 33; })),
    fmt("purpose-bad-charset", mutate(base, (b) => { b[79] = 0x45; })), // "export" -> "Export"
    fmt("missing-tag", base.slice(0, 85 + 15)), // header_end = 85; 15 bytes left is less than one tag
    fmt("too-short", base.slice(0, MIN_HEADER_LEN + TAG_LEN - 1)),
    auth("tampered-ciphertext", mutate(base, (b) => { b[85] ^= 1; })),
    auth("tampered-tag", mutate(base, (b) => { b[b.length - 1] ^= 1; })),
    auth("tampered-created-at", mutate(base, (b) => { b[47] ^= 1; })),
    auth("tampered-vault-id", mutate(base, (b) => { b[24] ^= 1; })),
    auth("purpose-swapped", (() => {
      // "export" (6 bytes) -> "audits" keeps the length; valid charset, so only authentication can catch it.
      return mutate(base, (b) => utf8("audits").forEach((c, i) => { b[79 + i] = c; }));
    })()),
    auth("wrong-password", base, "correct horse battery stapler"),
  ];
}

async function generate(outPath) {
  const positive = [];
  for (const v of POSITIVE_INPUTS) {
    const kMaster = masterKey(v.password, v.salt, v.m, v.t, v.p);
    const kAead = await aeadKeyBytes(kMaster, v.purpose);
    const envelope = await seal({ plaintext: v.plaintext, kMaster, header: v });
    positive.push({
      name: v.name, password: v.password, alternatePasswords: v.alternatePasswords ?? [],
      argon2: { m: v.m, t: v.t, p: v.p }, salt: hex(v.salt), nonce: hex(v.nonce), vaultID: hex(v.vaultID),
      createdAt: Number(v.createdAt), purpose: v.purpose, plaintext: hex(v.plaintext),
      expected: { kMaster: hex(kMaster), kAead: hex(kAead), envelope: hex(envelope) },
    });
  }
  const base = unhex(positive[0].expected.envelope);
  const doc = {
    description: "KeySentry envelope format v3 test vectors. Spec: docs/design/envelope-format-v3.md. "
      + "Generated by Scripts/envelope-v3-vectors.mjs; do not edit by hand.",
    positive,
    negative: negativeVectors(base, positive[0].password),
    invalidPasswords: INVALID_PASSWORDS.map((v) => ({ name: v.name, utf16: v.utf16.map((u) => u.toString(16).padStart(4, "0")).join("") })),
  };
  writeFileSync(outPath, JSON.stringify(doc, null, 2) + "\n");
  console.log(`wrote ${outPath}`);
  await verify(outPath);
}

async function verify(path) {
  const doc = JSON.parse(readFileSync(path, "utf8"));
  let failures = 0;
  const check = (ok, msg) => { if (!ok) { failures++; console.error(`FAIL ${msg}`); } };

  for (const v of doc.positive) {
    const salt = unhex(v.salt);
    const kMaster = masterKey(v.password, salt, v.argon2.m, v.argon2.t, v.argon2.p);
    check(hex(kMaster) === v.expected.kMaster, `${v.name}: kMaster`);
    for (const alt of v.alternatePasswords) {
      check(hex(masterKey(alt, salt, v.argon2.m, v.argon2.t, v.argon2.p)) === v.expected.kMaster,
        `${v.name}: alternate password kMaster`);
    }
    check(hex(await aeadKeyBytes(kMaster, v.purpose)) === v.expected.kAead, `${v.name}: kAead`);
    const header = { ...v.argon2, salt, nonce: unhex(v.nonce), vaultID: unhex(v.vaultID),
      createdAt: BigInt(v.createdAt), purpose: v.purpose };
    const envelope = await seal({ plaintext: unhex(v.plaintext), kMaster, header });
    check(hex(envelope) === v.expected.envelope, `${v.name}: envelope bytes`);
    check(hex(await open(unhex(v.expected.envelope), v.password)) === v.plaintext, `${v.name}: open`);
  }
  for (const v of doc.negative) {
    let err;
    try { await open(unhex(v.envelope), v.password); } catch (e) { err = e; }
    const expected = v.error === "format" ? FormatError : AuthError;
    check(err instanceof expected, `${v.name}: expected ${v.error} error, got ${err?.constructor.name ?? "success"}`);
  }
  for (const v of doc.invalidPasswords) {
    const units = v.utf16.match(/.{4}/g).map((h) => parseInt(h, 16));
    let err;
    try { masterKey(String.fromCharCode(...units), seq(16), 8192, 1, 1); } catch (e) { err = e; }
    check(err instanceof PasswordError, `${v.name}: must be rejected`);
  }
  const total = doc.positive.length + doc.negative.length + doc.invalidPasswords.length;
  if (failures) { console.error(`${failures} failure(s)`); process.exit(1); }
  console.log(`all ${total} vectors verified`);
}

const [cmd, file] = process.argv.slice(2);
if (cmd === "generate" && file) await generate(file);
else if (cmd === "verify" && file) await verify(file);
else { console.error("usage: envelope-v3-vectors.mjs generate|verify <file>"); process.exit(2); }
