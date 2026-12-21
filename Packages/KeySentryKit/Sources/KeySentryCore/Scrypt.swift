import CryptoKit
import Foundation

/// scrypt (RFC 7914), used only for age passphrase-protected files (`scrypt` recipient stanzas).
///
/// Implemented in Swift rather than vendored C: it is ~100 lines over CryptoKit's HMAC-SHA256, and RFC 7914's
/// vectors pin it. Memory is `128 * r * 2^logN` bytes (256 MiB for age's default logN = 18, r = 8), so callers
/// must bound `logN` for untrusted input.
enum Scrypt {
    enum Error: Swift.Error, Equatable {
        case invalidParameters
    }

    static func derive(password: [UInt8], salt: [UInt8], logN: Int, r: Int, p: Int, length: Int) throws -> [UInt8] {
        guard (1 ... 30).contains(logN), r >= 1, p >= 1, length >= 1, r * p < 1 << 30 else {
            throw Error.invalidParameters
        }
        let n = 1 << logN
        let blockWords = 32 * r // one 128*r-byte block as little-endian UInt32 words

        var b = pbkdf2SHA256OneIteration(password: password, salt: salt, length: p * 128 * r)
        defer { b.resetBytes() }

        let (vCount, overflow) = n.multipliedReportingOverflow(by: blockWords)
        guard !overflow else { throw Error.invalidParameters }
        // allocate() traps rather than failing, which is why callers must cap logN for untrusted input.
        let v = UnsafeMutablePointer<UInt32>.allocate(capacity: vCount)
        let x = UnsafeMutablePointer<UInt32>.allocate(capacity: blockWords)
        let scratch = UnsafeMutablePointer<UInt32>.allocate(capacity: blockWords + 16)
        defer {
            for (pointer, count) in [(v, vCount), (x, blockWords), (scratch, blockWords + 16)] {
                _ = memset_s(pointer, count * 4, 0, count * 4)
                pointer.deallocate()
            }
        }

        for chunk in 0 ..< p {
            let offset = chunk * 128 * r
            for i in 0 ..< blockWords {
                let o = offset + i * 4
                x[i] = UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
            }
            roMix(x, v: v, n: n, r: r, scratch: scratch)
            for i in 0 ..< blockWords {
                let o = offset + i * 4
                b[o] = UInt8(truncatingIfNeeded: x[i])
                b[o + 1] = UInt8(truncatingIfNeeded: x[i] >> 8)
                b[o + 2] = UInt8(truncatingIfNeeded: x[i] >> 16)
                b[o + 3] = UInt8(truncatingIfNeeded: x[i] >> 24)
            }
        }
        return pbkdf2SHA256OneIteration(password: password, salt: b, length: length)
    }

    /// PBKDF2-HMAC-SHA256 with c = 1, the only iteration count scrypt uses: T_i = HMAC(P, S || INT(i)).
    static func pbkdf2SHA256OneIteration(password: [UInt8], salt: [UInt8], length: Int) -> [UInt8] {
        let key = SymmetricKey(data: password)
        var output: [UInt8] = []
        output.reserveCapacity(length)
        var blockIndex: UInt32 = 1
        while output.count < length {
            var hmac = HMAC<SHA256>(key: key)
            hmac.update(data: salt)
            hmac.update(data: withUnsafeBytes(of: blockIndex.bigEndian) { Data($0) })
            output.append(contentsOf: Data(hmac.finalize()).prefix(length - output.count))
            blockIndex += 1
        }
        return output
    }

    /// RFC 7914 §5 scryptROMix, in place on `x`.
    private static func roMix(_ x: UnsafeMutablePointer<UInt32>, v: UnsafeMutablePointer<UInt32>, n: Int, r: Int,
                              scratch: UnsafeMutablePointer<UInt32>)
    {
        let blockWords = 32 * r
        for i in 0 ..< n {
            (v + i * blockWords).update(from: x, count: blockWords)
            blockMix(x, r: r, scratch: scratch)
        }
        for _ in 0 ..< n {
            // Integerify: first word of the last 64-byte sub-block; n is a power of two.
            let j = Int(x[(2 * r - 1) * 16]) & (n - 1)
            let vj = v + j * blockWords
            for k in 0 ..< blockWords { x[k] ^= vj[k] }
            blockMix(x, r: r, scratch: scratch)
        }
    }

    /// RFC 7914 §4 scryptBlockMix with Salsa20/8, in place on `b`. `scratch` holds the 2r outputs plus X.
    private static func blockMix(_ b: UnsafeMutablePointer<UInt32>, r: Int, scratch: UnsafeMutablePointer<UInt32>) {
        let y = scratch
        let t = scratch + 32 * r
        t.update(from: b + (2 * r - 1) * 16, count: 16)
        for i in 0 ..< 2 * r {
            for k in 0 ..< 16 { t[k] ^= b[i * 16 + k] }
            salsa20_8(t)
            // Even outputs go to the first half, odd outputs to the second half.
            let destination = (i % 2 == 0 ? i / 2 : r + i / 2) * 16
            (y + destination).update(from: t, count: 16)
        }
        b.update(from: y, count: 32 * r)
    }

    private static func salsa20_8(_ b: UnsafeMutablePointer<UInt32>) {
        var x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3], x4 = b[4], x5 = b[5], x6 = b[6], x7 = b[7]
        var x8 = b[8], x9 = b[9], x10 = b[10], x11 = b[11], x12 = b[12], x13 = b[13], x14 = b[14], x15 = b[15]
        @inline(__always) func rotl(_ a: UInt32, _ n: UInt32) -> UInt32 { (a << n) | (a >> (32 - n)) }
        for _ in 0 ..< 4 {
            x4 ^= rotl(x0 &+ x12, 7); x8 ^= rotl(x4 &+ x0, 9)
            x12 ^= rotl(x8 &+ x4, 13); x0 ^= rotl(x12 &+ x8, 18)
            x9 ^= rotl(x5 &+ x1, 7); x13 ^= rotl(x9 &+ x5, 9)
            x1 ^= rotl(x13 &+ x9, 13); x5 ^= rotl(x1 &+ x13, 18)
            x14 ^= rotl(x10 &+ x6, 7); x2 ^= rotl(x14 &+ x10, 9)
            x6 ^= rotl(x2 &+ x14, 13); x10 ^= rotl(x6 &+ x2, 18)
            x3 ^= rotl(x15 &+ x11, 7); x7 ^= rotl(x3 &+ x15, 9)
            x11 ^= rotl(x7 &+ x3, 13); x15 ^= rotl(x11 &+ x7, 18)
            x1 ^= rotl(x0 &+ x3, 7); x2 ^= rotl(x1 &+ x0, 9)
            x3 ^= rotl(x2 &+ x1, 13); x0 ^= rotl(x3 &+ x2, 18)
            x6 ^= rotl(x5 &+ x4, 7); x7 ^= rotl(x6 &+ x5, 9)
            x4 ^= rotl(x7 &+ x6, 13); x5 ^= rotl(x4 &+ x7, 18)
            x11 ^= rotl(x10 &+ x9, 7); x8 ^= rotl(x11 &+ x10, 9)
            x9 ^= rotl(x8 &+ x11, 13); x10 ^= rotl(x9 &+ x8, 18)
            x12 ^= rotl(x15 &+ x14, 7); x13 ^= rotl(x12 &+ x15, 9)
            x14 ^= rotl(x13 &+ x12, 13); x15 ^= rotl(x14 &+ x13, 18)
        }
        b[0] &+= x0; b[1] &+= x1; b[2] &+= x2; b[3] &+= x3; b[4] &+= x4; b[5] &+= x5; b[6] &+= x6; b[7] &+= x7
        b[8] &+= x8; b[9] &+= x9; b[10] &+= x10; b[11] &+= x11; b[12] &+= x12; b[13] &+= x13; b[14] &+= x14
        b[15] &+= x15
    }
}
