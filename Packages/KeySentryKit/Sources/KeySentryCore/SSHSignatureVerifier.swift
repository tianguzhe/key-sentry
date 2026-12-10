import CryptoKit
import Foundation
import Security

/// Verifies SSH wire-format signatures (`string alg || string sig`) against SSH public key blobs.
/// Used to authenticate `session-bind@openssh.com` host-key proofs; returns `false` on any malformed input.
public enum SSHSignatureVerifier {
    public static func verify(signatureBlob: Data, for message: Data, publicKeyBlob: Data) -> Bool {
        (try? verifyThrowing(signatureBlob: signatureBlob, message: message, publicKeyBlob: publicKeyBlob)) ?? false
    }

    private static func verifyThrowing(signatureBlob: Data, message: Data, publicKeyBlob: Data) throws -> Bool {
        var sigReader = SSHWireReader(signatureBlob)
        let sigAlg = try sigReader.readString()
        let sigBytes = try sigReader.readData()
        var keyReader = SSHWireReader(publicKeyBlob)
        let keyType = try keyReader.readString()

        switch (keyType, sigAlg) {
        case ("ssh-ed25519", "ssh-ed25519"):
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: try keyReader.readData())
            return key.isValidSignature(sigBytes, for: message)

        case ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"):
            _ = try keyReader.readString() // curve name
            let key = try P256.Signing.PublicKey(x963Representation: try keyReader.readData())
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: try rawECDSASignature(sigBytes, halfLength: 32))
            return key.isValidSignature(sig, for: message)

        case ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"):
            _ = try keyReader.readString()
            let key = try P384.Signing.PublicKey(x963Representation: try keyReader.readData())
            let sig = try P384.Signing.ECDSASignature(rawRepresentation: try rawECDSASignature(sigBytes, halfLength: 48))
            return key.isValidSignature(sig, for: message)

        case ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"):
            _ = try keyReader.readString()
            let key = try P521.Signing.PublicKey(x963Representation: try keyReader.readData())
            let sig = try P521.Signing.ECDSASignature(rawRepresentation: try rawECDSASignature(sigBytes, halfLength: 66))
            return key.isValidSignature(sig, for: message)

        // SHA-1 "ssh-rsa" signatures are deliberately not accepted.
        case ("ssh-rsa", "rsa-sha2-256"), ("ssh-rsa", "rsa-sha2-512"):
            let e = try keyReader.readMPIntMagnitude()
            let n = try keyReader.readMPIntMagnitude()
            let pkcs1 = DEREncoder.sequence([DEREncoder.integer(n), DEREncoder.integer(e)])
            let attrs: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            ]
            guard let key = SecKeyCreateWithData(pkcs1 as CFData, attrs as CFDictionary, nil) else { return false }
            let alg: SecKeyAlgorithm = sigAlg == "rsa-sha2-512"
                ? .rsaSignatureMessagePKCS1v15SHA512
                : .rsaSignatureMessagePKCS1v15SHA256
            return SecKeyVerifySignature(key, alg, message as CFData, sigBytes as CFData, nil)

        default:
            return false
        }
    }

    /// SSH encodes ECDSA signatures as `mpint r || mpint s`; CryptoKit expects fixed-width `r || s`.
    private static func rawECDSASignature(_ blob: Data, halfLength: Int) throws -> Data {
        var r = SSHWireReader(blob)
        let rBytes = try r.readMPIntMagnitude()
        let sBytes = try r.readMPIntMagnitude()
        guard rBytes.count <= halfLength, sBytes.count <= halfLength else {
            throw SSHWireError.invalidFormat("ECDSA 签名分量过长")
        }
        return OpenSSHKeyCodec.leftPad(rBytes, to: halfLength) + OpenSSHKeyCodec.leftPad(sBytes, to: halfLength)
    }
}
