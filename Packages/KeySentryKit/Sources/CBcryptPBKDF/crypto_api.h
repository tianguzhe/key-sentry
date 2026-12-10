/* KeySentry shim: OpenSSH's crypto_api.h SHA-512 entry point, backed by CommonCrypto. */
#ifndef KEYSENTRY_BCRYPT_CRYPTO_API_H
#define KEYSENTRY_BCRYPT_CRYPTO_API_H

#include <CommonCrypto/CommonDigest.h>

#define crypto_hash_sha512_BYTES 64U

static inline int crypto_hash_sha512(unsigned char *out, const void *in, unsigned long long inlen) {
    CC_SHA512(in, (CC_LONG)inlen, out);
    return 0;
}

#endif
