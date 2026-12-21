#ifndef CMLKEM_H
#define CMLKEM_H

#include <stddef.h>
#include <stdint.h>

/*
 * Narrow, macro-free facade over the vendored mlkem-native (ML-KEM-768 only).
 *
 * mlkem-native names its symbols through configuration macros, which Swift's
 * Clang importer cannot see consistently, so Swift calls these wrappers
 * instead. Only the deterministic APIs are exposed: KeySentry supplies its own
 * randomness, and the library is built with MLK_CONFIG_NO_RANDOMIZED_API.
 */

#define CMLKEM768_PUBLICKEYBYTES 1184
#define CMLKEM768_SECRETKEYBYTES 2400
#define CMLKEM768_CIPHERTEXTBYTES 1088
#define CMLKEM768_SHAREDSECRETBYTES 32

/* FIPS 203 ML-KEM.KeyGen_internal(d, z) with coins = d || z (64 bytes).
 * Returns 0 on success. */
int cmlkem768_keypair_derand(uint8_t pk[CMLKEM768_PUBLICKEYBYTES],
                             uint8_t sk[CMLKEM768_SECRETKEYBYTES],
                             const uint8_t coins[64]);

/* FIPS 203 ML-KEM.Decaps. Implicit rejection: a malformed ciphertext yields a
 * pseudorandom shared secret, not an error. Returns non-zero only if the
 * secret key fails its own consistency check. */
int cmlkem768_dec(uint8_t ss[CMLKEM768_SHAREDSECRETBYTES],
                  const uint8_t ct[CMLKEM768_CIPHERTEXTBYTES],
                  const uint8_t sk[CMLKEM768_SECRETKEYBYTES]);

/* FIPS 202 SHAKE256 and SHA3-256 from mlkem-native's bundled Keccak.
 * Input and output buffers must not alias. */
void cmlkem_shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);
void cmlkem_sha3_256(uint8_t output[32], const uint8_t *input, size_t inlen);

#endif /* CMLKEM_H */
