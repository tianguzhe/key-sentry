/*
 * Facade over mlkem-native. Built with the same configuration macros as the
 * vendored sources (see Package.swift), so the internal names below resolve to
 * the same namespaced symbols the library exports.
 */
#include "cmlkem.h"

#include "src/fips202/fips202.h"
#include "src/kem.h"

int cmlkem768_keypair_derand(uint8_t pk[CMLKEM768_PUBLICKEYBYTES],
                             uint8_t sk[CMLKEM768_SECRETKEYBYTES],
                             const uint8_t coins[64])
{
  /* The trailing context argument mirrors upstream call sites; it is dropped
   * by the macro because MLK_CONFIG_CONTEXT_PARAMETER is not configured. */
  return mlk_kem_keypair_derand(pk, sk, coins, NULL);
}

int cmlkem768_dec(uint8_t ss[CMLKEM768_SHAREDSECRETBYTES],
                  const uint8_t ct[CMLKEM768_CIPHERTEXTBYTES],
                  const uint8_t sk[CMLKEM768_SECRETKEYBYTES])
{
  return mlk_kem_dec(ss, ct, sk, NULL);
}

void cmlkem_shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen)
{
  mlk_shake256(output, outlen, input, inlen);
}

void cmlkem_sha3_256(uint8_t output[32], const uint8_t *input, size_t inlen)
{
  mlk_sha3_256(output, input, inlen);
}

/* Guard against the facade's sizes drifting from the configured parameter set. */
_Static_assert(CMLKEM768_PUBLICKEYBYTES == MLKEM_INDCCA_PUBLICKEYBYTES, "pk size");
_Static_assert(CMLKEM768_SECRETKEYBYTES == MLKEM_INDCCA_SECRETKEYBYTES, "sk size");
_Static_assert(CMLKEM768_CIPHERTEXTBYTES == MLKEM_INDCCA_CIPHERTEXTBYTES, "ct size");
