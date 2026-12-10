#ifndef KEYSENTRY_BCRYPT_PBKDF_H
#define KEYSENTRY_BCRYPT_PBKDF_H

#include <stddef.h>
#include <stdint.h>

/// OpenBSD bcrypt_pbkdf, as used by OpenSSH for passphrase-protected "openssh-key-v1" private keys.
/// Returns 0 on success, -1 on invalid parameters (key is then filled with random bytes).
int bcrypt_pbkdf(const char *pass, size_t passlen, const uint8_t *salt, size_t saltlen,
                 uint8_t *key, size_t keylen, unsigned int rounds);

#endif
