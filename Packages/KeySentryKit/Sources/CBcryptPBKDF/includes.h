/*
 * KeySentry shim replacing OpenSSH-portable's includes.h so that bcrypt_pbkdf.c, blowfish.c and blf.h
 * (copied unmodified from openssh-portable/openbsd-compat) build on macOS without autoconf.
 */
#ifndef KEYSENTRY_BCRYPT_INCLUDES_H
#define KEYSENTRY_BCRYPT_INCLUDES_H

#define __STDC_WANT_LIB_EXT1__ 1 /* memset_s */
#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* memset_s is guaranteed not to be optimised away, matching explicit_bzero's contract. */
#define explicit_bzero(p, n) memset_s((p), (n), 0, (n))

static inline void freezero(void *p, size_t n) {
    if (p != NULL) {
        explicit_bzero(p, n);
        free(p);
    }
}

#include "blf.h"

#endif
