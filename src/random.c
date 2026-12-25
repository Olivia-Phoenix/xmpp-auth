#if !defined(_WIN32)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "random.h"

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>

int xa__random_bytes(void *buf, size_t len) {
    PUCHAR p = (PUCHAR)buf;

    if (buf == NULL && len > 0) return -1;
    /* BCryptGenRandom takes a ULONG length; fill large requests in chunks. */
    while (len > 0) {
        ULONG chunk = len > 0x40000000u ? 0x40000000u : (ULONG)len;

        if (BCryptGenRandom(NULL, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return -1;
        p += chunk;
        len -= chunk;
    }
    return 0;
}
#else
#include <sys/random.h>

static int urandom_fill(uint8_t *p, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f == NULL) return -1;
    size_t got = fread(p, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

int xa__random_bytes(void *buf, size_t len) {
    if (buf == NULL && len > 0) return -1;
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = getrandom(p + done, len - done, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return urandom_fill(p + done, len - done);
        }
        if (r == 0) return urandom_fill(p + done, len - done);
        done += (size_t)r;
    }
    return 0;
}
#endif
