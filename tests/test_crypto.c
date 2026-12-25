#include <stdio.h>
#include <string.h>

#include "xmpp_auth.h"
#include "crypto.h"
#include "random.h"
#include "scram.h"
#include "token.h"
#include "test_util.h"

static void unhex(const char *hex, uint8_t *out) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[i * 2 + (size_t)j];
            unsigned int d;
            if (c >= '0' && c <= '9') d = (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (unsigned int)(c - 'a' + 10);
            else d = (unsigned int)(c - 'A' + 10);
            v = v * 16 + d;
        }
        out[i] = (uint8_t)v;
    }
}

static int hex_eq(const uint8_t *buf, size_t len, const char *hex) {
    uint8_t want[64];
    size_t n = strlen(hex) / 2;
    if (n != len || n > sizeof(want)) return 0;
    unhex(hex, want);
    return memcmp(buf, want, len) == 0;
}

int main(void) {
    uint8_t out[64];

    xa__sha1((const uint8_t *)"abc", 3, out);
    T_ASSERT(hex_eq(out, 20, "a9993e364706816aba3e25717850c26c9cd0d89d"));

    xa__sha256((const uint8_t *)"abc", 3, out);
    T_ASSERT(hex_eq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    xa__hmac_sha1((const uint8_t *)"Jefe", 4,
                  (const uint8_t *)"what do ya want for nothing?", 28, out);
    T_ASSERT(hex_eq(out, 20, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"));

    xa__hmac_sha256((const uint8_t *)"Jefe", 4,
                    (const uint8_t *)"what do ya want for nothing?", 28, out);
    T_ASSERT(hex_eq(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    xa__pbkdf2_sha1((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 2, out);
    T_ASSERT(hex_eq(out, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"));

    xa__pbkdf2_sha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 1, out);
    T_ASSERT(hex_eq(out, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));

    uint8_t salt[XA_SCRAM_SALT_LEN];
    unhex("5b6d99689d12358eeca04b141236fa81", salt);

    xa_scram_verifier v;
    xa_error err;
    xa_error_clear(&err);
    T_ASSERT(xa__scram_derive("pencil", XA_SCRAM_SHA_256, salt, 4096, &v, &err) == XA_OK);
    T_ASSERT(v.mech == XA_SCRAM_SHA_256);
    T_ASSERT(v.salt_len == XA_SCRAM_SALT_LEN);
    T_ASSERT(memcmp(v.salt, salt, XA_SCRAM_SALT_LEN) == 0);
    T_ASSERT(v.iterations == 4096);
    T_ASSERT(v.stored_key_len == 32);
    T_ASSERT(v.server_key_len == 32);
    T_ASSERT(hex_eq(v.stored_key, v.stored_key_len,
                    "586e5df283e6dceb5c3e791d8b8528ec191e664045ce971792e2e6b5bb13e2a6"));
    T_ASSERT(hex_eq(v.server_key, v.server_key_len,
                    "c1f3cbc1c13a9d35a14c0990eed97629ea225863e566a4314ab99f3f00e5d9d5"));

    T_ASSERT(xa__scram_derive("pencil", XA_SCRAM_SHA_1, salt, 4096, &v, &err) == XA_OK);
    T_ASSERT(v.mech == XA_SCRAM_SHA_1);
    T_ASSERT(v.stored_key_len == 20);
    T_ASSERT(v.server_key_len == 20);
    T_ASSERT(hex_eq(v.stored_key, v.stored_key_len,
                    "836a44cd7dad31aa226f14c3e187c1264ab5cbcc"));
    T_ASSERT(hex_eq(v.server_key, v.server_key_len,
                    "64690d8ec98ac155f90b9cfcd2f1b11d9d368ce2"));

    xa_error_clear(&err);
    T_ASSERT(xa__scram_derive("", XA_SCRAM_SHA_256, salt, 4096, &v, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(xa__scram_derive("pencil", XA_SCRAM_SHA_256, salt, 0, &v, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa__scram_derive("pencil", XA_SCRAM_SHA_1, salt, 0, NULL, &err) == XA_INVALID_ARGUMENT);
    char long_pw[1026];
    memset(long_pw, 'a', sizeof(long_pw) - 1);
    long_pw[sizeof(long_pw) - 1] = '\0';
    T_ASSERT(xa__scram_derive(long_pw, XA_SCRAM_SHA_256, salt, 4096, &v, &err) == XA_INVALID_ARGUMENT);

    char token1[XA_TOKEN_BUF];
    char token2[XA_TOKEN_BUF];
    T_ASSERT(xa__token_generate(token1) == 0);
    T_ASSERT(xa__token_generate(token2) == 0);
    T_ASSERT(strlen(token1) == XA_TOKEN_LEN);
    T_ASSERT(strlen(token2) == XA_TOKEN_LEN);
    for (size_t i = 0; i < XA_TOKEN_LEN; i++) {
        T_ASSERT((token1[i] >= 'a' && token1[i] <= 'z') ||
                 (token1[i] >= '2' && token1[i] <= '7'));
        T_ASSERT((token2[i] >= 'a' && token2[i] <= 'z') ||
                 (token2[i] >= '2' && token2[i] <= '7'));
    }
    T_ASSERT(strcmp(token1, token2) != 0);

    xa__token_hash("test", out);
    T_ASSERT(hex_eq(out, 32, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"));

    uint8_t r1[64], r2[64];
    T_ASSERT(xa__random_bytes(r1, sizeof(r1)) == 0);
    T_ASSERT(xa__random_bytes(r2, sizeof(r2)) == 0);
    T_ASSERT(memcmp(r1, r2, sizeof(r1)) != 0);

    const char *name = NULL;
    T_ASSERT(xa__scram_mech_name(XA_SCRAM_SHA_1, &name) == 0);
    T_ASSERT(strcmp(name, "scram-sha-1") == 0);
    T_ASSERT(xa__scram_mech_name(XA_SCRAM_SHA_256, &name) == 0);
    T_ASSERT(strcmp(name, "scram-sha-256") == 0);
    T_ASSERT(xa__scram_mech_name((xa_scram_mech)99, &name) != 0);

    xa_scram_mech mech = XA_SCRAM_SHA_1;
    T_ASSERT(xa__scram_mech_parse("scram-sha-1", &mech) == 0);
    T_ASSERT(mech == XA_SCRAM_SHA_1);
    T_ASSERT(xa__scram_mech_parse("scram-sha-256", &mech) == 0);
    T_ASSERT(mech == XA_SCRAM_SHA_256);
    T_ASSERT(xa__scram_mech_parse("plain", &mech) != 0);
    T_ASSERT(xa__scram_mech_parse(NULL, &mech) != 0);

    return 0;
}
