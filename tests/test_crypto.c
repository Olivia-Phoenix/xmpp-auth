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

    /* Long keys (key longer than the hash block size): SHA-1 vectors are
 * RFC 2202 cases 6 and 7; SHA-256 vectors are RFC 4231 cases 6 and 7. */
    uint8_t key80[80];
    memset(key80, 0xaa, sizeof(key80));
    const char *rfc_msg1 = "Test Using Larger Than Block-Size Key - Hash Key First";
    const char *rfc_msg2 = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data";
    xa__hmac_sha1(key80, sizeof(key80), (const uint8_t *)rfc_msg1, strlen(rfc_msg1), out);
    T_ASSERT(hex_eq(out, 20, "aa4ae5e15272d00e95705637ce8a3b55ed402112"));
    xa__hmac_sha1(key80, sizeof(key80), (const uint8_t *)rfc_msg2, strlen(rfc_msg2), out);
    T_ASSERT(hex_eq(out, 20, "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"));

    uint8_t key131[131];
    memset(key131, 0xaa, sizeof(key131));
    const char *rfc_msg3 = "This is a test using a larger than block-size key and a larger "
                           "than block-size data. The key needs to be hashed before being "
                           "used by the HMAC algorithm.";
    xa__hmac_sha256(key131, sizeof(key131), (const uint8_t *)rfc_msg1, strlen(rfc_msg1), out);
    T_ASSERT(hex_eq(out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    xa__hmac_sha256(key131, sizeof(key131), (const uint8_t *)rfc_msg3, strlen(rfc_msg3), out);
    T_ASSERT(hex_eq(out, 32, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"));

    /* SHA padding boundary lengths, including empty input. */
    uint8_t rep[128];
    memset(rep, 'a', sizeof(rep));
    xa__sha1(rep, 0, out);
    T_ASSERT(hex_eq(out, 20, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    xa__sha256(rep, 0, out);
    T_ASSERT(hex_eq(out, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    xa__sha1(rep, 55, out);
    T_ASSERT(hex_eq(out, 20, "c1c8bbdc22796e28c0e15163d20899b65621d65a"));
    xa__sha256(rep, 55, out);
    T_ASSERT(hex_eq(out, 32, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
    xa__sha1(rep, 56, out);
    T_ASSERT(hex_eq(out, 20, "c2db330f6083854c99d4b5bfb6e8f29f201be699"));
    xa__sha256(rep, 56, out);
    T_ASSERT(hex_eq(out, 32, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
    xa__sha1(rep, 63, out);
    T_ASSERT(hex_eq(out, 20, "03f09f5b158a7a8cdad920bddc29b81c18a551f5"));
    xa__sha256(rep, 63, out);
    T_ASSERT(hex_eq(out, 32, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"));
    xa__sha1(rep, 64, out);
    T_ASSERT(hex_eq(out, 20, "0098ba824b5c16427bd7a1122a5a442a25ec644d"));
    xa__sha256(rep, 64, out);
    T_ASSERT(hex_eq(out, 32, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));
    xa__sha1(rep, 128, out);
    T_ASSERT(hex_eq(out, 20, "ad5b3fdbcb526778c2839d2f151ea753995e26a0"));
    xa__sha256(rep, 128, out);
    T_ASSERT(hex_eq(out, 32, "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"));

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

    /* A stale error must be cleared on success without reading it first. */
    err.code = XA_PERMISSION;
    memcpy(err.detail, "stale", 6);
    T_ASSERT(xa__scram_derive("pencil", XA_SCRAM_SHA_256, salt, 4096, &v, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(err.detail[0] == '\0');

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
