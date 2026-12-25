#include <string.h>

#include "crypto.h"

static uint32_t rol32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

static uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ---------- SHA-1 ---------- */

typedef struct {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t buf_len;
} sha1_ctx;

static void sha1_compress(sha1_ctx *c, const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = load_be32(block + i * 4);
    for (int i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & cc) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ cc ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & cc) | (b & d) | (cc & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ cc ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = cc;
        cc = rol32(b, 30);
        b = a;
        a = t;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
}

static void sha1_init(sha1_ctx *c) {
    c->h[0] = 0x67452301u;
    c->h[1] = 0xEFCDAB89u;
    c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u;
    c->h[4] = 0xC3D2E1F0u;
    c->total = 0;
    c->buf_len = 0;
}

static void sha1_update(sha1_ctx *c, const uint8_t *data, size_t len) {
    if (len == 0) return;
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->buf_len;
        if (take > len) take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == 64) {
            sha1_compress(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha1_final(sha1_ctx *c, uint8_t out[20]) {
    uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80;
    sha1_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buf_len != 56) sha1_update(c, &zero, 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
    sha1_update(c, lenbuf, 8);
    for (int i = 0; i < 5; i++) store_be32(out + i * 4, c->h[i]);
}

void xa__sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, data, len);
    sha1_final(&c, out);
    memset(&c, 0, sizeof c);
}

/* ---------- SHA-256 ---------- */

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_compress(sha256_ctx *c, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load_be32(block + i * 4);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + sha256_k[i] + w[i];
        uint32_t s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha256_init(sha256_ctx *c) {
    c->h[0] = 0x6a09e667u;
    c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u;
    c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu;
    c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu;
    c->h[7] = 0x5be0cd19u;
    c->total = 0;
    c->buf_len = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len) {
    if (len == 0) return;
    c->total += len;
    while (len > 0) {
        size_t take = 64 - c->buf_len;
        if (take > len) take = len;
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == 64) {
            sha256_compress(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80;
    sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buf_len != 56) sha256_update(c, &zero, 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, lenbuf, 8);
    for (int i = 0; i < 8; i++) store_be32(out + i * 4, c->h[i]);
}

void xa__sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
    memset(&c, 0, sizeof c);
}

/* ---------- HMAC ---------- */

typedef union {
    sha1_ctx s1;
    sha256_ctx s256;
} hash_ctx;

typedef struct {
    void (*init)(hash_ctx *);
    void (*update)(hash_ctx *, const uint8_t *, size_t);
    void (*final)(hash_ctx *, uint8_t *);
    size_t block_size;
    size_t digest_size;
} hash_ops;

static void s1_init(hash_ctx *c) { sha1_init(&c->s1); }
static void s1_update(hash_ctx *c, const uint8_t *d, size_t n) { sha1_update(&c->s1, d, n); }
static void s1_final(hash_ctx *c, uint8_t *out) { sha1_final(&c->s1, out); }
static void s256_init(hash_ctx *c) { sha256_init(&c->s256); }
static void s256_update(hash_ctx *c, const uint8_t *d, size_t n) { sha256_update(&c->s256, d, n); }
static void s256_final(hash_ctx *c, uint8_t *out) { sha256_final(&c->s256, out); }

static const hash_ops sha1_ops = { s1_init, s1_update, s1_final, 64, 20 };
static const hash_ops sha256_ops = { s256_init, s256_update, s256_final, 64, 32 };

static void hmac_two(const hash_ops *ops,
                     const uint8_t *key, size_t key_len,
                     const uint8_t *m1, size_t m1_len,
                     const uint8_t *m2, size_t m2_len,
                     uint8_t *out) {
    uint8_t kblock[64] = {0};
    if (key_len > ops->block_size) {
        hash_ctx kc;
        ops->init(&kc);
        ops->update(&kc, key, key_len);
        ops->final(&kc, kblock);
        memset(&kc, 0, sizeof(kc));
    } else {
        memcpy(kblock, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < ops->block_size; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36u);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    }
    memset(kblock, 0, sizeof(kblock));

    uint8_t inner[32];
    hash_ctx c;
    ops->init(&c);
    ops->update(&c, ipad, ops->block_size);
    ops->update(&c, m1, m1_len);
    ops->update(&c, m2, m2_len);
    ops->final(&c, inner);

    ops->init(&c);
    ops->update(&c, opad, ops->block_size);
    ops->update(&c, inner, ops->digest_size);
    ops->final(&c, out);

    memset(&c, 0, sizeof(c));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner, 0, sizeof(inner));
}

void xa__hmac_sha1(const uint8_t *key, size_t key_len,
                   const uint8_t *msg, size_t msg_len, uint8_t out[20]) {
    hmac_two(&sha1_ops, key, key_len, msg, msg_len, NULL, 0, out);
}

void xa__hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    hmac_two(&sha256_ops, key, key_len, msg, msg_len, NULL, 0, out);
}

/* ---------- PBKDF2 (one output block) ---------- */

static void pbkdf2(const hash_ops *ops,
                   const uint8_t *pw, size_t pw_len,
                   const uint8_t *salt, size_t salt_len,
                   uint32_t iterations, uint8_t *out) {
    if (iterations == 0) {
        memset(out, 0, ops->digest_size);
        return;
    }
    uint8_t be[4] = { 0, 0, 0, 1 };
    uint8_t u[32], t[32];
    hmac_two(ops, pw, pw_len, salt, salt_len, be, 4, u);
    memcpy(t, u, ops->digest_size);
    for (uint32_t i = 1; i < iterations; i++) {
        hmac_two(ops, pw, pw_len, u, ops->digest_size, NULL, 0, u);
        for (size_t j = 0; j < ops->digest_size; j++) t[j] ^= u[j];
    }
    memcpy(out, t, ops->digest_size);
    memset(u, 0, sizeof(u));
    memset(t, 0, sizeof(t));
}

void xa__pbkdf2_sha1(const uint8_t *pw, size_t pw_len,
                     const uint8_t *salt, size_t salt_len,
                     uint32_t iterations, uint8_t out[20]) {
    pbkdf2(&sha1_ops, pw, pw_len, salt, salt_len, iterations, out);
}

void xa__pbkdf2_sha256(const uint8_t *pw, size_t pw_len,
                       const uint8_t *salt, size_t salt_len,
                       uint32_t iterations, uint8_t out[32]) {
    pbkdf2(&sha256_ops, pw, pw_len, salt, salt_len, iterations, out);
}
