#ifndef XA_CRYPTO_H
#define XA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

void xa__sha1(const uint8_t *data, size_t len, uint8_t out[20]);
void xa__sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void xa__hmac_sha1(const uint8_t *key, size_t key_len,
                   const uint8_t *msg, size_t msg_len, uint8_t out[20]);
void xa__hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len, uint8_t out[32]);
void xa__pbkdf2_sha1(const uint8_t *pw, size_t pw_len,
                     const uint8_t *salt, size_t salt_len,
                     uint32_t iterations, uint8_t out[20]);
void xa__pbkdf2_sha256(const uint8_t *pw, size_t pw_len,
                       const uint8_t *salt, size_t salt_len,
                       uint32_t iterations, uint8_t out[32]);

#endif
