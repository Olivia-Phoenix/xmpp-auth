#include <string.h>

#include "crypto.h"
#include "random.h"
#include "token.h"

int xa__token_generate(char out[XA_TOKEN_BUF]) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint8_t raw[20];
    if (out == NULL) return -1;
    if (xa__random_bytes(raw, sizeof(raw)) != 0) return -1;

    size_t bit = 0;
    for (size_t i = 0; i < XA_TOKEN_LEN; i++) {
        unsigned v = 0;
        for (int j = 0; j < 5; j++, bit++) {
            unsigned b = (raw[bit / 8] >> (7 - (bit % 8))) & 1u;
            v = (v << 1) | b;
        }
        out[i] = alphabet[v];
    }
    out[XA_TOKEN_LEN] = '\0';
    memset(raw, 0, sizeof(raw));
    return 0;
}

void xa__token_hash(const char *token, uint8_t out[32]) {
    if (token == NULL) {
        memset(out, 0, 32);
        return;
    }
    xa__sha256((const uint8_t *)token, strlen(token), out);
}
