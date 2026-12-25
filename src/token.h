#ifndef XA_TOKEN_H
#define XA_TOKEN_H

#include <stdint.h>

#include "xmpp_auth.h"

int xa__token_generate(char out[XA_TOKEN_BUF]);
void xa__token_hash(const char *token, uint8_t out[32]);

#endif
