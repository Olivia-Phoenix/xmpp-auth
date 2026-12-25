#ifndef XA_TEST_UTIL_H
#define XA_TEST_UTIL_H

#include <stdio.h>

#include "xmpp_auth_sqlite.h"

#define T_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

void xa_test_path(const char *name, char *out, size_t cap);
int xa_test_open(const char *name, xa_db **db);

#endif
