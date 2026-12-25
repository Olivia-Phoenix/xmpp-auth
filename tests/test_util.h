#ifndef XA_TEST_UTIL_H
#define XA_TEST_UTIL_H

#include <stdio.h>

#define T_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

#endif
