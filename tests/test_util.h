#ifndef XA_TEST_UTIL_H
#define XA_TEST_UTIL_H

#include <stdio.h>

#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

#define T_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

typedef int (*xa_test_seed_fn)(xa_db *db, void *ctx);

void xa_test_path(const char *name, char *out, size_t cap);
int xa_test_open(const char *name, xa_db **db);

/* Like xa_test_open(), but the fresh test DB is a copy of a per-process
 * template built once per key: open a fresh DB, run seed(db, ctx), close it
 * cleanly, then copy the file to test_<name>.db. Removes old test_<name>.db
 * files first. Returns an xa_status (XA_OK on success). */
int xa_test_open_templated(const char *name, const char *key,
                           xa_test_seed_fn seed, void *ctx, xa_db **db);

#endif
