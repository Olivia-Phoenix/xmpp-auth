#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

/* xa_process_helper <db_path> disable <actor_jid> <target_jid> <now_ms>
 * Opens the database as an independent process, performs the requested
 * mutation through the public API and closes. Exits 0 on XA_OK, 2 otherwise. */
int main(int argc, char **argv) {
    xa_db *db = NULL;
    xa_error err;
    xa_status status;
    char *end = NULL;
    long long now_ms = 0;

    if (argc != 6) {
        fprintf(stderr,
                "usage: xa_process_helper <db_path> disable <actor> <target> <now_ms>\n");
        return 2;
    }
    if (strcmp(argv[2], "disable") != 0) {
        fprintf(stderr, "xa_process_helper: unsupported command '%s'\n", argv[2]);
        return 2;
    }
    errno = 0;
    now_ms = strtoll(argv[5], &end, 10);
    if (errno != 0 || end == argv[5] || *end != '\0') {
        fprintf(stderr, "xa_process_helper: invalid now_ms '%s'\n", argv[5]);
        return 2;
    }

    status = xa_sqlite_open(argv[1], &db, &err);
    if (status != XA_OK) {
        fprintf(stderr, "xa_process_helper: open failed: %s\n", err.detail);
        return 2;
    }
    status = xa_account_disable(db, argv[3], argv[4], (int64_t)now_ms, &err);
    xa_close(db);
    if (status != XA_OK) {
        fprintf(stderr, "xa_process_helper: disable failed: %s\n", err.detail);
        return 2;
    }
    return 0;
}
