#include <stdio.h>

#include "test_util.h"

void xa_test_path(const char *name, char *out, size_t cap) {
    if (out == NULL || cap == 0) return;
    if (name == NULL) name = "unnamed";
    snprintf(out, cap, "test_%s.db", name);
}

static void remove_db_files(const char *path) {
    char buf[700];
    remove(path);
    snprintf(buf, sizeof buf, "%s-wal", path);
    remove(buf);
    snprintf(buf, sizeof buf, "%s-shm", path);
    remove(buf);
}

int xa_test_open(const char *name, xa_db **db) {
    char path[512];
    xa_error err;
    xa_status st;

    if (db == NULL) return XA_INVALID_ARGUMENT;
    *db = NULL;
    xa_test_path(name, path, sizeof path);
    remove_db_files(path);
    st = xa_sqlite_open(path, db, &err);
    if (st != XA_OK) {
        fprintf(stderr, "xa_test_open(%s): status %d: %s\n",
                name, (int)st, err.detail);
    }
    return (int)st;
}
