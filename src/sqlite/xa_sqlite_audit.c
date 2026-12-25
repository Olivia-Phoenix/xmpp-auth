#include <stdlib.h>
#include <string.h>

#include "../db_internal.h"
#include "../internal.h"
#include "sqlite3.h"
#include "xa_sqlite.h"

static char *dup_column(sqlite3_stmt *st, int col) {
    const unsigned char *text = sqlite3_column_text(st, col);
    int bytes = sqlite3_column_bytes(st, col);
    char *copy;

    if (text == NULL) {
        text = (const unsigned char *)"";
        bytes = 0;
    }
    copy = (char *)malloc((size_t)bytes + 1);
    if (copy == NULL) return NULL;
    if (bytes > 0) memcpy(copy, text, (size_t)bytes);
    copy[bytes] = '\0';
    return copy;
}

static xa_status prepare_sql(xa_db *db, const char *sql, sqlite3_stmt **out,
                             xa_error *err) {
    if (sqlite3_prepare_v2(db->conn, sql, -1, out, NULL) != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return XA_OK;
}

static int copy_nullable_text(sqlite3_stmt *st, int col, char **out) {
    if (sqlite3_column_type(st, col) == SQLITE_NULL) {
        *out = NULL;
        return 1;
    }
    *out = dup_column(st, col);
    return *out != NULL;
}

xa_status xa__store_audit_query(xa_db *db, int64_t after_id, size_t limit,
                                xa_audit_entry **out, size_t *count,
                                xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_audit_entry *items = NULL;
    size_t n = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid audit query request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT id, ts, actor, action, target, reason, detail FROM audit "
        "WHERE id > ?1 ORDER BY id ASC LIMIT ?2", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)after_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)limit);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto fail;
    }

    for (;;) {
        xa_audit_entry *grown;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        grown = (xa_audit_entry *)realloc(items, (n + 1) * sizeof *grown);
        if (grown == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        items = grown;
        memset(&items[n], 0, sizeof items[n]);
        n += 1;
        items[n - 1].id = (int64_t)sqlite3_column_int64(st, 0);
        items[n - 1].ts = (int64_t)sqlite3_column_int64(st, 1);
        items[n - 1].actor = dup_column(st, 2);
        items[n - 1].action = dup_column(st, 3);
        items[n - 1].target = dup_column(st, 4);
        if (items[n - 1].actor == NULL || items[n - 1].action == NULL ||
            items[n - 1].target == NULL ||
            !copy_nullable_text(st, 5, &items[n - 1].reason) ||
            !copy_nullable_text(st, 6, &items[n - 1].detail)) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
    }
    sqlite3_finalize(st);
    *out = items;
    *count = n;
    return XA_OK;

fail:
    sqlite3_finalize(st);
    xa_audit_entry_list_free(items, n);
    return status;
}
