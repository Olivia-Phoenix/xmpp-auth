#ifndef XA_SQLITE_UTIL_H
#define XA_SQLITE_UTIL_H

#include <stdlib.h>
#include <string.h>

#include "../db_internal.h"
#include "../internal.h"
#include "sqlite3.h"
#include "xa_sqlite.h"

static inline char *xa__sqlite_dup_text(const unsigned char *text, size_t len) {
    char *copy = (char *)malloc(len + 1);

    if (copy == NULL) return NULL;
    if (len > 0) memcpy(copy, text, len);
    copy[len] = '\0';
    return copy;
}

static inline char *xa__sqlite_dup_str(const char *s) {
    return xa__sqlite_dup_text((const unsigned char *)s, strlen(s));
}

static inline char *xa__sqlite_dup_column(sqlite3_stmt *st, int col) {
    const unsigned char *text = sqlite3_column_text(st, col);
    int bytes = sqlite3_column_bytes(st, col);

    if (text == NULL) {
        text = (const unsigned char *)"";
        bytes = 0;
    }
    return xa__sqlite_dup_text(text, bytes > 0 ? (size_t)bytes : 0);
}

static inline xa_status xa__sqlite_prepare(xa_db *db, const char *sql,
                                           sqlite3_stmt **out, xa_error *err) {
    if (sqlite3_prepare_v2(db->conn, sql, -1, out, NULL) != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return XA_OK;
}

static inline xa_status xa__sqlite_step_done(xa_db *db, sqlite3_stmt *st,
                                             xa_error *err) {
    int rc = sqlite3_step(st);

    if (rc == SQLITE_DONE) return XA_OK;
    if (rc == SQLITE_CONSTRAINT) {
        xa__seterr(err, XA_CONFLICT, "constraint violation");
        return XA_CONFLICT;
    }
    return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
}

static inline int xa__sqlite_append_string(char ***items, size_t *count,
                                           char *value) {
    char **grown = (char **)realloc(*items, (*count + 1) * sizeof *grown);

    if (grown == NULL) return 0;
    *items = grown;
    (*items)[*count] = value;
    *count += 1;
    return 1;
}

#endif
