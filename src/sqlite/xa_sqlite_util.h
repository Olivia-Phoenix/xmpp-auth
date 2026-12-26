#ifndef XA_SQLITE_UTIL_H
#define XA_SQLITE_UTIL_H

#include <stdlib.h>
#include <string.h>

#include "xa_sqlite_internal.h"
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
    char *copy = NULL;
    xs_error xerr;

    if (xs_dup_column_text(st, col, false, &copy, &xerr) != XS_OK) return NULL;
    if (copy == NULL) return xa__sqlite_dup_str("");
    return copy;
}

static inline xa_status xa__sqlite_prepare(xa_db *db, const char *sql,
                                           sqlite3_stmt **out, xa_error *err) {
    xs_error xerr;
    xs_status status = xs_prepare(xa__db_conn(db), sql, out, &xerr);

    return xa__map_xs(err, status, &xerr);
}

static inline xa_status xa__sqlite_step_done(xa_db *db, sqlite3_stmt *st,
                                             xa_error *err) {
    xs_error xerr;
    xs_status status;

    (void)db;
    status = xs_step_done(st, &xerr);
    if (status == XS_CONFLICT) {
        xa__seterr(err, XA_CONFLICT, "constraint violation");
        return XA_CONFLICT;
    }
    return xa__map_xs(err, status, &xerr);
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
