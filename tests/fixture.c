#include <stdio.h>
#include <stdlib.h>

#include "fixture.h"
#include "sqlite3.h"

static sqlite3 *open_raw(const char *db_path) {
    sqlite3 *conn = NULL;

    if (db_path == NULL) {
        fprintf(stderr, "fixture: database path is NULL\n");
        exit(2);
    }
    if (sqlite3_open_v2(db_path, &conn, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        fprintf(stderr, "fixture: cannot open %s: %s\n", db_path,
                conn != NULL ? sqlite3_errmsg(conn) : "out of memory");
        if (conn != NULL) sqlite3_close(conn);
        exit(2);
    }
    return conn;
}

void xa_fx_exec(const char *db_path, const char *sql) {
    sqlite3 *conn = open_raw(db_path);
    char *msg = NULL;

    if (sql == NULL) {
        fprintf(stderr, "fixture: SQL is NULL\n");
        sqlite3_close(conn);
        exit(2);
    }
    if (sqlite3_exec(conn, sql, NULL, NULL, &msg) != SQLITE_OK) {
        fprintf(stderr, "fixture: exec failed: %s\n  sql: %s\n",
                msg != NULL ? msg : sqlite3_errmsg(conn), sql);
        sqlite3_free(msg);
        sqlite3_close(conn);
        exit(2);
    }
    sqlite3_close(conn);
}

long long xa_fx_int(const char *db_path, const char *sql) {
    sqlite3 *conn = open_raw(db_path);
    sqlite3_stmt *st = NULL;
    long long out = 0;

    if (sql == NULL) {
        fprintf(stderr, "fixture: SQL is NULL\n");
        sqlite3_close(conn);
        exit(2);
    }
    if (sqlite3_prepare_v2(conn, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "fixture: prepare failed: %s\n  sql: %s\n",
                sqlite3_errmsg(conn), sql);
        sqlite3_close(conn);
        exit(2);
    }
    if (sqlite3_step(st) != SQLITE_ROW) {
        fprintf(stderr, "fixture: query returned no row: %s (%s)\n",
                sql, sqlite3_errmsg(conn));
        sqlite3_finalize(st);
        sqlite3_close(conn);
        exit(2);
    }
    out = (long long)sqlite3_column_int64(st, 0);
    if (sqlite3_step(st) != SQLITE_DONE) {
        fprintf(stderr, "fixture: query returned more than one row: %s\n", sql);
        sqlite3_finalize(st);
        sqlite3_close(conn);
        exit(2);
    }
    sqlite3_finalize(st);
    sqlite3_close(conn);
    return out;
}
