#include <stdio.h>
#include <string.h>

#include "db_internal.h"
#include "sqlite/xa_sqlite.h"
#include "sqlite3.h"
#include "sync.h"
#include "test_util.h"
#include "xmpp_auth_sqlite.h"

static int exec_sql(sqlite3 *conn, const char *sql) {
    char *msg = NULL;
    int rc = sqlite3_exec(conn, sql, NULL, NULL, &msg);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sql failed: %s: %s\n", sql, msg ? msg : "?");
        sqlite3_free(msg);
        return -1;
    }
    return 0;
}

static int query_text(sqlite3 *conn, const char *sql, char *out, size_t cap) {
    sqlite3_stmt *st = NULL;
    const unsigned char *txt;

    if (sqlite3_prepare_v2(conn, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "prepare failed: %s: %s\n", sql, sqlite3_errmsg(conn));
        return -1;
    }
    if (sqlite3_step(st) != SQLITE_ROW) {
        fprintf(stderr, "no row: %s\n", sql);
        sqlite3_finalize(st);
        return -1;
    }
    txt = sqlite3_column_text(st, 0);
    if (txt == NULL) txt = (const unsigned char *)"";
    snprintf(out, cap, "%s", (const char *)txt);
    sqlite3_finalize(st);
    return 0;
}

static int query_int(sqlite3 *conn, const char *sql, sqlite3_int64 *out) {
    sqlite3_stmt *st = NULL;

    if (sqlite3_prepare_v2(conn, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "prepare failed: %s: %s\n", sql, sqlite3_errmsg(conn));
        return -1;
    }
    if (sqlite3_step(st) != SQLITE_ROW) {
        fprintf(stderr, "no row: %s\n", sql);
        sqlite3_finalize(st);
        return -1;
    }
    *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return 0;
}

static int raw_open(const char *path, sqlite3 **out) {
    int rc = sqlite3_open_v2(path, out, SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "raw open failed: %s\n",
                *out ? sqlite3_errmsg(*out) : "?");
        sqlite3_close(*out);
        *out = NULL;
        return -1;
    }
    return 0;
}

static int check_schema(const char *path) {
    static const char *const tables[] = {
        "accounts", "domains", "roles", "role_grants", "scram_credentials",
        "invitations", "sanctions", "overlays", "overlay_entries", "audit",
        "settings", "policy_version"
    };
    sqlite3 *conn = NULL;
    sqlite3_int64 n = -1;
    char text[64];

    T_ASSERT(raw_open(path, &conn) == 0);

    T_ASSERT(query_int(conn, "PRAGMA user_version", &n) == 0);
    T_ASSERT(n == 1);
    T_ASSERT(query_text(conn, "PRAGMA journal_mode", text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "wal") == 0);

    for (size_t i = 0; i < sizeof tables / sizeof tables[0]; i++) {
        char sql[192];
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM sqlite_master "
                 "WHERE type='table' AND name='%s'", tables[i]);
        T_ASSERT(query_int(conn, sql, &n) == 0);
        T_ASSERT(n == 1);
    }

    T_ASSERT(query_int(conn,
                 "SELECT version FROM policy_version WHERE id = 1", &n) == 0);
    T_ASSERT(n == 0);

    T_ASSERT(query_text(conn,
                 "SELECT value FROM settings WHERE key = 'registration.self'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "false") == 0);
    T_ASSERT(query_text(conn,
                 "SELECT value FROM settings WHERE key = 'invite.max_ttl_seconds'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "2592000") == 0);

    T_ASSERT(query_int(conn, "SELECT COUNT(*) FROM roles", &n) == 0);
    T_ASSERT(n == 1);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM roles WHERE name = 'admin' AND builtin = 1",
                 &n) == 0);
    T_ASSERT(n == 1);

    T_ASSERT(query_int(conn, "SELECT COUNT(*) FROM role_grants", &n) == 0);
    T_ASSERT(n == 25);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM role_grants rg "
                 "JOIN roles r ON r.id = rg.role_id "
                 "WHERE r.name = 'admin' AND rg.grant_name LIKE 'limit.%' "
                 "AND rg.value = 9223372036854775807 "
                 "AND rg.scope_role_id = 0",
                 &n) == 0);
    T_ASSERT(n == 7);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM role_grants rg "
                 "JOIN roles r ON r.id = rg.role_id "
                 "WHERE r.name = 'admin' "
                 "AND rg.grant_name IN ('invite.create', 'role.assign') "
                 "AND rg.value IS NULL AND rg.scope_role_id = 0",
                 &n) == 0);
    T_ASSERT(n == 2);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM role_grants WHERE scope_role_id != 0",
                 &n) == 0);
    T_ASSERT(n == 0);

    T_ASSERT(query_int(conn, "SELECT COUNT(*) FROM domains", &n) == 0);
    T_ASSERT(n == 0);

    sqlite3_close(conn);
    return 0;
}

static int check_tx_helpers(const char *path, xa_db *db) {
    xa_error err;
    sqlite3 *conn = NULL;
    sqlite3_int64 n = -1;
    char text[128];

    xa_error_clear(&err);
    xa_mutex_lock(&db->mu);
    T_ASSERT(xa__tx_begin(db, &err) == XA_OK);
    T_ASSERT(xa__bump_version(db, &err) == XA_OK);
    T_ASSERT(xa__audit(db, 1700000000123LL, "alice@example.test",
                       "account.create", "bob@example.test",
                       "reason text", "detail text", &err) == XA_OK);
    T_ASSERT(xa__tx_commit(db, &err) == XA_OK);

    T_ASSERT(xa__tx_begin(db, &err) == XA_OK);
    T_ASSERT(xa__bump_version(db, &err) == XA_OK);
    T_ASSERT(xa__audit(db, 1700000000456LL, "alice@example.test",
                       "account.delete", "bob@example.test", NULL, NULL,
                       &err) == XA_OK);
    xa__tx_rollback(db);

    T_ASSERT(xa__tx_begin(db, &err) == XA_OK);
    T_ASSERT(xa__audit(db, 1700000000789LL, "alice@example.test",
                       "setting.set", "", NULL, NULL, &err) == XA_OK);
    T_ASSERT(xa__tx_commit(db, &err) == XA_OK);
    xa_mutex_unlock(&db->mu);

    T_ASSERT(raw_open(path, &conn) == 0);
    T_ASSERT(query_int(conn,
                 "SELECT version FROM policy_version WHERE id = 1", &n) == 0);
    T_ASSERT(n == 1);
    T_ASSERT(query_int(conn, "SELECT COUNT(*) FROM audit", &n) == 0);
    T_ASSERT(n == 2);
    T_ASSERT(query_int(conn,
                 "SELECT ts FROM audit WHERE action = 'account.create'", &n) == 0);
    T_ASSERT(n == 1700000000123LL);
    T_ASSERT(query_text(conn,
                 "SELECT actor FROM audit WHERE action = 'account.create'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "alice@example.test") == 0);
    T_ASSERT(query_text(conn,
                 "SELECT target FROM audit WHERE action = 'account.create'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "bob@example.test") == 0);
    T_ASSERT(query_text(conn,
                 "SELECT reason FROM audit WHERE action = 'account.create'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "reason text") == 0);
    T_ASSERT(query_text(conn,
                 "SELECT detail FROM audit WHERE action = 'account.create'",
                 text, sizeof text) == 0);
    T_ASSERT(strcmp(text, "detail text") == 0);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM audit WHERE action = 'setting.set' "
                 "AND ts = 1700000000789 AND target = '' "
                 "AND reason IS NULL AND detail IS NULL", &n) == 0);
    T_ASSERT(n == 1);
    sqlite3_close(conn);
    return 0;
}

static unsigned XA_THREAD_CALL thread_fn(void *arg) {
    int *value = (int *)arg;
    *value = 42;
    return 7;
}

static int check_sync(void) {
    xa_mutex mu;
    xa_refcount refs;
    xa_thread thread;
    int value = 0;

    xa_mutex_init(&mu);
    xa_mutex_lock(&mu);
    xa_mutex_unlock(&mu);
    xa_mutex_destroy(&mu);

    xa_ref_init(&refs, 1);
    T_ASSERT(xa_ref_inc(&refs) == 2);
    T_ASSERT(xa_ref_dec(&refs) == 1);
    T_ASSERT(xa_ref_dec(&refs) == 0);

    T_ASSERT(xa_thread_start(&thread, thread_fn, &value) == 0);
    xa_thread_join(&thread);
    T_ASSERT(value == 42);
    return 0;
}

int main(void) {
    char path[512];
    xa_error err;
    xa_db *db = NULL;
    xa_status st;

    T_ASSERT(check_sync() == 0);

    xa_error_clear(&err);
    xa_test_path("store_open", path, sizeof path);
    T_ASSERT(xa_test_open("store_open", &db) == XA_OK);
    T_ASSERT(check_schema(path) == 0);
    xa_close(db);

    /* Re-opening an existing database succeeds and adds no duplicate role. */
    db = NULL;
    st = xa_sqlite_open(path, &db, &err);
    T_ASSERT(st == XA_OK);
    T_ASSERT(db != NULL);
    T_ASSERT(check_schema(path) == 0);
    T_ASSERT(check_tx_helpers(path, db) == 0);
    xa_close(db);

    /* An unknown schema version is refused. */
    xa_test_path("store_open_v99", path, sizeof path);
    {
        char aux[700];
        sqlite3 *raw = NULL;
        remove(path);
        snprintf(aux, sizeof aux, "%s-wal", path);
        remove(aux);
        snprintf(aux, sizeof aux, "%s-shm", path);
        remove(aux);
        T_ASSERT(sqlite3_open_v2(path, &raw,
                     SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                     NULL) == SQLITE_OK);
        T_ASSERT(exec_sql(raw, "PRAGMA user_version = 99") == 0);
        sqlite3_close(raw);
    }
    db = NULL;
    xa_error_clear(&err);
    st = xa_sqlite_open(path, &db, &err);
    T_ASSERT(st == XA_UNAVAILABLE);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);

    /* Two handles may open the same file. */
    {
        xa_db *first = NULL;
        xa_db *second = NULL;
        T_ASSERT(xa_test_open("store_open_two", &first) == XA_OK);
        xa_test_path("store_open_two", path, sizeof path);
        T_ASSERT(xa_sqlite_open(path, &second, &err) == XA_OK);
        T_ASSERT(second != NULL);
        xa_close(second);
        xa_close(first);
    }

    /* Invalid arguments and a NULL close are safe. */
    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(NULL, &db, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(db == NULL);
    xa_close(NULL);
    return 0;
}
