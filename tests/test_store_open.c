#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "db_internal.h"
#include "sqlite/xa_sqlite.h"
#include "sqlite3.h"
#include "sync.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_platform.h"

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
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM role_grants rg "
                 "JOIN roles r ON r.id = rg.role_id WHERE r.name = 'admin'",
                 &n) == 0);
    T_ASSERT(n == 25);
    T_ASSERT(query_int(conn,
                 "SELECT COUNT(*) FROM role_grants rg "
                 "JOIN roles r ON r.id = rg.role_id WHERE r.name = 'admin' "
                 "AND rg.grant_name NOT LIKE 'limit.%' "
                 "AND (rg.value IS NOT NULL OR rg.scope_role_id != 0)",
                 &n) == 0);
    T_ASSERT(n == 0);
    for (size_t i = 0; i < xa_grant_count(); i++) {
        char sql[256];
        const xa_grant_info *g = xa_grant_at(i);
        T_ASSERT(g != NULL);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM role_grants rg "
                 "JOIN roles r ON r.id = rg.role_id WHERE r.name = 'admin' "
                 "AND rg.grant_name = '%s'", g->name);
        T_ASSERT(query_int(conn, sql, &n) == 0);
        T_ASSERT(n == 1);
    }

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
    xp_mutex_lock(&db->mu);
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
    xp_mutex_unlock(&db->mu);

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

static int check_admin_reseed(const char *path) {
    xa_db *db = NULL;
    xa_error err;
    sqlite3 *conn = NULL;
    sqlite3_int64 n = -1;
    sqlite3_int64 version = -1;

    /* A missing builtin grant (as after a catalogue growth or damage). */
    T_ASSERT(raw_open(path, &conn) == 0);
    T_ASSERT(exec_sql(conn,
        "DELETE FROM role_grants WHERE grant_name = 'msg.send' "
        "AND role_id = (SELECT id FROM roles WHERE name = 'admin')") == 0);
    T_ASSERT(query_int(conn, "SELECT version FROM policy_version", &version) == 0);
    sqlite3_close(conn);

    /* Opening an existing store restores missing grants and bumps the version
     * so warm caches in other handles recompile. */
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_OK);
    xa_close(db);
    T_ASSERT(raw_open(path, &conn) == 0);
    T_ASSERT(query_int(conn,
        "SELECT COUNT(*) FROM role_grants rg JOIN roles r ON r.id = rg.role_id "
        "WHERE r.name = 'admin' AND rg.grant_name = 'msg.send'", &n) == 0);
    T_ASSERT(n == 1);
    T_ASSERT(query_int(conn, "SELECT version FROM policy_version", &n) == 0);
    T_ASSERT(n == version + 1);
    sqlite3_close(conn);

    /* A further open with nothing missing writes nothing and keeps the version. */
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_OK);
    xa_close(db);
    T_ASSERT(raw_open(path, &conn) == 0);
    T_ASSERT(query_int(conn, "SELECT version FROM policy_version", &n) == 0);
    T_ASSERT(n == version + 1);
    sqlite3_close(conn);
    return 0;
}

typedef struct {
    const char *path;
    xa_status status;
} open_arg;

static unsigned XA_THREAD_CALL open_thread_fn(void *arg) {
    open_arg *a = (open_arg *)arg;
    xa_db *db = NULL;
    xa_error err;

    a->status = xa_sqlite_open(a->path, &db, &err);
    xa_close(db);
    return 0;
}

static void remove_db_files(const char *path) {
    char aux[700];

    remove(path);
    snprintf(aux, sizeof aux, "%s-wal", path);
    remove(aux);
    snprintf(aux, sizeof aux, "%s-shm", path);
    remove(aux);
}

#ifndef _WIN32
static int check_private_file(const char *path) {
    struct stat st;

    T_ASSERT(stat(path, &st) == 0);
    T_ASSERT((st.st_mode & 077) == 0);
    return 0;
}

/* Returns "" when the current directory tracks POSIX permission bits, or a
 * temporary directory to use instead (for example WSL's /mnt/c drvfs, which
 * reports 0777 for every file regardless of chmod). */
static const char *perm_test_dir(void) {
    static char dir[256];
    const char *probe = "test_store_open_perm_probe";
    const char *tmp;
    struct stat st;
    FILE *f;

    remove(probe);
    f = fopen(probe, "wb");
    if (f != NULL) {
        fclose(f);
        if (chmod(probe, 0644) == 0 && stat(probe, &st) == 0 &&
            (st.st_mode & 0777) == 0644) {
            remove(probe);
            return "";
        }
    }
    remove(probe);
    tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0') tmp = "/tmp";
    snprintf(dir, sizeof dir, "%s", tmp);
    return dir;
}

static int check_store_permissions(void) {
    char path[512];
    char aux[700];
    xa_db *db = NULL;
    xa_error err;
    const char *dir = perm_test_dir();

    if (dir[0] == '\0') {
        T_ASSERT(xa_test_open("store_open_perms", &db) == XA_OK);
        xa_test_path("store_open_perms", path, sizeof path);
    } else {
        snprintf(path, sizeof path, "%s/test_store_open_perms.db", dir);
        remove_db_files(path);
        xa_error_clear(&err);
        T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_OK);
    }
    T_ASSERT(check_private_file(path) == 0);
    snprintf(aux, sizeof aux, "%s-wal", path);
    T_ASSERT(check_private_file(aux) == 0);
    snprintf(aux, sizeof aux, "%s-shm", path);
    T_ASSERT(check_private_file(aux) == 0);
    xa_close(db);

    /* Re-opening tightens an existing permissive file. */
    T_ASSERT(chmod(path, 0644) == 0);
    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_OK);
    T_ASSERT(check_private_file(path) == 0);
    xa_close(db);
    remove_db_files(path);
    return 0;
}

static int check_symlink_refused(void) {
    char target[512];
    char link[512];
    char dir_target[512];
    char dir_link[512];
    char nested[700];
    xa_db *db = NULL;
    xa_error err;

    T_ASSERT(xa_test_open("store_open_symlink_target", &db) == XA_OK);
    xa_close(db);
    xa_test_path("store_open_symlink_target", target, sizeof target);
    xa_test_path("store_open_symlink_link", link, sizeof link);
    remove(link);
    T_ASSERT(symlink(target, link) == 0);

    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(link, &db, &err) == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    remove(link);
    remove_db_files(target);

    /* A symlinked parent directory is refused too. */
    xa_test_path("store_open_symlink_dir_target", dir_target,
                 sizeof dir_target);
    xa_test_path("store_open_symlink_dir_link", dir_link, sizeof dir_link);
    remove(dir_link);
    snprintf(nested, sizeof nested, "%s/db", dir_target);
    remove(nested);
    (void)rmdir(dir_target);
    T_ASSERT(mkdir(dir_target, 0700) == 0);
    T_ASSERT(symlink(dir_target, dir_link) == 0);
    snprintf(nested, sizeof nested, "%s/db", dir_link);
    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(nested, &db, &err) == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    remove(dir_link);
    T_ASSERT(rmdir(dir_target) == 0);
    return 0;
}
#endif

#ifndef NDEBUG
static int check_integrity_on_open(void) {
    char path[512];
    char aux[700];
    xa_db *db = NULL;
    xa_error err;
    sqlite3 *raw = NULL;
    FILE *f;
    unsigned char junk[4096];
    long size;

    xa_test_path("store_open_corrupt", path, sizeof path);
    T_ASSERT(xa_test_open("store_open_corrupt", &db) == XA_OK);
    xa_close(db);
    db = NULL;

    T_ASSERT(raw_open(path, &raw) == 0);
    T_ASSERT(exec_sql(raw,
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<500) "
        "INSERT INTO audit(ts,actor,action,target) "
        "SELECT i,'a','probe','t' FROM n") == 0);
    T_ASSERT(exec_sql(raw, "PRAGMA wal_checkpoint(TRUNCATE)") == 0);
    sqlite3_close(raw);
    snprintf(aux, sizeof aux, "%s-wal", path);
    remove(aux);
    snprintf(aux, sizeof aux, "%s-shm", path);
    remove(aux);

#ifdef _MSC_VER
    if (fopen_s(&f, path, "r+b") != 0) f = NULL;
#else
    f = fopen(path, "r+b");
#endif
    T_ASSERT(f != NULL);
    T_ASSERT(fseek(f, 0, SEEK_END) == 0);
    size = ftell(f);
    T_ASSERT(size > 5 * 4096L);
    T_ASSERT(fseek(f, size - 4096L, SEEK_SET) == 0);
    memset(junk, 0xFF, sizeof junk);
    T_ASSERT(fwrite(junk, 1, sizeof junk, f) == sizeof junk);
    T_ASSERT(fclose(f) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    remove_db_files(path);
    return 0;
}
#endif

static unsigned XA_THREAD_CALL thread_fn(void *arg) {
    int *value = (int *)arg;
    *value = 42;
    return 7;
}

static int check_sync(void) {
    xp_mutex mu;
    xa_refcount refs;
    xa_thread thread;
    int value = 0;

    xp_mutex_init(&mu);
    xp_mutex_lock(&mu);
    xp_mutex_unlock(&mu);
    xp_mutex_destroy(&mu);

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

#ifndef _WIN32
    T_ASSERT(check_store_permissions() == 0);
    T_ASSERT(check_symlink_refused() == 0);
#endif

    xa_error_clear(&err);
    xa_test_path("store_open", path, sizeof path);
    T_ASSERT(xa_test_open("store_open", &db) == XA_OK);
    T_ASSERT(check_schema(path) == 0);
    xa_close(db);

#ifndef NDEBUG
    T_ASSERT(check_integrity_on_open() == 0);
#endif

    /* Re-opening an existing database succeeds and adds no duplicate role. */
    db = NULL;
    st = xa_sqlite_open(path, &db, &err);
    T_ASSERT(st == XA_OK);
    T_ASSERT(db != NULL);
    T_ASSERT(check_schema(path) == 0);
    T_ASSERT(check_tx_helpers(path, db) == 0);
    xa_close(db);

    /* Builtin admin grants are restored and versioned when missing. */
    T_ASSERT(check_admin_reseed(path) == 0);

    /* Concurrent first opens of one fresh file both succeed. */
    {
        open_arg a1;
        open_arg a2;
        xa_thread t1;
        xa_thread t2;

        xa_test_path("store_open_race", path, sizeof path);
        remove_db_files(path);
        a1.path = path;
        a1.status = XA_UNAVAILABLE;
        a2.path = path;
        a2.status = XA_UNAVAILABLE;
        T_ASSERT(xa_thread_start(&t1, open_thread_fn, &a1) == 0);
        T_ASSERT(xa_thread_start(&t2, open_thread_fn, &a2) == 0);
        xa_thread_join(&t1);
        xa_thread_join(&t2);
        T_ASSERT(a1.status == XA_OK);
        T_ASSERT(a2.status == XA_OK);
        T_ASSERT(check_schema(path) == 0);
    }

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
