#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#include <stdint.h>
#include <sys/stat.h>
#endif

#include "../db_internal.h"
#include "../internal.h"
#include "../policy_cache.h"
#include "../sync.h"
#include "sqlite3.h"
#include "xa_sqlite.h"

static const char SCHEMA_V1[] =
    "CREATE TABLE policy_version (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL);"
    "INSERT INTO policy_version (id, version) VALUES (1, 0);"
    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
    "INSERT INTO settings (key, value) VALUES ('registration.self','false'),('federation.enabled','false'),('invite.default_ttl_seconds','604800'),('invite.max_ttl_seconds','2592000');"
    "CREATE TABLE domains (name TEXT PRIMARY KEY, is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0,1)), created_at INTEGER NOT NULL);"
    "CREATE UNIQUE INDEX domains_one_default ON domains(is_default) WHERE is_default = 1;"
    "CREATE TABLE accounts (id INTEGER PRIMARY KEY, domain TEXT NOT NULL REFERENCES domains(name), localpart TEXT NOT NULL, jid TEXT NOT NULL UNIQUE, state TEXT NOT NULL CHECK (state IN ('active','disabled')), admin INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0,1)), created_at INTEGER NOT NULL, disabled_at INTEGER, UNIQUE (domain, localpart));"
    "CREATE TABLE scram_credentials (account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, mechanism TEXT NOT NULL CHECK (mechanism IN ('scram-sha-1','scram-sha-256')), salt BLOB NOT NULL, iterations INTEGER NOT NULL, stored_key BLOB NOT NULL, server_key BLOB NOT NULL, PRIMARY KEY (account_id, mechanism));"
    "CREATE TABLE cert_bindings (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, cn TEXT NOT NULL, domain TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE (cn, domain));"
    "CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, builtin INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0,1)));"
    "CREATE TABLE role_grants (role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, grant_name TEXT NOT NULL, scope_role_id INTEGER NOT NULL DEFAULT 0, value INTEGER, UNIQUE (role_id, grant_name, scope_role_id));"
    "CREATE TABLE account_roles (account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, role_id INTEGER NOT NULL REFERENCES roles(id), assigned_at INTEGER NOT NULL, assigned_by TEXT NOT NULL, PRIMARY KEY (account_id, role_id));"
    "CREATE TABLE sanctions (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, issued_by TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, lifted_at INTEGER, lifted_by TEXT);"
    "CREATE TABLE overlays (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, sanction_id INTEGER UNIQUE REFERENCES sanctions(id) ON DELETE CASCADE, room_allowlist_active INTEGER NOT NULL DEFAULT 0 CHECK (room_allowlist_active IN (0,1)));"
    "CREATE UNIQUE INDEX overlays_one_standing ON overlays(account_id) WHERE sanction_id IS NULL;"
    "CREATE TABLE overlay_entries (overlay_id INTEGER NOT NULL REFERENCES overlays(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('deny','limit','room')), grant_name TEXT NOT NULL DEFAULT '', value INTEGER NOT NULL DEFAULT 0, room_jid TEXT NOT NULL DEFAULT '');"
    "CREATE INDEX overlay_entries_overlay ON overlay_entries(overlay_id);"
    "CREATE TABLE invitations (id INTEGER PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('invite','activate')), token_hash BLOB NOT NULL UNIQUE, role_id INTEGER REFERENCES roles(id), role_name TEXT, domain TEXT NOT NULL, account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE, issued_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, redeemed_at INTEGER, redeemed_account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL, revoked_at INTEGER, revoked_by TEXT);"
    "CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', reason TEXT, detail TEXT);";

static int exec_ok(sqlite3 *conn, const char *sql) {
    return sqlite3_exec(conn, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int read_user_version(sqlite3 *conn, int *out) {
    sqlite3_stmt *st = NULL;
    int ok = 0;

    if (sqlite3_prepare_v2(conn, "PRAGMA user_version", -1, &st, NULL) != SQLITE_OK)
        return 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *out = sqlite3_column_int(st, 0);
        ok = 1;
    }
    sqlite3_finalize(st);
    return ok;
}

/* Switches the file to WAL. Another connection opening the same fresh file
 * may briefly hold the lock this needs, so busy/locked outcomes are retried
 * for about busy_timeout (5 s). Returns 1 when the journal mode is wal. */
static int enable_wal(sqlite3 *conn) {
    for (int attempt = 0; attempt < 500; attempt++) {
        sqlite3_stmt *st = NULL;
        int rc = sqlite3_prepare_v2(conn, "PRAGMA journal_mode=WAL", -1, &st,
                                    NULL);
        int retry = 0;
        int ok = 0;

        if (rc != SQLITE_OK) return 0;
        rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const unsigned char *mode = sqlite3_column_text(st, 0);
            if (mode != NULL && sqlite3_stricmp((const char *)mode, "wal") == 0)
                ok = 1;
            else
                retry = 1;
        } else if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
            retry = 1;
        }
        sqlite3_finalize(st);
        if (ok) return 1;
        if (!retry) return 0;
        xa_sleep_ms(10);
    }
    return 0;
}

static xa_status rollback_err(xa_db *db, xa_error *err) {
    xa_status st = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    (void)exec_ok(db->conn, "ROLLBACK");
    return st;
}

static xa_status migrate(xa_db *db, xa_error *err) {
    int version = -1;

    if (!exec_ok(db->conn, "BEGIN IMMEDIATE"))
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (!read_user_version(db->conn, &version))
        return rollback_err(db, err);
    if (version == 0) {
        if (!exec_ok(db->conn, SCHEMA_V1) ||
            !exec_ok(db->conn, "PRAGMA user_version = 1"))
            return rollback_err(db, err);
    } else if (version != 1) {
        xa__seterr(err, XA_UNAVAILABLE, "unsupported schema version");
        (void)exec_ok(db->conn, "ROLLBACK");
        return XA_UNAVAILABLE;
    }
    if (!exec_ok(db->conn, "COMMIT"))
        return rollback_err(db, err);
    return XA_OK;
}

/* Ensures the built-in admin role holds every catalogued grant. An
 * up-to-date store is checked read-only; missing rows are inserted in one
 * write transaction, bumping policy_version unless the store was created by
 * this open, so warm caches in other handles see newly catalogued grants. */
static xa_status seed_admin_role(xa_db *db, int fresh, xa_error *err) {
    sqlite3_stmt *sel_role = NULL;
    sqlite3_stmt *sel_grant = NULL;
    sqlite3_stmt *ins_grant = NULL;
    sqlite3_int64 role_id = 0;
    xa_status st = XA_OK;
    int rc;
    int complete = 0;
    int role_inserted = 0;
    int inserted = 0;

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT id FROM roles WHERE name = 'admin'", -1, &sel_role, NULL);
    if (rc != SQLITE_OK) goto check_fail;
    rc = sqlite3_step(sel_role);
    if (rc == SQLITE_ROW) {
        role_id = sqlite3_column_int64(sel_role, 0);
    } else if (rc != SQLITE_DONE) {
        goto check_fail;
    }
    sqlite3_finalize(sel_role);
    sel_role = NULL;

    if (role_id > 0) {
        rc = sqlite3_prepare_v2(db->conn,
            "SELECT 1 FROM role_grants WHERE role_id = ?1 AND grant_name = ?2 "
            "AND scope_role_id = 0", -1, &sel_grant, NULL);
        if (rc != SQLITE_OK) goto check_fail;
        complete = 1;
        for (size_t i = 0; i < xa_grant_count(); i++) {
            const xa_grant_info *g = xa_grant_at(i);
            if (g == NULL) {
                sqlite3_finalize(sel_grant);
                xa__seterr(err, XA_UNAVAILABLE, "invalid grant catalogue entry");
                return XA_UNAVAILABLE;
            }
            sqlite3_reset(sel_grant);
            sqlite3_clear_bindings(sel_grant);
            if (sqlite3_bind_int64(sel_grant, 1, role_id) != SQLITE_OK ||
                sqlite3_bind_text(sel_grant, 2, g->name, -1, SQLITE_TRANSIENT) !=
                    SQLITE_OK)
                goto check_fail;
            rc = sqlite3_step(sel_grant);
            if (rc == SQLITE_DONE) {
                complete = 0;
                break;
            }
            if (rc != SQLITE_ROW) goto check_fail;
        }
        sqlite3_finalize(sel_grant);
        sel_grant = NULL;
    }
    if (complete) return XA_OK;

    if (!exec_ok(db->conn, "BEGIN IMMEDIATE"))
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);

    if (!exec_ok(db->conn,
            "INSERT OR IGNORE INTO roles (name, builtin) VALUES ('admin', 1)"))
        goto fail;
    role_inserted = sqlite3_changes(db->conn) > 0;

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT id FROM roles WHERE name = 'admin'", -1, &sel_role, NULL);
    if (rc != SQLITE_OK) goto fail;
    if (sqlite3_step(sel_role) != SQLITE_ROW) goto fail;
    role_id = sqlite3_column_int64(sel_role, 0);

    rc = sqlite3_prepare_v2(db->conn,
        "INSERT OR IGNORE INTO role_grants "
        "(role_id, grant_name, scope_role_id, value) VALUES (?, ?, 0, ?)",
        -1, &ins_grant, NULL);
    if (rc != SQLITE_OK) goto fail;

    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *g = xa_grant_at(i);
        if (g == NULL) {
            xa__seterr(err, XA_UNAVAILABLE, "invalid grant catalogue entry");
            goto fail_noerr;
        }
        sqlite3_reset(ins_grant);
        sqlite3_clear_bindings(ins_grant);
        if (sqlite3_bind_int64(ins_grant, 1, role_id) != SQLITE_OK ||
            sqlite3_bind_text(ins_grant, 2, g->name, -1, SQLITE_TRANSIENT) != SQLITE_OK)
            goto fail;
        if (g->kind == XA_GRANT_LIMIT) {
            if (sqlite3_bind_int64(ins_grant, 3, XA_LIMIT_UNLIMITED) != SQLITE_OK)
                goto fail;
        } else {
            if (sqlite3_bind_null(ins_grant, 3) != SQLITE_OK)
                goto fail;
        }
        if (sqlite3_step(ins_grant) != SQLITE_DONE) goto fail;
        if (sqlite3_changes(db->conn) > 0) inserted += 1;
    }

    if (!fresh && (role_inserted || inserted > 0)) {
        if (!exec_ok(db->conn,
                "UPDATE policy_version SET version = version + 1 WHERE id = 1"))
            goto fail;
        if (sqlite3_changes(db->conn) != 1) {
            xa__seterr(err, XA_UNAVAILABLE, "policy_version row is missing");
            goto fail_noerr;
        }
    }

    sqlite3_finalize(sel_role);
    sqlite3_finalize(ins_grant);
    if (!exec_ok(db->conn, "COMMIT")) {
        st = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        (void)exec_ok(db->conn, "ROLLBACK");
        return st;
    }
    return XA_OK;

fail:
    st = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    sqlite3_finalize(sel_role);
    sqlite3_finalize(ins_grant);
    (void)exec_ok(db->conn, "ROLLBACK");
    return st;

fail_noerr:
    sqlite3_finalize(sel_role);
    sqlite3_finalize(ins_grant);
    (void)exec_ok(db->conn, "ROLLBACK");
    return XA_UNAVAILABLE;

check_fail:
    st = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    sqlite3_finalize(sel_role);
    sqlite3_finalize(sel_grant);
    return st;
}

#ifndef _WIN32
static xa_status harden_db_files(const char *path, xa_error *err) {
    static const char *const suffixes[] = {"-wal", "-shm"};
    size_t len = strlen(path);
    char *aux;
    xa_status st = XA_OK;

    if (chmod(path, S_IRUSR | S_IWUSR) != 0) {
        xa__seterr(err, XA_UNAVAILABLE,
                   "cannot restrict database file permissions");
        return XA_UNAVAILABLE;
    }
    if (len > SIZE_MAX - 5) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database path is too long");
        return XA_INVALID_ARGUMENT;
    }
    aux = (char *)malloc(len + 5);
    if (aux == NULL) {
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        return XA_NO_MEMORY;
    }
    memcpy(aux, path, len);
    for (size_t i = 0; i < sizeof suffixes / sizeof suffixes[0]; i++) {
        memcpy(aux + len, suffixes[i], 5);
        if (chmod(aux, 0600) != 0 && errno != ENOENT) {
            xa__seterr(err, XA_UNAVAILABLE,
                       "cannot restrict database sidecar permissions");
            st = XA_UNAVAILABLE;
            break;
        }
    }
    free(aux);
    return st;
}
#else
static xa_status harden_db_files(const char *path, xa_error *err) {
    (void)path;
    (void)err;
    return XA_OK;
}
#endif

#ifndef NDEBUG
static xa_status check_integrity(sqlite3 *conn, xa_error *err) {
    sqlite3_stmt *st = NULL;
    int rc;
    const unsigned char *text;
    xa_status status;
    int ok = 0;

    rc = sqlite3_prepare_v2(conn, "PRAGMA quick_check", -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(conn, XA_UNAVAILABLE, err);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        text = sqlite3_column_text(st, 0);
        ok = text != NULL && strcmp((const char *)text, "ok") == 0;
        sqlite3_finalize(st);
        if (!ok) {
            xa__seterr(err, XA_UNAVAILABLE, "database integrity check failed");
            return XA_UNAVAILABLE;
        }
        return XA_OK;
    }
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        xa__seterr(err, XA_UNAVAILABLE, "database integrity check failed");
        return XA_UNAVAILABLE;
    }
    status = xa__sqlite_err(conn, XA_UNAVAILABLE, err);
    sqlite3_finalize(st);
    return status;
}
#endif

xa_status xa_sqlite_open(const char *path, xa_db **out, xa_error *err) {
    xa_db *db;
    sqlite3 *conn = NULL;
    int version = -1;
    xa_status st;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (path == NULL || path[0] == '\0' || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "path and out are required");
        return XA_INVALID_ARGUMENT;
    }

    db = (xa_db *)calloc(1, sizeof *db);
    if (db == NULL) {
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        return XA_NO_MEMORY;
    }
    xa_mutex_init(&db->mu);

    if (sqlite3_open_v2(path, &conn,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK) {
        if (conn != NULL) {
            xa__seterr(err, XA_UNAVAILABLE, sqlite3_errmsg(conn));
            sqlite3_close(conn);
        } else {
            xa__seterr(err, XA_UNAVAILABLE, "cannot open database");
        }
        xa_mutex_destroy(&db->mu);
        free(db);
        return XA_UNAVAILABLE;
    }
    db->conn = conn;

    st = harden_db_files(path, err);
    if (st != XA_OK) goto fail;

    if (sqlite3_busy_timeout(conn, 5000) != SQLITE_OK) {
        st = xa__sqlite_err(conn, XA_UNAVAILABLE, err);
        goto fail;
    }
    if (!read_user_version(conn, &version)) {
        st = xa__sqlite_err(conn, XA_UNAVAILABLE, err);
        goto fail;
    }
    if (version != 0 && version != 1) {
        xa__seterr(err, XA_UNAVAILABLE, "unsupported schema version");
        st = XA_UNAVAILABLE;
        goto fail;
    }
    if (!enable_wal(conn)) {
        xa__seterr(err, XA_UNAVAILABLE, "cannot enable WAL journal mode");
        st = XA_UNAVAILABLE;
        goto fail;
    }
    if (!exec_ok(conn, "PRAGMA synchronous=FULL") ||
        !exec_ok(conn, "PRAGMA foreign_keys=ON")) {
        st = xa__sqlite_err(conn, XA_UNAVAILABLE, err);
        goto fail;
    }
#ifndef NDEBUG
    st = check_integrity(conn, err);
    if (st != XA_OK) goto fail;
#endif
    {
        int fresh = version == 0;

        if (fresh) {
            st = migrate(db, err);
            if (st != XA_OK) goto fail;
        }
        st = seed_admin_role(db, fresh, err);
        if (st != XA_OK) goto fail;
    }

    *out = db;
    return XA_OK;

fail:
    sqlite3_close(conn);
    db->conn = NULL;
    xa_mutex_destroy(&db->mu);
    free(db);
    return st;
}

/* Terminal call: must not race with other calls on the same handle, so the
 * cache is cleared without taking db->mu (same contract as sqlite3_close). */
void xa_close(xa_db *db) {
    if (db == NULL) return;
    xa__cache_clear(db);
    if (db->conn != NULL) {
        (void)sqlite3_close(db->conn);
        db->conn = NULL;
    }
    xa_mutex_destroy(&db->mu);
    free(db);
}

xa_status xa__store_policy_version(xa_db *db, int64_t *out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    int rc;

    if (out != NULL) *out = 0;
    if (db == NULL || db->conn == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy version request");
        return XA_INVALID_ARGUMENT;
    }
    rc = sqlite3_prepare_v2(db->conn,
        "SELECT version FROM policy_version WHERE id = 1", -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = (int64_t)sqlite3_column_int64(st, 0);
    } else if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        xa__seterr(err, XA_UNAVAILABLE, "policy_version row is missing");
        return XA_UNAVAILABLE;
    } else {
        xa_status status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    sqlite3_finalize(st);
    return XA_OK;
}

xa_status xa__tx_begin(xa_db *db, xa_error *err) {
    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database handle is NULL");
        return XA_INVALID_ARGUMENT;
    }
    if (!exec_ok(db->conn, "BEGIN IMMEDIATE"))
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return XA_OK;
}

void xa__db_lock(xa_db *db) {
    if (db != NULL) xa_mutex_lock(&db->mu);
}

void xa__db_unlock(xa_db *db) {
    if (db != NULL) xa_mutex_unlock(&db->mu);
}

xa_status xa__tx_begin_read(xa_db *db, xa_error *err) {
    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database handle is NULL");
        return XA_INVALID_ARGUMENT;
    }
    if (!exec_ok(db->conn, "BEGIN"))
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return XA_OK;
}

xa_status xa__tx_commit(xa_db *db, xa_error *err) {
    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database handle is NULL");
        return XA_INVALID_ARGUMENT;
    }
    if (!exec_ok(db->conn, "COMMIT")) {
        xa_status st = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        (void)exec_ok(db->conn, "ROLLBACK");
        return st;
    }
    return XA_OK;
}

void xa__tx_rollback(xa_db *db) {
    if (db == NULL || db->conn == NULL) return;
    (void)exec_ok(db->conn, "ROLLBACK");
}

xa_status xa__bump_version(xa_db *db, xa_error *err) {
    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database handle is NULL");
        return XA_INVALID_ARGUMENT;
    }
    if (!exec_ok(db->conn,
            "UPDATE policy_version SET version = version + 1 WHERE id = 1"))
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_changes(db->conn) != 1) {
        xa__seterr(err, XA_UNAVAILABLE, "policy_version row is missing");
        return XA_UNAVAILABLE;
    }
    return XA_OK;
}

xa_status xa__audit(xa_db *db, int64_t ts, const char *actor,
                    const char *action, const char *target,
                    const char *reason_or_null, const char *detail_or_null,
                    xa_error *err) {
    sqlite3_stmt *st = NULL;
    int rc;

    if (db == NULL || db->conn == NULL || actor == NULL || action == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "audit requires database, actor and action");
        return XA_INVALID_ARGUMENT;
    }
    if (target == NULL) target = "";

    rc = sqlite3_prepare_v2(db->conn,
        "INSERT INTO audit(ts,actor,action,target,reason,detail) VALUES(?,?,?,?,?,?)",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);

    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)ts);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, actor, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, action, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 4, target, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) {
        rc = reason_or_null != NULL
            ? sqlite3_bind_text(st, 5, reason_or_null, -1, SQLITE_TRANSIENT)
            : sqlite3_bind_null(st, 5);
    }
    if (rc == SQLITE_OK) {
        rc = detail_or_null != NULL
            ? sqlite3_bind_text(st, 6, detail_or_null, -1, SQLITE_TRANSIENT)
            : sqlite3_bind_null(st, 6);
    }
    if (rc == SQLITE_OK) rc = sqlite3_step(st);
    if (rc != SQLITE_DONE) {
        /* Bind/step codes are reported directly; sqlite3_errmsg can be stale
         * ("not an error") when a bind fails. */
        xa_status st_status = rc == SQLITE_NOMEM ? XA_NO_MEMORY : XA_UNAVAILABLE;
        xa__seterr(err, st_status,
                   rc == SQLITE_NOMEM ? "out of memory" : sqlite3_errstr(rc));
        sqlite3_finalize(st);
        return st_status;
    }
    sqlite3_finalize(st);
    return XA_OK;
}

xa_status xa__sqlite_err(sqlite3 *conn, xa_status code, xa_error *err) {
    const char *msg = conn != NULL ? sqlite3_errmsg(conn) : NULL;
    if (msg == NULL) msg = "sqlite error";
    xa__seterr(err, code, msg);
    return code;
}
