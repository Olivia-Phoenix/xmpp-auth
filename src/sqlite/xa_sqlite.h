#ifndef XA_SQLITE_INTERNAL_H
#define XA_SQLITE_INTERNAL_H

#include <stdint.h>

#include "sqlite3.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

/* Internal SQLite store port. xa__db_lock/xa__db_unlock take db->mu around
 * work on a handle; xa__tx_* helpers do not lock, xa__tx_begin issues
 * BEGIN IMMEDIATE and xa__tx_begin_read issues a deferred BEGIN. */
void xa__db_lock(xa_db *db);
void xa__db_unlock(xa_db *db);
xa_status xa__tx_begin(xa_db *db, xa_error *err);
xa_status xa__tx_begin_read(xa_db *db, xa_error *err);
xa_status xa__tx_commit(xa_db *db, xa_error *err);
void xa__tx_rollback(xa_db *db);
xa_status xa__bump_version(xa_db *db, xa_error *err);
xa_status xa__audit(xa_db *db, int64_t ts, const char *actor,
                    const char *action, const char *target,
                    const char *reason_or_null, const char *detail_or_null,
                    xa_error *err);
xa_status xa__sqlite_err(sqlite3 *conn, xa_status code, xa_error *err);

/* Policy snapshot loaders (xa_sqlite_policy.c). Callers hold an open read
 * transaction on db; these functions never begin, commit or roll back.
 * Returned rows and strings are owned by the caller and released with the
 * matching *_free function; the free functions accept NULL. */
typedef struct {
    char *grant;
    char *scope_role; /* NULL = any role */
    int has_value;
    int64_t value;
} xa__store_grant_row;

typedef struct {
    char *grant;
    int64_t value;
} xa__store_limit_cap;

typedef struct {
    int64_t expires_at; /* 0 = standing overlay */
    int has_room_allowlist;
    char **deny;
    size_t deny_count;
    xa__store_limit_cap *limits;
    size_t limit_count;
    char **rooms;
    size_t room_count;
} xa__store_overlay;

xa_status xa__store_policy_account(xa_db *db, const char *bare_jid,
    int *found, int64_t *account_id, int *active, int *admin, xa_error *err);
xa_status xa__store_policy_setting_bool(xa_db *db, const char *key,
    int *out, xa_error *err);
xa_status xa__store_policy_setting_int(xa_db *db, const char *key,
    int *present, int64_t *out, xa_error *err);
xa_status xa__store_policy_grants(xa_db *db, int64_t account_id,
    xa__store_grant_row **out, size_t *count, xa_error *err);
void xa__store_policy_grants_free(xa__store_grant_row *rows, size_t count);
xa_status xa__store_policy_overlays(xa_db *db, int64_t account_id,
    xa__store_overlay **out, size_t *count, xa_error *err);
void xa__store_policy_overlays_free(xa__store_overlay *overlays, size_t count);

#endif
