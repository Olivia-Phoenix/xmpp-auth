#ifndef XA_SQLITE_H
#define XA_SQLITE_H

#include <stdint.h>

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
    int64_t expires_at; /* meaningful only when !is_standing */
    int is_standing;    /* 1 = account's standing restriction overlay */
    int has_room_allowlist;
    char **deny;
    size_t deny_count;
    size_t deny_cap;
    xa__store_limit_cap *limits;
    size_t limit_count;
    size_t limit_cap;
    char **rooms;
    size_t room_count;
    size_t room_cap;
} xa__store_overlay;

xa_status xa__store_policy_version(xa_db *db, int64_t *out, xa_error *err);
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

/* Admin store port (xa_sqlite_admin.c): domains, settings, accounts, SCRAM
 * verifier rows, certificate bindings and admin-bit guards. Callers hold the
 * enclosing transaction; these functions never lock and never begin, commit
 * or roll back. */
xa_status xa__store_domain_exists(xa_db *db, const char *name, int *exists, xa_error *err);
xa_status xa__store_domain_info(xa_db *db, const char *name, int *found,
                                int *is_default, xa_error *err);
xa_status xa__store_domain_has_default(xa_db *db, int *has_default, xa_error *err);
xa_status xa__store_domain_get_default(xa_db *db, char **out, int *found, xa_error *err);
xa_status xa__store_domain_insert(xa_db *db, const char *name, int is_default,
                                  int64_t created_at, xa_error *err);
xa_status xa__store_domain_delete(xa_db *db, const char *name, xa_error *err);
xa_status xa__store_domain_set_default(xa_db *db, const char *name, xa_error *err);
xa_status xa__store_domain_account_count(xa_db *db, const char *name,
                                         int64_t *count, xa_error *err);
xa_status xa__store_domain_delete_pending_invitations(xa_db *db, const char *name,
                                                      int64_t now_ms, xa_error *err);
xa_status xa__store_domains_list(xa_db *db, xa_domain **out, size_t *count, xa_error *err);

xa_status xa__store_setting_get(xa_db *db, const char *key, char **out,
                                int *is_set, xa_error *err);
xa_status xa__store_setting_set(xa_db *db, const char *key,
                                const char *value_or_null, xa_error *err);
/* Loads every settings row in one query; caller frees keys/values and items. */
xa_status xa__store_settings_load(xa_db *db, char ***keys, char ***values,
                                  size_t *count, xa_error *err);

xa_status xa__store_accounts_empty(xa_db *db, int *empty, xa_error *err);
xa_status xa__store_account_id_by_jid(xa_db *db, const char *jid, int *found,
                                      int64_t *id, xa_error *err);
xa_status xa__store_account_create_row(xa_db *db, const char *domain,
                                       const char *localpart, const char *jid,
                                       int admin, int64_t created_at,
                                       int64_t *id_out, xa_error *err);
xa_status xa__store_account_get_info(xa_db *db, const char *jid,
                                     xa_account_info *out, int *found, xa_error *err);
xa_status xa__store_account_list(xa_db *db, const char *domain_or_null,
                                 xa_account_info **out, size_t *count, xa_error *err);
xa_status xa__store_account_set_state(xa_db *db, int64_t account_id, int active,
                                      int64_t disabled_at, xa_error *err);
xa_status xa__store_account_delete_row(xa_db *db, int64_t account_id, xa_error *err);
xa_status xa__store_account_set_admin(xa_db *db, int64_t account_id, int admin,
                                      xa_error *err);

xa_status xa__store_role_lookup(xa_db *db, const char *name, int *found,
                                int64_t *id_out, xa_error *err);
xa_status xa__store_role_assign_row(xa_db *db, int64_t account_id, int64_t role_id,
                                    int64_t assigned_at, const char *assigned_by,
                                    xa_error *err);

/* Role store port (xa_sqlite_roles.c): roles, grant rows, assignment
 * removal and deletion guards. Callers hold the enclosing transaction; these
 * functions never lock and never begin, commit or roll back. */
typedef struct {
    const char *grant;       /* borrowed from the caller for the call */
    int64_t scope_role_id;   /* 0 = any role */
    int has_value;
    int64_t value;
} xa__store_role_grant;

xa_status xa__store_role_insert(xa_db *db, const char *name, int64_t *id_out,
                                xa_error *err);
xa_status xa__store_role_info(xa_db *db, const char *name, int *found,
                              int64_t *id_out, int *builtin_out, xa_error *err);
xa_status xa__store_role_get(xa_db *db, const char *name, xa_role *out,
                             int *found, xa_error *err);
xa_status xa__store_role_list(xa_db *db, xa_role **out, size_t *count,
                              xa_error *err);
xa_status xa__store_role_grants_replace(xa_db *db, int64_t role_id,
                                        const xa__store_role_grant *rows,
                                        size_t count, xa_error *err);
xa_status xa__store_role_has_assignments(xa_db *db, int64_t role_id,
                                         int *exists, xa_error *err);
xa_status xa__store_role_has_scope_refs(xa_db *db, int64_t role_id,
                                        int *exists, xa_error *err);
xa_status xa__store_role_is_default(xa_db *db, const char *name,
                                    int *is_default, xa_error *err);
xa_status xa__store_role_has_pending_invites(xa_db *db, int64_t role_id,
                                             int64_t now_ms, int *exists,
                                             xa_error *err);
xa_status xa__store_role_clear_invite_refs(xa_db *db, int64_t role_id,
                                           xa_error *err);
xa_status xa__store_role_delete_row(xa_db *db, int64_t role_id, xa_error *err);
xa_status xa__store_role_unassign_row(xa_db *db, int64_t account_id,
                                      int64_t role_id, xa_error *err);

xa_status xa__store_other_active_admin_exists(xa_db *db, int64_t account_id,
                                              int *exists, xa_error *err);

/* Overlay and sanction store port (xa_sqlite_overlays.c). Callers hold the
 * enclosing transaction; these functions never lock and never begin, commit
 * or roll back. */
xa_status xa__store_overlay_find_standing(xa_db *db, int64_t account_id,
                                          int *found, int64_t *overlay_id,
                                          xa_error *err);
xa_status xa__store_overlay_delete_standing(xa_db *db, int64_t account_id,
                                            xa_error *err);
xa_status xa__store_overlay_insert(xa_db *db, int64_t account_id,
                                   int64_t sanction_id_or_zero,
                                   const xa_overlay_input *in,
                                   int64_t *overlay_id_out, xa_error *err);
xa_status xa__store_overlay_load(xa_db *db, int64_t overlay_id, xa_overlay *out,
                                 int *found, xa_error *err);
xa_status xa__store_sanction_insert(xa_db *db, int64_t account_id,
                                    const char *issued_by, const char *reason,
                                    int64_t created_at, int64_t expires_at,
                                    int64_t *id_out, xa_error *err);
xa_status xa__store_sanction_get(xa_db *db, int64_t sanction_id, int *found,
                                 int64_t *account_id, char **account_jid,
                                 int *lifted, xa_error *err);
xa_status xa__store_sanction_mark_lifted(xa_db *db, int64_t sanction_id,
                                         int64_t lifted_at,
                                         const char *lifted_by, xa_error *err);
xa_status xa__store_sanction_list(xa_db *db, int64_t account_id_or_zero,
                                  int all, int64_t now_ms,
                                  xa_sanction **out, size_t *count,
                                  xa_error *err);

xa_status xa__store_scram_replace(xa_db *db, int64_t account_id,
                                  const xa_scram_verifier *rows, size_t count,
                                  xa_error *err);

xa_status xa__store_cert_binding_exists(xa_db *db, const char *cn,
                                        const char *domain, int *exists, xa_error *err);
xa_status xa__store_cert_binding_insert(xa_db *db, int64_t account_id,
                                        const char *cn, const char *domain,
                                        const char *created_by, int64_t created_at,
                                        xa_error *err);
xa_status xa__store_cert_binding_delete(xa_db *db, int64_t account_id,
                                        const char *cn, const char *domain,
                                        int *deleted, xa_error *err);

/* Invitation store port (xa_sqlite_invitations.c). Callers hold the enclosing
 * transaction; these functions never lock and never begin, commit or roll
 * back. */
typedef struct {
    int64_t id;
    int activation;
    int64_t role_id;             /* 0 = NULL */
    char *role_name;             /* NULL = none */
    char *domain;
    int64_t account_id;          /* 0 = NULL */
    char *account_jid;           /* NULL = none */
    int account_active;          /* 1 when bound account is active */
    char *issued_by;
    int64_t created_at;
    int64_t expires_at;
    int64_t redeemed_at;         /* meaningful only when has_redeemed */
    int64_t redeemed_account_id; /* 0 = NULL */
    int has_redeemed;            /* 1 when redeemed_at IS NOT NULL */
    int64_t revoked_at;          /* meaningful only when has_revoked */
    char *revoked_by;            /* NULL = none */
    int has_revoked;             /* 1 when revoked_at IS NOT NULL */
} xa__store_invitation;

void xa__store_invitation_free(xa__store_invitation *row);
xa_status xa__store_invitation_insert(xa_db *db, int activation,
                                      const uint8_t hash[32], int64_t role_id,
                                      const char *role_name,
                                      const char *domain, int64_t account_id,
                                      const char *issued_by,
                                      int64_t created_at, int64_t expires_at,
                                      xa_error *err);
xa_status xa__store_invitation_get_by_id(xa_db *db, int64_t id,
                                         xa__store_invitation *out, int *found,
                                         xa_error *err);
xa_status xa__store_invitation_get_by_token(xa_db *db, int activation,
                                            const uint8_t hash[32],
                                            xa__store_invitation *out,
                                            int *found, xa_error *err);
xa_status xa__store_invitation_mark_redeemed(xa_db *db, int64_t id,
                                             int64_t account_id,
                                             int64_t redeemed_at,
                                             xa_error *err);
xa_status xa__store_invitation_mark_revoked(xa_db *db, int64_t id,
                                            int64_t revoked_at,
                                            const char *revoked_by,
                                            xa_error *err);
xa_status xa__store_activation_revoke_pending(xa_db *db, int64_t account_id,
                                              int64_t now_ms,
                                              const char *revoked_by,
                                              xa_error *err);
xa_status xa__store_invitation_list(xa_db *db, const char *domain_or_null,
                                    const char *role_or_null, int pending_only,
                                    const char *issued_by_or_null,
                                    int64_t now_ms, xa_invitation **out,
                                    size_t *count, xa_error *err);

/* Auth helper store port (xa_sqlite_auth.c). Callers hold an open read
 * transaction on db; these functions never lock and never begin, commit or
 * roll back. */
xa_status xa__store_auth_account_by_localpart(xa_db *db, const char *domain,
                                              const char *localpart, int *found,
                                              int64_t *account_id, int *active,
                                              xa_error *err);
xa_status xa__store_auth_account_by_jid(xa_db *db, const char *jid, int *found,
                                        int64_t *account_id, int *active,
                                        xa_error *err);
xa_status xa__store_auth_scram_load(xa_db *db, int64_t account_id,
                                    xa_scram_mech mech,
                                    xa_scram_verifier *out, int *found,
                                    xa_error *err);
xa_status xa__store_auth_cert_binding_exists(xa_db *db, int64_t account_id,
                                             const char *cn, const char *domain,
                                             int *exists, xa_error *err);
xa_status xa__store_has_active_admin(xa_db *db, int *has_admin, xa_error *err);
xa_status xa__store_account_is_active(xa_db *db, const char *bare_jid,
                                      int *exists, xa_error *err);

/* Audit query store port (xa_sqlite_audit.c). Caller holds an open read
 * transaction on db; never locks and never begins, commits or rolls back.
 * Returns heap-allocated entries in ascending id order; frees partial results
 * on error. */
xa_status xa__store_audit_query(xa_db *db, int64_t after_id, size_t limit,
                                xa_audit_entry **out, size_t *count,
                                xa_error *err);

#endif
