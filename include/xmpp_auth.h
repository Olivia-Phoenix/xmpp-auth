#ifndef XMPP_AUTH_H
#define XMPP_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XA_VERSION_STRING "0.1.0"
#define XA_TOKEN_LEN 32
#define XA_TOKEN_BUF 33
#define XA_LIMIT_UNLIMITED INT64_MAX
#define XA_SCRAM_ITERATIONS 4096
#define XA_SCRAM_SALT_LEN 16
#define XA_ERROR_DETAIL_MAX 256

typedef enum {
    XA_OK = 0,
    XA_NOT_FOUND,
    XA_INVALID_ARGUMENT,
    XA_PERMISSION,
    XA_CONFLICT,
    XA_EXPIRED,
    XA_ALREADY_USED,
    XA_DISABLED,
    XA_UNAVAILABLE,
    XA_NO_MEMORY
} xa_status;

typedef struct {
    xa_status code;
    char detail[XA_ERROR_DETAIL_MAX];
} xa_error;

typedef enum {
    XA_SCRAM_SHA_1 = 1,
    XA_SCRAM_SHA_256 = 2
} xa_scram_mech;

typedef struct {
    xa_scram_mech mech;
    unsigned char salt[XA_SCRAM_SALT_LEN];
    size_t salt_len;
    uint32_t iterations;
    unsigned char stored_key[32];
    size_t stored_key_len;
    unsigned char server_key[32];
    size_t server_key_len;
} xa_scram_verifier;

/*
 * Contract shared by every call in this header:
 *
 * Errors: functions return xa_status. When err is non-NULL it is cleared on
 * success and holds code plus a NUL-terminated detail on failure. No
 * function aborts on bad input.
 *
 * Ownership: strings and arrays returned through out/count are heap copies
 * owned by the caller and released with the matching *_free or *_list_free
 * (both NULL/zero safe). Structs filled directly through a caller pointer
 * (xa_account_info, xa_role, xa_overlay, xa_scram_verifier, ...) are
 * caller-owned.
 *
 * Time: every time-dependent call takes now_ms (UTC milliseconds). A
 * sanction is active while now_ms < expires_at; expiry needs no write,
 * timer or wakeup. Authorization checks (actor grants and reductions) use
 * the now_ms passed to that call, including on read paths.
 *
 * JIDs: bare JIDs passed to account, role and policy entry points are
 * canonicalized before lookup with PRECIS UsernameCaseMapped + RFC 7622
 * localpart exclusions and IDNA2008/UTS #46 nontransitional domain
 * preparation; domains are stored as canonical U-labels and A-label inputs
 * compare equal to their U-label form. Malformed JIDs yield an error.
 * Exception: the certificate and bind checks (xa_auth_external_check,
 * xa_auth_bind_check) treat a malformed JID as a non-match (allowed = 0,
 * XA_OK), while xa_auth_scram_lookup rejects a malformed localpart with
 * XA_INVALID_ARGUMENT. Localpart-only inputs (prepared_localpart) are
 * expected to be prepared with xi_localpart_prepare and passwords with
 * xi_opaque_prepare; canonical localparts without spaces, controls, '@' or
 * '/' are accepted.
 *
 * Snapshots: xa_policy_open returns an immutable, reference-counted snapshot
 * reflecting every mutation committed before the open; it is lock-free to
 * query and stays valid across later mutations and after xa_close. Cached
 * snapshots can be shared between callers of one handle; never modify one.
 *
 * Tokens: xa_invitation_issue / xa_activation_issue return a single-use
 * opaque token exactly once; only its SHA-256 hash is stored and no listing
 * API returns token material.
 */

const char *xa_version(void);
void xa_error_clear(xa_error *err);

typedef enum {
    XA_GRANT_BOOL = 0,
    XA_GRANT_LIMIT,
    XA_GRANT_SCOPED
} xa_grant_kind;

typedef struct {
    const char *name;
    xa_grant_kind kind;
} xa_grant_info;

size_t xa_grant_count(void);
const xa_grant_info *xa_grant_at(size_t index);
int xa_grant_is_known(const char *name);

typedef enum {
    XA_SETTING_BOOL = 0,
    XA_SETTING_INT,
    XA_SETTING_ROLE
} xa_setting_kind;

typedef struct {
    const char *key;
    xa_setting_kind kind;
} xa_setting_info;

size_t xa_setting_count(void);
const xa_setting_info *xa_setting_at(size_t index);

typedef struct xa_db xa_db;
typedef struct xa_policy xa_policy;

/* Policy lookup accepts the same bare-JID forms as the rest of the API: the
 * JID is canonicalized (domain lower-cased) before the cache lookup, and a
 * malformed JID yields XA_INVALID_ARGUMENT. */
xa_status xa_policy_open(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);
void xa_policy_free(xa_policy *policy);
int xa_policy_active(const xa_policy *policy);
/* Boolean and limit grants are evaluated against the snapshot. Scoped grants
 * (invite.create, role.assign) need a role scope, so this function returns 0
 * for them on non-admin policies and 1 on active admin-bit policies; use the
 * management APIs for scoped grant decisions. */
int xa_policy_can(const xa_policy *policy, const char *grant, const char *room_jid_or_null, int64_t now_ms);
int64_t xa_policy_limit(const xa_policy *policy, const char *limit_grant, int64_t now_ms);

typedef struct {
    char *name;
    int is_default;
} xa_domain;

typedef struct {
    char *key;
    char *value; /* NULL when unset */
} xa_setting;

typedef struct {
    char *jid;
    int active;
    int admin;
    int64_t created_at;
    int64_t disabled_at;
    char **roles;
    size_t role_count;
} xa_account_info;

void xa_domain_list_free(xa_domain *items, size_t count);
void xa_setting_list_free(xa_setting *items, size_t count);
void xa_account_info_free(xa_account_info *info);
void xa_account_info_list_free(xa_account_info *items, size_t count);

typedef struct {
    const char *grant;
    const char *scope_role; /* NULL = any role */
    int has_value;
    int64_t value;
} xa_grant_row;

typedef struct {
    char *grant;
    char *scope_role; /* NULL = any role */
    int has_value;
    int64_t value;
} xa_grant_row_owned;

typedef struct {
    char *name;
    int builtin;
    xa_grant_row_owned *grants;
    size_t grant_count;
} xa_role;

void xa_role_free(xa_role *role);
void xa_role_list_free(xa_role *items, size_t count);

typedef struct {
    const char *grant;
    int64_t value;
} xa_limit_cap;

typedef struct {
    const char *const *deny_grants;
    size_t deny_count;
    const xa_limit_cap *limits;
    size_t limit_count;
    int has_room_allowlist;
    const char *const *rooms;
    size_t room_count;
} xa_overlay_input;

typedef struct {
    char *grant;
    int64_t value;
} xa_owned_limit_cap;

typedef struct {
    char **deny_grants;
    size_t deny_count;
    xa_owned_limit_cap *limits;
    size_t limit_count;
    int has_room_allowlist;
    char **rooms;
    size_t room_count;
} xa_overlay;

typedef struct {
    int64_t id;
    char *account_jid;
    char *issued_by;
    char *reason;
    int64_t created_at;
    int64_t expires_at;
    int lifted;
    char *lifted_by;
    int64_t lifted_at;
    xa_overlay overlay;
} xa_sanction;

void xa_overlay_free(xa_overlay *overlay);
void xa_sanction_free(xa_sanction *sanction);
void xa_sanction_list_free(xa_sanction *items, size_t count);

typedef struct {
    int64_t id;
    int activation;
    char *role;            /* NULL for activation tokens */
    char *domain;
    char *account_jid;     /* NULL for invitations */
    char *issued_by;
    int64_t created_at;
    int64_t expires_at;
    char *state;           /* pending, redeemed, revoked or expired */
    char *redeemed_account; /* NULL unless redeemed */
    int64_t redeemed_at;   /* 0 unless redeemed */
} xa_invitation;

void xa_invitation_free(xa_invitation *invitation);
void xa_invitation_list_free(xa_invitation *items, size_t count);

/* ttl_seconds == 0 uses setting invite.default_ttl_seconds; any other value
 * must be 1..invite.max_ttl_seconds. The invitation is bound to one role and
 * one registered domain. */
xa_status xa_invitation_issue(xa_db *db, const char *actor, const char *role,
                              const char *domain, int64_t ttl_seconds,
                              int64_t now_ms, char token_out[XA_TOKEN_BUF],
                              xa_error *err);
xa_status xa_invitation_revoke(xa_db *db, const char *actor,
                               int64_t invitation_id, int64_t now_ms,
                               xa_error *err);
xa_status xa_invitation_list(xa_db *db, const char *actor,
                             const char *domain_or_null,
                             const char *role_or_null, int pending_only,
                             int64_t now_ms, xa_invitation **out, size_t *count,
                             xa_error *err);
xa_status xa_activation_issue(xa_db *db, const char *actor,
                              const char *account_jid, int64_t ttl_seconds,
                              int64_t now_ms, char token_out[XA_TOKEN_BUF],
                              xa_error *err);
xa_status xa_invitation_redeem(xa_db *db, const char *token,
                               const char *prepared_localpart,
                               const char *prepared_password, int64_t now_ms,
                               xa_error *err);
xa_status xa_activation_redeem(xa_db *db, const char *token,
                               const char *prepared_password, int64_t now_ms,
                               xa_error *err);
xa_status xa_register(xa_db *db, const char *prepared_localpart,
                      const char *domain_or_null,
                      const char *prepared_password, int64_t now_ms,
                      xa_error *err);

xa_status xa_bootstrap(xa_db *db, const char *jid, const char *prepared_password,
                       int64_t now_ms, xa_error *err);

xa_status xa_domains_list(xa_db *db, xa_domain **out, size_t *count, xa_error *err);
xa_status xa_domain_default(xa_db *db, char *out, size_t cap, xa_error *err);
xa_status xa_domain_add(xa_db *db, const char *actor, const char *name,
                        int64_t now_ms, xa_error *err);
xa_status xa_domain_remove(xa_db *db, const char *actor, const char *name,
                           int64_t now_ms, xa_error *err);
xa_status xa_domain_set_default(xa_db *db, const char *actor, const char *name,
                                int64_t now_ms, xa_error *err);

xa_status xa_setting_get(xa_db *db, const char *key, char *out, size_t cap,
                         int *is_set, xa_error *err);
xa_status xa_setting_set(xa_db *db, const char *actor, const char *key,
                         const char *value_or_null, int64_t now_ms, xa_error *err);
xa_status xa_settings_list(xa_db *db, xa_setting **out, size_t *count, xa_error *err);

xa_status xa_account_create(xa_db *db, const char *actor, const char *jid,
                            const char *role_or_null,
                            const char *prepared_password_or_null,
                            int64_t now_ms, xa_error *err);
xa_status xa_account_get(xa_db *db, const char *actor, const char *jid,
                         int64_t now_ms, xa_account_info *out, xa_error *err);
xa_status xa_account_list(xa_db *db, const char *actor,
                          const char *domain_or_null, int64_t now_ms,
                          xa_account_info **out, size_t *count, xa_error *err);
xa_status xa_account_disable(xa_db *db, const char *actor, const char *jid,
                             int64_t now_ms, xa_error *err);
xa_status xa_account_enable(xa_db *db, const char *actor, const char *jid,
                            int64_t now_ms, xa_error *err);
xa_status xa_account_delete(xa_db *db, const char *actor, const char *jid,
                            int64_t now_ms, xa_error *err);
xa_status xa_account_set_password(xa_db *db, const char *actor, const char *jid,
                                  const char *prepared_password, int64_t now_ms,
                                  xa_error *err);
xa_status xa_account_change_password(xa_db *db, const char *actor,
                                     const char *prepared_new_password,
                                     int64_t now_ms, xa_error *err);
xa_status xa_account_bind_cert(xa_db *db, const char *actor, const char *jid,
                               const char *cn, const char *domain,
                               int64_t now_ms, xa_error *err);
xa_status xa_account_unbind_cert(xa_db *db, const char *actor, const char *jid,
                                 const char *cn, const char *domain,
                                 int64_t now_ms, xa_error *err);
xa_status xa_admin_grant(xa_db *db, const char *actor, const char *jid,
                         int64_t now_ms, xa_error *err);
xa_status xa_admin_revoke(xa_db *db, const char *actor, const char *jid,
                          int64_t now_ms, xa_error *err);

xa_status xa_role_create(xa_db *db, const char *actor, const char *name,
                         int64_t now_ms, xa_error *err);
xa_status xa_role_set_grants(xa_db *db, const char *actor, const char *name,
                             const xa_grant_row *grants, size_t count,
                             int64_t now_ms, xa_error *err);
xa_status xa_role_delete(xa_db *db, const char *actor, const char *name,
                         int64_t now_ms, xa_error *err);
xa_status xa_role_get(xa_db *db, const char *actor, const char *name,
                      int64_t now_ms, xa_role *out, xa_error *err);
xa_status xa_role_list(xa_db *db, const char *actor, int64_t now_ms,
                       xa_role **out, size_t *count, xa_error *err);
xa_status xa_role_assign(xa_db *db, const char *actor, const char *account_jid,
                         const char *role, int64_t now_ms, xa_error *err);
xa_status xa_role_unassign(xa_db *db, const char *actor, const char *account_jid,
                           const char *role, int64_t now_ms, xa_error *err);

xa_status xa_restriction_set(xa_db *db, const char *actor,
                             const char *account_jid,
                             const xa_overlay_input *overlay_or_null,
                             int64_t now_ms, xa_error *err);
xa_status xa_restriction_get(xa_db *db, const char *actor,
                             const char *account_jid, int64_t now_ms,
                             int *present, xa_overlay *out, xa_error *err);
/* expires_at must be greater than now_ms; reason is mandatory. */
xa_status xa_sanction_issue(xa_db *db, const char *actor,
                            const char *account_jid,
                            const xa_overlay_input *overlay, const char *reason,
                            int64_t expires_at, int64_t now_ms,
                            int64_t *id_out, xa_error *err);
xa_status xa_sanction_lift(xa_db *db, const char *actor, int64_t sanction_id,
                           int64_t now_ms, xa_error *err);
xa_status xa_sanction_list(xa_db *db, const char *actor,
                           const char *account_jid_or_null, int all,
                           int64_t now_ms, xa_sanction **out, size_t *count,
                           xa_error *err);

/* jid and domain are canonicalized before comparison; cn is compared
 * byte-exact against stored certificate bindings. A non-NULL jid takes
 * strict precedence: no CN binding is consulted for that certificate. */
typedef struct {
    const char *jid;    /* XmppAddr bare JID, or NULL when absent */
    const char *domain; /* matched certificate domain, or NULL */
    const char *cn;     /* certificate common name, or NULL */
} xa_cert_identity;

typedef struct {
    int64_t id;
    int64_t ts;
    char *actor;
    char *action;
    char *target;
    char *reason; /* NULL when unset */
    char *detail; /* NULL when unset */
} xa_audit_entry;

void xa_audit_entry_list_free(xa_audit_entry *items, size_t count);

xa_status xa_auth_scram_lookup(xa_db *db, const char *prepared_localpart,
                               const char *domain_or_null, xa_scram_mech mech,
                               xa_scram_verifier *out, xa_error *err);
xa_status xa_auth_external_check(xa_db *db, const char *authzid,
                                 const xa_cert_identity *identity, int *allowed,
                                 xa_error *err);
xa_status xa_auth_bind_check(xa_db *db, const char *bare_jid, int *allowed,
                             xa_error *err);
/* Read-only readiness probe; needs no actor and changes no state. Clears err
 * on success (even when *has_admin is 0). Returns XA_INVALID_ARGUMENT when
 * db or has_admin is NULL. Sets *has_admin to 1 iff at least one account has
 * admin = 1 and state = 'active', else 0. */
xa_status xa_has_active_admin(xa_db *db, int *has_admin, xa_error *err);
/* Read-only active-account lookup; needs no actor and changes no state.
 * Clears err on success (even when *exists is 0). Returns XA_INVALID_ARGUMENT
 * when db, bare_jid or exists is NULL. Sets *exists to 1 iff an account row
 * with jid = bare_jid and state = 'active' exists, else 0. The JID is matched
 * byte-exact: no canonicalization is performed, so the caller must pass a
 * canonical bare JID. */
xa_status xa_account_exists(xa_db *db, const char *bare_jid, int *exists,
                            xa_error *err);
xa_status xa_audit_query(xa_db *db, const char *actor, int64_t after_id,
                         size_t limit, int64_t now_ms,
                         xa_audit_entry **out, size_t *count, xa_error *err);

#ifdef __cplusplus
}
#endif

#endif
