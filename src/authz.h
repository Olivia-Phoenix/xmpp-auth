#ifndef XA_AUTHZ_INTERNAL_H
#define XA_AUTHZ_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "xmpp_auth.h"

#define XA_JID_BUF 2050
#define XA_LOCALPART_BUF 1024
#define XA_DOMAIN_BUF 1024

/* Validation and canonicalization helpers (logic only). */
xa_status xa__jid_canonical(const char *jid, char *jid_out, size_t jid_cap,
                            char *localpart_out, size_t localpart_cap,
                            char *domain_out, size_t domain_cap,
                            xa_error *err);
xa_status xa__domain_canonical(const char *name, char *out, size_t cap,
                               xa_error *err);
int xa__password_valid(const char *password);
int xa__role_name_valid(const char *name);
/* Canonical PRECIS-prepared XMPP localpart: xi_localpart_valid plus auth's
 * 1..1023 byte/no-control/no-space/no-'@'/no-'/' rule. */
int xa__localpart_valid(const char *localpart);

/* Authorization helpers. Actor and target policies are compiled inside the
 * caller's open transaction; these functions never lock or begin/commit.
 * actor_jid may be NULL; when XA_OK is returned and actor_jid != NULL, it
 * receives the NUL-terminated canonical bare actor JID (valid only on
 * success). */
xa_status xa__actor_require(xa_db *db, const char *actor, int64_t now_ms,
                            int admin_only, const char *grant_or_null,
                            xa_policy **out, char actor_jid[XA_JID_BUF],
                            xa_error *err);
xa_status xa__actor_require_any(xa_db *db, const char *actor, int64_t now_ms,
                                const char *const *grants, xa_policy **out,
                                char actor_jid[XA_JID_BUF], xa_error *err);
xa_status xa__target_require(xa_db *db, const xa_policy *actor,
                             const char *target_jid, int64_t now_ms,
                             xa_policy **out, xa_error *err);

/* 1 = another active admin-bit account exists, 0 = no, -1 = error. */
int xa__other_active_admin_exists(xa_db *db, int64_t account_id, xa_error *err);

xa_status xa__store_password(xa_db *db, int64_t account_id,
                             const char *prepared_password, xa_error *err);
xa_status xa__account_id_by_jid(xa_db *db, const char *jid, int64_t *out,
                                xa_error *err);

#endif
