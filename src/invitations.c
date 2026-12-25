#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "sqlite/xa_sqlite.h"
#include "token.h"

void xa_invitation_free(xa_invitation *invitation) {
    if (invitation == NULL) return;
    free(invitation->role);
    free(invitation->domain);
    free(invitation->account_jid);
    free(invitation->issued_by);
    free(invitation->state);
    free(invitation->redeemed_account);
    memset(invitation, 0, sizeof *invitation);
}

void xa_invitation_list_free(xa_invitation *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) xa_invitation_free(&items[i]);
    free(items);
}

static int parse_int64_strict(const char *text, int64_t *out) {
    int negative = 0;
    size_t i = 0;
    unsigned long long magnitude = 0;

    if (text == NULL || text[0] == '\0') return 0;
    if (text[0] == '-') {
        negative = 1;
        i = 1;
        if (text[i] == '\0') return 0;
    } else if (text[0] == '+') {
        i = 1;
        if (text[i] == '\0') return 0;
    }
    for (; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        unsigned long long digit;

        if (c < '0' || c > '9') return 0;
        digit = (unsigned long long)(c - '0');
        if (magnitude > (9223372036854775807ULL - digit) / 10ULL) return 0;
        magnitude = magnitude * 10ULL + digit;
    }
    if (negative) {
        if (magnitude > 9223372036854775808ULL) return 0;
        if (magnitude == 9223372036854775808ULL) {
            *out = INT64_MIN;
            return 1;
        }
        *out = -(int64_t)magnitude;
    } else {
        *out = (int64_t)magnitude;
    }
    return 1;
}

static xa_status read_setting_int(xa_db *db, const char *key, int64_t *value_out,
                                  int *is_set, xa_error *err) {
    char *text = NULL;
    int set = 0;
    xa_status status;

    *is_set = 0;
    *value_out = 0;
    status = xa__store_setting_get(db, key, &text, &set, err);
    if (status != XA_OK) return status;
    if (!set) {
        free(text);
        return XA_OK;
    }
    if (!parse_int64_strict(text, value_out)) {
        free(text);
        xa__seterr(err, XA_UNAVAILABLE, "invalid stored TTL setting");
        return XA_UNAVAILABLE;
    }
    free(text);
    *is_set = 1;
    return XA_OK;
}

static xa_status resolve_ttl(xa_db *db, int64_t ttl_seconds, int64_t now_ms,
                             int64_t *expires_at, xa_error *err) {
    int64_t default_ttl = 0;
    int64_t max_ttl = 0;
    int has_default = 0;
    int has_max = 0;
    int64_t ttl;
    int64_t ms;
    xa_status status;

    status = read_setting_int(db, "invite.default_ttl_seconds", &default_ttl,
                              &has_default, err);
    if (status != XA_OK) return status;
    status = read_setting_int(db, "invite.max_ttl_seconds", &max_ttl, &has_max,
                              err);
    if (status != XA_OK) return status;
    if (!has_default || !has_max) {
        xa__seterr(err, XA_UNAVAILABLE, "invite TTL settings are not configured");
        return XA_UNAVAILABLE;
    }
    if (ttl_seconds == 0) {
        ttl = default_ttl;
    } else {
        if (ttl_seconds < 1 || ttl_seconds > max_ttl) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation TTL");
            return XA_INVALID_ARGUMENT;
        }
        ttl = ttl_seconds;
    }
    if (ttl < 1 || ttl > max_ttl || ttl > INT64_MAX / 1000) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation TTL");
        return XA_INVALID_ARGUMENT;
    }
    ms = ttl * 1000;
    if (now_ms > INT64_MAX - ms) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invitation expiry overflow");
        return XA_INVALID_ARGUMENT;
    }
    *expires_at = now_ms + ms;
    return XA_OK;
}

static int localpart_valid(const char *localpart) {
    size_t len;

    if (localpart == NULL) return 0;
    len = strlen(localpart);
    if (len < 1 || len > 1023) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)localpart[i];
        if (c <= 0x20 || c == 0x7f || c == '@') return 0;
    }
    return 1;
}

static xa_status canonical_account_jid(const char *localpart,
                                       const char *domain,
                                       char canon[XA_JID_BUF],
                                       char localpart_out[XA_LOCALPART_BUF],
                                       xa_error *err) {
    char raw[XA_JID_BUF];
    size_t local_len;
    size_t domain_len;

    if (!localpart_valid(localpart) || domain == NULL || domain[0] == '\0') {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account localpart");
        return XA_INVALID_ARGUMENT;
    }
    local_len = strlen(localpart);
    domain_len = strlen(domain);
    if (local_len + 1 + domain_len + 1 > sizeof raw) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account JID");
        return XA_INVALID_ARGUMENT;
    }
    memcpy(raw, localpart, local_len);
    raw[local_len] = '@';
    memcpy(raw + local_len + 1, domain, domain_len + 1);
    return xa__jid_canonical(raw, canon, XA_JID_BUF, localpart_out,
                             XA_LOCALPART_BUF, NULL, 0, err);
}

xa_status xa_invitation_issue(xa_db *db, const char *actor, const char *role,
                              const char *domain, int64_t ttl_seconds,
                              int64_t now_ms, char token_out[XA_TOKEN_BUF],
                              xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon_domain[XA_DOMAIN_BUF];
    char token[XA_TOKEN_BUF];
    uint8_t hash[32];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int found = 0;
    int exists = 0;
    int64_t role_id = 0;
    int64_t expires_at = 0;

    if (err != NULL) xa_error_clear(err);
    memset(token, 0, sizeof token);
    memset(hash, 0, sizeof hash);
    if (db == NULL || actor == NULL || role == NULL || domain == NULL ||
        token_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, role, domain and token output are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, NULL, &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    if (!xa__policy_is_admin(actor_pol) &&
        !xa__policy_has_scoped(actor_pol, "invite.create", role, now_ms)) {
        xa__seterr(err, XA_PERMISSION, "permission denied");
        status = XA_PERMISSION;
        goto rollback;
    }
    if (!xa__role_name_valid(role)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_role_lookup(db, role, &found, &role_id, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown role");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = xa__domain_canonical(domain, canon_domain, sizeof canon_domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_exists(db, canon_domain, &exists, err);
    if (status != XA_OK) goto rollback;
    if (!exists) {
        xa__seterr(err, XA_NOT_FOUND, "unknown domain");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = resolve_ttl(db, ttl_seconds, now_ms, &expires_at, err);
    if (status != XA_OK) goto rollback;
    if (xa__token_generate(token) != 0) {
        xa__seterr(err, XA_UNAVAILABLE, "cannot generate invitation token");
        status = XA_UNAVAILABLE;
        goto rollback;
    }
    xa__token_hash(token, hash);
    status = xa__store_invitation_insert(db, 0, hash, role_id, role,
                                         canon_domain, 0, actor_jid, now_ms,
                                         expires_at, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "invitation.issue", canon_domain,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    memcpy(token_out, token, XA_TOKEN_BUF);
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    memset(token, 0, sizeof token);
    memset(hash, 0, sizeof hash);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_invitation_revoke(xa_db *db, const char *actor,
                               int64_t invitation_id, int64_t now_ms,
                               xa_error *err) {
    char actor_jid[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa__store_invitation row;
    xa_status status;
    int found = 0;
    int allowed = 0;

    if (err != NULL) xa_error_clear(err);
    memset(&row, 0, sizeof row);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, NULL, &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__store_invitation_get_by_id(db, invitation_id, &row, &found,
                                            err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown invitation");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    allowed = xa__policy_is_admin(actor_pol) ||
              xa_policy_can(actor_pol, "invite.revoke", NULL, now_ms) ||
              (row.issued_by != NULL && strcmp(row.issued_by, actor_jid) == 0);
    if (!allowed) {
        xa__seterr(err, XA_PERMISSION, "permission denied");
        status = XA_PERMISSION;
        goto rollback;
    }
    if (row.redeemed_at != 0) {
        xa__seterr(err, XA_ALREADY_USED, "invitation was already redeemed");
        status = XA_ALREADY_USED;
        goto rollback;
    }
    if (row.revoked_at != 0) {
        status = XA_OK;
        goto rollback;
    }
    status = xa__store_invitation_mark_revoked(db, row.id, now_ms, actor_jid,
                                               err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "invitation.revoke", row.domain,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa__store_invitation_free(&row);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_invitation_list(xa_db *db, const char *actor,
                             const char *domain_or_null,
                             const char *role_or_null, int pending_only,
                             int64_t now_ms, xa_invitation **out, size_t *count,
                             xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    const char *domain_filter = NULL;
    const char *issued_filter = NULL;
    xa_policy *actor_pol = NULL;
    xa_status status;
    int unrestricted;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || actor == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, out and count are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, NULL, &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    if (domain_or_null != NULL) {
        status = xa__domain_canonical(domain_or_null, domain, sizeof domain, err);
        if (status != XA_OK) goto rollback;
        domain_filter = domain;
    }
    if (role_or_null != NULL && !xa__role_name_valid(role_or_null)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    unrestricted = xa__policy_is_admin(actor_pol) ||
                   xa_policy_can(actor_pol, "account.read", NULL, now_ms) ||
                   xa_policy_can(actor_pol, "invite.revoke", NULL, now_ms);
    if (!unrestricted) issued_filter = actor_jid;
    status = xa__store_invitation_list(db, domain_filter, role_or_null,
                                       pending_only, issued_filter, now_ms, out,
                                       count, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) {
        xa_invitation_list_free(*out, *count);
        *out = NULL;
        *count = 0;
        xa__tx_rollback(db);
    }
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_invitation_redeem(xa_db *db, const char *token,
                               const char *prepared_localpart,
                               const char *prepared_password, int64_t now_ms,
                               xa_error *err) {
    char canon[XA_JID_BUF];
    char localpart[XA_LOCALPART_BUF];
    uint8_t hash[32];
    xa__store_invitation row;
    xa_status status;
    int found = 0;
    int exists = 0;
    int account_exists = 0;
    int64_t existing_id = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    memset(hash, 0, sizeof hash);
    memset(&row, 0, sizeof row);
    if (db == NULL || token == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and token are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    xa__token_hash(token, hash);
    status = xa__store_invitation_get_by_token(db, 0, hash, &row, &found, err);
    if (status != XA_OK) goto rollback;
    if (!found || row.revoked_at != 0) {
        xa__seterr(err, XA_NOT_FOUND, "unknown invitation token");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (row.redeemed_at != 0) {
        xa__seterr(err, XA_ALREADY_USED, "invitation token already used");
        status = XA_ALREADY_USED;
        goto rollback;
    }
    if (row.expires_at <= now_ms) {
        xa__seterr(err, XA_EXPIRED, "invitation token expired");
        status = XA_EXPIRED;
        goto rollback;
    }
    if (!localpart_valid(prepared_localpart) ||
        !xa__password_valid(prepared_password)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid localpart or password");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_domain_exists(db, row.domain, &exists, err);
    if (status != XA_OK) goto rollback;
    if (!exists) {
        xa__seterr(err, XA_NOT_FOUND, "invitation domain no longer exists");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (row.role_id == 0) {
        xa__seterr(err, XA_NOT_FOUND, "invitation role no longer exists");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = canonical_account_jid(prepared_localpart, row.domain, canon,
                                   localpart, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_account_id_by_jid(db, canon, &account_exists,
                                         &existing_id, err);
    if (status != XA_OK) goto rollback;
    if (account_exists) {
        xa__seterr(err, XA_CONFLICT, "account already exists");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_account_create_row(db, row.domain, localpart, canon, 0,
                                          now_ms, &account_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_role_assign_row(db, account_id, row.role_id, now_ms,
                                       "invitation", err);
    if (status != XA_OK) goto rollback;
    status = xa__store_password(db, account_id, prepared_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_invitation_mark_redeemed(db, row.id, account_id, now_ms,
                                                err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, "invitation", "invitation.redeem", canon,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    memset(hash, 0, sizeof hash);
    xa__store_invitation_free(&row);
    xa__db_unlock(db);
    return status;
}

xa_status xa_activation_issue(xa_db *db, const char *actor,
                              const char *account_jid, int64_t ttl_seconds,
                              int64_t now_ms, char token_out[XA_TOKEN_BUF],
                              xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    char token[XA_TOKEN_BUF];
    uint8_t hash[32];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int found = 0;
    int64_t account_id = 0;
    int64_t expires_at = 0;

    if (err != NULL) xa_error_clear(err);
    memset(token, 0, sizeof token);
    memset(hash, 0, sizeof hash);
    if (db == NULL || actor == NULL || account_jid == NULL ||
        token_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, account and token output are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "account.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL, 0,
                               domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__target_require(db, actor_pol, canon, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_account_id_by_jid(db, canon, &found, &account_id, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = resolve_ttl(db, ttl_seconds, now_ms, &expires_at, err);
    if (status != XA_OK) goto rollback;
    if (xa__token_generate(token) != 0) {
        xa__seterr(err, XA_UNAVAILABLE, "cannot generate activation token");
        status = XA_UNAVAILABLE;
        goto rollback;
    }
    xa__token_hash(token, hash);
    status = xa__store_activation_revoke_pending(db, account_id, now_ms,
                                                 actor_jid, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_invitation_insert(db, 1, hash, 0, NULL, domain,
                                         account_id, actor_jid, now_ms,
                                         expires_at, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "activation.issue", canon, NULL,
                       NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    memcpy(token_out, token, XA_TOKEN_BUF);
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    memset(token, 0, sizeof token);
    memset(hash, 0, sizeof hash);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_activation_redeem(xa_db *db, const char *token,
                               const char *prepared_password, int64_t now_ms,
                               xa_error *err) {
    uint8_t hash[32];
    xa__store_invitation row;
    xa_status status;
    int found = 0;

    if (err != NULL) xa_error_clear(err);
    memset(hash, 0, sizeof hash);
    memset(&row, 0, sizeof row);
    if (db == NULL || token == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and token are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    xa__token_hash(token, hash);
    status = xa__store_invitation_get_by_token(db, 1, hash, &row, &found, err);
    if (status != XA_OK) goto rollback;
    if (!found || row.revoked_at != 0) {
        xa__seterr(err, XA_NOT_FOUND, "unknown activation token");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (row.redeemed_at != 0) {
        xa__seterr(err, XA_ALREADY_USED, "activation token already used");
        status = XA_ALREADY_USED;
        goto rollback;
    }
    if (row.expires_at <= now_ms) {
        xa__seterr(err, XA_EXPIRED, "activation token expired");
        status = XA_EXPIRED;
        goto rollback;
    }
    if (row.account_id == 0 || row.account_jid == NULL) {
        xa__seterr(err, XA_NOT_FOUND, "activation target account is missing");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (!row.account_active) {
        xa__seterr(err, XA_DISABLED, "account is disabled");
        status = XA_DISABLED;
        goto rollback;
    }
    if (!xa__password_valid(prepared_password)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid password");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_password(db, row.account_id, prepared_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_invitation_mark_redeemed(db, row.id, row.account_id,
                                                now_ms, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, "activation", "activation.redeem",
                       row.account_jid, NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    memset(hash, 0, sizeof hash);
    xa__store_invitation_free(&row);
    xa__db_unlock(db);
    return status;
}

xa_status xa_register(xa_db *db, const char *prepared_localpart,
                      const char *domain_or_null,
                      const char *prepared_password, int64_t now_ms,
                      xa_error *err) {
    char domain[XA_DOMAIN_BUF];
    char canon[XA_JID_BUF];
    char localpart[XA_LOCALPART_BUF];
    char *self_value = NULL;
    char *role_value = NULL;
    char *default_domain = NULL;
    xa_status status;
    int self_set = 0;
    int role_set = 0;
    int role_found = 0;
    int default_found = 0;
    int exists = 0;
    int account_exists = 0;
    int64_t role_id = 0;
    int64_t existing_id = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || prepared_localpart == NULL ||
        prepared_password == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, localpart and password are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;

    status = xa__store_setting_get(db, "registration.self", &self_value,
                                   &self_set, err);
    if (status != XA_OK) goto rollback;
    if (!self_set || self_value == NULL ||
        strcmp(self_value, "true") != 0) {
        xa__seterr(err, XA_PERMISSION, "self-registration is disabled");
        status = XA_PERMISSION;
        goto rollback;
    }
    status = xa__store_setting_get(db, "registration.default_role", &role_value,
                                   &role_set, err);
    if (status != XA_OK) goto rollback;
    if (!role_set || role_value == NULL ||
        !xa__role_name_valid(role_value)) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "self-registration default role is not configured");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_role_lookup(db, role_value, &role_found, &role_id, err);
    if (status != XA_OK) goto rollback;
    if (!role_found) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "self-registration default role does not exist");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }

    if (domain_or_null != NULL) {
        status = xa__domain_canonical(domain_or_null, domain, sizeof domain,
                                      err);
        if (status != XA_OK) goto rollback;
        status = xa__store_domain_exists(db, domain, &exists, err);
        if (status != XA_OK) goto rollback;
        if (!exists) {
            xa__seterr(err, XA_NOT_FOUND, "unknown domain");
            status = XA_NOT_FOUND;
            goto rollback;
        }
    } else {
        size_t len;

        status = xa__store_domain_get_default(db, &default_domain,
                                              &default_found, err);
        if (status != XA_OK) goto rollback;
        if (!default_found || default_domain == NULL) {
            xa__seterr(err, XA_NOT_FOUND, "no default domain");
            status = XA_NOT_FOUND;
            goto rollback;
        }
        len = strlen(default_domain);
        if (len < 1 || len >= sizeof domain) {
            xa__seterr(err, XA_UNAVAILABLE, "invalid stored default domain");
            status = XA_UNAVAILABLE;
            goto rollback;
        }
        memcpy(domain, default_domain, len + 1);
    }

    if (!localpart_valid(prepared_localpart) ||
        !xa__password_valid(prepared_password)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid localpart or password");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = canonical_account_jid(prepared_localpart, domain, canon, localpart,
                                   err);
    if (status != XA_OK) goto rollback;
    status = xa__store_account_id_by_jid(db, canon, &account_exists,
                                         &existing_id, err);
    if (status != XA_OK) goto rollback;
    if (account_exists) {
        xa__seterr(err, XA_CONFLICT, "account already exists");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_account_create_row(db, domain, localpart, canon, 0,
                                          now_ms, &account_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_role_assign_row(db, account_id, role_id, now_ms,
                                       "self-registration", err);
    if (status != XA_OK) goto rollback;
    status = xa__store_password(db, account_id, prepared_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, "self-registration", "register.self", canon,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    free(self_value);
    free(role_value);
    free(default_domain);
    xa__db_unlock(db);
    return status;
}
