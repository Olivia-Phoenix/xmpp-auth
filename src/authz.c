#include <string.h>

#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "random.h"
#include "scram.h"
#include "sqlite/xa_sqlite.h"

static int bad_jid_char(unsigned char c) {
    return c <= 0x20 || c == 0x7f || c == '@' || c == '/';
}

static int bad_domain_char(unsigned char c) {
    return c <= 0x20 || c == 0x7f || c == '@' || c == '/';
}

static char lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c - 'A' + 'a');
    return (char)c;
}

xa_status xa__domain_canonical(const char *name, char *out, size_t cap,
                               xa_error *err) {
    size_t len;

    if (name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "domain is required");
        return XA_INVALID_ARGUMENT;
    }
    len = strlen(name);
    if (len < 1 || len > 1023) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain length");
        return XA_INVALID_ARGUMENT;
    }
    for (size_t i = 0; i < len; i++) {
        if (bad_domain_char((unsigned char)name[i])) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain character");
            return XA_INVALID_ARGUMENT;
        }
    }
    if (out != NULL) {
        if (cap < len + 1) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "domain output buffer too small");
            return XA_INVALID_ARGUMENT;
        }
        for (size_t i = 0; i < len; i++)
            out[i] = lower_ascii((unsigned char)name[i]);
        out[len] = '\0';
    }
    return XA_OK;
}

xa_status xa__jid_canonical(const char *jid, char *jid_out, size_t jid_cap,
                            char *localpart_out, size_t localpart_cap,
                            char *domain_out, size_t domain_cap,
                            xa_error *err) {
    const char *at;
    size_t local_len;
    size_t domain_len;

    if (jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "JID is required");
        return XA_INVALID_ARGUMENT;
    }
    at = strchr(jid, '@');
    if (at == NULL || strchr(at + 1, '@') != NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid JID");
        return XA_INVALID_ARGUMENT;
    }
    local_len = (size_t)(at - jid);
    domain_len = strlen(at + 1);
    if (local_len < 1 || local_len > 1023 || domain_len < 1 || domain_len > 1023) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid JID length");
        return XA_INVALID_ARGUMENT;
    }
    for (size_t i = 0; i < local_len; i++) {
        if (bad_jid_char((unsigned char)jid[i])) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid JID localpart");
            return XA_INVALID_ARGUMENT;
        }
    }
    for (size_t i = 0; i < domain_len; i++) {
        if (bad_domain_char((unsigned char)at[1 + i])) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid JID domain");
            return XA_INVALID_ARGUMENT;
        }
    }
    if (localpart_out != NULL) {
        if (localpart_cap < local_len + 1) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "localpart buffer too small");
            return XA_INVALID_ARGUMENT;
        }
        memcpy(localpart_out, jid, local_len);
        localpart_out[local_len] = '\0';
    }
    if (domain_out != NULL) {
        if (domain_cap < domain_len + 1) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "domain buffer too small");
            return XA_INVALID_ARGUMENT;
        }
        for (size_t i = 0; i < domain_len; i++)
            domain_out[i] = lower_ascii((unsigned char)at[1 + i]);
        domain_out[domain_len] = '\0';
    }
    if (jid_out != NULL) {
        if (jid_cap < local_len + 1 + domain_len + 1) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "JID buffer too small");
            return XA_INVALID_ARGUMENT;
        }
        memcpy(jid_out, jid, local_len);
        jid_out[local_len] = '@';
        for (size_t i = 0; i < domain_len; i++)
            jid_out[local_len + 1 + i] = lower_ascii((unsigned char)at[1 + i]);
        jid_out[local_len + 1 + domain_len] = '\0';
    }
    return XA_OK;
}

int xa__localpart_valid(const char *localpart) {
    size_t len;

    if (localpart == NULL) return 0;
    len = strlen(localpart);
    if (len < 1 || len > 1023) return 0;
    for (size_t i = 0; i < len; i++) {
        if (bad_jid_char((unsigned char)localpart[i])) return 0;
    }
    return 1;
}

int xa__password_valid(const char *password) {
    size_t len;

    if (password == NULL) return 0;
    len = strlen(password);
    return len >= 1 && len <= 1024;
}

int xa__role_name_valid(const char *name) {
    size_t len;

    if (name == NULL) return 0;
    len = strlen(name);
    if (len < 1 || len > 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

static xa_status deny_permission(xa_error *err, const char *detail) {
    xa__seterr(err, XA_PERMISSION, detail);
    return XA_PERMISSION;
}

static xa_status compile_actor(xa_db *db, const char *actor, int64_t now_ms,
                               int admin_only, const char *grant_or_null,
                               const char *const *grants, xa_policy **out,
                               xa_error *err) {
    char jid[XA_JID_BUF];
    xa_policy *policy = NULL;
    xa_status status;

    if (out != NULL) *out = NULL;
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    if (xa__jid_canonical(actor, jid, sizeof jid, NULL, 0, NULL, 0, NULL) !=
        XA_OK) {
        return deny_permission(err, "permission denied");
    }
    status = xa__policy_compile(db, jid, &policy, err);
    if (status == XA_NOT_FOUND) {
        return deny_permission(err, "unknown or disabled actor");
    }
    if (status != XA_OK) return status;
    if (!xa_policy_active(policy)) {
        xa_policy_free(policy);
        return deny_permission(err, "disabled actor");
    }

    if (admin_only) {
        if (!xa__policy_is_admin(policy)) {
            xa_policy_free(policy);
            return deny_permission(err, "admin bit required");
        }
    } else if (grant_or_null != NULL) {
        if (!xa__policy_is_admin(policy) &&
            !xa_policy_can(policy, grant_or_null, NULL, now_ms)) {
            xa_policy_free(policy);
            return deny_permission(err, "permission denied");
        }
    } else if (grants != NULL) {
        int allowed = xa__policy_is_admin(policy) ? 1 : 0;

        for (size_t i = 0; !allowed && grants[i] != NULL; i++) {
            if (xa_policy_can(policy, grants[i], NULL, now_ms)) allowed = 1;
        }
        if (!allowed) {
            xa_policy_free(policy);
            return deny_permission(err, "permission denied");
        }
    }

    if (err != NULL) xa_error_clear(err);
    if (out != NULL)
        *out = policy;
    else
        xa_policy_free(policy);
    return XA_OK;
}

xa_status xa__actor_require(xa_db *db, const char *actor, int64_t now_ms,
                            int admin_only, const char *grant_or_null,
                            xa_policy **out, xa_error *err) {
    return compile_actor(db, actor, now_ms, admin_only, grant_or_null,
                         NULL, out, err);
}

xa_status xa__actor_require_any(xa_db *db, const char *actor, int64_t now_ms,
                                const char *const *grants, xa_policy **out,
                                xa_error *err) {
    return compile_actor(db, actor, now_ms, 0, NULL, grants, out, err);
}

xa_status xa__target_require(xa_db *db, const xa_policy *actor,
                             const char *target_jid, int64_t now_ms,
                             xa_policy **out, xa_error *err) {
    char jid[XA_JID_BUF];
    xa_policy *target = NULL;
    xa_status status;

    if (out != NULL) *out = NULL;
    if (db == NULL || actor == NULL || target_jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor and target are required");
        return XA_INVALID_ARGUMENT;
    }
    if (!xa_policy_active(actor))
        return deny_permission(err, "disabled actor");
    status = xa__jid_canonical(target_jid, jid, sizeof jid, NULL, 0, NULL, 0,
                               NULL);
    if (status != XA_OK) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid target JID");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__policy_compile(db, jid, &target, err);
    if (status != XA_OK) return status;

    if (!xa__policy_is_admin(actor)) {
        if (xa__policy_is_admin(target) ||
            !xa__policy_grants_subset(target, actor, now_ms)) {
            xa_policy_free(target);
            return deny_permission(err,
                "target is more privileged than actor");
        }
    }
    if (err != NULL) xa_error_clear(err);
    if (out != NULL)
        *out = target;
    else
        xa_policy_free(target);
    return XA_OK;
}

int xa__other_active_admin_exists(xa_db *db, int64_t account_id, xa_error *err) {
    int exists = 0;
    xa_status status;

    if (db == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database is required");
        return -1;
    }
    status = xa__store_other_active_admin_exists(db, account_id, &exists, err);
    if (status != XA_OK) return -1;
    return exists ? 1 : 0;
}

xa_status xa__store_password(xa_db *db, int64_t account_id,
                             const char *prepared_password, xa_error *err) {
    uint8_t salt1[XA_SCRAM_SALT_LEN];
    uint8_t salt2[XA_SCRAM_SALT_LEN];
    xa_scram_verifier rows[2];
    xa_status status;

    if (db == NULL || !xa__password_valid(prepared_password)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid password");
        return XA_INVALID_ARGUMENT;
    }
    memset(rows, 0, sizeof rows);
    if (xa__random_bytes(salt1, sizeof salt1) != 0 ||
        xa__random_bytes(salt2, sizeof salt2) != 0) {
        memset(salt1, 0, sizeof salt1);
        memset(salt2, 0, sizeof salt2);
        xa__seterr(err, XA_UNAVAILABLE, "cannot generate random salt");
        return XA_UNAVAILABLE;
    }
    status = xa__scram_derive(prepared_password, XA_SCRAM_SHA_1, salt1,
                              XA_SCRAM_ITERATIONS, &rows[0], err);
    if (status == XA_OK) {
        status = xa__scram_derive(prepared_password, XA_SCRAM_SHA_256, salt2,
                                  XA_SCRAM_ITERATIONS, &rows[1], err);
    }
    if (status == XA_OK)
        status = xa__store_scram_replace(db, account_id, rows, 2, err);

    memset(rows, 0, sizeof rows);
    memset(salt1, 0, sizeof salt1);
    memset(salt2, 0, sizeof salt2);
    return status;
}

xa_status xa__account_id_by_jid(xa_db *db, const char *jid, int64_t *out,
                                xa_error *err) {
    char canon[XA_JID_BUF];
    int found = 0;
    xa_status status;

    if (out != NULL) *out = 0;
    if (db == NULL || jid == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__jid_canonical(jid, canon, sizeof canon, NULL, 0, NULL, 0, err);
    if (status != XA_OK) return status;
    status = xa__store_account_id_by_jid(db, canon, &found, out, err);
    if (status != XA_OK) return status;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        return XA_NOT_FOUND;
    }
    return XA_OK;
}
