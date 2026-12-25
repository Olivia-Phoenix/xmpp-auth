#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "sqlite/xa_sqlite.h"

void xa_account_info_free(xa_account_info *info) {
    if (info == NULL) return;
    free(info->jid);
    for (size_t i = 0; i < info->role_count; i++) free(info->roles[i]);
    free(info->roles);
    memset(info, 0, sizeof *info);
}

void xa_account_info_list_free(xa_account_info *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) xa_account_info_free(&items[i]);
    free(items);
}

static int cn_valid(const char *cn) {
    size_t len;

    if (cn == NULL) return 0;
    len = strlen(cn);
    if (len < 1 || len > 1023) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)cn[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static xa_status resolve_target(xa_db *db, const xa_policy *actor_pol,
                                const char *jid_in, int64_t now_ms,
                                char canon[XA_JID_BUF],
                                int64_t *id_out, xa_policy **target_pol,
                                xa_error *err) {
    xa_status status;

    if (target_pol != NULL) *target_pol = NULL;
    if (id_out != NULL) *id_out = 0;
    status = xa__jid_canonical(jid_in, canon, XA_JID_BUF, NULL, 0, NULL, 0, err);
    if (status != XA_OK) return status;
    status = xa__target_require(db, actor_pol, canon, now_ms, target_pol, err);
    if (status != XA_OK) return status;
    status = xa__account_id_by_jid(db, canon, id_out, err);
    if (status != XA_OK) {
        if (target_pol != NULL) {
            xa_policy_free(*target_pol);
            *target_pol = NULL;
        }
        return status;
    }
    return XA_OK;
}

xa_status xa_bootstrap(xa_db *db, const char *jid, const char *prepared_password,
                       int64_t now_ms, xa_error *err) {
    char canon[XA_JID_BUF];
    char localpart[XA_LOCALPART_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_status status;
    int empty = 0;
    int exists = 0;
    int has_default = 0;
    int64_t account_id = 0;
    int64_t role_id = 0;
    int role_found = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database is required");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__jid_canonical(jid, canon, sizeof canon, localpart,
                               sizeof localpart, domain, sizeof domain, err);
    if (status != XA_OK) return status;
    if (!xa__password_valid(prepared_password)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid password");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__store_accounts_empty(db, &empty, err);
    if (status != XA_OK) goto rollback;
    if (!empty) {
        xa__seterr(err, XA_CONFLICT, "store already has accounts");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_domain_exists(db, domain, &exists, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_has_default(db, &has_default, err);
    if (status != XA_OK) goto rollback;
    if (!exists) {
        status = xa__store_domain_insert(db, domain, has_default ? 0 : 1, now_ms,
                                         err);
        if (status != XA_OK) goto rollback;
    } else if (!has_default) {
        status = xa__store_domain_set_default(db, domain, err);
        if (status != XA_OK) goto rollback;
    }
    status = xa__store_account_create_row(db, domain, localpart, canon, 1, now_ms,
                                          &account_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_role_lookup(db, "admin", &role_found, &role_id, err);
    if (status != XA_OK) goto rollback;
    if (!role_found) {
        xa__seterr(err, XA_UNAVAILABLE, "builtin admin role is missing");
        status = XA_UNAVAILABLE;
        goto rollback;
    }
    status = xa__store_role_assign_row(db, account_id, role_id, now_ms,
                                       "bootstrap", err);
    if (status != XA_OK) goto rollback;
    status = xa__store_password(db, account_id, prepared_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, "bootstrap", "bootstrap", canon, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_create(xa_db *db, const char *actor, const char *jid,
                            const char *role_or_null,
                            const char *prepared_password_or_null,
                            int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char localpart[XA_LOCALPART_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int exists = 0;
    int found = 0;
    int64_t existing_id = 0;
    int64_t account_id = 0;
    int64_t role_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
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
    status = xa__jid_canonical(jid, canon, sizeof canon, localpart,
                               sizeof localpart, domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_exists(db, domain, &exists, err);
    if (status != XA_OK) goto rollback;
    if (!exists) {
        xa__seterr(err, XA_NOT_FOUND, "unknown domain");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = xa__store_account_id_by_jid(db, canon, &found, &existing_id, err);
    if (status != XA_OK) goto rollback;
    if (found) {
        xa__seterr(err, XA_CONFLICT, "account already exists");
        status = XA_CONFLICT;
        goto rollback;
    }
    if (role_or_null != NULL) {
        int role_found = 0;

        if (!xa__role_name_valid(role_or_null)) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
            status = XA_INVALID_ARGUMENT;
            goto rollback;
        }
        status = xa__store_role_lookup(db, role_or_null, &role_found, &role_id,
                                       err);
        if (status != XA_OK) goto rollback;
        if (!role_found) {
            xa__seterr(err, XA_NOT_FOUND, "unknown role");
            status = XA_NOT_FOUND;
            goto rollback;
        }
        if (!xa__policy_has_scoped(actor_pol, "role.assign", role_or_null,
                                   now_ms)) {
            xa__seterr(err, XA_PERMISSION, "role is not assignable by actor");
            status = XA_PERMISSION;
            goto rollback;
        }
    }
    if (prepared_password_or_null != NULL &&
        !xa__password_valid(prepared_password_or_null)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid password");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_account_create_row(db, domain, localpart, canon, 0, now_ms,
                                          &account_id, err);
    if (status != XA_OK) goto rollback;
    if (role_or_null != NULL) {
        status = xa__store_role_assign_row(db, account_id, role_id, now_ms,
                                           actor_jid, err);
        if (status != XA_OK) goto rollback;
    }
    if (prepared_password_or_null != NULL) {
        status = xa__store_password(db, account_id, prepared_password_or_null, err);
        if (status != XA_OK) goto rollback;
    }
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "account.create", canon, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_get(xa_db *db, const char *actor, const char *jid,
                         int64_t now_ms, xa_account_info *out, xa_error *err) {
    char canon[XA_JID_BUF];
    xa_status status;
    int found = 0;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || actor == NULL || jid == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, jid and out are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__actor_require(db, actor, now_ms, 0, "account.read", NULL,
                                   err);
        if (status == XA_OK)
            status = xa__jid_canonical(jid, canon, sizeof canon, NULL, 0, NULL, 0,
                                       err);
        if (status == XA_OK)
            status = xa__store_account_get_info(db, canon, out, &found, err);
        if (status == XA_OK && !found) {
            xa__seterr(err, XA_NOT_FOUND, "unknown account");
            status = XA_NOT_FOUND;
        }
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) xa_account_info_free(out);
        } else {
            xa_account_info_free(out);
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_list(xa_db *db, const char *actor,
                          const char *domain_or_null, int64_t now_ms,
                          xa_account_info **out, size_t *count, xa_error *err) {
    char domain[XA_DOMAIN_BUF];
    const char *filter = NULL;
    xa_status status;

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
    if (status == XA_OK) {
        status = xa__actor_require(db, actor, now_ms, 0, "account.read", NULL,
                                   err);
        if (status == XA_OK && domain_or_null != NULL) {
            status = xa__domain_canonical(domain_or_null, domain, sizeof domain,
                                          err);
            if (status == XA_OK) filter = domain;
        }
        if (status == XA_OK)
            status = xa__store_account_list(db, filter, out, count, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_account_info_list_free(*out, *count);
                *out = NULL;
                *count = 0;
            }
        } else {
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

static xa_status account_set_state(xa_db *db, const char *actor, const char *jid,
                                   int64_t now_ms, int active, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t target_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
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
    status = resolve_target(db, actor_pol, jid, now_ms, canon, &target_id,
                            &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (xa_policy_active(target_pol) == active) {
        xa__seterr(err, XA_CONFLICT,
                   active ? "account already active" : "account already disabled");
        status = XA_CONFLICT;
        goto rollback;
    }
    if (!active && xa__policy_is_admin(target_pol)) {
        int other = xa__other_active_admin_exists(db, target_id, err);
        if (other < 0) {
            status = err != NULL ? err->code : XA_UNAVAILABLE;
            goto rollback;
        }
        if (other == 0) {
            xa__seterr(err, XA_CONFLICT, "cannot disable the last active admin");
            status = XA_CONFLICT;
            goto rollback;
        }
    }
    status = xa__store_account_set_state(db, target_id, active,
                                         active ? 0 : now_ms, err);
    if (status != XA_OK) goto rollback;
    if (!active) {
        status = xa__store_activation_revoke_pending(db, target_id, now_ms,
                                                     actor_jid, err);
        if (status != XA_OK) goto rollback;
    }
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid,
                       active ? "account.enable" : "account.disable", canon,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_disable(xa_db *db, const char *actor, const char *jid,
                             int64_t now_ms, xa_error *err) {
    return account_set_state(db, actor, jid, now_ms, 0, err);
}

xa_status xa_account_enable(xa_db *db, const char *actor, const char *jid,
                            int64_t now_ms, xa_error *err) {
    return account_set_state(db, actor, jid, now_ms, 1, err);
}

xa_status xa_account_delete(xa_db *db, const char *actor, const char *jid,
                            int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t target_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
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
    status = resolve_target(db, actor_pol, jid, now_ms, canon, &target_id,
                            &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (xa_policy_active(target_pol) && xa__policy_is_admin(target_pol)) {
        int other = xa__other_active_admin_exists(db, target_id, err);
        if (other < 0) {
            status = err != NULL ? err->code : XA_UNAVAILABLE;
            goto rollback;
        }
        if (other == 0) {
            xa__seterr(err, XA_CONFLICT, "cannot delete the last active admin");
            status = XA_CONFLICT;
            goto rollback;
        }
    }
    status = xa__store_account_delete_row(db, target_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "account.delete", canon, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_set_password(xa_db *db, const char *actor, const char *jid,
                                  const char *prepared_password, int64_t now_ms,
                                  xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t target_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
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
    status = resolve_target(db, actor_pol, jid, now_ms, canon, &target_id,
                            &target_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_password(db, target_id, prepared_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_activation_revoke_pending(db, target_id, now_ms,
                                                 actor_jid, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "account.password.set", canon, NULL,
                       NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_change_password(xa_db *db, const char *actor,
                                     const char *prepared_new_password,
                                     int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    xa_status status;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "account.password", NULL,
                               err);
    if (status != XA_OK) goto rollback;
    status = xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL,
                               0, err);
    if (status != XA_OK) goto rollback;
    status = xa__account_id_by_jid(db, actor_jid, &account_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_password(db, account_id, prepared_new_password, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_activation_revoke_pending(db, account_id, now_ms,
                                                 actor_jid, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "account.password.change", actor_jid,
                       NULL, NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa__db_unlock(db);
    return status;
}

static xa_status account_cert_change(xa_db *db, const char *actor,
                                     const char *jid, const char *cn,
                                     const char *domain_in, int64_t now_ms,
                                     int bind, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t target_id = 0;
    int exists = 0;
    int deleted = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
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
    status = resolve_target(db, actor_pol, jid, now_ms, canon, &target_id,
                            &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (!cn_valid(cn)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid certificate common name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__domain_canonical(domain_in, domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;

    if (bind) {
        status = xa__store_cert_binding_exists(db, cn, domain, &exists, err);
        if (status != XA_OK) goto rollback;
        if (exists) {
            xa__seterr(err, XA_CONFLICT,
                       "certificate binding already exists");
            status = XA_CONFLICT;
            goto rollback;
        }
        status = xa__store_cert_binding_insert(db, target_id, cn, domain,
                                               actor_jid, now_ms, err);
        if (status != XA_OK) goto rollback;
    } else {
        status = xa__store_cert_binding_delete(db, target_id, cn, domain,
                                               &deleted, err);
        if (status != XA_OK) goto rollback;
        if (!deleted) {
            xa__seterr(err, XA_NOT_FOUND, "certificate binding not found");
            status = XA_NOT_FOUND;
            goto rollback;
        }
    }
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    {
        /* cn (<=1023) + '@' + domain (<=1023) + NUL fits in XA_JID_BUF. */
        char detail[XA_JID_BUF];

        snprintf(detail, sizeof detail, "%s@%s", cn, domain);
        status = xa__audit(db, now_ms, actor_jid,
                           bind ? "account.cert.bind" : "account.cert.unbind",
                           canon, NULL, detail, err);
    }
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_bind_cert(xa_db *db, const char *actor, const char *jid,
                               const char *cn, const char *domain,
                               int64_t now_ms, xa_error *err) {
    return account_cert_change(db, actor, jid, cn, domain, now_ms, 1, err);
}

xa_status xa_account_unbind_cert(xa_db *db, const char *actor, const char *jid,
                                 const char *cn, const char *domain,
                                 int64_t now_ms, xa_error *err) {
    return account_cert_change(db, actor, jid, cn, domain, now_ms, 0, err);
}

static xa_status admin_bit_change(xa_db *db, const char *actor, const char *jid,
                                  int64_t now_ms, int grant, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t target_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and jid are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 1, NULL, &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = resolve_target(db, actor_pol, jid, now_ms, canon, &target_id,
                            &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (grant && xa__policy_is_admin(target_pol)) {
        xa__seterr(err, XA_CONFLICT, "account already has the admin bit");
        status = XA_CONFLICT;
        goto rollback;
    }
    if (!grant && !xa__policy_is_admin(target_pol)) {
        xa__seterr(err, XA_CONFLICT, "account does not have the admin bit");
        status = XA_CONFLICT;
        goto rollback;
    }
    if (!grant && xa_policy_active(target_pol)) {
        int other = xa__other_active_admin_exists(db, target_id, err);
        if (other < 0) {
            status = err != NULL ? err->code : XA_UNAVAILABLE;
            goto rollback;
        }
        if (other == 0) {
            xa__seterr(err, XA_CONFLICT,
                       "cannot revoke the admin bit of the last active admin");
            status = XA_CONFLICT;
            goto rollback;
        }
    }
    status = xa__store_account_set_admin(db, target_id, grant ? 1 : 0, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid,
                       grant ? "admin.grant" : "admin.revoke", canon, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_admin_grant(xa_db *db, const char *actor, const char *jid,
                         int64_t now_ms, xa_error *err) {
    return admin_bit_change(db, actor, jid, now_ms, 1, err);
}

xa_status xa_admin_revoke(xa_db *db, const char *actor, const char *jid,
                          int64_t now_ms, xa_error *err) {
    return admin_bit_change(db, actor, jid, now_ms, 0, err);
}
