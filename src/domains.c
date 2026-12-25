#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "sqlite/xa_sqlite.h"

void xa_domain_list_free(xa_domain *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) free(items[i].name);
    free(items);
}

xa_status xa_domains_list(xa_db *db, xa_domain **out, size_t *count,
                          xa_error *err) {
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, out and count are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__store_domains_list(db, out, count, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_domain_list_free(*out, *count);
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

xa_status xa_domain_default(xa_db *db, char *out, size_t cap, xa_error *err) {
    xa_status status;
    char *name = NULL;
    int found = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || out == NULL || cap == 0) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, out and cap are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__store_domain_get_default(db, &name, &found, err);
        if (status == XA_OK && !found) {
            xa__seterr(err, XA_NOT_FOUND, "no default domain");
            status = XA_NOT_FOUND;
        }
        if (status == XA_OK && strlen(name) + 1 > cap) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "output buffer too small");
            status = XA_INVALID_ARGUMENT;
        }
        if (status == XA_OK) {
            memcpy(out, name, strlen(name) + 1);
            status = xa__tx_commit(db, err);
        } else {
            xa__tx_rollback(db);
        }
    }
    free(name);
    xa__db_unlock(db);
    return status;
}

static xa_status admin_actor_canonical(xa_db *db, const char *actor,
                                       int64_t now_ms, int admin_only,
                                       const char *grant_or_null,
                                       char actor_jid[XA_JID_BUF],
                                       xa_policy **actor_pol, xa_error *err) {
    xa_status status = xa__actor_require(db, actor, now_ms, admin_only,
                                         grant_or_null, actor_pol, err);
    if (status != XA_OK) return status;
    (void)xa__jid_canonical(actor, actor_jid, XA_JID_BUF, NULL, 0, NULL, 0, NULL);
    return XA_OK;
}

xa_status xa_domain_add(xa_db *db, const char *actor, const char *name,
                        int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int exists = 0;
    int has_default = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = admin_actor_canonical(db, actor, now_ms, 1, NULL, actor_jid,
                                   &actor_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__domain_canonical(name, domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_exists(db, domain, &exists, err);
    if (status != XA_OK) goto rollback;
    if (exists) {
        xa__seterr(err, XA_CONFLICT, "domain already exists");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_domain_has_default(db, &has_default, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_insert(db, domain, has_default ? 0 : 1, now_ms, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "domain.add", domain, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_domain_remove(xa_db *db, const char *actor, const char *name,
                           int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int found = 0;
    int is_default = 0;
    int64_t account_count = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = admin_actor_canonical(db, actor, now_ms, 1, NULL, actor_jid,
                                   &actor_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__domain_canonical(name, domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_info(db, domain, &found, &is_default, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown domain");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (is_default) {
        xa__seterr(err, XA_CONFLICT, "default domain cannot be removed");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_domain_account_count(db, domain, &account_count, err);
    if (status != XA_OK) goto rollback;
    if (account_count > 0) {
        xa__seterr(err, XA_CONFLICT, "domain still has accounts");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_domain_delete_pending_invitations(db, domain, now_ms, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_delete(db, domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "domain.remove", domain, NULL, NULL,
                       err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_domain_set_default(xa_db *db, const char *actor, const char *name,
                                int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int found = 0;
    int is_default = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = admin_actor_canonical(db, actor, now_ms, 1, NULL, actor_jid,
                                   &actor_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__domain_canonical(name, domain, sizeof domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_domain_info(db, domain, &found, &is_default, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown domain");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    (void)is_default;
    status = xa__store_domain_set_default(db, domain, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "domain.set_default", domain, NULL,
                       NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}
