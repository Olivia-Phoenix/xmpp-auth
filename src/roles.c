#include <stdlib.h>
#include <string.h>

#include "audit_detail.h"
#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "sqlite/xa_sqlite.h"

void xa_role_free(xa_role *role) {
    if (role == NULL) return;
    free(role->name);
    for (size_t i = 0; i < role->grant_count; i++) {
        free(role->grants[i].grant);
        free(role->grants[i].scope_role);
    }
    free(role->grants);
    memset(role, 0, sizeof *role);
}

void xa_role_list_free(xa_role *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) xa_role_free(&items[i]);
    free(items);
}

static const xa_grant_info *find_grant_info(const char *name) {
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *info = xa_grant_at(i);
        if (info != NULL && strcmp(info->name, name) == 0) return info;
    }
    return NULL;
}

static xa_status resolve_grants(xa_db *db, const xa_grant_row *grants,
                                size_t count, xa__store_role_grant **out,
                                xa_error *err) {
    xa__store_role_grant *rows = NULL;
    xa_status status = XA_INVALID_ARGUMENT;

    *out = NULL;
    if (count > 0) {
        if (grants == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "grant rows are required");
            return XA_INVALID_ARGUMENT;
        }
        rows = (xa__store_role_grant *)calloc(count, sizeof *rows);
        if (rows == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            return XA_NO_MEMORY;
        }
    }

    for (size_t i = 0; i < count; i++) {
        const xa_grant_row *in = &grants[i];
        const xa_grant_info *info;
        int64_t scope_id = 0;

        status = XA_INVALID_ARGUMENT;
        if (in->grant == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "grant name is required");
            goto fail;
        }
        info = find_grant_info(in->grant);
        if (info == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "unknown grant");
            goto fail;
        }
        switch (info->kind) {
        case XA_GRANT_BOOL:
            if (in->has_value || in->scope_role != NULL) {
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "boolean grant takes no value or scope");
                goto fail;
            }
            break;
        case XA_GRANT_LIMIT:
            if (!in->has_value || in->scope_role != NULL) {
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "limit grant requires a value and no scope");
                goto fail;
            }
            if (in->value < 0 || in->value > XA_LIMIT_UNLIMITED) {
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "limit grant value is out of range");
                goto fail;
            }
            break;
        case XA_GRANT_SCOPED:
            if (in->has_value) {
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "scoped grant takes no value");
                goto fail;
            }
            if (in->scope_role != NULL) {
                int found = 0;

                status = xa__store_role_info(db, in->scope_role, &found,
                                             &scope_id, NULL, err);
                if (status != XA_OK) goto fail;
                if (!found) {
                    xa__seterr(err, XA_NOT_FOUND, "unknown scope role");
                    status = XA_NOT_FOUND;
                    goto fail;
                }
            }
            break;
        }
        rows[i].grant = in->grant;
        rows[i].scope_role_id = scope_id;
        if (info->kind == XA_GRANT_LIMIT) {
            rows[i].has_value = 1;
            rows[i].value = in->value;
        }
        for (size_t j = 0; j < i; j++) {
            if (rows[j].scope_role_id == scope_id &&
                strcmp(rows[j].grant, in->grant) == 0) {
                xa__seterr(err, XA_INVALID_ARGUMENT, "duplicate grant row");
                status = XA_INVALID_ARGUMENT;
                goto fail;
            }
        }
    }

    *out = rows;
    return XA_OK;

fail:
    free(rows);
    return status;
}

xa_status xa_role_create(xa_db *db, const char *actor, const char *name,
                         int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int64_t role_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor and role name are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "role.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    if (!xa__role_name_valid(name)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_role_insert(db, name, &role_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "role.create", name, NULL, NULL,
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

xa_status xa_role_set_grants(xa_db *db, const char *actor, const char *name,
                             const xa_grant_row *grants, size_t count,
                             int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char detail[XA_AUDIT_DETAIL_MAX];
    xa_policy *actor_pol = NULL;
    xa__store_role_grant *rows = NULL;
    xa_status status;
    int found = 0;
    int builtin = 0;
    int64_t role_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || name == NULL ||
        (count > 0 && grants == NULL)) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, role name and grants are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "role.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    if (!xa__role_name_valid(name)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_role_info(db, name, &found, &role_id, &builtin, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown role");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (builtin) {
        xa__seterr(err, XA_CONFLICT, "builtin role cannot be edited");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = resolve_grants(db, grants, count, &rows, err);
    if (status != XA_OK) goto rollback;
    xa__audit_detail_grants(grants, count, detail, sizeof detail);
    status = xa__store_role_grants_replace(db, role_id, rows, count, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "role.grants.set", name, NULL,
                       detail, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    free(rows);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_role_delete(xa_db *db, const char *actor, const char *name,
                         int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_status status;
    int found = 0;
    int builtin = 0;
    int blocked = 0;
    int64_t role_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor and role name are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "role.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    if (!xa__role_name_valid(name)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = xa__store_role_info(db, name, &found, &role_id, &builtin, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown role");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    if (builtin) {
        xa__seterr(err, XA_CONFLICT, "builtin role cannot be deleted");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_role_has_assignments(db, role_id, &blocked, err);
    if (status != XA_OK) goto rollback;
    if (blocked) {
        xa__seterr(err, XA_CONFLICT, "role is assigned to an account");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_role_has_scope_refs(db, role_id, &blocked, err);
    if (status != XA_OK) goto rollback;
    if (blocked) {
        xa__seterr(err, XA_CONFLICT, "role is used as a grant scope");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_role_is_default(db, name, &blocked, err);
    if (status != XA_OK) goto rollback;
    if (blocked) {
        xa__seterr(err, XA_CONFLICT,
                   "role is the registration default role");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_role_has_pending_invites(db, role_id, now_ms, &blocked,
                                                err);
    if (status != XA_OK) goto rollback;
    if (blocked) {
        xa__seterr(err, XA_CONFLICT, "role has pending invitations");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_role_clear_invite_refs(db, role_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__store_role_delete_row(db, role_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "role.delete", name, NULL, NULL,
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

static const char *const ROLE_READ_GRANTS[] = {
    "role.manage", "account.read", NULL
};

xa_status xa_role_get(xa_db *db, const char *actor, const char *name,
                      int64_t now_ms, xa_role *out, xa_error *err) {
    xa_status status;
    int found = 0;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || actor == NULL || name == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, role name and out are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__actor_require_any(db, actor, now_ms, ROLE_READ_GRANTS,
                                       NULL, err);
        if (status == XA_OK && !xa__role_name_valid(name)) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
            status = XA_INVALID_ARGUMENT;
        }
        if (status == XA_OK)
            status = xa__store_role_get(db, name, out, &found, err);
        if (status == XA_OK && !found) {
            xa__seterr(err, XA_NOT_FOUND, "unknown role");
            status = XA_NOT_FOUND;
        }
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) xa_role_free(out);
        } else {
            xa_role_free(out);
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

xa_status xa_role_list(xa_db *db, const char *actor, int64_t now_ms,
                       xa_role **out, size_t *count, xa_error *err) {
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
        status = xa__actor_require_any(db, actor, now_ms, ROLE_READ_GRANTS,
                                       NULL, err);
        if (status == XA_OK)
            status = xa__store_role_list(db, out, count, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_role_list_free(*out, *count);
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

static xa_status role_assignment_change(xa_db *db, const char *actor,
                                        const char *account_jid,
                                        const char *role, int64_t now_ms,
                                        int assign, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int found = 0;
    int64_t role_id = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || account_jid == NULL || role == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, account and role are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, NULL,
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL, 0, NULL, 0,
                               err);
    if (status != XA_OK) goto rollback;
    status = xa__target_require(db, actor_pol, canon, now_ms, &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (!xa__role_name_valid(role)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    if (!xa__policy_has_scoped(actor_pol, "role.assign", role, now_ms)) {
        xa__seterr(err, XA_PERMISSION, "role is not assignable by actor");
        status = XA_PERMISSION;
        goto rollback;
    }
    status = xa__store_role_info(db, role, &found, &role_id, NULL, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown role");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = xa__account_id_by_jid(db, canon, &account_id, err);
    if (status != XA_OK) goto rollback;
    if (assign) {
        status = xa__store_role_assign_row(db, account_id, role_id, now_ms,
                                           actor_jid, err);
    } else {
        status = xa__store_role_unassign_row(db, account_id, role_id, err);
    }
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid,
                       assign ? "role.assign" : "role.unassign", canon, NULL,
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

xa_status xa_role_assign(xa_db *db, const char *actor, const char *account_jid,
                         const char *role, int64_t now_ms, xa_error *err) {
    return role_assignment_change(db, actor, account_jid, role, now_ms, 1, err);
}

xa_status xa_role_unassign(xa_db *db, const char *actor, const char *account_jid,
                           const char *role, int64_t now_ms, xa_error *err) {
    return role_assignment_change(db, actor, account_jid, role, now_ms, 0, err);
}
