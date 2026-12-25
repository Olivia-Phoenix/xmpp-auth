#include <stdlib.h>
#include <string.h>

#include "audit_detail.h"
#include "authz.h"
#include "internal.h"
#include "overlays.h"
#include "policy.h"
#include "sqlite/xa_sqlite.h"

void xa_overlay_free(xa_overlay *overlay) {
    if (overlay == NULL) return;
    for (size_t i = 0; i < overlay->deny_count; i++)
        free(overlay->deny_grants[i]);
    free(overlay->deny_grants);
    for (size_t i = 0; i < overlay->limit_count; i++)
        free(overlay->limits[i].grant);
    free(overlay->limits);
    for (size_t i = 0; i < overlay->room_count; i++)
        free(overlay->rooms[i]);
    free(overlay->rooms);
    memset(overlay, 0, sizeof *overlay);
}

void xa_sanction_free(xa_sanction *sanction) {
    if (sanction == NULL) return;
    free(sanction->account_jid);
    free(sanction->issued_by);
    free(sanction->reason);
    free(sanction->lifted_by);
    xa_overlay_free(&sanction->overlay);
    memset(sanction, 0, sizeof *sanction);
}

void xa_sanction_list_free(xa_sanction *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) xa_sanction_free(&items[i]);
    free(items);
}

static const xa_grant_info *find_grant_info(const char *name) {
    if (name == NULL) return NULL;
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *info = xa_grant_at(i);

        if (info != NULL && strcmp(info->name, name) == 0) return info;
    }
    return NULL;
}

static xa_status validate_overlay_input(const xa_overlay_input *in,
                                        xa_error *err) {
    if (in == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "overlay is required");
        return XA_INVALID_ARGUMENT;
    }
    if ((in->deny_count > 0 && in->deny_grants == NULL) ||
        (in->limit_count > 0 && in->limits == NULL) ||
        (in->room_count > 0 && in->rooms == NULL)) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "overlay entry arrays are required");
        return XA_INVALID_ARGUMENT;
    }
    if (!in->has_room_allowlist && in->room_count != 0) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "rooms require an active room allowlist");
        return XA_INVALID_ARGUMENT;
    }
    for (size_t i = 0; i < in->deny_count; i++) {
        const char *name = in->deny_grants[i];
        const xa_grant_info *info = find_grant_info(name);

        if (info == NULL || info->kind == XA_GRANT_LIMIT) {
            xa__seterr(err, XA_INVALID_ARGUMENT,
                       "deny grant must be a known non-limit grant");
            return XA_INVALID_ARGUMENT;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(in->deny_grants[j], name) == 0) {
                xa__seterr(err, XA_INVALID_ARGUMENT, "duplicate deny grant");
                return XA_INVALID_ARGUMENT;
            }
        }
    }
    for (size_t i = 0; i < in->limit_count; i++) {
        const char *name = in->limits[i].grant;
        const xa_grant_info *info = find_grant_info(name);
        int64_t value = in->limits[i].value;

        if (info == NULL || info->kind != XA_GRANT_LIMIT) {
            xa__seterr(err, XA_INVALID_ARGUMENT,
                       "limit cap must name a known limit grant");
            return XA_INVALID_ARGUMENT;
        }
        if (value < 0 || value >= XA_LIMIT_UNLIMITED) {
            xa__seterr(err, XA_INVALID_ARGUMENT,
                       "limit cap value is out of range");
            return XA_INVALID_ARGUMENT;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(in->limits[j].grant, name) == 0) {
                xa__seterr(err, XA_INVALID_ARGUMENT, "duplicate limit cap");
                return XA_INVALID_ARGUMENT;
            }
        }
    }
    for (size_t i = 0; i < in->room_count; i++) {
        const char *room = in->rooms[i];
        size_t len;

        if (room == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "room JID is required");
            return XA_INVALID_ARGUMENT;
        }
        len = strlen(room);
        if (len < 1 || len > 1023) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid room JID length");
            return XA_INVALID_ARGUMENT;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(in->rooms[j], room) == 0) {
                xa__seterr(err, XA_INVALID_ARGUMENT, "duplicate room JID");
                return XA_INVALID_ARGUMENT;
            }
        }
    }
    if (in->deny_count == 0 && in->limit_count == 0 &&
        !in->has_room_allowlist) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "overlay has no entries");
        return XA_INVALID_ARGUMENT;
    }
    return XA_OK;
}

xa_status xa__overlay_insert(xa_db *db, int64_t account_id,
                             int64_t sanction_id_or_zero,
                             const xa_overlay_input *in, xa_error *err) {
    xa_status status;

    if (db == NULL || account_id <= 0 || sanction_id_or_zero < 0) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid overlay request");
        return XA_INVALID_ARGUMENT;
    }
    /* Validated by callers first; repeated here as the store-port boundary. */
    status = validate_overlay_input(in, err);
    if (status != XA_OK) return status;
    return xa__store_overlay_insert(db, account_id, sanction_id_or_zero, in,
                                    NULL, err);
}

xa_status xa__overlay_load(xa_db *db, int64_t overlay_id, xa_overlay *out,
                           xa_error *err) {
    xa_status status;
    int found = 0;

    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || out == NULL || overlay_id <= 0) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid overlay request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__store_overlay_load(db, overlay_id, out, &found, err);
    if (status != XA_OK) {
        xa_overlay_free(out);
        return status;
    }
    if (!found) {
        xa_overlay_free(out);
        xa__seterr(err, XA_NOT_FOUND, "unknown overlay");
        return XA_NOT_FOUND;
    }
    return XA_OK;
}

xa_status xa_restriction_set(xa_db *db, const char *actor,
                             const char *account_jid,
                             const xa_overlay_input *overlay_or_null,
                             int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char overlay_detail[XA_AUDIT_DETAIL_MAX];
    const char *audit_detail = "cleared";
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || account_jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor and account are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "restriction.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL, 0, NULL,
                               0, err);
    if (status != XA_OK) goto rollback;
    status = xa__target_require(db, actor_pol, canon, now_ms, &target_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__account_id_by_jid(db, canon, &account_id, err);
    if (status != XA_OK) goto rollback;
    if (overlay_or_null != NULL) {
        status = validate_overlay_input(overlay_or_null, err);
        if (status != XA_OK) goto rollback;
        xa__audit_detail_overlay(overlay_or_null, overlay_detail,
                                 sizeof overlay_detail);
        audit_detail = overlay_detail;
    } else {
        audit_detail = "cleared";
    }
    status = xa__store_overlay_delete_standing(db, account_id, err);
    if (status != XA_OK) goto rollback;
    if (overlay_or_null != NULL) {
        status = xa__overlay_insert(db, account_id, 0, overlay_or_null, err);
        if (status != XA_OK) goto rollback;
    }
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid,
                       overlay_or_null != NULL ? "restriction.set"
                                               : "restriction.clear",
                       canon, NULL, audit_detail, err);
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

static const char *const RESTRICTION_READ_GRANTS[] = {
    "restriction.manage", "account.read", NULL
};

xa_status xa_restriction_get(xa_db *db, const char *actor,
                             const char *account_jid, int64_t now_ms,
                             int *present, xa_overlay *out, xa_error *err) {
    char canon[XA_JID_BUF];
    xa_status status;
    int64_t account_id = 0;
    int found = 0;
    int64_t overlay_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (present != NULL) *present = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || actor == NULL || account_jid == NULL ||
        present == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, account, present and out are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__actor_require_any(db, actor, now_ms,
                                       RESTRICTION_READ_GRANTS, NULL, err);
        if (status == XA_OK)
            status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL,
                                       0, NULL, 0, err);
        if (status == XA_OK)
            status = xa__account_id_by_jid(db, canon, &account_id, err);
        if (status == XA_OK)
            status = xa__store_overlay_find_standing(db, account_id, &found,
                                                      &overlay_id, err);
        if (status == XA_OK && found)
            status = xa__overlay_load(db, overlay_id, out, err);
        if (status == XA_OK) {
            *present = found ? 1 : 0;
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_overlay_free(out);
                *present = 0;
            }
        } else {
            xa_overlay_free(out);
            *present = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

static int sanction_reason_valid(const char *reason) {
    size_t len;

    if (reason == NULL) return 0;
    len = strlen(reason);
    return len >= 1 && len <= 512;
}

xa_status xa_sanction_issue(xa_db *db, const char *actor,
                            const char *account_jid,
                            const xa_overlay_input *overlay, const char *reason,
                            int64_t expires_at, int64_t now_ms,
                            int64_t *id_out, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char detail[XA_AUDIT_DETAIL_MAX];
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int64_t account_id = 0;
    int64_t sanction_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (id_out != NULL) *id_out = 0;
    if (db == NULL || actor == NULL || account_jid == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor and account are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "sanction.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL, 0, NULL,
                               0, err);
    if (status != XA_OK) goto rollback;
    status = xa__target_require(db, actor_pol, canon, now_ms, &target_pol, err);
    if (status != XA_OK) goto rollback;
    status = xa__account_id_by_jid(db, canon, &account_id, err);
    if (status != XA_OK) goto rollback;
    if (!sanction_reason_valid(reason)) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "reason must be between 1 and 512 bytes");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    if (expires_at <= now_ms) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "expires_at must be after now_ms");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    if (overlay == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "overlay is required");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = validate_overlay_input(overlay, err);
    if (status != XA_OK) goto rollback;
    xa__audit_detail_overlay(overlay, detail, sizeof detail);
    status = xa__store_sanction_insert(db, account_id, actor_jid, reason,
                                       now_ms, expires_at, &sanction_id, err);
    if (status != XA_OK) goto rollback;
    status = xa__overlay_insert(db, account_id, sanction_id, overlay, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "sanction.issue", canon, reason,
                       detail, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) {
        if (id_out != NULL) *id_out = sanction_id;
        goto done;
    }

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

xa_status xa_sanction_lift(xa_db *db, const char *actor, int64_t sanction_id,
                           int64_t now_ms, xa_error *err) {
    char actor_jid[XA_JID_BUF];
    char canon[XA_JID_BUF];
    char *account_jid = NULL;
    xa_policy *actor_pol = NULL;
    xa_policy *target_pol = NULL;
    xa_status status;
    int found = 0;
    int lifted = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database and actor are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 0, "sanction.manage",
                               &actor_pol, err);
    if (status != XA_OK) goto rollback;
    (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0, NULL, 0,
                            NULL);
    status = xa__store_sanction_get(db, sanction_id, &found, &account_id,
                                    &account_jid, &lifted, err);
    if (status != XA_OK) goto rollback;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown sanction");
        status = XA_NOT_FOUND;
        goto rollback;
    }
    status = xa__jid_canonical(account_jid, canon, sizeof canon, NULL, 0, NULL,
                               0, err);
    if (status != XA_OK) goto rollback;
    status = xa__target_require(db, actor_pol, canon, now_ms, &target_pol, err);
    if (status != XA_OK) goto rollback;
    if (lifted) {
        xa__seterr(err, XA_CONFLICT, "sanction is already lifted");
        status = XA_CONFLICT;
        goto rollback;
    }
    status = xa__store_sanction_mark_lifted(db, sanction_id, now_ms, actor_jid,
                                            err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "sanction.lift", canon, NULL,
                       NULL, err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status == XA_OK) goto done;

rollback:
    xa__tx_rollback(db);
done:
    free(account_jid);
    xa_policy_free(target_pol);
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}

static const char *const SANCTION_READ_GRANTS[] = {
    "sanction.manage", "account.read", NULL
};

xa_status xa_sanction_list(xa_db *db, const char *actor,
                           const char *account_jid_or_null, int all,
                           int64_t now_ms, xa_sanction **out, size_t *count,
                           xa_error *err) {
    char canon[XA_JID_BUF];
    xa_status status;
    int64_t account_id = 0;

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
        status = xa__actor_require_any(db, actor, now_ms, SANCTION_READ_GRANTS,
                                       NULL, err);
        if (status == XA_OK && account_jid_or_null != NULL) {
            status = xa__jid_canonical(account_jid_or_null, canon, sizeof canon,
                                       NULL, 0, NULL, 0, err);
            if (status == XA_OK)
                status = xa__account_id_by_jid(db, canon, &account_id, err);
        }
        if (status == XA_OK)
            status = xa__store_sanction_list(db, account_id, all, now_ms, out,
                                             count, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_sanction_list_free(*out, *count);
                *out = NULL;
                *count = 0;
            }
        } else {
            xa_sanction_list_free(*out, *count);
            *out = NULL;
            *count = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}
