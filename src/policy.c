#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "policy_cache.h"
#include "sqlite/xa_sqlite.h"
#include "sync.h"

struct xa_policy {
    xa_refcount refs;
    int active;
    int admin;
    int federation_enabled;
    int64_t *ceilings; /* one per LIMIT catalogue index; -1 = unset */
    size_t ceiling_count;
    xa__store_grant_row *grants;
    size_t grant_count;
    xa__store_overlay *overlays;
    size_t overlay_count;
};

static size_t limit_grant_count(void) {
    size_t count = 0;
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *info = xa_grant_at(i);
        if (info != NULL && info->kind == XA_GRANT_LIMIT) count++;
    }
    return count;
}

static const char *limit_grant_at_index(size_t index) {
    size_t current = 0;
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *info = xa_grant_at(i);
        if (info == NULL || info->kind != XA_GRANT_LIMIT) continue;
        if (current == index) return info->name;
        current++;
    }
    return NULL;
}

static int limit_grant_index(const char *grant) {
    size_t current = 0;
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *info = xa_grant_at(i);
        if (info == NULL || info->kind != XA_GRANT_LIMIT) continue;
        if (strcmp(info->name, grant) == 0) return (int)current;
        current++;
    }
    return -1;
}

xa_status xa__policy_compile(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err) {
    xa_policy *policy = NULL;
    int found = 0;
    int active = 0;
    int admin = 0;
    int64_t account_id = 0;
    xa_status status;

    if (out != NULL) *out = NULL;
    if (db == NULL || bare_jid == NULL || bare_jid[0] == '\0' || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, bare JID and out are required");
        return XA_INVALID_ARGUMENT;
    }

    status = xa__store_policy_account(db, bare_jid, &found, &account_id,
                                      &active, &admin, err);
    if (status != XA_OK) return status;
    if (!found) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        return XA_NOT_FOUND;
    }

    policy = (xa_policy *)calloc(1, sizeof *policy);
    if (policy == NULL) {
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        return XA_NO_MEMORY;
    }
    xa_ref_init(&policy->refs, 1);
    policy->active = active ? 1 : 0;
    policy->admin = admin ? 1 : 0;

    status = xa__store_policy_setting_bool(db, "federation.enabled",
                                           &policy->federation_enabled, err);
    if (status != XA_OK) goto fail;

    policy->ceiling_count = limit_grant_count();
    if (policy->ceiling_count > 0) {
        policy->ceilings = (int64_t *)malloc(
            policy->ceiling_count * sizeof *policy->ceilings);
        if (policy->ceilings == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        for (size_t i = 0; i < policy->ceiling_count; i++) {
            const char *grant = limit_grant_at_index(i);
            char key[128];
            int present = 0;
            int64_t value = 0;
            int written;

            policy->ceilings[i] = -1;
            if (grant == NULL || strncmp(grant, "limit.", 6) != 0) continue;
            written = snprintf(key, sizeof key, "ceiling.%s", grant + 6);
            if (written < 0 || (size_t)written >= sizeof key) continue;
            status = xa__store_policy_setting_int(db, key, &present, &value, err);
            if (status != XA_OK) goto fail;
            if (present) policy->ceilings[i] = value;
        }
    }

    status = xa__store_policy_grants(db, account_id,
                                     &policy->grants, &policy->grant_count, err);
    if (status != XA_OK) goto fail;
    status = xa__store_policy_overlays(db, account_id,
                                       &policy->overlays, &policy->overlay_count, err);
    if (status != XA_OK) goto fail;

    *out = policy;
    return XA_OK;

fail:
    xa_policy_free(policy);
    return status;
}

void xa__policy_retain(xa_policy *policy) {
    if (policy != NULL) (void)xa_ref_inc(&policy->refs);
}

void xa_policy_free(xa_policy *policy) {
    if (policy == NULL) return;
    if (xa_ref_dec(&policy->refs) != 0) return;
    free(policy->ceilings);
    xa__store_policy_grants_free(policy->grants, policy->grant_count);
    xa__store_policy_overlays_free(policy->overlays, policy->overlay_count);
    free(policy);
}

xa_status xa_policy_open(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err) {
    char canon[XA_JID_BUF];
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (db == NULL || bare_jid == NULL || bare_jid[0] == '\0' || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, bare JID and out are required");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__jid_canonical(bare_jid, canon, sizeof canon, NULL, 0, NULL, 0,
                               err);
    if (status != XA_OK) return status;

    xa__db_lock(db);
    status = xa__cache_policy_open(db, canon, out, err);
    xa__db_unlock(db);
    return status;
}

int xa_policy_active(const xa_policy *policy) {
    return policy != NULL && policy->active ? 1 : 0;
}

int xa__policy_is_admin(const xa_policy *policy) {
    return policy != NULL && policy->admin ? 1 : 0;
}

static int overlay_active(const xa__store_overlay *overlay, int64_t now_ms);
static int overlay_denies(const xa__store_overlay *overlay, const char *grant);

int xa__policy_grants_subset(const xa_policy *target, const xa_policy *actor,
                             int64_t now_ms) {
    if (target == NULL || actor == NULL) return 0;
    for (size_t i = 0; i < target->grant_count; i++) {
        const xa__store_grant_row *t = &target->grants[i];
        const xa_grant_info *info = xa__grant_lookup(t->grant);
        int covered = 0;
        for (size_t j = 0; j < actor->grant_count; j++) {
            const xa__store_grant_row *a = &actor->grants[j];
            int denied = 0;
            if (strcmp(a->grant, t->grant) != 0) continue;
            for (size_t k = 0; k < actor->overlay_count; k++) {
                const xa__store_overlay *overlay = &actor->overlays[k];
                if (overlay_active(overlay, now_ms) &&
                    overlay_denies(overlay, a->grant)) {
                    denied = 1;
                    break;
                }
            }
            if (denied) continue;
            if (info != NULL && info->kind == XA_GRANT_LIMIT) {
                int64_t target_value = t->has_value ? t->value : 0;
                int64_t actor_value = a->has_value ? a->value : 0;
                if (actor_value < target_value) continue;
            }
            if (a->scope_role == NULL) {
                covered = 1;
                break;
            }
            if (t->scope_role != NULL &&
                strcmp(a->scope_role, t->scope_role) == 0) {
                covered = 1;
                break;
            }
        }
        if (!covered) return 0;
    }
    return 1;
}

int xa__policy_has_scoped(const xa_policy *policy, const char *grant,
                          const char *role_name, int64_t now_ms) {
    int denied = 0;

    if (policy == NULL || !policy->active || grant == NULL) return 0;
    if (policy->admin) return 1;
    for (size_t i = 0; i < policy->overlay_count; i++) {
        const xa__store_overlay *overlay = &policy->overlays[i];
        if (overlay_active(overlay, now_ms) && overlay_denies(overlay, grant)) {
            denied = 1;
            break;
        }
    }
    if (denied) return 0;
    for (size_t i = 0; i < policy->grant_count; i++) {
        const xa__store_grant_row *row = &policy->grants[i];
        if (strcmp(row->grant, grant) != 0) continue;
        if (row->scope_role == NULL ||
            (role_name != NULL && strcmp(row->scope_role, role_name) == 0))
            return 1;
    }
    return 0;
}

static int overlay_active(const xa__store_overlay *overlay, int64_t now_ms) {
    return overlay->is_standing || now_ms < overlay->expires_at;
}

static int overlay_denies(const xa__store_overlay *overlay, const char *grant) {
    for (size_t i = 0; i < overlay->deny_count; i++) {
        if (strcmp(overlay->deny[i], grant) == 0) return 1;
    }
    return 0;
}

static int overlay_lists_room(const xa__store_overlay *overlay, const char *room) {
    if (room == NULL) return 0;
    for (size_t i = 0; i < overlay->room_count; i++) {
        if (strcmp(overlay->rooms[i], room) == 0) return 1;
    }
    return 0;
}

static int baseline_has(const xa_policy *policy, const char *grant) {
    for (size_t i = 0; i < policy->grant_count; i++) {
        if (strcmp(policy->grants[i].grant, grant) == 0) return 1;
    }
    return 0;
}

static int gate_open(const xa_policy *policy, const char *grant) {
    if (strcmp(grant, "msg.federate") == 0) return policy->federation_enabled;
    return 1;
}

static int room_allowlist_applies(const char *grant) {
    return strcmp(grant, "room.join") == 0 || strcmp(grant, "room.send") == 0;
}

int64_t xa_policy_limit(const xa_policy *policy, const char *limit_grant, int64_t now_ms) {
    const xa_grant_info *info;
    int64_t effective;
    int index;

    if (policy == NULL || !policy->active || limit_grant == NULL) return 0;
    info = xa__grant_lookup(limit_grant);
    if (info == NULL || info->kind != XA_GRANT_LIMIT) return 0;
    index = limit_grant_index(limit_grant);
    if (index < 0) return 0;

    if (policy->admin) {
        effective = XA_LIMIT_UNLIMITED;
    } else {
        effective = 0;
        for (size_t i = 0; i < policy->grant_count; i++) {
            const xa__store_grant_row *row = &policy->grants[i];
            if (strcmp(row->grant, limit_grant) == 0) {
                int64_t value = row->has_value ? row->value : 0;
                if (value > effective) effective = value;
            }
        }
        for (size_t i = 0; i < policy->overlay_count; i++) {
            const xa__store_overlay *overlay = &policy->overlays[i];
            if (!overlay_active(overlay, now_ms)) continue;
            for (size_t j = 0; j < overlay->limit_count; j++) {
                if (strcmp(overlay->limits[j].grant, limit_grant) == 0 &&
                    overlay->limits[j].value < effective) {
                    effective = overlay->limits[j].value;
                }
            }
        }
    }

    if ((size_t)index < policy->ceiling_count) {
        int64_t ceiling = policy->ceilings[index];
        if (ceiling >= 0 && ceiling < effective) effective = ceiling;
    }
    return effective;
}

int xa_policy_can(const xa_policy *policy, const char *grant,
                  const char *room_jid_or_null, int64_t now_ms) {
    const xa_grant_info *info;

    if (policy == NULL || !policy->active || grant == NULL) return 0;
    info = xa__grant_lookup(grant);
    if (info == NULL) return 0;
    if (info->kind == XA_GRANT_LIMIT)
        return xa_policy_limit(policy, grant, now_ms) > 0 ? 1 : 0;
    if (!gate_open(policy, grant)) return 0;
    if (policy->admin) return 1;
    if (info->kind == XA_GRANT_SCOPED) return 0;
    if (!baseline_has(policy, grant)) return 0;

    for (size_t i = 0; i < policy->overlay_count; i++) {
        const xa__store_overlay *overlay = &policy->overlays[i];
        if (overlay_active(overlay, now_ms) && overlay_denies(overlay, grant))
            return 0;
    }
    if (room_allowlist_applies(grant)) {
        for (size_t i = 0; i < policy->overlay_count; i++) {
            const xa__store_overlay *overlay = &policy->overlays[i];
            if (overlay_active(overlay, now_ms) && overlay->has_room_allowlist &&
                !overlay_lists_room(overlay, room_jid_or_null)) {
                return 0;
            }
        }
    }
    return 1;
}
