#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "policy.h"
#include "policy_cache.h"
#include "regionq.h"
#include "sqlite/xa_sqlite.h"

typedef struct xa_policy_data {
    int active;
    int admin;
    int federation_enabled;
    int64_t *ceilings; /* one per LIMIT catalogue index; -1 = unset */
    size_t ceiling_count;
    xa__store_grant_row *grants;
    size_t grant_count;
    xa__store_overlay *overlays;
    size_t overlay_count;
} xa_policy_data;

struct xa_policy {
    rq_shared *shared;
    const xa_policy_data *data;
};

#ifdef XA_TESTING
static unsigned policy_fail_after = UINT_MAX;
static unsigned policy_alloc_count;

void xa__policy_test_fail_alloc_after(unsigned n) {
    policy_fail_after = n;
    policy_alloc_count = 0;
}

int xa__policy_test_shared_refs(const xa_policy *policy) {
    if (policy == NULL || policy->shared == NULL) return 0;
    return rq_shared_refs(policy->shared);
}

static int policy_test_alloc_fails(void) {
    if (policy_fail_after == UINT_MAX) return 0;
    return policy_alloc_count++ >= policy_fail_after;
}
#else
static int policy_test_alloc_fails(void) {
    return 0;
}
#endif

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

/* ---- arena layout ----------------------------------------------------- */

static int size_add(size_t *total, size_t raw) {
    size_t rounded;

    if (raw > SIZE_MAX - 7u) return 0;
    rounded = (raw + 7u) & ~(size_t)7u;
    if (rounded > SIZE_MAX - *total) return 0;
    *total += rounded;
    return 1;
}

static int size_add_array(size_t *total, size_t count, size_t elem) {
    if (count == 0) return 1;
    if (elem != 0 && count > SIZE_MAX / elem) return 0;
    return size_add(total, count * elem);
}

static int size_add_string(size_t *total, const char *s) {
    if (s == NULL) return 1;
    return size_add(total, strlen(s) + 1u);
}

static int policy_arena_need(size_t ceiling_count,
                             const xa__store_grant_row *grants,
                             size_t grant_count,
                             const xa__store_overlay *overlays,
                             size_t overlay_count, size_t *out) {
    size_t total = 0;

    if (!size_add(&total, sizeof(struct xa_policy))) return 0;
    if (!size_add(&total, sizeof(xa_policy_data))) return 0;
    if (!size_add_array(&total, ceiling_count, sizeof(int64_t))) return 0;
    if (!size_add_array(&total, grant_count, sizeof(xa__store_grant_row)))
        return 0;
    for (size_t i = 0; i < grant_count; i++) {
        if (!size_add_string(&total, grants[i].grant)) return 0;
        if (!size_add_string(&total, grants[i].scope_role)) return 0;
    }
    if (!size_add_array(&total, overlay_count, sizeof(xa__store_overlay)))
        return 0;
    for (size_t i = 0; i < overlay_count; i++) {
        const xa__store_overlay *overlay = &overlays[i];
        if (!size_add_array(&total, overlay->deny_count, sizeof(char *)))
            return 0;
        for (size_t j = 0; j < overlay->deny_count; j++) {
            if (!size_add_string(&total, overlay->deny[j])) return 0;
        }
        if (!size_add_array(&total, overlay->limit_count,
                            sizeof(xa__store_limit_cap)))
            return 0;
        for (size_t j = 0; j < overlay->limit_count; j++) {
            if (!size_add_string(&total, overlay->limits[j].grant)) return 0;
        }
        if (!size_add_array(&total, overlay->room_count, sizeof(char *)))
            return 0;
        for (size_t j = 0; j < overlay->room_count; j++) {
            if (!size_add_string(&total, overlay->rooms[j])) return 0;
        }
    }
    if (!size_add(&total, 64)) return 0; /* alignment slack */
    *out = total;
    return 1;
}

static void *policy_arena_alloc(rq_arena *arena, size_t size, size_t align) {
    if (size == 0) return NULL;
    if (policy_test_alloc_fails()) return NULL;
    return rq_alloc(arena, size, align);
}

static int arena_copy_string(rq_arena *arena, const char *src, char **out) {
    size_t len;
    char *dst;

    if (src == NULL) {
        *out = NULL;
        return 1;
    }
    len = strlen(src) + 1u;
    dst = (char *)policy_arena_alloc(arena, len, 8);
    if (dst == NULL) return 0;
    memcpy(dst, src, len);
    *out = dst;
    return 1;
}

static int policy_arena_fill(rq_arena *arena, xa_policy **out_policy,
                             int active, int admin, int federation_enabled,
                             const int64_t *ceilings, size_t ceiling_count,
                             const xa__store_grant_row *grants,
                             size_t grant_count,
                             const xa__store_overlay *overlays,
                             size_t overlay_count) {
    xa_policy *policy;
    xa_policy_data *data;

    policy = (xa_policy *)policy_arena_alloc(arena, sizeof *policy, 8);
    if (policy == NULL) return 0;
    data = (xa_policy_data *)policy_arena_alloc(arena, sizeof *data, 8);
    if (data == NULL) return 0;
    memset(policy, 0, sizeof *policy);
    memset(data, 0, sizeof *data);
    data->active = active ? 1 : 0;
    data->admin = admin ? 1 : 0;
    data->federation_enabled = federation_enabled ? 1 : 0;

    data->ceiling_count = ceiling_count;
    if (ceiling_count > 0) {
        data->ceilings = (int64_t *)policy_arena_alloc(
            arena, ceiling_count * sizeof *data->ceilings, 8);
        if (data->ceilings == NULL) return 0;
        memcpy(data->ceilings, ceilings,
               ceiling_count * sizeof *data->ceilings);
    }

    data->grant_count = grant_count;
    if (grant_count > 0) {
        data->grants = (xa__store_grant_row *)policy_arena_alloc(
            arena, grant_count * sizeof *data->grants, 8);
        if (data->grants == NULL) return 0;
        memset(data->grants, 0, grant_count * sizeof *data->grants);
        for (size_t i = 0; i < grant_count; i++) {
            data->grants[i].has_value = grants[i].has_value;
            data->grants[i].value = grants[i].value;
            if (!arena_copy_string(arena, grants[i].grant,
                                   &data->grants[i].grant))
                return 0;
            if (!arena_copy_string(arena, grants[i].scope_role,
                                   &data->grants[i].scope_role))
                return 0;
        }
    }

    data->overlay_count = overlay_count;
    if (overlay_count > 0) {
        data->overlays = (xa__store_overlay *)policy_arena_alloc(
            arena, overlay_count * sizeof *data->overlays, 8);
        if (data->overlays == NULL) return 0;
        memset(data->overlays, 0, overlay_count * sizeof *data->overlays);
        for (size_t i = 0; i < overlay_count; i++) {
            const xa__store_overlay *src = &overlays[i];
            xa__store_overlay *dst = &data->overlays[i];

            dst->expires_at = src->expires_at;
            dst->is_standing = src->is_standing;
            dst->has_room_allowlist = src->has_room_allowlist;

            dst->deny_count = src->deny_count;
            dst->deny_cap = src->deny_count;
            if (src->deny_count > 0) {
                dst->deny = (char **)policy_arena_alloc(
                    arena, src->deny_count * sizeof *dst->deny, 8);
                if (dst->deny == NULL) return 0;
                for (size_t j = 0; j < src->deny_count; j++) {
                    if (!arena_copy_string(arena, src->deny[j], &dst->deny[j]))
                        return 0;
                }
            }

            dst->limit_count = src->limit_count;
            dst->limit_cap = src->limit_count;
            if (src->limit_count > 0) {
                dst->limits = (xa__store_limit_cap *)policy_arena_alloc(
                    arena, src->limit_count * sizeof *dst->limits, 8);
                if (dst->limits == NULL) return 0;
                memset(dst->limits, 0,
                       src->limit_count * sizeof *dst->limits);
                for (size_t j = 0; j < src->limit_count; j++) {
                    dst->limits[j].value = src->limits[j].value;
                    if (!arena_copy_string(arena, src->limits[j].grant,
                                           &dst->limits[j].grant))
                        return 0;
                }
            }

            dst->room_count = src->room_count;
            dst->room_cap = src->room_count;
            if (src->room_count > 0) {
                dst->rooms = (char **)policy_arena_alloc(
                    arena, src->room_count * sizeof *dst->rooms, 8);
                if (dst->rooms == NULL) return 0;
                for (size_t j = 0; j < src->room_count; j++) {
                    if (!arena_copy_string(arena, src->rooms[j],
                                           &dst->rooms[j]))
                        return 0;
                }
            }
        }
    }

    policy->data = data;
    policy->shared = NULL;
    *out_policy = policy;
    return 1;
}

xa_status xa__policy_compile(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err) {
    int found = 0;
    int active = 0;
    int admin = 0;
    int federation_enabled = 0;
    int64_t account_id = 0;
    int64_t *ceilings = NULL;
    size_t ceiling_count = 0;
    xa__store_grant_row *grants = NULL;
    size_t grant_count = 0;
    xa__store_overlay *overlays = NULL;
    size_t overlay_count = 0;
    rq_arena *arena = NULL;
    xa_policy *policy = NULL;
    rq_shared *shared = NULL;
    size_t need = 0;
    int oom = 0;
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

    status = xa__store_policy_setting_bool(db, "federation.enabled",
                                           &federation_enabled, err);
    if (status != XA_OK) goto fail;

    ceiling_count = limit_grant_count();
    if (ceiling_count > 0) {
        ceilings = (int64_t *)malloc(ceiling_count * sizeof *ceilings);
        if (ceilings == NULL) {
            oom = 1;
            goto fail;
        }
        for (size_t i = 0; i < ceiling_count; i++) {
            const char *grant = limit_grant_at_index(i);
            char key[128];
            int present = 0;
            int64_t value = 0;
            int written;

            ceilings[i] = -1;
            if (grant == NULL || strncmp(grant, "limit.", 6) != 0) continue;
            written = snprintf(key, sizeof key, "ceiling.%s", grant + 6);
            if (written < 0 || (size_t)written >= sizeof key) continue;
            status = xa__store_policy_setting_int(db, key, &present, &value, err);
            if (status != XA_OK) goto fail;
            if (present) ceilings[i] = value;
        }
    }

    status = xa__store_policy_grants(db, account_id,
                                     &grants, &grant_count, err);
    if (status != XA_OK) goto fail;
    status = xa__store_policy_overlays(db, account_id,
                                       &overlays, &overlay_count, err);
    if (status != XA_OK) goto fail;

    if (!policy_arena_need(ceiling_count, grants, grant_count,
                           overlays, overlay_count, &need)) {
        oom = 1;
        goto fail;
    }
    if (policy_test_alloc_fails() || (arena = rq_arena_new(need)) == NULL) {
        oom = 1;
        goto fail;
    }
    if (!policy_arena_fill(arena, &policy, active ? 1 : 0, admin ? 1 : 0,
                           federation_enabled, ceilings, ceiling_count,
                           grants, grant_count, overlays, overlay_count)) {
        oom = 1;
        goto fail;
    }
    rq_set_root(arena, policy);
    if (policy_test_alloc_fails() ||
        (shared = rq_shared_new(arena)) == NULL) {
        oom = 1;
        goto fail;
    }
    arena = NULL; /* the frozen shared handle owns the arena now */
    /* Safe: the snapshot is not published until after the freeze. */
    policy->shared = shared;

    free(ceilings);
    xa__store_policy_grants_free(grants, grant_count);
    xa__store_policy_overlays_free(overlays, overlay_count);
    *out = policy;
    return XA_OK;

fail:
    if (arena != NULL) rq_arena_destroy(arena);
    free(ceilings);
    xa__store_policy_grants_free(grants, grant_count);
    xa__store_policy_overlays_free(overlays, overlay_count);
    if (oom) {
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        status = XA_NO_MEMORY;
    }
    return status;
}

void xa__policy_retain(xa_policy *policy) {
    if (policy != NULL) rq_shared_retain(policy->shared);
}

void xa_policy_free(xa_policy *policy) {
    rq_shared *shared;

    if (policy == NULL) return;
    shared = policy->shared;
    rq_shared_release(shared);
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
    return policy != NULL && policy->data->active ? 1 : 0;
}

int xa__policy_is_admin(const xa_policy *policy) {
    return policy != NULL && policy->data->admin ? 1 : 0;
}

static int overlay_active(const xa__store_overlay *overlay, int64_t now_ms);
static int overlay_denies(const xa__store_overlay *overlay, const char *grant);

int xa__policy_grants_subset(const xa_policy *target, const xa_policy *actor,
                             int64_t now_ms) {
    const xa_policy_data *target_data;
    const xa_policy_data *actor_data;

    if (target == NULL || actor == NULL) return 0;
    target_data = target->data;
    actor_data = actor->data;
    for (size_t i = 0; i < target_data->grant_count; i++) {
        const xa__store_grant_row *t = &target_data->grants[i];
        const xa_grant_info *info = xa__grant_lookup(t->grant);
        int covered = 0;
        for (size_t j = 0; j < actor_data->grant_count; j++) {
            const xa__store_grant_row *a = &actor_data->grants[j];
            int denied = 0;
            if (strcmp(a->grant, t->grant) != 0) continue;
            for (size_t k = 0; k < actor_data->overlay_count; k++) {
                const xa__store_overlay *overlay = &actor_data->overlays[k];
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
    const xa_policy_data *data;
    int denied = 0;

    if (policy == NULL || grant == NULL) return 0;
    data = policy->data;
    if (!data->active) return 0;
    if (data->admin) return 1;
    for (size_t i = 0; i < data->overlay_count; i++) {
        const xa__store_overlay *overlay = &data->overlays[i];
        if (overlay_active(overlay, now_ms) && overlay_denies(overlay, grant)) {
            denied = 1;
            break;
        }
    }
    if (denied) return 0;
    for (size_t i = 0; i < data->grant_count; i++) {
        const xa__store_grant_row *row = &data->grants[i];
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

static int baseline_has(const xa_policy_data *data, const char *grant) {
    for (size_t i = 0; i < data->grant_count; i++) {
        if (strcmp(data->grants[i].grant, grant) == 0) return 1;
    }
    return 0;
}

static int gate_open(const xa_policy_data *data, const char *grant) {
    if (strcmp(grant, "msg.federate") == 0) return data->federation_enabled;
    return 1;
}

static int room_allowlist_applies(const char *grant) {
    return strcmp(grant, "room.join") == 0 || strcmp(grant, "room.send") == 0;
}

int64_t xa_policy_limit(const xa_policy *policy, const char *limit_grant, int64_t now_ms) {
    const xa_grant_info *info;
    const xa_policy_data *data;
    int64_t effective;
    int index;

    if (policy == NULL || limit_grant == NULL) return 0;
    data = policy->data;
    if (!data->active) return 0;
    info = xa__grant_lookup(limit_grant);
    if (info == NULL || info->kind != XA_GRANT_LIMIT) return 0;
    index = limit_grant_index(limit_grant);
    if (index < 0) return 0;

    if (data->admin) {
        effective = XA_LIMIT_UNLIMITED;
    } else {
        effective = 0;
        for (size_t i = 0; i < data->grant_count; i++) {
            const xa__store_grant_row *row = &data->grants[i];
            if (strcmp(row->grant, limit_grant) == 0) {
                int64_t value = row->has_value ? row->value : 0;
                if (value > effective) effective = value;
            }
        }
        for (size_t i = 0; i < data->overlay_count; i++) {
            const xa__store_overlay *overlay = &data->overlays[i];
            if (!overlay_active(overlay, now_ms)) continue;
            for (size_t j = 0; j < overlay->limit_count; j++) {
                if (strcmp(overlay->limits[j].grant, limit_grant) == 0 &&
                    overlay->limits[j].value < effective) {
                    effective = overlay->limits[j].value;
                }
            }
        }
    }

    if ((size_t)index < data->ceiling_count) {
        int64_t ceiling = data->ceilings[index];
        if (ceiling >= 0 && ceiling < effective) effective = ceiling;
    }
    return effective;
}

int xa_policy_can(const xa_policy *policy, const char *grant,
                  const char *room_jid_or_null, int64_t now_ms) {
    const xa_grant_info *info;
    const xa_policy_data *data;

    if (policy == NULL || grant == NULL) return 0;
    data = policy->data;
    if (!data->active) return 0;
    info = xa__grant_lookup(grant);
    if (info == NULL) return 0;
    if (info->kind == XA_GRANT_LIMIT)
        return xa_policy_limit(policy, grant, now_ms) > 0 ? 1 : 0;
    if (!gate_open(data, grant)) return 0;
    if (data->admin) return 1;
    if (info->kind == XA_GRANT_SCOPED) return 0;
    if (!baseline_has(data, grant)) return 0;

    for (size_t i = 0; i < data->overlay_count; i++) {
        const xa__store_overlay *overlay = &data->overlays[i];
        if (overlay_active(overlay, now_ms) && overlay_denies(overlay, grant))
            return 0;
    }
    if (room_allowlist_applies(grant)) {
        for (size_t i = 0; i < data->overlay_count; i++) {
            const xa__store_overlay *overlay = &data->overlays[i];
            if (overlay_active(overlay, now_ms) && overlay->has_room_allowlist &&
                !overlay_lists_room(overlay, room_jid_or_null)) {
                return 0;
            }
        }
    }
    return 1;
}
