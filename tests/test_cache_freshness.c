#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

#ifndef XA_HELPER_PATH
#error "XA_HELPER_PATH must be defined by CMake"
#endif

#define COUNT_OF(a) (sizeof(a) / sizeof((a)[0]))

static const xa_grant_row GUEST_GRANTS[] = {
    { "msg.send", NULL, 0, 0 },
    { "room.join", NULL, 0, 0 },
    { "limit.msg_per_min", NULL, 1, 10 }
};

static const xa_grant_row GUEST_NO_MSG[] = {
    { "room.join", NULL, 0, 0 },
    { "limit.msg_per_min", NULL, 1, 10 }
};

static const xa_grant_row HELPDESK_GRANTS[] = {
    { "account.manage", NULL, 0, 0 },
    { "account.read", NULL, 0, 0 },
    { "msg.send", NULL, 0, 0 },
    { "room.join", NULL, 0, 0 },
    { "limit.msg_per_min", NULL, 1, 10 }
};

static int seed_cache_freshness(xa_db *db, void *ctx) {
    xa_error err;

    (void)ctx;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@d.example", "pw", 100, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "guest", 110, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "helpdesk", 110, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "guest", GUEST_GRANTS,
                           COUNT_OF(GUEST_GRANTS), 111, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "helpdesk",
                           HELPDESK_GRANTS, COUNT_OF(HELPDESK_GRANTS), 111,
                           &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "dana@d.example", "guest",
                          "pw", 120, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help@d.example", "helpdesk",
                          "pw", 122, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "root@d.example", NULL, "pw",
                          124, &err) != XA_OK)
        return 1;
    if (xa_admin_grant(db, "admin@d.example", "root@d.example", 126, &err) !=
        XA_OK)
        return 1;
    return 0;
}

static int setup_pair(const char *name, char *path, size_t cap, xa_db **a_out,
                      xa_db **b_out) {
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;

    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open_templated(name, "cache_freshness",
                                    seed_cache_freshness, NULL, &a) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &b, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    *a_out = a;
    *b_out = b;
    return 0;
}

static void normalize_slashes(char *text) {
    for (; *text != '\0'; text++) {
        if (*text == '\\') *text = '/';
    }
}

/* The cache serves the same immutable snapshot to callers while the version
 * is unchanged, and a version bump replaces it. */
static int case_cache_shares_snapshot(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p1 = NULL;
    xa_policy *p2 = NULL;
    xa_policy *p3 = NULL;
    xa_policy *p4 = NULL;

    T_ASSERT(setup_pair("cache_freshness_share", path, sizeof path, &a, &b) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p1, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p2, &err) == XA_OK);
    T_ASSERT(p1 != NULL && p1 == p2);
    T_ASSERT(xa_policy_can(p1, "msg.send", NULL, 200) == 1);
    xa_policy_free(p1);
    p1 = NULL;
    /* The other caller still holds the shared snapshot. */
    T_ASSERT(xa_policy_can(p2, "msg.send", NULL, 200) == 1);
    xa_policy_free(p2);
    p2 = NULL;

    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_NO_MSG,
                                COUNT_OF(GUEST_NO_MSG), 210, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p3, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p3, "msg.send", NULL, 220) == 0);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p4, &err) == XA_OK);
    T_ASSERT(p3 == p4);
    xa_policy_free(p3);
    xa_policy_free(p4);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 1. Cross-handle sanction (Review Focus 1), both directions. */
static int case_cross_handle_sanction(void) {
    static const char *const deny_msg[] = { "msg.send" };
    static const char *const deny_room[] = { "room.join" };
    xa_overlay_input deny_msg_ov = { deny_msg, 1, NULL, 0, 0, NULL, 0 };
    xa_overlay_input deny_room_ov = { deny_room, 1, NULL, 0, 0, NULL, 0 };
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;
    int64_t id = 0;

    T_ASSERT(setup_pair("cache_freshness_sanction", path, sizeof path, &a,
                        &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 300) == 1);
    T_ASSERT(xa_sanction_issue(b, "admin@d.example", "dana@d.example",
                               &deny_msg_ov, "spam", 50000, 300, &id, &err) ==
             XA_OK);
    T_ASSERT(id > 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 310) == 0);
    xa_policy_free(p);
    p = NULL;

    /* Reverse direction: sanction issued through a is seen by b. */
    T_ASSERT(xa_policy_open(b, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 310) == 1);
    xa_policy_free(p);
    p = NULL;
    T_ASSERT(xa_sanction_issue(a, "admin@d.example", "dana@d.example",
                               &deny_room_ov, "quiet", 50000, 320, &id, &err) ==
             XA_OK);
    T_ASSERT(xa_policy_open(b, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 330) == 0);
    xa_policy_free(p);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 2. Cross-process disable (Review Focus 1). */
static int case_cross_process_disable(void) {
    char path[512];
    char path_cmd[512];
    char helper[1024];
    char cmd[2048];
    int written;
    int rc;
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;

    T_ASSERT(setup_pair("cache_freshness_process", path, sizeof path, &a,
                        &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 400) == 1);
    xa_policy_free(p);
    p = NULL;

    written = snprintf(helper, sizeof helper, "%s", XA_HELPER_PATH);
    T_ASSERT(written > 0 && (size_t)written < sizeof helper);
    normalize_slashes(helper);
    written = snprintf(path_cmd, sizeof path_cmd, "%s", path);
    T_ASSERT(written > 0 && (size_t)written < sizeof path_cmd);
    normalize_slashes(path_cmd);
#ifdef _WIN32
    /* cmd.exe strips the outermost quote pair, so wrap the whole line. */
    const char *wrap = "\"";
#else
    const char *wrap = "";
#endif
    written = snprintf(cmd, sizeof cmd,
                       "%s\"%s\" \"%s\" disable \"root@d.example\" "
                       "\"dana@d.example\" 500%s",
                       wrap, helper, path_cmd, wrap);
    T_ASSERT(written > 0 && (size_t)written < sizeof cmd);
    rc = system(cmd);
    T_ASSERT(rc == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p) == 0);
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *g = xa_grant_at(i);
        T_ASSERT(g != NULL);
        T_ASSERT(xa_policy_can(p, g->name, NULL, 500) == 0);
        T_ASSERT(xa_policy_limit(p, g->name, 500) == 0);
    }
    xa_policy_free(p);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 3. Live role edit (Review Focus 3). */
static int case_live_role_edit(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;

    T_ASSERT(setup_pair("cache_freshness_roles", path, sizeof path, &a, &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 400) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_NO_MSG,
                                COUNT_OF(GUEST_NO_MSG), 400, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 410) == 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_GRANTS,
                                COUNT_OF(GUEST_GRANTS), 420, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 430) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_role_unassign(b, "admin@d.example", "dana@d.example", "guest",
                              440, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 450) == 0);
    xa_policy_free(p);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 4. Admin-bit change. */
static int case_admin_bit_change(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;

    T_ASSERT(setup_pair("cache_freshness_admin", path, sizeof path, &a, &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.manage", NULL, 500) == 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_admin_grant(b, "admin@d.example", "dana@d.example", 500, &err) ==
             XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.manage", NULL, 510) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_admin_revoke(b, "admin@d.example", "dana@d.example", 520, &err) ==
             XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.manage", NULL, 530) == 0);
    xa_policy_free(p);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 5. Setting change. */
static int case_setting_change(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;

    T_ASSERT(setup_pair("cache_freshness_setting", path, sizeof path, &a,
                        &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 600) == 10);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_setting_set(b, "admin@d.example", "ceiling.msg_per_min", "4",
                            600, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 610) == 4);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_setting_set(b, "admin@d.example", "ceiling.msg_per_min", NULL,
                            620, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 630) == 10);
    xa_policy_free(p);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 6. Held snapshot immunity. */
static int case_held_snapshot_immunity(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p_old = NULL;
    xa_policy *p_new = NULL;
    xa_policy *p_again = NULL;

    T_ASSERT(setup_pair("cache_freshness_held", path, sizeof path, &a, &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p_old, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p_old, "msg.send", NULL, 700) == 1);

    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_NO_MSG,
                                COUNT_OF(GUEST_NO_MSG), 700, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p_old, "msg.send", NULL, 710) == 1);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p_new, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p_new, "msg.send", NULL, 720) == 0);

    xa_policy_free(p_old);
    p_old = NULL;
    xa_policy_free(p_new);
    p_new = NULL;

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p_again, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p_again) == 1);
    T_ASSERT(xa_policy_can(p_again, "msg.send", NULL, 730) == 0);
    xa_policy_free(p_again);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 7. Stale-actor TOCTOU: writes re-check the actor fresh, never from cache. */
static int case_stale_actor_toctou(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p_warm = NULL;
    xa_policy *p_dana = NULL;

    T_ASSERT(setup_pair("cache_freshness_stale", path, sizeof path, &a, &b) == 0);

    T_ASSERT(xa_policy_open(a, "help@d.example", &p_warm, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p_warm, "account.manage", NULL, 800) == 1);

    T_ASSERT(xa_role_unassign(b, "admin@d.example", "help@d.example",
                              "helpdesk", 800, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(a, "help@d.example", "dana@d.example", 600,
                                &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(err.detail[0] != '\0');

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p_dana, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p_dana) == 1);
    T_ASSERT(xa_policy_can(p_dana, "msg.send", NULL, 610) == 1);
    xa_policy_free(p_dana);
    xa_policy_free(p_warm);

    xa_close(a);
    xa_close(b);
    return 0;
}

/* 8. A caller-held snapshot outlives xa_close. */
static int case_close_with_outstanding_snapshot(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p = NULL;

    T_ASSERT(setup_pair("cache_freshness_close", path, sizeof path, &a, &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 900) == 1);
    xa_close(a);
    a = NULL;

    T_ASSERT(xa_policy_active(p) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 900) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 900) == 10);
    xa_policy_free(p);

    xa_close(b);
    return 0;
}

/* 9. Cache growth: opening more than 128 accounts on one handle grows the
 * table and keeps serving identical cached snapshots. */
static int case_rehash_growth(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p0 = NULL;
    xa_policy *p65 = NULL;
    xa_policy *again = NULL;
    char local[32];
    char jid[64];

    T_ASSERT(setup_pair("cache_freshness_rehash", path, sizeof path, &a, &b) ==
             0);
    for (int i = 0; i < 130; i++) {
        snprintf(local, sizeof local, "u%03d", i);
        snprintf(jid, sizeof jid, "%s@d.example", local);
        xa_error_clear(&err);
        T_ASSERT(xa_account_create(a, "admin@d.example", jid, "guest", NULL,
                                   1000 + i, &err) == XA_OK);
    }
    /* No mutations between these opens, so all 130 snapshots stay cached. */
    for (int i = 0; i < 130; i++) {
        snprintf(local, sizeof local, "u%03d", i);
        snprintf(jid, sizeof jid, "%s@d.example", local);
        xa_error_clear(&err);
        T_ASSERT(xa_policy_open(a, jid, &again, &err) == XA_OK);
        if (i == 0) {
            p0 = again;
            again = NULL;
        } else if (i == 65) {
            p65 = again;
            again = NULL;
        } else {
            xa_policy_free(again);
            again = NULL;
        }
    }
    /* After rehashing, both earlier entries are still found as cache hits. */
    T_ASSERT(xa_policy_open(a, "u000@d.example", &again, &err) == XA_OK);
    T_ASSERT(again == p0);
    xa_policy_free(again);
    again = NULL;
    T_ASSERT(xa_policy_open(a, "u065@d.example", &again, &err) == XA_OK);
    T_ASSERT(again == p65);
    T_ASSERT(xa_policy_can(again, "msg.send", NULL, 2000) == 1);
    xa_policy_free(again);
    xa_policy_free(p0);
    xa_policy_free(p65);
    xa_close(a);
    xa_close(b);
    return 0;
}

/* 10. Missing accounts after a version bump, and a snapshot surviving a
 * version-change eviction. */
static int case_missing_and_eviction(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p0 = NULL;
    xa_policy *pg = NULL;

    T_ASSERT(setup_pair("cache_freshness_missing", path, sizeof path, &a, &b) ==
             0);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p0, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p0, "msg.send", NULL, 200) == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(a, "ghost@d.example", &pg, &err) == XA_NOT_FOUND);
    T_ASSERT(pg == NULL);

    /* A version bump evicts the cached dana snapshot; the held p0 survives
     * and a miss for a still-missing account stays NOT_FOUND. */
    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_NO_MSG,
                                COUNT_OF(GUEST_NO_MSG), 250, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(a, "ghost@d.example", &pg, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_policy_can(p0, "msg.send", NULL, 260) == 1);
    T_ASSERT(xa_policy_limit(p0, "limit.msg_per_min", 260) == 10);

    /* Once created, the next snapshot sees the account and the new role. */
    T_ASSERT(xa_account_create(b, "admin@d.example", "ghost@d.example", "guest",
                               NULL, 300, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(a, "ghost@d.example", &pg, &err) == XA_OK);
    T_ASSERT(xa_policy_active(pg) == 1);
    T_ASSERT(xa_policy_can(pg, "msg.send", NULL, 310) == 0);
    T_ASSERT(xa_policy_can(pg, "room.join", NULL, 310) == 1);
    xa_policy_free(pg);
    xa_policy_free(p0);
    xa_close(a);
    xa_close(b);
    return 0;
}

/* 11. Retained caller references survive cache eviction and releasing one
 * reference leaves the others readable. */
static int case_retain_after_eviction(void) {
    char path[512];
    xa_db *a = NULL;
    xa_db *b = NULL;
    xa_error err;
    xa_policy *p1 = NULL;
    xa_policy *p2 = NULL;
    xa_policy *p_new = NULL;

    T_ASSERT(setup_pair("cache_freshness_retain_evict", path, sizeof path, &a,
                        &b) == 0);

    T_ASSERT(xa_policy_open(a, "dana@d.example", &p1, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p2, &err) == XA_OK);
    T_ASSERT(p1 != NULL && p1 == p2);
    T_ASSERT(xa_policy_can(p1, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_limit(p1, "limit.msg_per_min", 100) == 10);

    /* Evict the cached snapshot through a version bump. */
    T_ASSERT(xa_role_set_grants(b, "admin@d.example", "guest", GUEST_NO_MSG,
                                COUNT_OF(GUEST_NO_MSG), 200, &err) == XA_OK);
    T_ASSERT(xa_policy_open(a, "dana@d.example", &p_new, &err) == XA_OK);
    T_ASSERT(p_new != NULL && p_new != p1);
    T_ASSERT(xa_policy_can(p_new, "msg.send", NULL, 210) == 0);

    /* Both caller references still see the old snapshot. */
    xa_policy_free(p1);
    p1 = NULL;
    T_ASSERT(xa_policy_active(p2) == 1);
    T_ASSERT(xa_policy_can(p2, "msg.send", NULL, 220) == 1);
    T_ASSERT(xa_policy_limit(p2, "limit.msg_per_min", 220) == 10);
    xa_policy_free(p2);
    xa_policy_free(p_new);

    xa_close(a);
    xa_close(b);
    return 0;
}

int main(void) {
    T_ASSERT(case_cache_shares_snapshot() == 0);
    T_ASSERT(case_cross_handle_sanction() == 0);
    T_ASSERT(case_cross_process_disable() == 0);
    T_ASSERT(case_live_role_edit() == 0);
    T_ASSERT(case_admin_bit_change() == 0);
    T_ASSERT(case_setting_change() == 0);
    T_ASSERT(case_held_snapshot_immunity() == 0);
    T_ASSERT(case_stale_actor_toctou() == 0);
    T_ASSERT(case_close_with_outstanding_snapshot() == 0);
    T_ASSERT(case_rehash_growth() == 0);
    T_ASSERT(case_missing_and_eviction() == 0);
    T_ASSERT(case_retain_after_eviction() == 0);
    return 0;
}
