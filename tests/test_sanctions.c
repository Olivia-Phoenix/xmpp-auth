#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static long long version_of(const char *path) {
    return xa_fx_int(path, "SELECT version FROM policy_version");
}

static long long audit_count(const char *path) {
    return xa_fx_int(path, "SELECT COUNT(*) FROM audit");
}

static int overlay_is_zero(const xa_overlay *overlay) {
    return overlay->deny_grants == NULL && overlay->deny_count == 0 &&
           overlay->limits == NULL && overlay->limit_count == 0 &&
           overlay->has_room_allowlist == 0 && overlay->rooms == NULL &&
           overlay->room_count == 0;
}

static int overlay_has_deny(const xa_overlay *overlay, const char *grant) {
    for (size_t i = 0; i < overlay->deny_count; i++) {
        if (strcmp(overlay->deny_grants[i], grant) == 0) return 1;
    }
    return 0;
}

static int overlay_has_limit(const xa_overlay *overlay, const char *grant,
                             int64_t value) {
    for (size_t i = 0; i < overlay->limit_count; i++) {
        if (strcmp(overlay->limits[i].grant, grant) == 0 &&
            overlay->limits[i].value == value)
            return 1;
    }
    return 0;
}

static int overlay_has_room(const xa_overlay *overlay, const char *room) {
    for (size_t i = 0; i < overlay->room_count; i++) {
        if (strcmp(overlay->rooms[i], room) == 0) return 1;
    }
    return 0;
}

static int seed_sanctions(xa_db *db, void *ctx) {
    static const xa_grant_row guest_grants[] = {
        { "msg.send", NULL, 0, 0 },
        { "room.join", NULL, 0, 0 },
        { "room.send", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 10 }
    };
    static const xa_grant_row helpdesk_grants[] = {
        { "restriction.manage", NULL, 0, 0 },
        { "sanction.manage", NULL, 0, 0 },
        { "account.read", NULL, 0, 0 },
        { "msg.send", NULL, 0, 0 },
        { "room.join", NULL, 0, 0 },
        { "room.send", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 10 }
    };
    static const xa_grant_row help_ro_grants[] = {
        { "sanction.manage", NULL, 0, 0 },
        { "account.read", NULL, 0, 0 },
        { "msg.send", NULL, 0, 0 },
        { "room.join", NULL, 0, 0 },
        { "room.send", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 10 }
    };
    static const xa_grant_row reader_grants[] = {
        { "account.read", NULL, 0, 0 }
    };
    xa_error err;

    (void)ctx;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@d.example", "pw", 100, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "guest", 110, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "helpdesk", 110, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "help_ro", 110, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "reader", 110, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "guest", guest_grants, 4,
                           111, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "helpdesk",
                           helpdesk_grants, 7, 111, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "help_ro", help_ro_grants, 6,
                           111, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "reader", reader_grants, 1,
                           111, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "dana@d.example", "guest",
                          "pw", 120, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help@d.example", "helpdesk",
                          "pw", 121, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help2@d.example", "help_ro",
                          "pw", 122, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "root@d.example", NULL, "pw",
                          123, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "guest1@d.example", "guest",
                          "pw", 124, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "reader@d.example", NULL, "pw",
                          125, &err) != XA_OK)
        return 1;
    if (xa_admin_grant(db, "admin@d.example", "root@d.example", 130, &err) !=
        XA_OK)
        return 1;
    if (xa_role_assign(db, "admin@d.example", "reader@d.example", "reader", 131,
                       &err) != XA_OK)
        return 1;
    return 0;
}

static int setup_fixture(const char *name, char *path, size_t cap, xa_db **db) {
    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open_templated(name, "sanctions", seed_sanctions, NULL,
                                    db) == XA_OK);
    return 0;
}

static int expect_restriction_status(const char *path, xa_db *db,
                                     const char *actor, const char *target,
                                     const xa_overlay_input *overlay,
                                     xa_status expected) {
    xa_error err;
    long long version = version_of(path);
    long long audits = audit_count(path);

    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, actor, target, overlay, 240, &err) ==
             expected);
    T_ASSERT(err.code == expected);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(version_of(path) == version);
    T_ASSERT(audit_count(path) == audits);
    return 0;
}

static int expect_sanction_issue_status(const char *path, xa_db *db,
                                        const char *actor, const char *target,
                                        const xa_overlay_input *overlay,
                                        const char *reason, int64_t expires_at,
                                        int64_t now_ms, xa_status expected) {
    xa_error err;
    long long version = version_of(path);
    long long audits = audit_count(path);
    long long sanctions = xa_fx_int(path, "SELECT COUNT(*) FROM sanctions");
    int64_t id = -1;

    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, actor, target, overlay, reason, expires_at,
                               now_ms, &id, &err) == expected);
    T_ASSERT(err.code == expected);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(id == 0);
    T_ASSERT(version_of(path) == version);
    T_ASSERT(audit_count(path) == audits);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM sanctions") == sanctions);
    return 0;
}

static int case_restrictions(void) {
    static const char *const deny1[] = { "msg.send" };
    static const xa_limit_cap caps1[] = { { "limit.msg_per_min", 2 } };
    static const char *const rooms1[] = { "lobby@chat.example" };
    xa_overlay_input ov1 = { deny1, 1, caps1, 1, 1, rooms1, 1 };
    static const char *const deny2[] = { "room.create" };
    xa_overlay_input ov2 = { deny2, 1, NULL, 0, 1, NULL, 0 };
    char path[512];
    char longroom[1025];
    char room1023[1024];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay got;
    xa_policy *p = NULL;
    long long version;
    long long audits;
    int present;

    T_ASSERT(setup_fixture("sanctions_restrict", path, sizeof path, &db) == 0);

    /* Set: audited, bumps version, replaces/creates the standing overlay. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", &ov1,
                                200, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.set' "
        "AND actor='admin@d.example' AND target='dana@d.example' AND ts=200") ==
        1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.set' "
        "AND ts=200 AND detail="
        "'deny=msg.send;limits=limit.msg_per_min=2;rooms=lobby@chat.example'") ==
        1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlays") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM overlays WHERE sanction_id IS NULL "
        "AND room_allowlist_active=1") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlay_entries") == 3);

    /* Get: returns the overlay, allowed via restriction.manage or account.read. */
    memset(&got, 0xA5, sizeof got);
    present = -1;
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(present == 1);
    T_ASSERT(got.deny_count == 1 && overlay_has_deny(&got, "msg.send"));
    T_ASSERT(got.limit_count == 1 &&
             overlay_has_limit(&got, "limit.msg_per_min", 2));
    T_ASSERT(got.has_room_allowlist == 1);
    T_ASSERT(got.room_count == 1 && overlay_has_room(&got, "lobby@chat.example"));
    xa_overlay_free(&got);
    T_ASSERT(overlay_is_zero(&got));

    present = 0;
    memset(&got, 0, sizeof got);
    T_ASSERT(xa_restriction_get(db, "help@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(present == 1 && got.deny_count == 1);
    xa_overlay_free(&got);

    present = 0;
    memset(&got, 0, sizeof got);
    T_ASSERT(xa_restriction_get(db, "reader@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(present == 1 && got.room_count == 1);
    xa_overlay_free(&got);

    /* Policy snapshot applies deny, allowlist and cap. */
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 250) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 250) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 250) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 250) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 250) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 250) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 250) == 2);
    xa_policy_free(p);
    p = NULL;

    /* Replace atomically, including an active empty allowlist. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", &ov2,
                                210, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.set' "
        "AND ts=210 AND detail='deny=room.create;limits=;rooms='") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlays") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlay_entries") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM overlay_entries WHERE kind='deny' "
        "AND grant_name='room.create'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM overlays WHERE sanction_id IS NULL "
        "AND room_allowlist_active=1") == 1);

    present = 0;
    memset(&got, 0, sizeof got);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(present == 1);
    T_ASSERT(got.deny_count == 1 && overlay_has_deny(&got, "room.create"));
    T_ASSERT(got.limit_count == 0);
    T_ASSERT(got.has_room_allowlist == 1 && got.room_count == 0);
    xa_overlay_free(&got);

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 220) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 220) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 220) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 220) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 220) == 10);
    xa_policy_free(p);
    p = NULL;

    /* Clear with overlay_or_null == NULL. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", NULL,
                                230, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.clear' "
        "AND actor='admin@d.example' AND target='dana@d.example' AND ts=230") ==
        1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.clear' "
        "AND ts=230 AND detail='cleared'") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlays") == 0);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM overlay_entries") == 0);

    memset(&got, 0xA5, sizeof got);
    present = -1;
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(present == 0);
    T_ASSERT(overlay_is_zero(&got));
    xa_overlay_free(&got);

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 235) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 235) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 235) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 235) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 235) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 235) == 10);
    xa_policy_free(p);
    p = NULL;

    /* Invalid overlays: every one is INVALID_ARGUMENT and changes nothing. */
    {
        xa_overlay_input empty = { NULL, 0, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &empty,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const deny[] = { "no.such.grant" };
        xa_overlay_input bad = { deny, 1, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const deny[] = { "limit.msg_per_min" };
        xa_overlay_input bad = { deny, 1, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const xa_limit_cap caps[] = { { "msg.send", 5 } };
        xa_overlay_input bad = { NULL, 0, caps, 1, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const xa_limit_cap caps[] = { { "limit.nope", 5 } };
        xa_overlay_input bad = { NULL, 0, caps, 1, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const xa_limit_cap caps[] = { { "limit.msg_per_min", -1 } };
        xa_overlay_input bad = { NULL, 0, caps, 1, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const xa_limit_cap caps[] = {
            { "limit.msg_per_min", XA_LIMIT_UNLIMITED }
        };
        xa_overlay_input bad = { NULL, 0, caps, 1, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const deny[] = { "msg.send", "msg.send" };
        xa_overlay_input bad = { deny, 2, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const xa_limit_cap caps[] = {
            { "limit.msg_per_min", 1 }, { "limit.msg_per_min", 2 }
        };
        xa_overlay_input bad = { NULL, 0, caps, 2, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const rooms[] = { "lobby@chat.example" };
        xa_overlay_input bad = { NULL, 0, NULL, 0, 0, rooms, 1 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const rooms[] = { "" };
        xa_overlay_input bad = { NULL, 0, NULL, 0, 1, rooms, 1 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    memset(longroom, 'r', 1024);
    longroom[1024] = '\0';
    {
        const char *const rooms[] = { longroom };
        xa_overlay_input bad = { NULL, 0, NULL, 0, 1, rooms, 1 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        static const char *const rooms[] = {
            "lobby@chat.example", "lobby@chat.example"
        };
        xa_overlay_input bad = { NULL, 0, NULL, 0, 1, rooms, 2 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        xa_overlay_input bad = { NULL, 1, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        xa_overlay_input bad = { NULL, 0, NULL, 1, 0, NULL, 0 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }
    {
        xa_overlay_input bad = { NULL, 0, NULL, 0, 1, NULL, 1 };

        T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                           "dana@d.example", &bad,
                                           XA_INVALID_ARGUMENT) == 0);
    }

    /* Permissions, ceiling and existence. */
    T_ASSERT(expect_restriction_status(path, db, "guest1@d.example",
                                       "dana@d.example", &ov1,
                                       XA_PERMISSION) == 0);
    T_ASSERT(expect_restriction_status(path, db, "help2@d.example",
                                       "dana@d.example", &ov1,
                                       XA_PERMISSION) == 0);
    T_ASSERT(expect_restriction_status(path, db, "reader@d.example",
                                       "dana@d.example", &ov1,
                                       XA_PERMISSION) == 0);
    T_ASSERT(expect_restriction_status(path, db, "help@d.example",
                                       "root@d.example", &ov1,
                                       XA_PERMISSION) == 0);
    T_ASSERT(expect_restriction_status(path, db, "admin@d.example",
                                       "ghost@d.example", &ov1,
                                       XA_NOT_FOUND) == 0);
    T_ASSERT(expect_restriction_status(path, db, "help@d.example",
                                       "ghost@d.example", &ov1,
                                       XA_NOT_FOUND) == 0);

    present = -1;
    memset(&got, 0xA5, sizeof got);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "ghost@d.example",
                                0, &present, &got, &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(present == 0);
    T_ASSERT(overlay_is_zero(&got));

    present = -1;
    memset(&got, 0xA5, sizeof got);
    T_ASSERT(xa_restriction_get(db, "guest1@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(present == 0);
    T_ASSERT(overlay_is_zero(&got));

    /* Helpdesk with restriction.manage may set on a non-privileged target;
     * a 1023-byte room is the valid boundary. Main 1024-byte case was rejected
     * above. */
    memset(room1023, 'a', 1023);
    room1023[1023] = '\0';
    {
        const char *const rooms[] = { room1023 };
        xa_overlay_input boundary = { NULL, 0, NULL, 0, 1, rooms, 1 };

        version = version_of(path);
        audits = audit_count(path);
        xa_error_clear(&err);
        T_ASSERT(xa_restriction_set(db, "help@d.example", "dana@d.example",
                                    &boundary, 250, &err) == XA_OK);
        T_ASSERT(err.code == XA_OK);
        T_ASSERT(version_of(path) == version + 1);
        T_ASSERT(audit_count(path) == audits + 1);
        present = 0;
        memset(&got, 0, sizeof got);
        T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example",
                                    0, &present, &got, &err) == XA_OK);
        T_ASSERT(present == 1 && got.has_room_allowlist == 1);
        T_ASSERT(got.room_count == 1 && strcmp(got.rooms[0], room1023) == 0);
        xa_overlay_free(&got);
    }

    xa_close(db);
    return 0;
}

static int case_sanctions(void) {
    static const char *const deny1[] = { "msg.send" };
    static const xa_limit_cap caps1[] = { { "limit.msg_per_min", 2 } };
    static const char *const rooms1[] = { "lobby@chat.example" };
    xa_overlay_input ov1 = { deny1, 1, caps1, 1, 1, rooms1, 1 };
    static const char *const deny2[] = { "room.send" };
    static const xa_limit_cap caps2[] = { { "limit.msg_per_min", 1 } };
    static const char *const rooms2[] = {
        "lobby@chat.example", "hall@chat.example"
    };
    xa_overlay_input ov2 = { deny2, 1, caps2, 1, 1, rooms2, 2 };
    static const char *const deny3[] = { "room.join" };
    xa_overlay_input ov3 = { deny3, 1, NULL, 0, 0, NULL, 0 };
    xa_overlay_input empty = { NULL, 0, NULL, 0, 0, NULL, 0 };
    char path[512];
    char sql[256];
    char longreason[514];
    xa_db *db = NULL;
    xa_error err;
    xa_policy *p = NULL;
    xa_sanction *items = NULL;
    size_t count = 0;
    long long version;
    long long audits;
    int64_t id1 = 0;
    int64_t id2 = 0;
    int64_t id3 = 0;

    T_ASSERT(setup_fixture("sanctions_list", path, sizeof path, &db) == 0);

    /* Issue: stored sanction + overlay, audit reason, version bump. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "dana@d.example", &ov1,
                               "spam", 1000, 100, &id1, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(id1 > 0);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM sanctions WHERE id=%lld "
        "AND account_id=(SELECT id FROM accounts WHERE jid='dana@d.example') "
        "AND issued_by='admin@d.example' AND reason='spam' AND created_at=100 "
        "AND expires_at=1000 AND lifted_at IS NULL AND lifted_by IS NULL",
        (long long)id1);
    T_ASSERT(xa_fx_int(path, sql) == 1);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM overlays o JOIN sanctions s ON s.id=o.sanction_id "
        "WHERE s.id=%lld AND o.room_allowlist_active=1", (long long)id1);
    T_ASSERT(xa_fx_int(path, sql) == 1);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM overlay_entries e JOIN overlays o "
        "ON o.id=e.overlay_id JOIN sanctions s ON s.id=o.sanction_id "
        "WHERE s.id=%lld", (long long)id1);
    T_ASSERT(xa_fx_int(path, sql) == 3);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.issue' "
        "AND actor='admin@d.example' AND target='dana@d.example' "
        "AND reason='spam' AND ts=100") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.issue' "
        "AND ts=100 AND detail="
        "'deny=msg.send;limits=limit.msg_per_min=2;rooms=lobby@chat.example'") ==
        1);

    /* Expiry is evaluated per decision on the same snapshot. */
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 999) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 999) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 999) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 999) == 2);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 1000) == 10);
    xa_policy_free(p);
    p = NULL;

    /* Invalid issue inputs and authorization/ceiling failures. */
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &ov1, NULL, 200,
                                          100, XA_INVALID_ARGUMENT) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &ov1, "", 200, 100,
                                          XA_INVALID_ARGUMENT) == 0);
    memset(longreason, 'r', 513);
    longreason[513] = '\0';
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &ov1, longreason,
                                          200, 100, XA_INVALID_ARGUMENT) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &ov1, "x", 100, 100,
                                          XA_INVALID_ARGUMENT) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &ov1, "x", 99, 100,
                                          XA_INVALID_ARGUMENT) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", &empty, "x", 200,
                                          100, XA_INVALID_ARGUMENT) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "dana@d.example", NULL, "x", 200, 100,
                                          XA_INVALID_ARGUMENT) == 0);
    {
        static const char *const bad_deny[] = { "limit.msg_per_min" };
        xa_overlay_input bad = { bad_deny, 1, NULL, 0, 0, NULL, 0 };

        T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                              "dana@d.example", &bad, "x", 200,
                                              100, XA_INVALID_ARGUMENT) == 0);
    }
    T_ASSERT(expect_sanction_issue_status(path, db, "guest1@d.example",
                                          "dana@d.example", &ov1, "x", 200, 100,
                                          XA_PERMISSION) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "reader@d.example",
                                          "dana@d.example", &ov1, "x", 200, 100,
                                          XA_PERMISSION) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "help@d.example",
                                          "root@d.example", &ov1, "x", 2000,
                                          100, XA_PERMISSION) == 0);
    T_ASSERT(expect_sanction_issue_status(path, db, "admin@d.example",
                                          "ghost@d.example", &ov1, "x", 200,
                                          100, XA_NOT_FOUND) == 0);

    /* Second and third overlapping sanctions. The third is issued by a
     * non-admin with sanction.manage. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "dana@d.example", &ov2,
                               "slow", 5000, 200, &id2, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(id2 > id1);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM overlay_entries e JOIN overlays o "
        "ON o.id=e.overlay_id JOIN sanctions s ON s.id=o.sanction_id "
        "WHERE s.id=%lld", (long long)id2);
    T_ASSERT(xa_fx_int(path, sql) == 4);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.issue' "
        "AND ts=200 AND detail="
        "'deny=room.send;limits=limit.msg_per_min=1;"
        "rooms=lobby@chat.example,hall@chat.example'") == 1);

    /* Both active: deny union, cap minimum, room allowlists intersect. */
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 300) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 300) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 300) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "hall@chat.example", 300) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "garden@chat.example", 300) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 300) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 300) == 1);
    /* First sanction expires at 1000; second still active. */
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "hall@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "garden@chat.example", 1000) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 1000) == 1);
    /* Second sanction expires at 5000; baseline restored. */
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "garden@chat.example", 5000) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 5000) == 10);
    xa_policy_free(p);
    p = NULL;

    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "help2@d.example", "dana@d.example", &ov3,
                               "brief", 400, 300, &id3, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(id3 > id2);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.issue' "
        "AND actor='help2@d.example' AND target='dana@d.example' "
        "AND reason='brief' AND ts=300") == 1);

    /* Lift: audited, bumps version, applies immediately on the next snapshot. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_lift(db, "admin@d.example", id1, 500, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.lift' "
        "AND actor='admin@d.example' AND target='dana@d.example' AND ts=500") ==
        1);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM sanctions WHERE id=%lld AND lifted_at=500 "
        "AND lifted_by='admin@d.example'", (long long)id1);
    T_ASSERT(xa_fx_int(path, sql) == 1);

    /* At 450: s1 lifted, s3 expired at 400, s2 active with allowlist/cap. */
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 450) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 450) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 450) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "hall@chat.example", 450) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "garden@chat.example", 450) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 450) == 1);
    xa_policy_free(p);
    p = NULL;

    /* Second lift conflicts; unknown and unauthorized lifts leave state alone. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_lift(db, "admin@d.example", id1, 510, &err) ==
             XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(version_of(path) == version);
    T_ASSERT(audit_count(path) == audits);
    T_ASSERT(xa_sanction_lift(db, "admin@d.example", 999999, 520, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(xa_sanction_lift(db, "guest1@d.example", id2, 520, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_sanction_lift(db, "reader@d.example", id2, 520, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(version_of(path) == version);
    T_ASSERT(audit_count(path) == audits);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM sanctions WHERE id=%lld AND lifted_at IS NULL",
        (long long)id2);
    T_ASSERT(xa_fx_int(path, sql) == 1);

    /* Active list at 1000 excludes lifted s1 and expired s3. */
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "dana@d.example", 0, 1000,
                              &items, &count, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(items != NULL);
    T_ASSERT(items[0].id == id2);
    T_ASSERT(strcmp(items[0].account_jid, "dana@d.example") == 0);
    T_ASSERT(strcmp(items[0].issued_by, "admin@d.example") == 0);
    T_ASSERT(strcmp(items[0].reason, "slow") == 0);
    T_ASSERT(items[0].created_at == 200);
    T_ASSERT(items[0].expires_at == 5000);
    T_ASSERT(items[0].lifted == 0);
    T_ASSERT(items[0].lifted_by == NULL);
    T_ASSERT(items[0].lifted_at == 0);
    T_ASSERT(items[0].overlay.deny_count == 1 &&
             overlay_has_deny(&items[0].overlay, "room.send"));
    T_ASSERT(items[0].overlay.limit_count == 1 &&
             overlay_has_limit(&items[0].overlay, "limit.msg_per_min", 1));
    T_ASSERT(items[0].overlay.has_room_allowlist == 1);
    T_ASSERT(items[0].overlay.room_count == 2);
    T_ASSERT(overlay_has_room(&items[0].overlay, "lobby@chat.example"));
    T_ASSERT(overlay_has_room(&items[0].overlay, "hall@chat.example"));
    xa_sanction_list_free(items, count);
    items = NULL;
    count = 0;

    /* Active list at 350 includes both unlifted, unexpired sanctions (id order). */
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "dana@d.example", 0, 350,
                              &items, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(items[0].id == id2);
    T_ASSERT(items[1].id == id3);
    T_ASSERT(strcmp(items[1].issued_by, "help2@d.example") == 0);
    T_ASSERT(strcmp(items[1].reason, "brief") == 0);
    T_ASSERT(items[1].created_at == 300);
    T_ASSERT(items[1].expires_at == 400);
    T_ASSERT(items[1].lifted == 0);
    T_ASSERT(items[1].overlay.deny_count == 1 &&
             overlay_has_deny(&items[1].overlay, "room.join"));
    T_ASSERT(items[1].overlay.limit_count == 0);
    T_ASSERT(items[1].overlay.has_room_allowlist == 0);
    T_ASSERT(items[1].overlay.room_count == 0);
    xa_sanction_list_free(items, count);
    items = NULL;
    count = 0;

    /* all=1 includes lifted and expired sanctions with lifted fields. */
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "dana@d.example", 1, 1000,
                              &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    T_ASSERT(items[0].id == id1);
    T_ASSERT(strcmp(items[0].reason, "spam") == 0);
    T_ASSERT(items[0].lifted == 1);
    T_ASSERT(items[0].lifted_by != NULL &&
             strcmp(items[0].lifted_by, "admin@d.example") == 0);
    T_ASSERT(items[0].lifted_at == 500);
    T_ASSERT(overlay_has_deny(&items[0].overlay, "msg.send"));
    T_ASSERT(overlay_has_limit(&items[0].overlay, "limit.msg_per_min", 2));
    T_ASSERT(overlay_has_room(&items[0].overlay, "lobby@chat.example"));
    T_ASSERT(items[1].id == id2);
    T_ASSERT(items[1].lifted == 0);
    T_ASSERT(items[2].id == id3);
    T_ASSERT(items[2].expires_at == 400);
    T_ASSERT(items[2].lifted == 0);
    xa_sanction_list_free(items, count);
    items = NULL;
    count = 0;

    /* List filter edge cases and read permissions. */
    T_ASSERT(xa_sanction_list(db, "help@d.example", "dana@d.example", 1, 1000,
                              &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    xa_sanction_list_free(items, count);
    items = NULL;
    count = 0;

    T_ASSERT(xa_sanction_list(db, "reader@d.example", NULL, 0, 1000, &items,
                              &count, &err) == XA_OK);
    T_ASSERT(count == 1 && items[0].id == id2);
    xa_sanction_list_free(items, count);
    items = NULL;
    count = 0;

    T_ASSERT(xa_sanction_list(db, "admin@d.example", "help@d.example", 1, 1000,
                              &items, &count, &err) == XA_OK);
    T_ASSERT(count == 0);
    T_ASSERT(items == NULL);

    xa_error_clear(&err);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "ghost@d.example", 1, 1000,
                              &items, &count, &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(items == NULL && count == 0);

    T_ASSERT(xa_sanction_list(db, "guest1@d.example", NULL, 1, 1000, &items,
                              &count, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(items == NULL && count == 0);

    xa_close(db);
    return 0;
}

static int case_args_and_free(void) {
    static const char *const deny[] = { "msg.send" };
    xa_overlay_input ov = { deny, 1, NULL, 0, 0, NULL, 0 };
    char path[512];
    char sql[256];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay got;
    xa_overlay zero_overlay;
    xa_sanction zero_sanction;
    xa_sanction *items = NULL;
    size_t count = 0;
    int present = -1;
    int64_t id = 0;
    long long version;
    long long audits;

    T_ASSERT(setup_fixture("sanctions_args", path, sizeof path, &db) == 0);

    /* Free functions accept NULL and zeroed structs. */
    xa_overlay_free(NULL);
    xa_sanction_free(NULL);
    xa_sanction_list_free(NULL, 0);
    memset(&zero_overlay, 0, sizeof zero_overlay);
    memset(&zero_sanction, 0, sizeof zero_sanction);
    xa_overlay_free(&zero_overlay);
    xa_sanction_free(&zero_sanction);

    /* Structural NULL arguments are rejected without touching the store. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(NULL, "admin@d.example", "dana@d.example", &ov,
                                100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT && err.detail[0] != '\0');
    T_ASSERT(xa_restriction_set(db, NULL, "dana@d.example", &ov, 100, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", NULL, &ov, 100, &err) ==
             XA_INVALID_ARGUMENT);

    memset(&got, 0x5A, sizeof got);
    T_ASSERT(xa_restriction_get(NULL, "admin@d.example", "dana@d.example",
                                0, &present, &got, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_restriction_get(db, NULL, "dana@d.example", 0, &present, &got,
                                &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", NULL, 0, &present, &got,
                                &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example", 0, NULL,
                                &got, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example",
                                0, &present, NULL, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(present == 0);
    T_ASSERT(overlay_is_zero(&got));

    T_ASSERT(xa_sanction_issue(NULL, "admin@d.example", "dana@d.example", &ov,
                               "x", 500, 100, &id, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_issue(db, NULL, "dana@d.example", &ov, "x", 500, 100,
                               &id, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", NULL, &ov, "x", 500, 100,
                               &id, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_lift(NULL, "admin@d.example", 1, 100, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_lift(db, NULL, 1, 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_list(NULL, "admin@d.example", NULL, 1, 100, &items,
                              &count, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_list(db, NULL, NULL, 1, 100, &items, &count, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", NULL, 1, 100, NULL, &count,
                              &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", NULL, 1, 100, &items, NULL,
                              &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", NULL, 1, 100, &items,
                              &count, &err) == XA_OK);
    T_ASSERT(count == 0);
    T_ASSERT(version_of(path) == version);
    T_ASSERT(audit_count(path) == audits);

    /* id_out is optional, and err may be NULL. */
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "dana@d.example", &ov,
                               "no-id", 500, 100, NULL, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM sanctions WHERE reason='no-id'") == 1);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "dana@d.example", &ov,
                               "null-err", 600, 101, &id, NULL) == XA_OK);
    T_ASSERT(id > 0);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", NULL,
                                102, NULL) == XA_OK);

    /* Unknown/zero sanction ids are NOT_FOUND; list filter must exist. */
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_lift(db, "admin@d.example", 0, 110, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(xa_sanction_lift(db, "admin@d.example", -5, 110, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "ghost@d.example", 1, 110,
                              &items, &count, &err) == XA_NOT_FOUND);
    T_ASSERT(items == NULL && count == 0);
    T_ASSERT(xa_sanction_list(db, "admin@d.example", "not-a-jid", 1, 110,
                              &items, &count, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(items == NULL && count == 0);

    /* Ceiling on lift: non-admin cannot lift on an admin-bit account;
     * admin can, and the audit target is the sanction's account JID. */
    version = version_of(path);
    audits = audit_count(path);
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "root@d.example", &ov,
                               "root-sanction", 5000, 200, &id, &err) ==
             XA_OK);
    T_ASSERT(xa_sanction_lift(db, "help@d.example", id, 210, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_sanction_lift(db, "help2@d.example", id, 210, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM sanctions WHERE id=%lld AND lifted_at IS NULL",
        (long long)id);
    T_ASSERT(xa_fx_int(path, sql) == 1);
    T_ASSERT(version_of(path) == version + 1);
    T_ASSERT(audit_count(path) == audits + 1);

    T_ASSERT(xa_sanction_lift(db, "admin@d.example", id, 220, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    snprintf(sql, sizeof sql,
        "SELECT COUNT(*) FROM sanctions WHERE id=%lld AND lifted_at=220 "
        "AND lifted_by='admin@d.example'", (long long)id);
    T_ASSERT(xa_fx_int(path, sql) == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='sanction.lift' "
        "AND actor='admin@d.example' AND target='root@d.example' AND ts=220") ==
        1);

    /* Viewing is not a change: account.read may read an admin-bit target. */
    T_ASSERT(xa_restriction_get(db, "reader@d.example", "root@d.example",
                                0, &present, &got, &err) == XA_OK);
    T_ASSERT(present == 0 && overlay_is_zero(&got));
    xa_overlay_free(&got);

    xa_close(db);
    return 0;
}

static int case_read_paths_respect_sanction_expiry(void) {
    static const char *const deny[] = {
        "account.read", "role.manage", "restriction.manage", "audit.read"
    };
    static const xa_grant_row read_grants[] = {
        { "account.read", NULL, 0, 0 },
        { "role.manage", NULL, 0, 0 },
        { "restriction.manage", NULL, 0, 0 },
        { "audit.read", NULL, 0, 0 }
    };
    xa_overlay_input ov = { deny, 4, NULL, 0, 0, NULL, 0 };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int64_t sid = 0;
    xa_account_info info;
    xa_account_info *accounts = NULL;
    size_t account_count = 0;
    xa_role role;
    xa_role *roles = NULL;
    size_t role_count = 0;
    xa_overlay overlay;
    int present = -1;
    xa_audit_entry *entries = NULL;
    size_t entry_count = 0;

    T_ASSERT(setup_fixture("sanctions_read_time", path, sizeof path, &db) == 0);
    T_ASSERT(xa_role_create(db, "admin@d.example", "allread", 110, &err) ==
             XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "allread", read_grants,
                                4, 111, &err) == XA_OK);
    T_ASSERT(xa_account_create(db, "admin@d.example", "allread@d.example",
                               "allread", "pw", 112, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "allread@d.example", &ov,
                               "read freeze", 1000, 100, &sid, &err) == XA_OK);
    T_ASSERT(sid > 0);

    /* now = expires_at - 1: the sanction still denies every read grant. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_get(db, "allread@d.example", "allread@d.example", 999,
                            &info, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_account_list(db, "allread@d.example", NULL, 999, &accounts,
                             &account_count, &err) == XA_PERMISSION);
    T_ASSERT(accounts == NULL && account_count == 0);
    T_ASSERT(xa_role_get(db, "allread@d.example", "allread", 999, &role,
                         &err) == XA_PERMISSION);
    T_ASSERT(xa_role_list(db, "allread@d.example", 999, &roles, &role_count,
                          &err) == XA_PERMISSION);
    T_ASSERT(roles == NULL && role_count == 0);
    memset(&overlay, 0xA5, sizeof overlay);
    T_ASSERT(xa_restriction_get(db, "allread@d.example", "allread@d.example",
                                999, &present, &overlay, &err) == XA_PERMISSION);
    T_ASSERT(present == 0 && overlay_is_zero(&overlay));
    T_ASSERT(xa_audit_query(db, "allread@d.example", 0, 10, 999, &entries,
                            &entry_count, &err) == XA_PERMISSION);
    T_ASSERT(entries == NULL && entry_count == 0);

    /* now = expires_at: expiry needs no write; every read succeeds. */
    xa_error_clear(&err);
    memset(&info, 0, sizeof info);
    T_ASSERT(xa_account_get(db, "allread@d.example", "allread@d.example", 1000,
                            &info, &err) == XA_OK);
    T_ASSERT(strcmp(info.jid, "allread@d.example") == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_account_list(db, "allread@d.example", NULL, 1000, &accounts,
                             &account_count, &err) == XA_OK);
    T_ASSERT(accounts != NULL && account_count > 0);
    xa_account_info_list_free(accounts, account_count);
    accounts = NULL;
    account_count = 0;
    memset(&role, 0, sizeof role);
    T_ASSERT(xa_role_get(db, "allread@d.example", "allread", 1000, &role,
                         &err) == XA_OK);
    T_ASSERT(strcmp(role.name, "allread") == 0);
    xa_role_free(&role);
    T_ASSERT(xa_role_list(db, "allread@d.example", 1000, &roles, &role_count,
                          &err) == XA_OK);
    T_ASSERT(roles != NULL && role_count > 0);
    xa_role_list_free(roles, role_count);
    roles = NULL;
    role_count = 0;
    memset(&overlay, 0, sizeof overlay);
    present = -1;
    T_ASSERT(xa_restriction_get(db, "allread@d.example", "allread@d.example",
                                1000, &present, &overlay, &err) == XA_OK);
    T_ASSERT(present == 0 && overlay_is_zero(&overlay));
    xa_overlay_free(&overlay);
    T_ASSERT(xa_audit_query(db, "allread@d.example", 0, 10, 1000, &entries,
                            &entry_count, &err) == XA_OK);
    T_ASSERT(entries != NULL && entry_count > 0);
    xa_audit_entry_list_free(entries, entry_count);

    xa_close(db);
    return 0;
}

static int case_overlay_interactions(void) {
    static const char *const deny_send[] = { "msg.send" };
    static const char *const deny_room_send[] = { "room.send" };
    static const char *const bad_deny[] = { "limit.msg_per_min" };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay_input ov;
    xa_overlay got;
    xa_policy *p = NULL;
    int present = 0;

    T_ASSERT(setup_fixture("sanctions_overlay_interactions", path,
                           sizeof path, &db) == 0);
    xa_error_clear(&err);
    memset(&ov, 0, sizeof ov);
    ov.deny_grants = deny_send;
    ov.deny_count = 1;
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "dana@d.example", &ov,
                               "cooldown", 1000, 100, NULL, &err) == XA_OK);

    memset(&ov, 0, sizeof ov);
    ov.deny_grants = deny_room_send;
    ov.deny_count = 1;
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", &ov,
                                150, &err) == XA_OK);

    /* An invalid replacement leaves the existing standing overlay intact. */
    memset(&ov, 0, sizeof ov);
    ov.deny_grants = bad_deny;
    ov.deny_count = 1;
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", &ov,
                                160, &err) == XA_INVALID_ARGUMENT);
    memset(&got, 0, sizeof got);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_get(db, "admin@d.example", "dana@d.example", 170,
                                &present, &got, &err) == XA_OK);
    T_ASSERT(present == 1);
    T_ASSERT(got.deny_count == 1);
    T_ASSERT(strcmp(got.deny_grants[0], "room.send") == 0);
    xa_overlay_free(&got);

    /* Standing restriction and sanction both apply. */
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 200) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 200) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 200) == 1);
    xa_policy_free(p);
    p = NULL;

    /* Clearing the standing restriction leaves the sanction overlay alone. */
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", NULL,
                                210, &err) == XA_OK);
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 220) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 220) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 1);
    xa_policy_free(p);
    p = NULL;
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM sanctions WHERE account_id = "
        "(SELECT id FROM accounts WHERE jid='dana@d.example') "
        "AND lifted_at IS NULL AND expires_at = 1000") == 1);

    xa_close(db);
    return 0;
}

static int case_audit_detail_truncation(void) {
    char rooms[8][1024];
    const char *room_ptrs[8];
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay_input ov;

    T_ASSERT(setup_fixture("sanctions_detail_trunc", path, sizeof path, &db) ==
             0);
    for (size_t i = 0; i < 8; i++) {
        memset(rooms[i], (int)('a' + i), 600);
        rooms[i][600] = '\0';
        room_ptrs[i] = rooms[i];
    }
    memset(&ov, 0, sizeof ov);
    ov.has_room_allowlist = 1;
    ov.rooms = room_ptrs;
    ov.room_count = 8;
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "dana@d.example", &ov,
                                260, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='restriction.set' "
        "AND ts=260 AND length(detail)=4095 AND substr(detail,-3)='...'") == 1);
    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_restrictions() == 0);
    T_ASSERT(case_sanctions() == 0);
    T_ASSERT(case_args_and_free() == 0);
    T_ASSERT(case_read_paths_respect_sanction_expiry() == 0);
    T_ASSERT(case_overlay_interactions() == 0);
    T_ASSERT(case_audit_detail_truncation() == 0);
    return 0;
}
