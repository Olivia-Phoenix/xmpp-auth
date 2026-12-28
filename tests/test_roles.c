#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static int seed_roles_admin(xa_db *db, void *ctx) {
    xa_error err;

    (void)ctx;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@d.example", "pw", 100, &err) != XA_OK)
        return 1;
    return 0;
}

static int seed_roles_bob(xa_db *db, void *ctx) {
    xa_error err;

    if (seed_roles_admin(db, ctx) != 0) return 1;
    xa_error_clear(&err);
    if (xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                          105, &err) != XA_OK)
        return 1;
    return 0;
}

static int seed_roles_bob_carol_dave(xa_db *db, void *ctx) {
    xa_error err;

    if (seed_roles_admin(db, ctx) != 0) return 1;
    xa_error_clear(&err);
    if (xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                          105, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "carol@d.example", NULL, "pw",
                          106, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "dave@d.example", NULL, "pw",
                          107, &err) != XA_OK)
        return 1;
    return 0;
}

static int seed_roles_bob_help(xa_db *db, void *ctx) {
    xa_error err;

    if (seed_roles_admin(db, ctx) != 0) return 1;
    xa_error_clear(&err);
    if (xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                          105, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help@d.example", NULL, "pw",
                          106, &err) != XA_OK)
        return 1;
    return 0;
}

static int seed_roles_alice_bob_carol_help_eve_dave(xa_db *db, void *ctx) {
    xa_error err;

    if (seed_roles_admin(db, ctx) != 0) return 1;
    xa_error_clear(&err);
    if (xa_account_create(db, "admin@d.example", "alice@d.example", NULL, "pw",
                          105, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                          106, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "carol@d.example", NULL, "pw",
                          107, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help@d.example", NULL, "pw",
                          108, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "eve@d.example", NULL, "pw",
                          109, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "dave@d.example", NULL, "pw",
                          110, &err) != XA_OK)
        return 1;
    return 0;
}

static int setup_store(const char *name, char *path, size_t cap,
                       const char *key, xa_test_seed_fn seed, xa_db **db) {
    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open_templated(name, key, seed, NULL, db) == XA_OK);
    return 0;
}

static int create_role(xa_db *db, const char *name) {
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa_role_create(db, "admin@d.example", name, 110, &err) == XA_OK);
    return 0;
}

static int expect_set_grants_status(xa_db *db, const char *actor,
                                    const char *role_name,
                                    const xa_grant_row *rows, size_t count,
                                    xa_status expected) {
    xa_error err;
    xa_status st;

    xa_error_clear(&err);
    st = xa_role_set_grants(db, actor, role_name, rows, count, 130, &err);
    T_ASSERT(st == expected);
    T_ASSERT(err.code == expected);
    T_ASSERT(err.detail[0] != '\0');
    return 0;
}

static int case_create_validation(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_role role;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("roles_create", path, sizeof path, "roles_bob",
                         seed_roles_bob, &db) == 0);

    /* Non-admin cannot create roles. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_create(db, "bob@d.example", "guest", 110, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_role_create(db, "nobody@d.example", "guest", 110, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM roles WHERE name='guest'") == 0);

    /* Invalid names. */
    T_ASSERT(xa_role_create(db, "admin@d.example", "", 110, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_create(db, "admin@d.example", NULL, 110, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_create(db, NULL, "guest", 110, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_create(db, "admin@d.example", "Upper", 110, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_create(db, "admin@d.example", "bad name", 110, &err) ==
             XA_INVALID_ARGUMENT);
    {
        char longname[66];

        memset(longname, 'a', 65);
        longname[65] = '\0';
        T_ASSERT(xa_role_create(db, "admin@d.example", longname, 110, &err) ==
                 XA_INVALID_ARGUMENT);
    }
    /* 64 characters is the maximum valid length. */
    {
        char maxname[65];

        memset(maxname, 'a', 64);
        maxname[64] = '\0';
        T_ASSERT(xa_role_create(db, "admin@d.example", maxname, 110, &err) == XA_OK);
    }
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);

    /* Successful create is audited and bumps the version. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_create(db, "admin@d.example", "guest", 120, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.create' "
        "AND actor='admin@d.example' AND target='guest'") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT builtin FROM roles WHERE name='guest'") == 0);

    /* Duplicate, including builtin admin, is CONFLICT and changes nothing. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_create(db, "admin@d.example", "guest", 121, &err) ==
             XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(xa_role_create(db, "admin@d.example", "admin", 121, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    T_ASSERT(create_role(db, "member") == 0);
    T_ASSERT(create_role(db, "helpdesk") == 0);

    /* Getting without permission is denied. */
    memset(&role, 0, sizeof role);
    T_ASSERT(xa_role_get(db, "bob@d.example", "guest", 0, &role, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_role_get(db, NULL, "guest", 0, &role, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_get(db, "admin@d.example", "guest", 0, NULL, &err) ==
             XA_INVALID_ARGUMENT);

    xa_role_free(NULL);
    xa_role_list_free(NULL, 0);
    xa_close(db);
    return 0;
}

static int case_set_grants_and_get(void) {
    static const xa_grant_row rows[] = {
        { "msg.send", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 10 },
        { "invite.create", "guest", 0, 0 },
        { "role.assign", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_role role;
    xa_role *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("roles_grants", path, sizeof path, "roles_admin",
                         seed_roles_admin, &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "member") == 0);

    /* Unknown role, invalid name, non-role.manage actor, NULL rows. */
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "ghost", rows, 0, 110,
                                &err) == XA_NOT_FOUND);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "Bad", rows, 0, 110,
                                &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               105, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "bob@d.example", "guest", rows, 4, 110,
                                &err) == XA_PERMISSION);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", NULL, 2, 110,
                                &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", NULL, 0, 110,
                                &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.grants.set' "
        "AND target='guest' AND ts=110 AND detail='grants='") == 1);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");

    xa_error_clear(&err);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", rows, 4, 120,
                                &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.grants.set' "
        "AND actor='admin@d.example' AND target='guest' AND ts=120") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.grants.set' "
        "AND target='guest' AND ts=120 AND detail="
        "'grants=msg.send,limit.msg_per_min=10,invite.create@guest,role.assign'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM role_grants rg JOIN roles r ON r.id=rg.role_id "
        "WHERE r.name='guest'") == 4);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM role_grants rg JOIN roles r ON r.id=rg.role_id "
        "WHERE r.name='guest' AND grant_name='invite.create' "
        "AND scope_role_id=(SELECT id FROM roles WHERE name='guest')") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM role_grants rg JOIN roles r ON r.id=rg.role_id "
        "WHERE r.name='guest' AND grant_name='role.assign' "
        "AND scope_role_id=0 AND value IS NULL") == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_role_get(db, "admin@d.example", "guest", 0, &role, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(strcmp(role.name, "guest") == 0);
    T_ASSERT(role.builtin == 0);
    T_ASSERT(role.grant_count == 4);
    T_ASSERT(strcmp(role.grants[0].grant, "invite.create") == 0);
    T_ASSERT(role.grants[0].scope_role != NULL);
    T_ASSERT(strcmp(role.grants[0].scope_role, "guest") == 0);
    T_ASSERT(role.grants[0].has_value == 0);
    T_ASSERT(strcmp(role.grants[1].grant, "limit.msg_per_min") == 0);
    T_ASSERT(role.grants[1].scope_role == NULL);
    T_ASSERT(role.grants[1].has_value == 1);
    T_ASSERT(role.grants[1].value == 10);
    T_ASSERT(strcmp(role.grants[2].grant, "msg.send") == 0);
    T_ASSERT(role.grants[2].scope_role == NULL);
    T_ASSERT(role.grants[2].has_value == 0);
    T_ASSERT(strcmp(role.grants[3].grant, "role.assign") == 0);
    T_ASSERT(role.grants[3].scope_role == NULL);
    T_ASSERT(role.grants[3].has_value == 0);
    xa_role_free(&role);

    /* Invalid grant rows leave version, audit and existing grants unchanged. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    {
        const xa_grant_row bad[] = { { "no.such.grant", NULL, 0, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "msg.send", NULL, 1, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "msg.send", "guest", 0, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "limit.msg_per_min", NULL, 0, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "limit.msg_per_min", NULL, 1, -1 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = {
            { "limit.msg_per_min", "guest", 1, 10 }
        };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "invite.create", "guest", 1, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = {
            { "msg.send", NULL, 0, 0 }, { "msg.send", NULL, 0, 0 }
        };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 2,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = {
            { "invite.create", "guest", 0, 0 },
            { "invite.create", "guest", 0, 0 }
        };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 2,
                                          XA_INVALID_ARGUMENT) == 0);
    }
    {
        const xa_grant_row bad[] = { { "invite.create", "ghost", 0, 0 } };

        T_ASSERT(expect_set_grants_status(db, "admin@d.example", "guest", bad, 1,
                                          XA_NOT_FOUND) == 0);
    }
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_role_get(db, "admin@d.example", "guest", 0, &role, &err) == XA_OK);
    T_ASSERT(role.grant_count == 4);
    xa_role_free(&role);

    /* Unlimited sentinel is a valid limit value. */
    {
        const xa_grant_row unlimited[] = {
            { "limit.msg_per_min", NULL, 1, XA_LIMIT_UNLIMITED }
        };

        T_ASSERT(xa_role_set_grants(db, "admin@d.example", "member", unlimited, 1,
                                    140, &err) == XA_OK);
        T_ASSERT(xa_role_get(db, "admin@d.example", "member", 0, &role, &err) ==
                 XA_OK);
        T_ASSERT(role.grant_count == 1);
        T_ASSERT(role.grants[0].has_value == 1);
        T_ASSERT(role.grants[0].value == XA_LIMIT_UNLIMITED);
        T_ASSERT(role.grants[0].scope_role == NULL);
        xa_role_free(&role);
    }

    /* Count 0 clears all rows. */
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", NULL, 0, 150,
                                &err) == XA_OK);
    T_ASSERT(xa_role_get(db, "admin@d.example", "guest", 0, &role, &err) == XA_OK);
    T_ASSERT(role.grant_count == 0);
    T_ASSERT(role.grants == NULL);
    xa_role_free(&role);

    /* Editing the builtin role is refused and changes nothing. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "admin", rows, 1, 160,
                                &err) == XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM role_grants WHERE role_id="
        "(SELECT id FROM roles WHERE name='admin')") == 25);

    /* Restore guest rows for the list check. */
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", rows, 4, 170,
                                &err) == XA_OK);

    T_ASSERT(xa_role_list(db, "admin@d.example", 0, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    T_ASSERT(strcmp(items[0].name, "admin") == 0);
    T_ASSERT(items[0].builtin == 1);
    T_ASSERT(items[0].grant_count == xa_grant_count());
    T_ASSERT(items[0].grants != NULL);
    {
        int seen_limit = 0;
        int seen_invite = 0;

        for (size_t i = 0; i < items[0].grant_count; i++) {
            T_ASSERT(items[0].grants[i].scope_role == NULL);
            if (strcmp(items[0].grants[i].grant, "limit.msg_per_min") == 0) {
                seen_limit = 1;
                T_ASSERT(items[0].grants[i].has_value == 1);
                T_ASSERT(items[0].grants[i].value == XA_LIMIT_UNLIMITED);
            } else if (strcmp(items[0].grants[i].grant, "invite.create") == 0) {
                seen_invite = 1;
                T_ASSERT(items[0].grants[i].has_value == 0);
            } else if (strncmp(items[0].grants[i].grant, "limit.", 6) != 0) {
                T_ASSERT(items[0].grants[i].has_value == 0);
            }
        }
        T_ASSERT(seen_limit == 1);
        T_ASSERT(seen_invite == 1);
    }
    T_ASSERT(strcmp(items[1].name, "guest") == 0);
    T_ASSERT(items[1].builtin == 0);
    T_ASSERT(items[1].grant_count == 4);
    T_ASSERT(strcmp(items[2].name, "member") == 0);
    T_ASSERT(items[2].builtin == 0);
    T_ASSERT(items[2].grant_count == 1);
    xa_role_list_free(items, count);

    T_ASSERT(xa_role_get(db, "admin@d.example", "ghost", 0, &role, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(xa_role_get(db, "admin@d.example", "Bad", 0, &role, &err) ==
             XA_INVALID_ARGUMENT);

    xa_close(db);
    return 0;
}

static int case_get_list_permissions(void) {
    static const xa_grant_row read_only[] = { { "account.read", NULL, 0, 0 } };
    static const xa_grant_row role_manage[] = { { "role.manage", NULL, 0, 0 } };
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_role role;
    xa_role *items = NULL;
    size_t count = 0;

    T_ASSERT(setup_store("roles_list", path, sizeof path,
                         "roles_bob_carol_dave", seed_roles_bob_carol_dave,
                         &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "helpdesk") == 0);
    T_ASSERT(create_role(db, "manager") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "helpdesk", read_only, 1,
                                110, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "manager", role_manage, 1,
                                111, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "helpdesk",
                            120, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "carol@d.example", "guest",
                            121, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "dave@d.example", "manager",
                            122, &err) == XA_OK);

    /* account.read alone may read roles. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_get(db, "bob@d.example", "admin", 0, &role, &err) == XA_OK);
    T_ASSERT(role.builtin == 1);
    T_ASSERT(strcmp(role.name, "admin") == 0);
    xa_role_free(&role);
    T_ASSERT(xa_role_list(db, "bob@d.example", 0, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 4);
    T_ASSERT(strcmp(items[0].name, "admin") == 0);
    T_ASSERT(strcmp(items[1].name, "guest") == 0);
    T_ASSERT(strcmp(items[2].name, "helpdesk") == 0);
    T_ASSERT(strcmp(items[3].name, "manager") == 0);
    xa_role_list_free(items, count);
    items = NULL;
    count = 0;

    /* role.manage alone (dave) may list roles too. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_list(db, "dave@d.example", 0, &items, &count, &err) ==
             XA_OK);
    T_ASSERT(count == 4);
    xa_role_list_free(items, count);
    items = NULL;
    count = 0;

    /* Nobody without role.manage or account.read may read or list roles. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_get(db, "carol@d.example", "guest", 0, &role, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_role_list(db, "carol@d.example", 0, &items, &count, &err) ==
             XA_PERMISSION);
    T_ASSERT(items == NULL);
    T_ASSERT(count == 0);
    T_ASSERT(xa_role_get(db, "nobody@d.example", "guest", 0, &role, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_role_list(db, "nobody@d.example", 0, &items, &count, &err) ==
             XA_PERMISSION);
    /* account.read does not grant role management. */
    T_ASSERT(xa_role_create(db, "bob@d.example", "extra", 130, &err) ==
             XA_PERMISSION);

    /* role.manage without the admin bit can create, edit and delete roles. */
    T_ASSERT(xa_role_create(db, "dave@d.example", "temp", 140, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "dave@d.example", "temp", msg_send, 1, 141,
                                &err) == XA_OK);
    T_ASSERT(xa_role_get(db, "dave@d.example", "temp", 0, &role, &err) == XA_OK);
    T_ASSERT(role.grant_count == 1);
    T_ASSERT(strcmp(role.grants[0].grant, "msg.send") == 0);
    xa_role_free(&role);
    T_ASSERT(xa_role_delete(db, "dave@d.example", "temp", 142, &err) == XA_OK);
    T_ASSERT(xa_role_delete(db, "dave@d.example", "admin", 143, &err) ==
             XA_CONFLICT);

    /* Argument checks. */
    T_ASSERT(xa_role_list(db, "bob@d.example", 0, NULL, &count, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_list(db, "bob@d.example", 0, &items, NULL, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_list(db, NULL, 0, &items, &count, &err) == XA_INVALID_ARGUMENT);

    xa_close(db);
    return 0;
}

static int case_delete(void) {
    static const xa_grant_row invite_guest[] = {
        { "invite.create", "guest", 0, 0 }
    };
    static const xa_grant_row assign_member[] = {
        { "role.assign", "member", 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("roles_delete", path, sizeof path, "roles_bob",
                         seed_roles_bob, &db) == 0);

    /* Builtin, unknown and malformed names. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "admin", 110, &err) ==
             XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "ghost", 110, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "Bad", 110, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_delete(db, NULL, "guest", 110, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_delete(db, "admin@d.example", NULL, 110, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Delete of an unreferenced role. */
    T_ASSERT(create_role(db, "temp") == 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "temp", 120, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM roles WHERE name='temp'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.delete' "
        "AND actor='admin@d.example' AND target='temp'") == 1);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "temp", 121, &err) ==
             XA_NOT_FOUND);

    /* Non-role.manage actor is denied. */
    T_ASSERT(xa_role_delete(db, "bob@d.example", "guest", 122, &err) ==
             XA_PERMISSION);

    /* Scope references block deletion. */
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "member") == 0);
    T_ASSERT(create_role(db, "refs") == 0);
    T_ASSERT(create_role(db, "assigner") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "refs", invite_guest, 1,
                                130, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "assigner",
                                assign_member, 1, 131, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "guest", 132, &err) ==
             XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_role_delete(db, "admin@d.example", "member", 132, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* An account assignment blocks deletion until removed. */
    T_ASSERT(create_role(db, "assigned") == 0);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "assigned",
                            140, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "assigned", 141, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "bob@d.example", "assigned",
                              142, &err) == XA_OK);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "assigned", 143, &err) ==
             XA_OK);

    /* registration.default_role blocks deletion until cleared. */
    T_ASSERT(create_role(db, "defaulted") == 0);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role",
                            "defaulted", 150, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "defaulted", 151, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role",
                            NULL, 152, &err) == XA_OK);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "defaulted", 153, &err) ==
             XA_OK);

    /* Clearing scope rows unblocks deletion of their targets. */
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "refs", NULL, 0, 154,
                                &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "assigner", NULL, 0, 155,
                                &err) == XA_OK);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "guest", 156, &err) == XA_OK);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "member", 157, &err) == XA_OK);

    /* Pending invitations block deletion; history keeps role_name and loses
     * the role_id reference before the role row is deleted. */
    T_ASSERT(create_role(db, "invited") == 0);
    xa_fx_exec(path,
        "INSERT INTO invitations(purpose,token_hash,role_id,role_name,domain,"
        "issued_by,created_at,expires_at) VALUES"
        "('invite',X'01',(SELECT id FROM roles WHERE name='invited'),'invited',"
        "'d.example','admin@d.example',1000,5000),"
        "('invite',X'02',(SELECT id FROM roles WHERE name='invited'),'invited',"
        "'d.example','admin@d.example',900,1500),"
        "('invite',X'03',(SELECT id FROM roles WHERE name='invited'),'invited',"
        "'d.example','admin@d.example',900,5000),"
        "('invite',X'04',(SELECT id FROM roles WHERE name='invited'),'invited',"
        "'d.example','admin@d.example',900,5000);"
        "UPDATE invitations SET redeemed_at=950 WHERE token_hash=X'03';"
        "UPDATE invitations SET revoked_at=950, revoked_by='admin@d.example' "
        "WHERE token_hash=X'04';");
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "invited", 2000, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    xa_fx_exec(path,
        "UPDATE invitations SET expires_at=1999 WHERE token_hash=X'01';");
    T_ASSERT(xa_role_delete(db, "admin@d.example", "invited", 2000, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM invitations") == 4);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE role_id IS NOT NULL") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE role_name='invited'") == 4);

    xa_close(db);
    return 0;
}

static int case_assignments(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    static const xa_grant_row helpdesk_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "account.read", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info info;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("roles_assign", path, sizeof path, "roles_bob_help",
                         seed_roles_bob_help, &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "member") == 0);
    T_ASSERT(create_role(db, "helpdesk") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", msg_send, 1, 110,
                                &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "helpdesk",
                                helpdesk_grants, 2, 111, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "help@d.example", "helpdesk",
                            120, &err) == XA_OK);

    /* Assign is audited and bumps the version. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "guest", 130,
                            &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.assign' "
        "AND actor='admin@d.example' AND target='bob@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a ON a.id=ar.account_id "
        "JOIN roles r ON r.id=ar.role_id WHERE a.jid='bob@d.example' "
        "AND r.name='guest' AND ar.assigned_at=130 "
        "AND ar.assigned_by='admin@d.example'") == 1);

    /* Duplicate assignment is a conflict and changes nothing. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "guest", 131,
                            &err) == XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Unknown account, unknown role, malformed input. */
    T_ASSERT(xa_role_assign(db, "admin@d.example", "ghost@d.example", "guest",
                            132, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "ghost", 132,
                            &err) == XA_NOT_FOUND);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "not-a-jid", "guest", 132,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "Bad", 132,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_assign(db, NULL, "bob@d.example", "guest", 132, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_assign(db, "admin@d.example", NULL, "guest", 132, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", NULL, 132,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);

    /* Unassign is audited and bumps the version. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "bob@d.example", "guest",
                              140, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.unassign' "
        "AND actor='admin@d.example' AND target='bob@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a ON a.id=ar.account_id "
        "WHERE a.jid='bob@d.example'") == 0);
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "bob@d.example", "guest",
                              141, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "bob@d.example", "ghost",
                              141, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "ghost@d.example", "guest",
                              141, &err) == XA_NOT_FOUND);

    /* Helpdesk with account.manage but no role.assign cannot assign/unassign. */
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "guest", 150,
                            &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_assign(db, "help@d.example", "bob@d.example", "member", 151,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_role_unassign(db, "help@d.example", "bob@d.example", "guest",
                              151, &err) == XA_PERMISSION);
    T_ASSERT(xa_role_assign(db, "nobody@d.example", "bob@d.example", "member",
                            151, &err) == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Assigning to a disabled target is allowed. */
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 160,
                                &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "member", 161,
                            &err) == XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info,
                            &err) == XA_OK);
    T_ASSERT(info.active == 0);
    T_ASSERT(info.role_count == 2);
    T_ASSERT(strcmp(info.roles[0], "guest") == 0);
    T_ASSERT(strcmp(info.roles[1], "member") == 0);
    xa_account_info_free(&info);

    xa_close(db);
    return 0;
}

static int case_scoped_and_ceiling(void) {
    static const xa_grant_row guest_grants[] = { { "msg.send", NULL, 0, 0 } };
    static const xa_grant_row member_grants[] = {
        { "room.join", NULL, 0, 0 }
    };
    static const xa_grant_row greeter_grants[] = {
        { "msg.send", NULL, 0, 0 },
        { "role.assign", "guest", 0, 0 }
    };
    static const xa_grant_row greeter2_grants[] = {
        { "msg.send", NULL, 0, 0 },
        { "room.join", NULL, 0, 0 },
        { "role.assign", NULL, 0, 0 }
    };
    static const xa_grant_row helpdesk_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "account.read", NULL, 0, 0 }
    };
    static const xa_grant_row creator_grants[] = {
        { "room.create", NULL, 0, 0 }
    };
    static const xa_grant_row assigner_all_grants[] = {
        { "role.assign", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("roles_scoped", path, sizeof path,
                         "roles_alice_bob_carol_help_eve_dave",
                         seed_roles_alice_bob_carol_help_eve_dave, &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "member") == 0);
    T_ASSERT(create_role(db, "greeter") == 0);
    T_ASSERT(create_role(db, "greeter2") == 0);
    T_ASSERT(create_role(db, "helpdesk") == 0);
    T_ASSERT(create_role(db, "creator") == 0);
    T_ASSERT(create_role(db, "assigner_all") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", guest_grants, 1,
                                110, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "member", member_grants,
                                1, 111, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "greeter", greeter_grants,
                                2, 112, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "greeter2",
                                greeter2_grants, 3, 113, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "helpdesk",
                                helpdesk_grants, 2, 114, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "creator", creator_grants,
                                1, 115, &err) == XA_OK);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "assigner_all",
                                assigner_all_grants, 1, 116, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "alice@d.example", "greeter",
                            120, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "carol@d.example", "greeter2",
                            121, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "help@d.example", "helpdesk",
                            122, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "eve@d.example", "creator",
                            123, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "dave@d.example", "assigner_all",
                            124, &err) == XA_OK);

    /* Scoped greeter can assign and remove guest only. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "guest",
                            130, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='role.assign' "
        "AND actor='alice@d.example' AND target='bob@d.example'") == 1);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "member",
                            131, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_role_unassign(db, "alice@d.example", "bob@d.example", "guest",
                              132, &err) == XA_OK);

    /* A NULL scope can assign any role the ceiling permits. */
    T_ASSERT(xa_role_assign(db, "carol@d.example", "bob@d.example", "member",
                            133, &err) == XA_OK);
    T_ASSERT(xa_role_unassign(db, "carol@d.example", "bob@d.example", "member",
                              134, &err) == XA_OK);

    /* Helpdesk with account.manage but no role.assign cannot assign. */
    T_ASSERT(xa_role_assign(db, "help@d.example", "bob@d.example", "guest",
                            135, &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "help@d.example", "ghost@d.example", "guest",
                            143, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_role_unassign(db, "help@d.example", "ghost@d.example", "guest",
                              144, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    /* An authorized actor still gets NOT_FOUND for a missing target. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "alice@d.example", "ghost@d.example", "guest",
                            145, &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    /* Scoped actor still cannot assign outside its scope. */
    T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "member",
                            136, &err) == XA_PERMISSION);

    /* Ceiling: role.assign NULL scope does not let an actor touch a target
     * holding a grant the actor lacks. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "dave@d.example", "eve@d.example", "guest",
                            140, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a ON a.id=ar.account_id "
        "JOIN roles r ON r.id=ar.role_id WHERE a.jid='eve@d.example' "
        "AND r.name='guest'") == 0);
    /* The admin bit bypasses the ceiling. */
    T_ASSERT(xa_role_assign(db, "admin@d.example", "eve@d.example", "guest",
                            141, &err) == XA_OK);

    /* Scoped actor probing an unknown role gets PERMISSION, not NOT_FOUND. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "ghost",
                            137, &err) == XA_PERMISSION);

    /* An active sanction denying role.assign blocks the scoped grant until
     * it expires. */
    {
        static const char *const deny_assign[] = { "role.assign" };
        xa_overlay_input ov;

        memset(&ov, 0, sizeof ov);
        ov.deny_grants = deny_assign;
        ov.deny_count = 1;
        xa_error_clear(&err);
        T_ASSERT(xa_sanction_issue(db, "admin@d.example", "alice@d.example",
                                   &ov, "cool off", 500, 130, NULL, &err) ==
                 XA_OK);
        T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "guest",
                                200, &err) == XA_PERMISSION);
        T_ASSERT(xa_role_assign(db, "alice@d.example", "bob@d.example", "guest",
                                500, &err) == XA_OK);
    }

    /* Unassign also obeys the ceiling. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_unassign(db, "dave@d.example", "eve@d.example", "creator",
                              142, &err) == XA_PERMISSION);

    xa_close(db);
    return 0;
}

static int case_mixed_scope_sort(void) {
    static const xa_grant_row mixed[] = {
        { "invite.create", "guest", 0, 0 },
        { "invite.create", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_role role;

    T_ASSERT(setup_store("roles_mixed_scope", path, sizeof path, "roles_admin",
                         seed_roles_admin, &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(create_role(db, "mixed") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "mixed", mixed, 2, 110,
                                &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_role_get(db, "admin@d.example", "mixed", 100, &role, &err) ==
             XA_OK);
    T_ASSERT(role.grant_count == 2);
    T_ASSERT(strcmp(role.grants[0].grant, "invite.create") == 0);
    T_ASSERT(role.grants[0].scope_role == NULL);
    T_ASSERT(role.grants[1].scope_role != NULL);
    T_ASSERT(strcmp(role.grants[1].scope_role, "guest") == 0);
    xa_role_free(&role);
    xa_close(db);
    return 0;
}

static int case_live_template(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_policy *policy = NULL;

    T_ASSERT(setup_store("roles_live", path, sizeof path, "roles_bob",
                         seed_roles_bob, &db) == 0);
    T_ASSERT(create_role(db, "guest") == 0);
    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", msg_send, 1, 110,
                                &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "admin@d.example", "bob@d.example", "guest", 120,
                            &err) == XA_OK);

    T_ASSERT(xa_policy_open(db, "bob@d.example", &policy, &err) == XA_OK);
    T_ASSERT(xa_policy_active(policy) == 1);
    T_ASSERT(xa_policy_can(policy, "msg.send", NULL, 200) == 1);
    xa_policy_free(policy);
    policy = NULL;

    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", NULL, 0, 210,
                                &err) == XA_OK);
    T_ASSERT(xa_policy_open(db, "bob@d.example", &policy, &err) == XA_OK);
    T_ASSERT(xa_policy_can(policy, "msg.send", NULL, 220) == 0);
    xa_policy_free(policy);
    policy = NULL;

    T_ASSERT(xa_role_set_grants(db, "admin@d.example", "guest", msg_send, 1, 230,
                                &err) == XA_OK);
    T_ASSERT(xa_policy_open(db, "bob@d.example", &policy, &err) == XA_OK);
    T_ASSERT(xa_policy_can(policy, "msg.send", NULL, 240) == 1);
    xa_policy_free(policy);

    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_create_validation() == 0);
    T_ASSERT(case_set_grants_and_get() == 0);
    T_ASSERT(case_get_list_permissions() == 0);
    T_ASSERT(case_delete() == 0);
    T_ASSERT(case_assignments() == 0);
    T_ASSERT(case_scoped_and_ceiling() == 0);
    T_ASSERT(case_live_template() == 0);
    T_ASSERT(case_mixed_scope_sort() == 0);
    return 0;
}
