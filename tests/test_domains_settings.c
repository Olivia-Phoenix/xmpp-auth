#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static int fresh_db(const char *name, char *path, size_t cap, xa_db **db) {
    xa_test_path(name, path, cap);
    return xa_test_open(name, db);
}

static int bootstrap_admin(char *path, size_t cap, xa_db **db) {
    xa_error err;

    T_ASSERT(fresh_db("domains_settings_boot", path, cap, db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(*db, "admin@d.example", "pw", 100, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    return 0;
}

static int case_bootstrap(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char buf[256];
    xa_domain *domains = NULL;
    size_t count = 0;
    xa_account_info info;
    xa_policy *policy = NULL;

    T_ASSERT(fresh_db("domains_bootstrap", path, sizeof path, &db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_domain_default(db, buf, sizeof buf, &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);

    /* Malformed JID or empty password is rejected before anything changes. */
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(db, "nodomain", "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_bootstrap(db, "@d.example", "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "a@", "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "a@b@c", "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "", "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, NULL, "pw", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "admin@d.example", "", 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "admin@d.example", NULL, 100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_bootstrap(db, "admin@d.example", "pw", 100, NULL) == XA_OK);
    T_ASSERT(xa_bootstrap(db, "admin2@d.example", "pw", 100, &err) == XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);

    /* Default domain is registered and default. */
    xa_error_clear(&err);
    T_ASSERT(xa_domain_default(db, buf, sizeof buf, &err) == XA_OK);
    T_ASSERT(strcmp(buf, "d.example") == 0);

    T_ASSERT(xa_domains_list(db, &domains, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(domains[0].name, "d.example") == 0);
    T_ASSERT(domains[0].is_default == 1);
    xa_domain_list_free(domains, count);
    domains = NULL;

    /* Account exists, active, admin, holds the builtin admin role. */
    T_ASSERT(xa_account_get(db, "admin@d.example", "admin@d.example", 0, &info,
                            &err) == XA_OK);
    T_ASSERT(strcmp(info.jid, "admin@d.example") == 0);
    T_ASSERT(info.active == 1);
    T_ASSERT(info.admin == 1);
    T_ASSERT(info.created_at == 100);
    T_ASSERT(info.disabled_at == 0);
    T_ASSERT(info.role_count == 1);
    T_ASSERT(strcmp(info.roles[0], "admin") == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a ON a.id=ar.account_id "
        "JOIN roles r ON r.id=ar.role_id WHERE a.jid='admin@d.example' "
        "AND r.name='admin' AND ar.assigned_by='bootstrap'") == 1);

    T_ASSERT(xa_policy_open(db, "admin@d.example", &policy, &err) == XA_OK);
    T_ASSERT(xa_policy_active(policy) == 1);
    T_ASSERT(xa_policy_can(policy, "role.manage", NULL, 100) == 1);
    xa_policy_free(policy);

    /* Audit and version. */
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='bootstrap' "
        "AND actor='bootstrap' AND target='admin@d.example'") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM accounts") == 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM scram_credentials") == 2);

    xa_close(db);
    return 0;
}

static int case_domains(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char buf[256];
    xa_domain *domains = NULL;
    size_t count = 0;
    long long version;

    T_ASSERT(bootstrap_admin(path, sizeof path, &db) == 0);
    xa_fx_exec(path,
        "INSERT INTO accounts(domain,localpart,jid,state,admin,created_at) "
        "VALUES('d.example','bob','bob@d.example','active',0,1);");

    /* Non-admin cannot manage domains. */
    xa_error_clear(&err);
    T_ASSERT(xa_domain_add(db, "bob@d.example", "second.example", 110, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM domains") == 1);

    /* Add a second domain: listed, not default. */
    T_ASSERT(xa_domain_add(db, "admin@d.example", "second.example", 110, &err) == XA_OK);
    T_ASSERT(xa_domains_list(db, &domains, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(strcmp(domains[0].name, "d.example") == 0);
    T_ASSERT(domains[0].is_default == 1);
    T_ASSERT(strcmp(domains[1].name, "second.example") == 0);
    T_ASSERT(domains[1].is_default == 0);
    xa_domain_list_free(domains, count);
    domains = NULL;
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='domain.add' "
        "AND target='second.example'") == 1);

    /* Duplicate and invalid names. */
    T_ASSERT(xa_domain_add(db, "admin@d.example", "second.example", 111, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_domain_add(db, "admin@d.example", "", 111, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_domain_add(db, "admin@d.example", NULL, 111, &err) ==
             XA_INVALID_ARGUMENT);

    /* Unknown domains. */
    T_ASSERT(xa_domain_set_default(db, "admin@d.example", "nope.example", 120, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "nope.example", 120, &err) ==
             XA_NOT_FOUND);

    /* Move the default. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_domain_set_default(db, "admin@d.example", "second.example", 120, &err) ==
             XA_OK);
    T_ASSERT(xa_domain_default(db, buf, sizeof buf, &err) == XA_OK);
    T_ASSERT(strcmp(buf, "second.example") == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='domain.set_default' "
        "AND target='second.example'") == 1);
    T_ASSERT(xa_domains_list(db, &domains, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(strcmp(domains[0].name, "d.example") == 0);
    T_ASSERT(domains[0].is_default == 0);
    T_ASSERT(strcmp(domains[1].name, "second.example") == 0);
    T_ASSERT(domains[1].is_default == 1);
    xa_domain_list_free(domains, count);
    domains = NULL;

    /* Default domain cannot be removed. */
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "second.example", 130, &err) ==
             XA_CONFLICT);
    /* A domain with accounts cannot be removed (d.example now non-default). */
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "d.example", 130, &err) ==
             XA_CONFLICT);

    /* Non-admin cannot remove or move the default either. */
    T_ASSERT(xa_domain_set_default(db, "bob@d.example", "d.example", 130, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_domain_remove(db, "bob@d.example", "d.example", 130, &err) ==
             XA_PERMISSION);

    /* Empty non-default domain with a pending invitation can be removed. */
    T_ASSERT(xa_domain_add(db, "admin@d.example", "empty.example", 140, &err) == XA_OK);
    xa_fx_exec(path,
        "INSERT INTO invitations(purpose,token_hash,role_id,role_name,domain,"
        "issued_by,created_at,expires_at) "
        "VALUES('invite',X'01020304',NULL,NULL,'empty.example','admin',140,5000);");
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "empty.example", 150, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM domains WHERE name='empty.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE domain='empty.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='domain.remove' "
        "AND target='empty.example'") == 1);
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "empty.example", 151, &err) ==
             XA_NOT_FOUND);

    /* Default getter argument checks. */
    T_ASSERT(xa_domain_default(db, buf, 3, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_domain_default(db, NULL, 0, &err) == XA_INVALID_ARGUMENT);
    xa_domain_list_free(NULL, 0);
    xa_close(db);
    return 0;
}

static int find_setting(const xa_setting *items, size_t count, const char *key,
                        const char **value_out) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(items[i].key, key) == 0) {
            *value_out = items[i].value;
            return 1;
        }
    }
    return 0;
}

static int case_settings(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char buf[256];
    int is_set = -1;
    xa_setting *items = NULL;
    size_t count = 0;
    const char *value = NULL;
    long long version;

    T_ASSERT(bootstrap_admin(path, sizeof path, &db) == 0);
    xa_fx_exec(path,
        "INSERT INTO accounts(domain,localpart,jid,state,admin,created_at) "
        "VALUES('d.example','bob','bob@d.example','active',0,1);"
        "INSERT INTO roles(name,builtin) VALUES('guest',0);");

    /* Defaults are readable with no actor. */
    xa_error_clear(&err);
    T_ASSERT(xa_setting_get(db, "registration.self", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 1);
    T_ASSERT(strcmp(buf, "false") == 0);
    T_ASSERT(xa_setting_get(db, "ceiling.msg_per_min", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 0);
    T_ASSERT(xa_setting_get(db, "registration.default_role", buf, sizeof buf, &is_set,
                            &err) == XA_OK);
    T_ASSERT(is_set == 0);
    T_ASSERT(xa_setting_get(db, "no.such.key", buf, sizeof buf, &is_set, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_get(db, NULL, buf, sizeof buf, &is_set, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_get(db, "registration.self", buf, 3, &is_set, &err) ==
             XA_INVALID_ARGUMENT);

    /* Clearing an unset ceiling is an audited OK mutation. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", NULL, 200,
                            &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='setting.set' "
        "AND target='ceiling.msg_per_min' AND detail='(cleared)'") == 1);
    T_ASSERT(xa_setting_get(db, "ceiling.msg_per_min", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 0);

    /* Non-admin cannot change settings. */
    xa_error_clear(&err);
    T_ASSERT(xa_setting_set(db, "bob@d.example", "federation.enabled", "true", 200,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_setting_get(db, "federation.enabled", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 1);
    T_ASSERT(strcmp(buf, "false") == 0);

    /* Invalid keys and values. */
    T_ASSERT(xa_setting_set(db, "admin@d.example", "no.such.key", "1", 200, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "yes", 200,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "TRUE", 200,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds", "0",
                            200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds",
                            "31536001", 200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.max_ttl_seconds", "100",
                            200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds",
                            "3000000", 200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds",
                            "abc", 200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds", NULL,
                            200, &err) == XA_INVALID_ARGUMENT);

    /* TTL bounds track each other. */
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds", "60",
                            200, &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.max_ttl_seconds", "120",
                            200, &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.max_ttl_seconds", "30",
                            200, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "invite.default_ttl_seconds", "200",
                            200, &err) == XA_INVALID_ARGUMENT);

    /* Ceiling integer range: 0..UNLIMITED-1; NULL clears. */
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "0", 210,
                            &err) == XA_OK);
    T_ASSERT(xa_setting_get(db, "ceiling.msg_per_min", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 1);
    T_ASSERT(strcmp(buf, "0") == 0);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "-1", 210,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "+5", 210,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "-0", 210,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", " 5", 210,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "5 ", 210,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min",
                            "9223372036854775807", 210, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min",
                            "9223372036854775806", 210, &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", "10", 210,
                            &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "ceiling.msg_per_min", NULL, 210,
                            &err) == XA_OK);
    T_ASSERT(xa_setting_get(db, "ceiling.msg_per_min", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 0);

    /* Default role and self-registration. */
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "true", 220,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", "ghost",
                            220, &err) == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", "admin",
                            220, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", "",
                            220, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", NULL,
                            220, &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", "guest",
                            220, &err) == XA_OK);
    T_ASSERT(xa_setting_get(db, "registration.default_role", buf, sizeof buf, &is_set,
                            &err) == XA_OK);
    T_ASSERT(is_set == 1);
    T_ASSERT(strcmp(buf, "guest") == 0);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "true", 221,
                            &err) == XA_OK);
    T_ASSERT(xa_setting_get(db, "registration.self", buf, sizeof buf, &is_set, &err) ==
             XA_OK);
    T_ASSERT(is_set == 1);
    T_ASSERT(strcmp(buf, "true") == 0);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", NULL, 222,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", NULL,
                            222, &err) == XA_INVALID_ARGUMENT);

    /* List reflects current values and includes unset keys as NULL. */
    T_ASSERT(xa_settings_list(db, &items, &count, &err) == XA_OK);
    T_ASSERT(count == xa_setting_count());
    T_ASSERT(find_setting(items, count, "registration.self", &value) == 1);
    T_ASSERT(value != NULL && strcmp(value, "true") == 0);
    T_ASSERT(find_setting(items, count, "registration.default_role", &value) == 1);
    T_ASSERT(value != NULL && strcmp(value, "guest") == 0);
    T_ASSERT(find_setting(items, count, "invite.default_ttl_seconds", &value) == 1);
    T_ASSERT(value != NULL && strcmp(value, "60") == 0);
    T_ASSERT(find_setting(items, count, "ceiling.msg_per_min", &value) == 1);
    T_ASSERT(value == NULL);
    xa_setting_list_free(items, count);
    items = NULL;

    /* Turn self-registration off, then the default role can be cleared. */
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "false", 230,
                            &err) == XA_OK);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role", NULL,
                            231, &err) == XA_OK);
    T_ASSERT(xa_setting_get(db, "registration.default_role", buf, sizeof buf, &is_set,
                            &err) == XA_OK);
    T_ASSERT(is_set == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='setting.set' "
        "AND target='registration.default_role' AND detail='(cleared)'") >= 2);

    xa_setting_list_free(NULL, 0);
    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_bootstrap() == 0);
    T_ASSERT(case_domains() == 0);
    T_ASSERT(case_settings() == 0);
    return 0;
}
