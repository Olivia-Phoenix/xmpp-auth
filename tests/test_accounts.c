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

static int setup_store(const char *name, char *path, size_t cap, xa_db **db) {
    xa_error err;

    T_ASSERT(fresh_db(name, path, cap, db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(*db, "admin@d.example", "pw", 100, &err) == XA_OK);
    T_ASSERT(xa_domain_add(*db, "admin@d.example", "second.example", 105, &err) == XA_OK);
    return 0;
}

static int case_create_and_scram(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info info;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("accounts_create", path, sizeof path, &db) == 0);

    /* Bootstrap created two SCRAM verifier rows with the fixed constants. */
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='admin@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='admin@d.example' "
        "AND sc.iterations=4096 AND length(sc.salt)=16") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='admin@d.example' "
        "AND sc.mechanism='scram-sha-1' AND length(sc.stored_key)=20 "
        "AND length(sc.server_key)=20") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='admin@d.example' "
        "AND sc.mechanism='scram-sha-256' AND length(sc.stored_key)=32 "
        "AND length(sc.server_key)=32") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials WHERE salt=(SELECT salt FROM "
        "scram_credentials WHERE mechanism='scram-sha-256') AND "
        "mechanism='scram-sha-1'") == 0);

    /* Create an ordinary account with a password. */
    xa_error_clear(&err);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               110, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.create' "
        "AND target='bob@d.example' AND actor='admin@d.example'") == 1);

    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(strcmp(info.jid, "bob@d.example") == 0);
    T_ASSERT(info.active == 1);
    T_ASSERT(info.admin == 0);
    T_ASSERT(info.created_at == 110);
    T_ASSERT(info.disabled_at == 0);
    T_ASSERT(info.role_count == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='bob@d.example'") == 2);

    /* Duplicate JID is a conflict and changes nothing. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               111, &err) == XA_CONFLICT);
    T_ASSERT(err.code == XA_CONFLICT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Unknown domain, malformed JID and empty password. */
    T_ASSERT(xa_account_create(db, "admin@d.example", "x@nope.example", NULL, NULL,
                               112, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_account_create(db, "admin@d.example", "nodomain", NULL, NULL, 112,
                               &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "@d.example", NULL, NULL, 112,
                               &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "a@", NULL, NULL, 112,
                               &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "a@b@c", NULL, NULL, 112,
                               &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bad/name@d.example", NULL,
                               NULL, 112, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "", NULL, NULL, 112,
                               &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_create(db, "admin@d.example", "badpw@d.example", NULL, "",
                               112, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='badpw@d.example'") == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_account_get(db, "admin@d.example", "nobody@d.example", 0, &info,
                            &err) == XA_NOT_FOUND);
    xa_account_info_free(&info);

    /* Create with a role assigns it; no password leaves zero verifier rows. */
    xa_fx_exec(path, "INSERT INTO roles(name,builtin) VALUES('guest',0);");
    T_ASSERT(xa_account_create(db, "admin@d.example", "carol@d.example", "guest",
                               NULL, 120, &err) == XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "carol@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.role_count == 1);
    T_ASSERT(strcmp(info.roles[0], "guest") == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='carol@d.example'") == 0);
    T_ASSERT(xa_account_create(db, "admin@d.example", "dave@d.example", "ghost",
                               NULL, 121, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_account_create(db, "admin@d.example", "eve@second.example", NULL,
                               NULL, 130, &err) == XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "eve@second.example", 0, &info,
                            &err) == XA_OK);
    T_ASSERT(strcmp(info.jid, "eve@second.example") == 0);
    xa_account_info_free(&info);

    /* A plain account cannot create accounts. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "bob@d.example", "frank@d.example", NULL, NULL,
                               140, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='frank@d.example'") == 0);

    xa_close(db);
    return 0;
}

static int case_list(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info tmp;
    xa_account_info *items = NULL;
    size_t count = 0;

    T_ASSERT(setup_store("accounts_list", path, sizeof path, &db) == 0);
    xa_fx_exec(path,
        "INSERT INTO accounts(domain,localpart,jid,state,admin,created_at,disabled_at) VALUES"
        "('d.example','bob','bob@d.example','active',0,110,NULL),"
        "('d.example','zed','zed@d.example','disabled',0,120,150),"
        "('second.example','amy','amy@second.example','active',0,130,NULL);");

    xa_error_clear(&err);
    T_ASSERT(xa_account_list(db, "admin@d.example", NULL, 0, &items, &count, &err) ==
             XA_OK);
    T_ASSERT(count == 4);
    T_ASSERT(strcmp(items[0].jid, "admin@d.example") == 0);
    T_ASSERT(strcmp(items[1].jid, "amy@second.example") == 0);
    T_ASSERT(strcmp(items[2].jid, "bob@d.example") == 0);
    T_ASSERT(strcmp(items[3].jid, "zed@d.example") == 0);
    T_ASSERT(items[3].active == 0);
    T_ASSERT(items[3].disabled_at == 150);
    T_ASSERT(items[2].active == 1);
    T_ASSERT(items[2].disabled_at == 0);
    xa_account_info_list_free(items, count);
    items = NULL;
    count = 0;

    T_ASSERT(xa_account_list(db, "admin@d.example", "second.example", 0, &items, &count,
                             &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].jid, "amy@second.example") == 0);
    xa_account_info_list_free(items, count);
    items = NULL;
    count = 0;

    T_ASSERT(xa_account_list(db, "admin@d.example", "d.example", 0, &items, &count,
                             &err) == XA_OK);
    T_ASSERT(count == 3);
    T_ASSERT(strcmp(items[0].jid, "admin@d.example") == 0);
    T_ASSERT(strcmp(items[1].jid, "bob@d.example") == 0);
    T_ASSERT(strcmp(items[2].jid, "zed@d.example") == 0);
    xa_account_info_list_free(items, count);
    items = NULL;
    count = 0;

    T_ASSERT(xa_account_list(db, "admin@d.example", "nope.example", 0, &items, &count,
                             &err) == XA_OK);
    T_ASSERT(count == 0);
    xa_account_info_list_free(items, count);
    items = NULL;
    count = 0;

    /* Reading requires account.read (or the admin bit). */
    xa_error_clear(&err);
    T_ASSERT(xa_account_list(db, "bob@d.example", NULL, 0, &items, &count, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(items == NULL);
    T_ASSERT(count == 0);
    T_ASSERT(xa_account_list(db, "nobody@d.example", NULL, 0, &items, &count, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_account_get(db, "bob@d.example", "admin@d.example", 0, &tmp, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_account_list(db, NULL, NULL, 0, &items, &count, &err) ==
             XA_INVALID_ARGUMENT);

    xa_account_info_list_free(NULL, 0);
    xa_account_info_free(NULL);
    xa_close(db);
    return 0;
}

static int case_self_service_password(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    long long version;
    long long audit_count;

    T_ASSERT(setup_store("accounts_selfpw", path, sizeof path, &db) == 0);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL,
                               "firstpw", 110, &err) == XA_OK);
    xa_fx_exec(path,
        "CREATE TABLE old_scram AS SELECT * FROM scram_credentials "
        "WHERE account_id=(SELECT id FROM accounts WHERE jid='bob@d.example');");

    /* Without account.password self-service is denied. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_account_change_password(db, "bob@d.example", "pw2", 200, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Grant account.password through a fixture role. */
    xa_fx_exec(path,
        "INSERT INTO roles(name,builtin) VALUES('selfpw',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "SELECT id,'account.password',0,NULL FROM roles WHERE name='selfpw';"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
        "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
        "WHERE a.jid='bob@d.example' AND r.name='selfpw';");

    T_ASSERT(xa_account_change_password(db, "bob@d.example", "pw2", 200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.password.change' "
        "AND target='bob@d.example' AND actor='bob@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='bob@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN old_scram o "
        "ON sc.account_id=o.account_id AND sc.mechanism=o.mechanism "
        "WHERE sc.stored_key=o.stored_key AND sc.account_id="
        "(SELECT id FROM accounts WHERE jid='bob@d.example')") == 0);

    /* Admin bit can always change its own password. */
    T_ASSERT(xa_account_change_password(db, "admin@d.example", "adminpw2", 210,
                                        &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.password.change' "
        "AND target='admin@d.example'") == 1);

    /* Missing actor, disabled actor and invalid password. */
    T_ASSERT(xa_account_change_password(db, "nobody@d.example", "pw", 210, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 211, &err) ==
             XA_OK);
    T_ASSERT(xa_account_change_password(db, "bob@d.example", "pw", 212, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "bob@d.example", 213, &err) ==
             XA_OK);
    T_ASSERT(xa_account_change_password(db, "bob@d.example", "", 214, &err) ==
             XA_INVALID_ARGUMENT);

    /* No password material ever lands in the audit log. */
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE COALESCE(detail,'') LIKE '%firstpw%' "
        "OR COALESCE(detail,'') LIKE '%adminpw2%' "
        "OR COALESCE(reason,'') LIKE '%firstpw%' "
        "OR COALESCE(reason,'') LIKE '%adminpw2%'") == 0);

    xa_close(db);
    return 0;
}

static int case_disable_enable_delete(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info info;
    long long version;

    T_ASSERT(setup_store("accounts_life", path, sizeof path, &db) == 0);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               110, &err) == XA_OK);
    xa_fx_exec(path,
        "CREATE TABLE old_scram AS SELECT * FROM scram_credentials "
        "WHERE account_id=(SELECT id FROM accounts WHERE jid='bob@d.example');");

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.disable' "
        "AND target='bob@d.example'") == 1);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.active == 0);
    T_ASSERT(info.disabled_at == 200);
    T_ASSERT(info.admin == 0);
    T_ASSERT(xa_policy_active(NULL) == 0);
    xa_account_info_free(&info);

    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 201, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);

    T_ASSERT(xa_account_enable(db, "admin@d.example", "bob@d.example", 210, &err) ==
             XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.active == 1);
    T_ASSERT(info.disabled_at == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.enable' "
        "AND target='bob@d.example'") == 1);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "bob@d.example", 211, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 220, &err) ==
             XA_OK);

    /* Password reset works on a disabled account and replaces both rows. */
    T_ASSERT(xa_account_set_password(db, "admin@d.example", "bob@d.example", "pw3",
                                     230, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='bob@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN old_scram o "
        "ON sc.account_id=o.account_id AND sc.mechanism=o.mechanism "
        "WHERE sc.stored_key=o.stored_key AND sc.account_id="
        "(SELECT id FROM accounts WHERE jid='bob@d.example')") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.password.set' "
        "AND target='bob@d.example'") == 1);

    /* Malformed and unknown targets. */
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bad", 240, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "ghost@d.example", 240,
                                &err) == XA_NOT_FOUND);

    T_ASSERT(xa_account_set_password(db, "admin@d.example", "ghost@d.example", "pw",
                                     240, &err) == XA_NOT_FOUND);

    /* Delete removes the account and its credentials. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_delete(db, "admin@d.example", "bob@d.example", 250, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='bob@d.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials "
        "WHERE account_id IN (SELECT account_id FROM old_scram)") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.delete' "
        "AND target='bob@d.example'") == 1);
    T_ASSERT(xa_account_delete(db, "admin@d.example", "bob@d.example", 251, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_NOT_FOUND);
    xa_account_info_free(&info);

    xa_close(db);
    return 0;
}

static int case_admin_bit(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info info;
    long long version;

    T_ASSERT(setup_store("accounts_admin", path, sizeof path, &db) == 0);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               110, &err) == XA_OK);
    T_ASSERT(xa_account_create(db, "admin@d.example", "carol@d.example", NULL, "pw",
                               111, &err) == XA_OK);

    /* Only-active-admin lockout guards. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_disable(db, "admin@d.example", "admin@d.example", 200,
                                &err) == XA_CONFLICT);
    T_ASSERT(xa_account_delete(db, "admin@d.example", "admin@d.example", 200,
                               &err) == XA_CONFLICT);
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "admin@d.example", 200, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action IN "
        "('account.disable','account.delete','admin.revoke')") == 0);

    /* Grant the bit to bob. */
    T_ASSERT(xa_admin_grant(db, "admin@d.example", "bob@d.example", 200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.admin == 1);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='admin.grant' "
        "AND target='bob@d.example'") == 1);
    T_ASSERT(xa_admin_grant(db, "admin@d.example", "bob@d.example", 201, &err) ==
             XA_CONFLICT);

    /* Only an admin may grant or revoke the bit. */
    xa_error_clear(&err);
    T_ASSERT(xa_admin_grant(db, "carol@d.example", "bob@d.example", 202, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_admin_revoke(db, "carol@d.example", "admin@d.example", 202,
                             &err) == XA_PERMISSION);
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "carol@d.example", 202,
                             &err) == XA_CONFLICT);
    T_ASSERT(xa_admin_grant(db, "admin@d.example", "ghost@d.example", 202, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "ghost@d.example", 202, &err) ==
             XA_NOT_FOUND);

    /* Two active admins: disable one, the remaining one is protected. */
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 220, &err) ==
             XA_OK);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "admin@d.example", 221,
                                &err) == XA_CONFLICT);
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "admin@d.example", 221, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_account_delete(db, "admin@d.example", "admin@d.example", 221,
                               &err) == XA_CONFLICT);

    /* Disabled admin cannot act on any admin call. */
    xa_error_clear(&err);
    T_ASSERT(xa_admin_grant(db, "bob@d.example", "carol@d.example", 230, &err) ==
             XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_account_create(db, "bob@d.example", "new@d.example", NULL, NULL, 230,
                               &err) == XA_PERMISSION);
    T_ASSERT(xa_domain_add(db, "bob@d.example", "x.example", 230, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_setting_set(db, "bob@d.example", "federation.enabled", "true", 230,
                            &err) == XA_PERMISSION);

    /* The active admin can re-enable it. */
    T_ASSERT(xa_account_enable(db, "admin@d.example", "bob@d.example", 230, &err) ==
             XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.active == 1);
    T_ASSERT(info.admin == 1);
    xa_account_info_free(&info);

    /* With bob active again, revoking admin's own bit would be allowed later;
     * first revoke bob's bit, leaving admin as the only active admin. */
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "bob@d.example", 240, &err) ==
             XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.admin == 0);
    xa_account_info_free(&info);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='admin.revoke' "
        "AND target='bob@d.example'") == 1);
    T_ASSERT(xa_admin_revoke(db, "admin@d.example", "admin@d.example", 241, &err) ==
             XA_CONFLICT);

    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 250, &err) ==
             XA_OK);
    T_ASSERT(xa_account_delete(db, "admin@d.example", "bob@d.example", 260, &err) ==
             XA_OK);
    T_ASSERT(xa_account_delete(db, "admin@d.example", "bob@d.example", 261, &err) ==
             XA_NOT_FOUND);

    xa_close(db);
    return 0;
}

static const char CEILING_FIXTURE[] =
    "INSERT INTO roles(name,builtin) VALUES('guest',0),('helpdesk',0),('extra',0),"
    "('member',0),('assigner',0);"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'msg.send',0,NULL FROM roles WHERE name='guest';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'room.join',0,NULL FROM roles WHERE name='guest';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'limit.msg_per_min',0,10 FROM roles WHERE name='guest';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'account.manage',0,NULL FROM roles WHERE name='helpdesk';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'account.read',0,NULL FROM roles WHERE name='helpdesk';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT h.id,'invite.create',g.id,NULL FROM roles h, roles g "
    "WHERE h.name='helpdesk' AND g.name='guest';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'msg.send',0,NULL FROM roles WHERE name='helpdesk';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'room.join',0,NULL FROM roles WHERE name='helpdesk';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'limit.msg_per_min',0,10 FROM roles WHERE name='helpdesk';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'sanction.manage',0,NULL FROM roles WHERE name='extra';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'account.manage',0,NULL FROM roles WHERE name='assigner';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT a.id,'role.assign',g.id,NULL FROM roles a, roles g "
    "WHERE a.name='assigner' AND g.name='guest';"
    "INSERT INTO accounts(domain,localpart,jid,state,admin,created_at) VALUES"
    "('d.example','help','help@d.example','active',0,1),"
    "('d.example','help2','help2@d.example','active',0,1),"
    "('d.example','eve','eve@d.example','active',0,1),"
    "('d.example','power','power@d.example','active',0,1),"
    "('d.example','root2','root2@d.example','active',1,1),"
    "('d.example','assigner','assigner@d.example','active',0,1);"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE a.jid='help@d.example' AND r.name='helpdesk';"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE a.jid='help2@d.example' AND r.name='helpdesk';"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE a.jid='eve@d.example' AND r.name='guest';"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE a.jid='power@d.example' AND r.name='admin';"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE a.jid='assigner@d.example' AND r.name='assigner';"
    "INSERT INTO roles(name,builtin) VALUES('wide',0),('narrow',0),('tgtrole',0);"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT id,'role.assign',0,NULL FROM roles WHERE name='wide';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT n.id,'role.assign',g.id,NULL FROM roles n, roles g "
    "WHERE n.name='narrow' AND g.name='guest';"
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
    "SELECT t.id,'role.assign',m.id,NULL FROM roles t, roles m "
    "WHERE t.name='tgtrole' AND m.name='member';"
    "INSERT INTO accounts(domain,localpart,jid,state,admin,created_at) VALUES"
    "('d.example','wide','wide@d.example','active',0,1),"
    "('d.example','narrow','narrow@d.example','active',0,1),"
    "('d.example','tgted','tgted@d.example','active',0,1);"
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
    "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
    "WHERE (a.jid='wide@d.example' AND r.name='wide') "
    "OR (a.jid='narrow@d.example' AND r.name='narrow') "
    "OR (a.jid='tgted@d.example' AND r.name='tgtrole');";

static int case_ceiling(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_account_info info;
    long long version;

    T_ASSERT(setup_store("accounts_ceiling", path, sizeof path, &db) == 0);
    xa_fx_exec(path, CEILING_FIXTURE);

    /* Role assignment at creation respects role.assign scoping. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "assigner@d.example", "new1@d.example", "guest",
                               NULL, 200, &err) == XA_OK);
    T_ASSERT(xa_account_create(db, "assigner@d.example", "new2@d.example", "member",
                               NULL, 200, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_account_create(db, "assigner@d.example", "new3@d.example", "ghost",
                               NULL, 200, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_account_create(db, "help@d.example", "new4@d.example", "guest",
                               NULL, 200, &err) == XA_PERMISSION);
    T_ASSERT(xa_account_create(db, "help@d.example", "new5@d.example", NULL, NULL,
                               200, &err) == XA_OK);
    T_ASSERT(xa_account_create(db, "eve@d.example", "new6@d.example", NULL, NULL,
                               200, &err) == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='new2@d.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='new4@d.example'") == 0);

    /* Helpdesk can change a target whose grants are a subset of its own. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_disable(db, "help@d.example", "eve@d.example", 300, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.disable' "
        "AND target='eve@d.example' AND actor='help@d.example'") == 1);

    /* Cannot touch a holder of the admin role (no bit) or an admin-bit account. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "help@d.example", "power@d.example", 300,
                                &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(xa_account_disable(db, "help@d.example", "root2@d.example", 300,
                                &err) == XA_PERMISSION);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "root2@d.example", "x",
                                     300, &err) == XA_PERMISSION);
    T_ASSERT(xa_account_bind_cert(db, "help@d.example", "root2@d.example", "cn",
                                  "d.example", 300, &err) == XA_PERMISSION);
    T_ASSERT(xa_admin_grant(db, "help@d.example", "eve@d.example", 300, &err) ==
             XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);

    /* Reads are exempt from the ceiling. */
    T_ASSERT(xa_account_get(db, "help@d.example", "root2@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.admin == 1);
    T_ASSERT(info.active == 1);
    xa_account_info_free(&info);
    T_ASSERT(xa_account_get(db, "help@d.example", "power@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.admin == 0);
    T_ASSERT(info.role_count == 1);
    T_ASSERT(strcmp(info.roles[0], "admin") == 0);
    xa_account_info_free(&info);

    /* An extra grant the helpdesk lacks breaks the subset relation. */
    T_ASSERT(xa_account_enable(db, "admin@d.example", "eve@d.example", 310, &err) ==
             XA_OK);
    xa_fx_exec(path,
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) "
        "SELECT a.id,r.id,1,'fixture' FROM accounts a, roles r "
        "WHERE a.jid='eve@d.example' AND r.name='extra';");
    T_ASSERT(xa_account_disable(db, "help@d.example", "eve@d.example", 320, &err) ==
             XA_PERMISSION);

    /* A second helpdesk with the same grants can act on the first. */
    T_ASSERT(xa_account_disable(db, "help2@d.example", "help@d.example", 330,
                                &err) == XA_OK);
    T_ASSERT(xa_account_get(db, "admin@d.example", "help@d.example", 0, &info, &err) ==
             XA_OK);
    T_ASSERT(info.active == 0);
    xa_account_info_free(&info);

    /* A disabled admin-bit account can only be re-enabled by an admin. */
    T_ASSERT(xa_account_disable(db, "admin@d.example", "root2@d.example", 340,
                                &err) == XA_OK);
    T_ASSERT(xa_account_enable(db, "help2@d.example", "root2@d.example", 350,
                               &err) == XA_PERMISSION);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "root2@d.example", 350,
                               &err) == XA_OK);
    T_ASSERT(xa_account_disable(db, "help2@d.example", "ghost@d.example", 350,
                                &err) == XA_NOT_FOUND);

    /* Scoped-subset edge: a NULL-scope role.assign covers a target holding a
     * named-scope role.assign; a narrower named scope does not. */
    T_ASSERT(xa_role_assign(db, "wide@d.example", "tgted@d.example", "guest",
                            400, &err) == XA_OK);
    T_ASSERT(xa_role_unassign(db, "admin@d.example", "tgted@d.example", "guest",
                              401, &err) == XA_OK);
    T_ASSERT(xa_role_assign(db, "narrow@d.example", "tgted@d.example", "guest",
                            402, &err) == XA_PERMISSION);

    xa_close(db);
    return 0;
}

static int case_ceiling_overlay(void) {
    static const char *const deny_msg[] = { "msg.send" };
    xa_overlay_input deny = { deny_msg, 1, NULL, 0, 0, NULL, 0 };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int64_t sanction_id = 0;

    T_ASSERT(setup_store("accounts_ceiling_overlay", path, sizeof path, &db) == 0);
    xa_fx_exec(path, CEILING_FIXTURE);

    /* Standing restriction removing msg.send breaks the actor's subset cover. */
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "help@d.example", &deny,
                                300, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     310, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "help@d.example", "eve@d.example", 320,
                                &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "help@d.example", NULL,
                                330, &err) == XA_OK);

    /* Expiring sanction denies the grant while active, not after expiry. */
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "help@d.example", &deny,
                               "ceiling test", 500, 400, &sanction_id,
                               &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     450, &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     550, &err) == XA_OK);
    xa_close(db);
    return 0;
}

static int case_cert_bindings(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    long long version;

    T_ASSERT(setup_store("accounts_cert", path, sizeof path, &db) == 0);
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, NULL,
                               110, &err) == XA_OK);
    T_ASSERT(xa_account_create(db, "admin@d.example", "carol@d.example", NULL, NULL,
                               111, &err) == XA_OK);

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example",
                                  "bob-laptop", "d.example", 150, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM cert_bindings WHERE cn='bob-laptop' "
        "AND domain='d.example' AND created_by='admin@d.example' "
        "AND created_at=150 AND account_id="
        "(SELECT id FROM accounts WHERE jid='bob@d.example')") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.cert.bind' "
        "AND target='bob@d.example' AND detail='bob-laptop@d.example'") == 1);

    /* (cn, domain) is unique across all accounts. */
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "carol@d.example",
                                  "bob-laptop", "d.example", 151, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example",
                                  "bob-laptop", "d.example", 151, &err) ==
             XA_CONFLICT);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "carol@d.example",
                                  "carol-laptop", "d.example", 152, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM cert_bindings") == 2);

    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "ghost@d.example", "cn",
                                  "d.example", 153, &err) == XA_NOT_FOUND);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example", "", 
                                  "d.example", 153, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example", NULL,
                                  "d.example", 153, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example", "cn",
                                  "", 153, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "bob@d.example", "cn",
                                  NULL, 153, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_bind_cert(db, "carol@d.example", "bob@d.example", "other",
                                  "d.example", 153, &err) == XA_PERMISSION);

    T_ASSERT(xa_account_unbind_cert(db, "admin@d.example", "bob@d.example", "nope",
                                    "d.example", 154, &err) == XA_NOT_FOUND);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    T_ASSERT(xa_account_unbind_cert(db, "admin@d.example", "bob@d.example",
                                    "bob-laptop", "d.example", 155, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM cert_bindings WHERE cn='bob-laptop'") == 0);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM cert_bindings") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='account.cert.unbind' "
        "AND target='bob@d.example' AND detail='bob-laptop@d.example'") == 1);
    T_ASSERT(xa_account_unbind_cert(db, "admin@d.example", "bob@d.example",
                                    "bob-laptop", "d.example", 156, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_account_unbind_cert(db, "admin@d.example", "carol@d.example",
                                    "carol-laptop", "second.example", 156,
                                    &err) == XA_NOT_FOUND);
    T_ASSERT(xa_account_unbind_cert(db, "carol@d.example", "bob@d.example", "x",
                                    "d.example", 156, &err) == XA_PERMISSION);
    T_ASSERT(xa_account_unbind_cert(db, "admin@d.example", "carol@d.example",
                                    "carol-laptop", "d.example", 157, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM cert_bindings") == 0);

    xa_close(db);
    return 0;
}

static int case_has_active_admin(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int has_admin = -1;

    /* Freshly opened store has no accounts, so no active admin. */
    T_ASSERT(fresh_db("accounts_active_admin", path, sizeof path, &db) == XA_OK);
    err.code = XA_UNAVAILABLE;
    err.detail[0] = 'x';
    T_ASSERT(xa_has_active_admin(db, &has_admin, &err) == XA_OK);
    T_ASSERT(has_admin == 0);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(err.detail[0] == '\0');

    /* db and has_admin are both required. */
    T_ASSERT(xa_has_active_admin(NULL, &has_admin, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_has_active_admin(db, NULL, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(err.detail[0] != '\0');
    T_ASSERT(xa_has_active_admin(NULL, NULL, NULL) == XA_INVALID_ARGUMENT);

    /* Bootstrap creates an active admin; success clears a prior error. */
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(db, "admin@d.example", "pw", 100, &err) == XA_OK);
    has_admin = -1;
    T_ASSERT(xa_has_active_admin(db, &has_admin, &err) == XA_OK);
    T_ASSERT(has_admin == 1);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(err.detail[0] == '\0');

    /* Only admin = 1 AND state = 'active' counts. */
    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                               110, &err) == XA_OK);
    T_ASSERT(xa_has_active_admin(db, &has_admin, &err) == XA_OK);
    T_ASSERT(has_admin == 1);
    T_ASSERT(err.code == XA_OK);
    xa_fx_exec(path,
        "UPDATE accounts SET state='disabled' WHERE jid='admin@d.example';");
    has_admin = -1;
    T_ASSERT(xa_has_active_admin(db, &has_admin, &err) == XA_OK);
    T_ASSERT(has_admin == 0);
    T_ASSERT(err.code == XA_OK);
    xa_fx_exec(path,
        "UPDATE accounts SET state='active', admin=0 WHERE jid='admin@d.example';");
    has_admin = -1;
    T_ASSERT(xa_has_active_admin(db, &has_admin, &err) == XA_OK);
    T_ASSERT(has_admin == 0);
    T_ASSERT(err.code == XA_OK);

    xa_close(db);
    return 0;
}

static int case_account_exists(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int exists = -1;

    T_ASSERT(fresh_db("accounts_exists", path, sizeof path, &db) == XA_OK);
    err.code = XA_UNAVAILABLE;
    err.detail[0] = 'x';
    T_ASSERT(xa_account_exists(db, "admin@d.example", &exists, &err) == XA_OK);
    T_ASSERT(exists == 0);
    T_ASSERT(err.code == XA_OK && err.detail[0] == '\0');
    exists = -1;
    T_ASSERT(xa_account_exists(NULL, "admin@d.example", &exists, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(exists == 0);
    exists = -1;
    T_ASSERT(xa_account_exists(db, NULL, &exists, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(exists == 0);
    T_ASSERT(xa_account_exists(db, "admin@d.example", NULL, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_account_exists(NULL, NULL, NULL, NULL) == XA_INVALID_ARGUMENT);

    T_ASSERT(xa_bootstrap(db, "admin@d.example", "pw", 100, &err) == XA_OK);
    exists = -1;
    T_ASSERT(xa_account_exists(db, "admin@d.example", &exists, &err) == XA_OK);
    T_ASSERT(exists == 1);

    T_ASSERT(xa_account_create(db, "admin@d.example", "bob@d.example", NULL,
                               "pw", 110, &err) == XA_OK);
    T_ASSERT(xa_account_exists(db, "bob@d.example", &exists, &err) == XA_OK &&
             exists == 1);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "bob@d.example", 120,
                                &err) == XA_OK);
    T_ASSERT(xa_account_exists(db, "bob@d.example", &exists, &err) == XA_OK &&
             exists == 0);
    /* Unknown account (and the disabled account's bare) both answer 0. */
    T_ASSERT(xa_account_exists(db, "nobody@d.example", &exists, &err) == XA_OK &&
             exists == 0);
    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_create_and_scram() == 0);
    T_ASSERT(case_list() == 0);
    T_ASSERT(case_self_service_password() == 0);
    T_ASSERT(case_disable_enable_delete() == 0);
    T_ASSERT(case_admin_bit() == 0);
    T_ASSERT(case_ceiling() == 0);
    T_ASSERT(case_ceiling_overlay() == 0);
    T_ASSERT(case_cert_bindings() == 0);
    T_ASSERT(case_has_active_admin() == 0);
    T_ASSERT(case_account_exists() == 0);
    return 0;
}
