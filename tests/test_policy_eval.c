#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "policy.h"
#include "sync.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

#if defined(__SANITIZE_ADDRESS__)
#define XA_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define XA_TEST_ASAN 1
#endif
#endif
#ifdef XA_TEST_ASAN
#include <sanitizer/asan_interface.h>
#endif

/* Fixture SQL mutations bypass the API, so they bump policy_version the way
 * every contract mutation does; otherwise the per-handle cache serves the
 * snapshot compiled for the unchanged version. */

#define DOMAIN_D \
    "INSERT INTO domains(name,is_default,created_at) " \
    "VALUES('d.example',1,1);"

#define ROOM_BASE \
    DOMAIN_D \
    "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);" \
    "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES" \
    "(2,'room.join',0,NULL),(2,'room.send',0,NULL),(2,'msg.send',0,NULL)," \
    "(2,'room.create',0,NULL);" \
    "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES" \
    "(1,'d.example','dana','dana@d.example','active',0,1);" \
    "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES" \
    "(1,2,1,'fixture');"

static int fresh_db(const char *name, char *path, size_t cap, xa_db **db) {
    xa_test_path(name, path, cap);
    return xa_test_open(name, db);
}

static int case_unknown_and_no_roles(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;
    xa_status st;

    T_ASSERT(fresh_db("policy_eval_unknown", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path, DOMAIN_D);

    xa_error_clear(&err);
    st = xa_policy_open(db, "nobody@d.example", &p, &err);
    T_ASSERT(st == XA_NOT_FOUND);
    T_ASSERT(p == NULL);
    T_ASSERT(err.code == XA_NOT_FOUND);
    T_ASSERT(err.detail[0] != '\0');

    xa_fx_exec(path,
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) "
        "VALUES(1,'d.example','dana','dana@d.example','active',0,1);");
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM accounts") == 1);

    xa_error_clear(&err);
    st = xa_policy_open(db, "dana@d.example", &p, &err);
    T_ASSERT(st == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(p != NULL);
    T_ASSERT(xa_policy_active(p) == 1);
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *g = xa_grant_at(i);
        T_ASSERT(g != NULL);
        T_ASSERT(xa_policy_can(p, g->name, NULL, 100) == 0);
        T_ASSERT(xa_policy_limit(p, g->name, 100) == 0);
    }

    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_union(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_union", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "UPDATE settings SET value='true' WHERE key='federation.enabled';"
        "INSERT INTO roles(id,name,builtin) VALUES(2,'role_a',0),(3,'role_b',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.send',0,NULL),(3,'msg.federate',0,NULL);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','both','both@d.example','active',0,1),"
        "(2,'d.example','onlya','onlya@d.example','active',0,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture'),(1,3,1,'fixture'),(2,2,1,'fixture');");

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 10) == 1);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 1);
    T_ASSERT(xa_policy_can(p, "msg.roster", NULL, 10) == 0);
    T_ASSERT(xa_policy_can(p, "no.such.grant", NULL, 10) == 0);
    T_ASSERT(xa_policy_can(p, NULL, NULL, 10) == 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "onlya@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 10) == 1);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 0);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_gates(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_gates", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'fed',0),(3,'sender',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.federate',0,NULL),(3,'msg.send',0,NULL);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1),"
        "(2,'d.example','root','root@d.example','active',1,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture'),(1,3,1,'fixture');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 10) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 10) == 1);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "UPDATE settings SET value='true' WHERE key='federation.enabled';"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 10) == 1);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_admin_bits(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_admin", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','root','root@d.example','active',1,1);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(1,1,NULL,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'deny','msg.send',0,''),"
        "(1,'deny','role.manage',0,''),"
        "(1,'limit','limit.msg_per_min',1,'');");

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_active(p) == 1);
    T_ASSERT(xa_policy_can(p, "role.manage", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "any@room.example", 100) == 1);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 100) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == XA_LIMIT_UNLIMITED);
    T_ASSERT(xa_policy_limit(p, "msg.send", 100) == 0);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "INSERT OR REPLACE INTO settings(key,value) "
        "VALUES('ceiling.msg_per_min','15');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 15);
    T_ASSERT(xa_policy_can(p, "limit.msg_per_min", NULL, 100) == 1);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_overlays(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_overlays", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.send',0,NULL),(2,'room.join',0,NULL),(2,'room.send',0,NULL),"
        "(2,'limit.msg_per_min',0,10);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture');"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(1,1,NULL,0);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'deny','msg.send',0,''),"
        "(1,'limit','limit.msg_per_min',2,'');"
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at,lifted_at,lifted_by) VALUES"
        "(1,1,'admin','expiring',100,1000,NULL,NULL),"
        "(2,1,'admin','lifted',100,9999999,500,'admin');"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(2,1,1,1),"
        "(3,1,2,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(2,'deny','room.join',0,''),"
        "(2,'limit','limit.msg_per_min',1,''),"
        "(2,'room','',0,'lobby@chat.example'),"
        "(3,'deny','room.send',0,''),"
        "(3,'limit','limit.msg_per_min',0,'');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);

    /* now = expires_at - 1: sanction 1 active, lifted sanction 2 ignored. */
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 999) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 999) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 999) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 999) == 1);

    /* now = expires_at on the same snapshot, nothing written in between. */
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 1000) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 1000) == 2);

    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_room_allowlist(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_rooms_one", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(1,1,NULL,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'room','',0,'lobby@d.example');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@d.example", 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@d.example", 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@d.example", 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "other@d.example", 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", "other@d.example", 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.create", NULL, 100) == 1);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_room_allowlist_empty(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_rooms_empty", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(1,1,NULL,1);");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@d.example", 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@d.example", 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "room.create", NULL, 100) == 1);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_room_allowlist_intersect(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_rooms_intersect", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(1,1,NULL,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'room','',0,'lobby@d.example'),"
        "(1,'room','',0,'hall@d.example');"
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at) "
        "VALUES(1,1,'admin','active',1,5000);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) VALUES"
        "(2,1,1,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(2,'room','',0,'lobby@d.example'),"
        "(2,'room','',0,'garden@d.example');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@d.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@d.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "hall@d.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "hall@d.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "garden@d.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "garden@d.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 1000) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", "hall@d.example", 1000) == 1);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_limits(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_limits", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES"
        "(2,'r10',0),(3,'r20',0),(4,'plain',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'limit.msg_per_min',0,10),"
        "(3,'limit.msg_per_min',0,20),"
        "(4,'msg.send',0,NULL);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','plain','plain@d.example','active',0,1),"
        "(2,'d.example','both','both@d.example','active',0,1),"
        "(3,'d.example','roleadmin','roleadmin@d.example','active',0,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,4,1,'fixture'),(2,2,1,'fixture'),(2,3,1,'fixture'),(3,1,1,'fixture');");

    T_ASSERT(xa_policy_open(db, "plain@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 20);
    T_ASSERT(xa_policy_limit(p, "msg.send", 100) == 0);
    T_ASSERT(xa_policy_can(p, "limit.msg_per_min", NULL, 100) == 1);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "roleadmin@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == XA_LIMIT_UNLIMITED);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "INSERT OR REPLACE INTO settings(key,value) "
        "VALUES('ceiling.msg_per_min','15');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 15);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "roleadmin@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 15);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "INSERT OR REPLACE INTO settings(key,value) "
        "VALUES('ceiling.msg_per_min','25');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 20);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "DELETE FROM settings WHERE key='ceiling.msg_per_min';"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(1,2,NULL,0);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'limit','limit.msg_per_min',5,'');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 5);
    xa_policy_free(p);
    p = NULL;

    xa_fx_exec(path,
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at) "
        "VALUES(1,2,'admin','cap',1,100000);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(2,2,1,0);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(2,'limit','limit.msg_per_min',3,'');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "both@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 3);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_disabled(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_disabled", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.send',0,NULL),(2,'limit.msg_per_min',0,10);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at,disabled_at) VALUES"
        "(1,'d.example','dana','dana@d.example','disabled',1,1,50);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(p != NULL);
    T_ASSERT(xa_policy_active(p) == 0);
    for (size_t i = 0; i < xa_grant_count(); i++) {
        const xa_grant_info *g = xa_grant_at(i);
        T_ASSERT(g != NULL);
        T_ASSERT(xa_policy_can(p, g->name, NULL, 100) == 0);
        T_ASSERT(xa_policy_limit(p, g->name, 100) == 0);
    }
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_worked_example(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_worked", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'room.join',0,NULL),(2,'room.send',0,NULL),(2,'limit.msg_per_min',0,10);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture');"
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at) "
        "VALUES(1,1,'admin','spam',100,5000);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(1,1,1,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'deny','msg.send',0,''),"
        "(1,'deny','msg.federate',0,''),"
        "(1,'deny','room.create',0,''),"
        "(1,'limit','limit.msg_per_min',2,''),"
        "(1,'room','',0,'lobby@chat.example');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 1000) == 0);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.create", NULL, 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "lobby@chat.example", 1000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 1000) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 1000) == 0);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 1000) == 2);

    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 5000) == 10);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@chat.example", 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@chat.example", 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", NULL, 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", "other@chat.example", 5000) == 1);
    T_ASSERT(xa_policy_can(p, "room.send", NULL, 5000) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 5000) == 0);
    T_ASSERT(xa_policy_can(p, "msg.federate", NULL, 5000) == 0);
    T_ASSERT(xa_policy_can(p, "room.create", NULL, 5000) == 0);

    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_null_policy(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(xa_policy_active(NULL) == 0);
    T_ASSERT(xa_policy_can(NULL, "msg.send", NULL, 0) == 0);
    T_ASSERT(xa_policy_can(NULL, NULL, NULL, 0) == 0);
    T_ASSERT(xa_policy_limit(NULL, "limit.msg_per_min", 0) == 0);
    xa_policy_free(NULL);

    T_ASSERT(fresh_db("policy_eval_args", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.send',0,NULL),(2,'limit.msg_per_min',0,10);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture');");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, NULL, NULL, 0) == 0);
    T_ASSERT(xa_policy_can(p, "no.such.grant", NULL, 0) == 0);
    T_ASSERT(xa_policy_limit(p, NULL, 0) == 0);
    T_ASSERT(xa_policy_limit(p, "msg.send", 0) == 0);
    T_ASSERT(xa_policy_limit(p, "no.such.grant", 0) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 0) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 0) == 10);
    xa_policy_free(p);
    p = NULL;

    {
        xa_policy *sentinel = NULL;

        T_ASSERT(xa_policy_open(db, "dana@d.example", &sentinel, &err) == XA_OK);
        p = sentinel;
        T_ASSERT(xa_policy_open(NULL, "dana@d.example", &p, &err) ==
                 XA_INVALID_ARGUMENT);
        T_ASSERT(p == NULL);
        T_ASSERT(err.code == XA_INVALID_ARGUMENT);
        xa_policy_free(sentinel);
    }
    T_ASSERT(xa_policy_open(db, NULL, &p, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(p == NULL);
    T_ASSERT(xa_policy_open(db, "", &p, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_policy_open(db, "dana@d.example", NULL, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_policy_open(db, "missing@d.example", &p, NULL) == XA_NOT_FOUND);
    T_ASSERT(p == NULL);

    xa_close(db);
    return 0;
}

static int case_canonical_jid(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p1 = NULL;
    xa_policy *p2 = NULL;
    xa_error err;
    xa_account_info info;

    T_ASSERT(fresh_db("policy_eval_canon", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES(2,'guest',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(2,'msg.send',0,NULL),(2,'limit.msg_per_min',0,10);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1),"
        "(2,'d.example','admin','admin@d.example','active',1,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,2,1,'fixture');");

    /* Uppercase domain canonicalizes to the same policy as lowercase. */
    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(db, "dana@D.Example", &p1, &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(p1 != NULL);
    T_ASSERT(xa_policy_active(p1) == 1);
    T_ASSERT(xa_policy_can(p1, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_limit(p1, "limit.msg_per_min", 100) == 10);

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p2, &err) == XA_OK);
    T_ASSERT(p2 != NULL);
    T_ASSERT(p1 == p2);
    T_ASSERT(xa_policy_can(p2, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_limit(p2, "limit.msg_per_min", 100) == 10);
    xa_policy_free(p2);
    p2 = NULL;
    xa_policy_free(p1);
    p1 = NULL;

    /* Malformed JID returns the same status as xa_account_get. */
    xa_error_clear(&err);
    T_ASSERT(xa_policy_open(db, "not-a-jid", &p2, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    T_ASSERT(p2 == NULL);
    xa_error_clear(&err);
    T_ASSERT(xa_account_get(db, "admin@d.example", "not-a-jid", 0, &info,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);

    xa_close(db);
    return 0;
}

static int case_admin_ignores_sanction(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_admin_sanction", path, sizeof path, &db) ==
             XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) "
        "VALUES(1,'d.example','root','root@d.example','active',1,1);"
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at) "
        "VALUES(1,1,'admin@d.example','test',1,1000);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(1,1,1,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'deny','msg.send',0,''),(1,'limit','limit.msg_per_min',2,''),"
        "(1,'room','',0,'lobby@d.example');");

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 500) == 1);
    T_ASSERT(xa_policy_can(p, "room.join", "other@d.example", 500) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 500) == XA_LIMIT_UNLIMITED);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_invalid_ceiling_setting(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_bad_ceiling", path, sizeof path, &db) ==
             XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) "
        "VALUES(1,'d.example','dana','dana@d.example','active',0,1);"
        "INSERT INTO settings(key,value) VALUES('ceiling.msg_per_min','-1');");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_UNAVAILABLE);
    T_ASSERT(p == NULL);

    xa_fx_exec(path, "UPDATE settings SET value = '+5' WHERE key = 'ceiling.msg_per_min';");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_UNAVAILABLE);

    xa_fx_exec(path, "UPDATE settings SET value = ' 5' WHERE key = 'ceiling.msg_per_min';");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_UNAVAILABLE);

    xa_fx_exec(path, "UPDATE settings SET value = '5' WHERE key = 'ceiling.msg_per_min';");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 1) == 0);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

static int case_scoped_grants(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_scoped", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES"
        "(2,'guest',0),(3,'member',0),(4,'delegator',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(4,'role.assign',2,NULL),(4,'invite.create',2,NULL);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1),"
        "(2,'d.example','bob','bob@d.example','active',0,1),"
        "(3,'d.example','root','root@d.example','active',1,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,4,1,'fixture');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.assign", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "invite.create", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.assign", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "invite.create", NULL, 100) == 1);
    xa_policy_free(p);
    p = NULL;

    /* Scoped role assignment still works after dropping the coarse check. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "dana@d.example", "bob@d.example", "guest", 200,
                            &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "dana@d.example", "bob@d.example", "member", 210,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_close(db);
    return 0;
}

typedef struct {
    xa_policy *policy;
    int ok;
} policy_thread_arg;

static unsigned XA_THREAD_CALL policy_concurrent_worker(void *arg) {
    policy_thread_arg *a = (policy_thread_arg *)arg;

    a->ok = 0;
    for (int i = 0; i < 2000; i++) {
        xa__policy_retain(a->policy);
        if (xa_policy_active(a->policy) != 1 ||
            xa_policy_can(a->policy, "msg.send", NULL, 100) != 1 ||
            xa_policy_limit(a->policy, "limit.msg_per_min", 100) != 10) {
            xa_policy_free(a->policy);
            return 0;
        }
        xa_policy_free(a->policy);
    }
    a->ok = 1;
    /* Release this thread's initial reference; the last one frees the
     * snapshot. */
    xa_policy_free(a->policy);
    return 0;
}

/* Snapshot references map to rq_shared refs: cache + caller, cache hits
 * retain, and eviction drops only the cache reference. */
static int case_shared_refs_and_eviction(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p1 = NULL;
    xa_policy *p2 = NULL;
    xa_policy *p3 = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_refs", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "VALUES(2,'limit.msg_per_min',0,10);");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p1, &err) == XA_OK);
    T_ASSERT(xa__policy_test_shared_refs(p1) == 2);
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p2, &err) == XA_OK);
    T_ASSERT(p2 == p1);
    T_ASSERT(xa__policy_test_shared_refs(p1) == 3);
    xa_policy_free(p2);
    p2 = NULL;
    T_ASSERT(xa__policy_test_shared_refs(p1) == 2);

    /* Version bump evicts the cache entry before compiling the new policy;
     * only the cache's reference is dropped from p1. */
    xa_fx_exec(path,
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p3, &err) == XA_OK);
    T_ASSERT(p3 != NULL && p3 != p1);
    T_ASSERT(xa__policy_test_shared_refs(p1) == 1);
    T_ASSERT(xa__policy_test_shared_refs(p3) == 2);
    T_ASSERT(xa_policy_can(p1, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_limit(p1, "limit.msg_per_min", 100) == 10);
    xa_policy_free(p1);
    p1 = NULL;
    xa_policy_free(p3);
    p3 = NULL;
    xa_close(db);
    return 0;
}

/* The last release destroys the shared arena; under ASan the handle address
 * must be poisoned so a second (double) release is diagnosed as
 * use-after-poison. */
static int case_double_release_under_asan(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_release", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "VALUES(2,'limit.msg_per_min',0,10);");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    xa_close(db);
    db = NULL;

    /* Closing the database dropped the cache reference; one caller ref
     * remains and the snapshot is still readable. */
    T_ASSERT(xa__policy_test_shared_refs(p) == 1);
    T_ASSERT(xa_policy_active(p) == 1);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 10);
    xa_policy_free(p);
#ifdef XA_TEST_ASAN
    T_ASSERT(__asan_address_is_poisoned((const void *)p));
#endif
    xa_policy_free(NULL);
    return 0;
}

static int case_concurrent_retain_release(void) {
    enum { THREADS = 4 };
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;
    policy_thread_arg args[THREADS];
    xa_thread threads[THREADS];

    T_ASSERT(fresh_db("policy_eval_threads", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "VALUES(2,'limit.msg_per_min',0,10);");
    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);

    /* Give each thread its own reference, then drop the cache and main
     * references so the threads' final releases can race to zero. */
    for (int i = 0; i < THREADS; i++) xa__policy_retain(p);
    xa_close(db);
    db = NULL;
    xa_policy_free(p);

    for (int i = 0; i < THREADS; i++) {
        args[i].policy = p;
        args[i].ok = 0;
        T_ASSERT(xa_thread_start(&threads[i], policy_concurrent_worker,
                                 &args[i]) == 0);
    }
    for (int i = 0; i < THREADS; i++) {
        xa_thread_join(&threads[i]);
        T_ASSERT(args[i].ok == 1);
    }
    return 0;
}

/* Every allocation point in compile can fail with XA_NO_MEMORY without
 * leaking the partial arena or temporary store rows; the next open
 * succeeds. */
static int case_failed_compile_no_leak(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_policy *cached = NULL;
    xa_error err;
    xa_status st = XA_UNAVAILABLE;
    int failures = 0;

    T_ASSERT(fresh_db("policy_eval_compile_fail", path, sizeof path, &db) ==
             XA_OK);
    xa_fx_exec(path,
        ROOM_BASE
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "VALUES(2,'limit.msg_per_min',0,10);"
        "INSERT INTO sanctions(id,account_id,issued_by,reason,created_at,expires_at) "
        "VALUES(1,1,'admin','test',1,100000);"
        "INSERT INTO overlays(id,account_id,sanction_id,room_allowlist_active) "
        "VALUES(1,1,1,1);"
        "INSERT INTO overlay_entries(overlay_id,kind,grant_name,value,room_jid) VALUES"
        "(1,'deny','msg.send',0,''),"
        "(1,'limit','limit.msg_per_min',5,''),"
        "(1,'room','',0,'lobby@d.example');");

    for (unsigned n = 0; n < 128; n++) {
        xa__policy_test_fail_alloc_after(n);
        xa_error_clear(&err);
        st = xa_policy_open(db, "dana@d.example", &p, &err);
        if (st == XA_OK) break;
        T_ASSERT(st == XA_NO_MEMORY);
        T_ASSERT(p == NULL);
        T_ASSERT(err.code == XA_NO_MEMORY);
        failures++;
    }
    xa__policy_test_fail_alloc_after(~0u);
    T_ASSERT(st == XA_OK);
    T_ASSERT(failures >= 5);
    T_ASSERT(p != NULL);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "room.join", "lobby@d.example", 100) == 1);
    T_ASSERT(xa_policy_limit(p, "limit.msg_per_min", 100) == 5);
    T_ASSERT(xa_policy_open(db, "dana@d.example", &cached, &err) == XA_OK);
    T_ASSERT(cached == p);
    xa_policy_free(cached);
    xa_policy_free(p);
    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_unknown_and_no_roles() == 0);
    T_ASSERT(case_union() == 0);
    T_ASSERT(case_gates() == 0);
    T_ASSERT(case_admin_bits() == 0);
    T_ASSERT(case_overlays() == 0);
    T_ASSERT(case_room_allowlist() == 0);
    T_ASSERT(case_room_allowlist_empty() == 0);
    T_ASSERT(case_room_allowlist_intersect() == 0);
    T_ASSERT(case_limits() == 0);
    T_ASSERT(case_disabled() == 0);
    T_ASSERT(case_worked_example() == 0);
    T_ASSERT(case_null_policy() == 0);
    T_ASSERT(case_canonical_jid() == 0);
    T_ASSERT(case_admin_ignores_sanction() == 0);
    T_ASSERT(case_invalid_ceiling_setting() == 0);
    T_ASSERT(case_scoped_grants() == 0);
    T_ASSERT(case_shared_refs_and_eviction() == 0);
    T_ASSERT(case_double_release_under_asan() == 0);
    T_ASSERT(case_concurrent_retain_release() == 0);
    T_ASSERT(case_failed_compile_no_leak() == 0);
    return 0;
}
