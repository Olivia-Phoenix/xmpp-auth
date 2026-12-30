#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fixture.h"
#include "sync.h"
#include "test_util.h"
#include "token.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_platform.h"

#define COUNT_OF(a) (sizeof(a) / sizeof((a)[0]))

static int setup_base(const char *name, char *path, size_t cap, xa_db **db) {
    xa_error err;

    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open(name, db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(*db, "admin@d.example", "pw", 1000, &err) == XA_OK);
    T_ASSERT(xa_domain_add(*db, "admin@d.example", "b.example", 1000, &err) ==
             XA_OK);
    T_ASSERT(xa_domain_add(*db, "admin@d.example", "c.example", 1000, &err) ==
             XA_OK);
    return 0;
}

static int add_role(xa_db *db, const char *name, const xa_grant_row *grants,
                    size_t count) {
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa_role_create(db, "admin@d.example", name, 1010, &err) == XA_OK);
    if (count > 0) {
        T_ASSERT(xa_role_set_grants(db, "admin@d.example", name, grants, count,
                                    1011, &err) == XA_OK);
    }
    return 0;
}

static int add_account_jid(xa_db *db, const char *jid, const char *role,
                           const char *password, int64_t now_ms) {
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "admin@d.example", jid, role, password,
                               now_ms, &err) == XA_OK);
    return 0;
}

static int expect_status(xa_status got, xa_status want, const xa_error *err) {
    T_ASSERT(got == want);
    T_ASSERT(err->code == want);
    if (want != XA_OK) T_ASSERT(err->detail[0] != '\0');
    return 0;
}

static int token_format_ok(const char *token) {
    T_ASSERT(strlen(token) == (size_t)XA_TOKEN_LEN);
    for (size_t i = 0; i < (size_t)XA_TOKEN_LEN; i++) {
        char c = token[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
        T_ASSERT(ok);
    }
    return 0;
}

static int list_exposes_no_token(const xa_invitation *items, size_t count,
                                 const char *token) {
    for (size_t i = 0; i < count; i++) {
        const char *fields[5];
        fields[0] = items[i].role;
        fields[1] = items[i].domain;
        fields[2] = items[i].account_jid;
        fields[3] = items[i].issued_by;
        fields[4] = items[i].state;
        for (size_t j = 0; j < COUNT_OF(fields); j++) {
            if (fields[j] != NULL) T_ASSERT(strstr(fields[j], token) == NULL);
        }
        if (items[i].redeemed_account != NULL)
            T_ASSERT(strstr(items[i].redeemed_account, token) == NULL);
    }
    return 0;
}

static void flip_last_char(const char *token, char out[XA_TOKEN_BUF]) {
    memcpy(out, token, XA_TOKEN_BUF);
    out[XA_TOKEN_LEN - 1] = (out[XA_TOKEN_LEN - 1] == 'a') ? 'b' : 'a';
    out[XA_TOKEN_LEN] = '\0';
}

static void hash_hex(const char *token, char out[65]) {
    static const char digits[] = "0123456789ABCDEF";
    uint8_t hash[32];

    xa__token_hash(token, hash);
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = digits[hash[i] >> 4];
        out[i * 2 + 1] = digits[hash[i] & 0x0f];
    }
    out[64] = '\0';
}

static int check_no_token_in_audit(const char *path, const char *token) {
    char sql[1024];

    snprintf(sql, sizeof sql,
             "SELECT COUNT(*) FROM audit WHERE actor LIKE '%%%s%%' "
             "OR action LIKE '%%%s%%' OR target LIKE '%%%s%%' "
             "OR COALESCE(reason,'') LIKE '%%%s%%' "
             "OR COALESCE(detail,'') LIKE '%%%s%%'",
             token, token, token, token, token);
    T_ASSERT(xa_fx_int(path, sql) == 0);
    return 0;
}

/* Issue validation, TTL, permissions and listing filters. */
static int case_issue_and_list(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    static const xa_grant_row greeter_grants[] = {
        { "invite.create", "guest", 0, 0 }
    };
    static const xa_grant_row read_grants[] = { { "account.read", NULL, 0, 0 } };
    static const xa_grant_row revoke_grants[] = {
        { "invite.revoke", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token1[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    char token3[XA_TOKEN_BUF] = { 0 };
    char token4[XA_TOKEN_BUF] = { 0 };
    char token5[XA_TOKEN_BUF] = { 0 };
    char token6[XA_TOKEN_BUF] = { 0 };
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;
    int64_t id1;

    T_ASSERT(setup_base("invitations_issue", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_role(db, "member", NULL, 0) == 0);
    T_ASSERT(add_role(db, "greeter", greeter_grants,
                      COUNT_OF(greeter_grants)) == 0);
    T_ASSERT(add_role(db, "reader", read_grants, COUNT_OF(read_grants)) == 0);
    T_ASSERT(add_role(db, "revoker", revoke_grants, COUNT_OF(revoke_grants)) ==
             0);
    T_ASSERT(add_account_jid(db, "helper@d.example", "greeter", "pw", 1020) ==
             0);
    T_ASSERT(add_account_jid(db, "plain@d.example", NULL, "pw", 1020) == 0);
    T_ASSERT(add_account_jid(db, "reader@d.example", "reader", "pw", 1020) ==
             0);
    T_ASSERT(add_account_jid(db, "revoker@d.example", "revoker", "pw", 1020) ==
             0);

    /* Issue defaults: role+domain, 32-char base32 token, default TTL, audit,
     * version bump, only hash stored. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, token1, &err) == XA_OK);
    T_ASSERT(expect_status(XA_OK, XA_OK, &err) == 0);
    T_ASSERT(token_format_ok(token1) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='invitation.issue' "
        "AND actor='admin@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE purpose='invite' "
        "AND length(token_hash)=32 AND role_name='guest' AND domain='b.example' "
        "AND issued_by='admin@d.example' AND created_at=1000 "
        "AND expires_at=604801000 AND account_id IS NULL") == 1);
    {
        char hex[65];
        char sql[256];

        hash_hex(token1, hex);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM invitations WHERE token_hash=X'%s'", hex);
        T_ASSERT(xa_fx_int(path, sql) == 1);
    }

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, token2, &err) == XA_OK);
    T_ASSERT(token_format_ok(token2) == 0);
    T_ASSERT(strcmp(token1, token2) != 0);

    /* TTL and argument validation: failures change nothing. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example",
                                 2592001, 1000, token3, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example",
                                 -1, 1000, token3, &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "nope.example",
                                 0, 1000, token3, &err) == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "nosuch", "b.example",
                                 0, 1000, token3, &err) == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, NULL, &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, NULL, "guest", "b.example", 0, 1000,
                                 token3, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* A corrupt stored TTL setting fails closed without writing. */
    xa_fx_exec(path,
        "UPDATE settings SET value='-5' WHERE key='invite.default_ttl_seconds';");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, token3, &err) == XA_UNAVAILABLE);
    xa_fx_exec(path,
        "UPDATE settings SET value='604800' WHERE key='invite.default_ttl_seconds';");
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Scoped invite.create: helper may issue guest only. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "helper@d.example", "guest", "b.example", 0,
                                 1100, token3, &err) == XA_OK);
    T_ASSERT(token_format_ok(token3) == 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "helper@d.example", "member", "b.example",
                                 0, 1100, token4, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "plain@d.example", "guest", "b.example", 0,
                                 1100, token4, &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "nobody@d.example", "guest", "b.example", 0,
                                 1100, token4, &err) == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Listing: fields, default TTL, ordering, no token leakage. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 0, 1000,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    T_ASSERT(items[0].id > 0);
    id1 = items[0].id;
    T_ASSERT(items[0].activation == 0);
    T_ASSERT(items[0].role != NULL && strcmp(items[0].role, "guest") == 0);
    T_ASSERT(items[0].domain != NULL &&
             strcmp(items[0].domain, "b.example") == 0);
    T_ASSERT(items[0].account_jid == NULL);
    T_ASSERT(items[0].issued_by != NULL &&
             strcmp(items[0].issued_by, "admin@d.example") == 0);
    T_ASSERT(items[0].created_at == 1000);
    T_ASSERT(items[0].expires_at == 604801000);
    T_ASSERT(items[0].state != NULL &&
             strcmp(items[0].state, "pending") == 0);
    T_ASSERT(items[0].redeemed_account == NULL);
    T_ASSERT(items[0].redeemed_at == 0);
    T_ASSERT(strcmp(items[2].issued_by, "helper@d.example") == 0);
    T_ASSERT(list_exposes_no_token(items, count, token1) == 0);
    T_ASSERT(list_exposes_no_token(items, count, token2) == 0);
    T_ASSERT(list_exposes_no_token(items, count, token3) == 0);
    xa_invitation_list_free(items, count);
    items = NULL;
    count = 0;

    /* Restricted actors see only their own; account.read / invite.revoke see
     * all; unknown or disabled actors are refused. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "helper@d.example", NULL, NULL, 0, 1200,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].issued_by, "helper@d.example") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "reader@d.example", NULL, NULL, 0, 1200,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "revoker@d.example", NULL, NULL, 0, 1200,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "nobody@d.example", NULL, NULL, 0, 1200,
                                &items, &count, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    T_ASSERT(items == NULL && count == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "reader@d.example", 1250,
                                &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "reader@d.example", NULL, NULL, 0, 1250,
                                &items, &count, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);

    /* Filters by domain, role and pending state. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "c.example", 0,
                                 1400, token4, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "member", "b.example",
                                 0, 1400, token5, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                1500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 4);
    for (size_t i = 0; i < count; i++)
        T_ASSERT(strcmp(items[i].domain, "b.example") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "c.example", NULL, 0,
                                1500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].domain, "c.example") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "nope.example", NULL, 0,
                                1500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, "guest", 0, 1500,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 4);
    for (size_t i = 0; i < count; i++)
        T_ASSERT(strcmp(items[i].role, "guest") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, "member", 0, 1500,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].role, "member") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", "guest", 0,
                                1500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 3);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 1, 1500,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 5);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Short TTL expires; pending_only excludes expired and revoked rows. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 1,
                                 2000, token6, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 0, 3100,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 6);
    T_ASSERT(items[5].expires_at == 3000);
    T_ASSERT(strcmp(items[5].state, "expired") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 1, 3100,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 5);
    for (size_t i = 0; i < count; i++)
        T_ASSERT(strcmp(items[i].state, "pending") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id1, 3200, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 1, 3200,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 4);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Filter validation. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "", NULL, 0, 3200,
                                &items, &count, &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, "Bad Name", 0,
                                3200, &items, &count, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, NULL, NULL, NULL, 0, 3200, &items, &count,
                                &err) == XA_INVALID_ARGUMENT);

    xa_invitation_list_free(NULL, 0);
    xa_invitation_free(NULL);
    xa_close(db);
    return 0;
}

static int case_redeem(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token1[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    char token3[XA_TOKEN_BUF] = { 0 };
    char token4[XA_TOKEN_BUF] = { 0 };
    char token5[XA_TOKEN_BUF] = { 0 };
    char token6[XA_TOKEN_BUF] = { 0 };
    char long_local[1025];
    char long_password[1026];
    xa_invitation *items = NULL;
    size_t count = 0;
    xa_account_info info;
    long long version;
    long long audit_count;
    int64_t id5;

    T_ASSERT(setup_base("invitations_redeem", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, token1, &err) == XA_OK);

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token1, "bob", "pw", 2000, &err) ==
             XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='invitation.redeem' "
        "AND actor='invitation' AND target='bob@b.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='bob@b.example' "
        "AND state='active' AND admin=0 AND domain='b.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a ON a.id=ar.account_id "
        "JOIN roles r ON r.id=ar.role_id WHERE a.jid='bob@b.example' "
        "AND r.name='guest' AND ar.assigned_by='invitation'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='bob@b.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(DISTINCT sc.mechanism) FROM scram_credentials sc "
        "JOIN accounts a ON a.id=sc.account_id "
        "WHERE a.jid='bob@b.example'") == 2);

    xa_error_clear(&err);
    T_ASSERT(xa_account_get(db, "admin@d.example", "bob@b.example", 0, &info,
                            &err) == XA_OK);
    T_ASSERT(info.active == 1);
    T_ASSERT(info.admin == 0);
    T_ASSERT(info.role_count == 1);
    T_ASSERT(strcmp(info.roles[0], "guest") == 0);
    xa_account_info_free(&info);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                2000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].state, "redeemed") == 0);
    T_ASSERT(items[0].redeemed_account != NULL &&
             strcmp(items[0].redeemed_account, "bob@b.example") == 0);
    T_ASSERT(items[0].redeemed_at == 2000);
    T_ASSERT(items[0].account_jid == NULL);
    T_ASSERT(strcmp(items[0].role, "guest") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* A used token is single-use. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token1, "bob2", "pw", 2100, &err) ==
             XA_ALREADY_USED);
    T_ASSERT(expect_status(XA_ALREADY_USED, XA_ALREADY_USED, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='bob2@b.example'") == 0);

    /* Taken localpart conflicts and rolls back; token stays redeemable. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 3000, token2, &err) == XA_OK);
    T_ASSERT(add_account_jid(db, "taken@b.example", NULL, "pw", 3050) == 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token2, "taken", "pw", 3100, &err) ==
             XA_CONFLICT);
    T_ASSERT(expect_status(XA_CONFLICT, XA_CONFLICT, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE role_name='guest' "
        "AND domain='b.example' AND redeemed_at IS NULL "
        "AND revoked_at IS NULL AND expires_at > 3100") == 1);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token2, "free", "pw", 3200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='free@b.example'") == 1);

    /* Localpart and password validation around a pending token. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 4000, token3, &err) == XA_OK);
    memset(long_local, 'a', 1024);
    long_local[1024] = '\0';
    memset(long_password, 'p', 1025);
    long_password[1025] = '\0';
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "", "pw", 4100, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, NULL, "pw", 4100, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, long_local, "pw", 4100, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "ok", "", 4100, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "ok", NULL, 4100, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "ok", long_password, 4100, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE localpart='ok'") == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "ok", "pw", 4200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='ok@b.example'") == 1);

    /* Expired tokens are rejected without changes. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 1,
                                 5000, token4, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token4, "late", "pw", 6000, &err) ==
             XA_EXPIRED);
    T_ASSERT(expect_status(XA_EXPIRED, XA_EXPIRED, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token4, "late", "pw", 6500, &err) ==
             XA_EXPIRED);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='late@b.example'") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                6500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 4);
    T_ASSERT(strcmp(items[3].state, "expired") == 0);
    T_ASSERT(items[3].expires_at == 6000);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                6500, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Revoked tokens are not found; unknown tokens are not found. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 7000, token5, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                7000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id5 = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id5, 7100, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token5, "rev", "pw", 7200, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                  "ghost", "pw", 7300, &err) == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, NULL, "ghost", "pw", 7300, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) ==
             0);

    /* A localpart containing '/' is rejected and leaves the token pending. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 7400, token6, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token6, "bad/name", "pw", 7500, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token6, "goodname", "pw", 7500, &err) ==
             XA_OK);

    xa_close(db);
    return 0;
}

typedef struct {
    xp_mutex *gate;
    xa_db *db;
    const char *token;
    const char *localpart;
    int64_t now_ms;
    xa_status status;
} redeem_job;

static unsigned XA_THREAD_CALL redeem_thread(void *param) {
    redeem_job *job = (redeem_job *)param;
    xa_error err;

    xp_mutex_lock(job->gate);
    xp_mutex_unlock(job->gate);
    xa_error_clear(&err);
    job->status = xa_invitation_redeem(job->db, job->token, job->localpart,
                                       "pw", job->now_ms, &err);
    return 0;
}

/* Review Focus 4: two handles race for one single-use invitation token. */
static int case_concurrent_redeem(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_db *db2 = NULL;
    xa_error err;
    long long version;

    T_ASSERT(setup_base("invitations_concurrent", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db2, &err) == XA_OK);

    for (int round = 0; round < 3; round++) {
        char token[XA_TOKEN_BUF] = { 0 };
        char lp1[32];
        char lp2[32];
        char sql[256];
        xp_mutex gate;
        xa_thread t1, t2;
        redeem_job job1, job2;
        int64_t now = 6000 + (int64_t)round * 100;

        snprintf(lp1, sizeof lp1, "racera%d", round);
        snprintf(lp2, sizeof lp2, "racerb%d", round);
        xa_error_clear(&err);
        T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest",
                                     "b.example", 0, 5000 + round * 100, token,
                                     &err) == XA_OK);
        version = xa_fx_int(path, "SELECT version FROM policy_version");

        xp_mutex_init(&gate);
        xp_mutex_lock(&gate);
        memset(&job1, 0, sizeof job1);
        memset(&job2, 0, sizeof job2);
        job1.gate = &gate;
        job1.db = db;
        job1.token = token;
        job1.localpart = lp1;
        job1.now_ms = now;
        job1.status = XA_UNAVAILABLE;
        job2.gate = &gate;
        job2.db = db2;
        job2.token = token;
        job2.localpart = lp2;
        job2.now_ms = now;
        job2.status = XA_UNAVAILABLE;
        T_ASSERT(xa_thread_start(&t1, redeem_thread, &job1) == 0);
        T_ASSERT(xa_thread_start(&t2, redeem_thread, &job2) == 0);
        xp_mutex_unlock(&gate);
        xa_thread_join(&t1);
        xa_thread_join(&t2);
        xp_mutex_destroy(&gate);

        T_ASSERT((job1.status == XA_OK && job2.status == XA_ALREADY_USED) ||
                 (job2.status == XA_OK && job1.status == XA_ALREADY_USED));
        T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") ==
                 version + 1);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM accounts WHERE domain='b.example' "
                 "AND (localpart='%s' OR localpart='%s')", lp1, lp2);
        T_ASSERT(xa_fx_int(path, sql) == 1);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
                 "ON a.id=sc.account_id WHERE a.domain='b.example' "
                 "AND (a.localpart='%s' OR a.localpart='%s')", lp1, lp2);
        T_ASSERT(xa_fx_int(path, sql) == 2);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM account_roles ar JOIN accounts a "
                 "ON a.id=ar.account_id WHERE a.domain='b.example' "
                 "AND (a.localpart='%s' OR a.localpart='%s')", lp1, lp2);
        T_ASSERT(xa_fx_int(path, sql) == 1);
        T_ASSERT(xa_fx_int(path,
            "SELECT COUNT(*) FROM invitations WHERE purpose='invite' "
            "AND redeemed_at IS NULL AND revoked_at IS NULL "
            "AND expires_at > 0") == 0);
    }

    xa_close(db2);
    xa_close(db);
    return 0;
}

/* Review Focus 5: hostile token inputs and storage of only the token hash. */
static int case_hostile_tokens(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF] = { 0 };
    char act_token[XA_TOKEN_BUF] = { 0 };
    char flip_inv[XA_TOKEN_BUF];
    char flip_act[XA_TOKEN_BUF];
    char longtok[10001];
    char hex[65];
    char sql[1024];
    char *watched[2];
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;
    int saw_invite = 0;
    int saw_activation = 0;

    T_ASSERT(setup_base("invitations_hostile", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_account_jid(db, "carol@d.example", NULL, NULL, 1020) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 2000, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "carol@d.example", 0,
                                 2000, act_token, &err) == XA_OK);
    T_ASSERT(token_format_ok(token) == 0);
    T_ASSERT(token_format_ok(act_token) == 0);
    watched[0] = token;
    watched[1] = act_token;

    /* Only a 32-byte hash is stored; the clear token appears nowhere. */
    for (size_t i = 0; i < COUNT_OF(watched); i++) {
        const char *purpose = i == 0 ? "invite" : "activate";

        hash_hex(watched[i], hex);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM invitations WHERE purpose='%s' "
                 "AND token_hash=X'%s'", purpose, hex);
        T_ASSERT(xa_fx_int(path, sql) == 1);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM invitations WHERE token_hash = "
                 "CAST('%s' AS BLOB)", watched[i]);
        T_ASSERT(xa_fx_int(path, sql) == 0);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM invitations WHERE issued_by LIKE "
                 "'%%%s%%' OR domain LIKE '%%%s%%' OR "
                 "COALESCE(role_name,'') LIKE '%%%s%%'",
                 watched[i], watched[i], watched[i]);
        T_ASSERT(xa_fx_int(path, sql) == 0);
        T_ASSERT(check_no_token_in_audit(path, watched[i]) == 0);
        snprintf(sql, sizeof sql,
                 "SELECT COUNT(*) FROM invitations WHERE purpose='%s' "
                 "AND length(token_hash)=32", purpose);
        T_ASSERT(xa_fx_int(path, sql) == 1);
    }

    /* Listing exposes both rows' metadata but no token or hash fields. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 0, 2000,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    for (size_t i = 0; i < count; i++) {
        if (items[i].activation) {
            saw_activation = 1;
            T_ASSERT(items[i].role == NULL);
            T_ASSERT(items[i].account_jid != NULL &&
                     strcmp(items[i].account_jid, "carol@d.example") == 0);
            T_ASSERT(items[i].domain != NULL &&
                     strcmp(items[i].domain, "d.example") == 0);
            T_ASSERT(strcmp(items[i].state, "pending") == 0);
            T_ASSERT(strcmp(items[i].issued_by, "admin@d.example") == 0);
        } else {
            saw_invite = 1;
            T_ASSERT(items[i].role != NULL &&
                     strcmp(items[i].role, "guest") == 0);
            T_ASSERT(items[i].account_jid == NULL);
            T_ASSERT(items[i].domain != NULL &&
                     strcmp(items[i].domain, "b.example") == 0);
            T_ASSERT(strcmp(items[i].state, "pending") == 0);
        }
    }
    T_ASSERT(saw_invite == 1 && saw_activation == 1);
    T_ASSERT(list_exposes_no_token(items, count, token) == 0);
    T_ASSERT(list_exposes_no_token(items, count, act_token) == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    memset(longtok, 'a', 10000);
    longtok[10000] = '\0';
    flip_last_char(token, flip_inv);
    flip_last_char(act_token, flip_act);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");

    {
        const char *hostile[6];
        size_t n = 0;

        hostile[n++] = "";
        hostile[n++] = "!!!!";
        hostile[n++] = longtok;
        hostile[n++] = flip_inv;
        hostile[n++] = flip_act;
        for (size_t i = 0; i < n; i++) {
            xa_error_clear(&err);
            T_ASSERT(xa_invitation_redeem(db, hostile[i], "bob", "pw", 2100,
                                          &err) == XA_NOT_FOUND);
            T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
            xa_error_clear(&err);
            T_ASSERT(xa_activation_redeem(db, hostile[i], "pw", 2100, &err) ==
                     XA_NOT_FOUND);
            T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
        }
    }

    /* Wrong purpose and NULL token. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, act_token, "bob", "pw", 2100, &err) ==
             XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "pw", 2100, &err) ==
             XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, NULL, "bob", "pw", 2100, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) ==
             0);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, NULL, "pw", 2100, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) ==
             0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* The real tokens still work afterwards. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token, "bob", "pw", 3000, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, act_token, "pw", 3000, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='bob@b.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='carol@d.example'") == 2);

    xa_close(db);
    return 0;
}

static int case_revoke(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    static const xa_grant_row greeter_grants[] = {
        { "invite.create", "guest", 0, 0 }
    };
    static const xa_grant_row revoke_grants[] = {
        { "invite.revoke", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token1[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    char token3[XA_TOKEN_BUF] = { 0 };
    char token4[XA_TOKEN_BUF] = { 0 };
    char token5[XA_TOKEN_BUF] = { 0 };
    char token6[XA_TOKEN_BUF] = { 0 };
    char token7[XA_TOKEN_BUF] = { 0 };
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;
    int64_t id_admin;
    int64_t id_helper;
    int64_t id;
    int64_t id6;

    T_ASSERT(setup_base("invitations_revoke", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_role(db, "greeter", greeter_grants,
                      COUNT_OF(greeter_grants)) == 0);
    T_ASSERT(add_role(db, "revoker", revoke_grants, COUNT_OF(revoke_grants)) ==
             0);
    T_ASSERT(add_account_jid(db, "helper@d.example", "greeter", "pw", 1020) ==
             0);
    T_ASSERT(add_account_jid(db, "plain@d.example", NULL, "pw", 1020) == 0);
    T_ASSERT(add_account_jid(db, "revoker@d.example", "revoker", "pw", 1020) ==
             0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1000, token1, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                1000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id_admin = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "helper@d.example", "guest", "b.example", 0,
                                 1100, token2, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "helper@d.example", NULL, NULL, 0, 1100,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id_helper = items[0].id;
    T_ASSERT(strcmp(items[0].state, "pending") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Issuer revokes its own invitation. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "helper@d.example", id_helper, 1200,
                                  &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='invitation.revoke' "
        "AND actor='helper@d.example'") == 1);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "helper@d.example", NULL, NULL, 0, 1250,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].state, "revoked") == 0);
    T_ASSERT(items[0].redeemed_account == NULL);
    T_ASSERT(items[0].redeemed_at == 0);
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token2, "x", "pw", 1300, &err) ==
             XA_NOT_FOUND);

    /* Non-issuer without invite.revoke is refused. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "plain@d.example", id_admin, 1300,
                                  &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "helper@d.example", id_admin, 1300,
                                  &err) == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id_admin, 1350,
                                  &err) == XA_OK);

    /* invite.revoke may revoke someone else's invitation. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 1400, token3, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                1400, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "revoker@d.example", id, 1500, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token3, "x", "pw", 1600, &err) ==
             XA_NOT_FOUND);

    /* Admin revokes a pending invitation. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 2000, token4, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                2000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id, 2100, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='invitation.revoke' "
        "AND actor='admin@d.example'") == 2);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token4, "x", "pw", 2200, &err) ==
             XA_NOT_FOUND);

    /* Revoking a redeemed invitation is ALREADY_USED. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 3000, token5, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token5, "dave", "pw", 3100, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                3100, &items, &count, &err) == XA_OK);
    T_ASSERT(count > 0);
    id = items[count - 1].id;
    T_ASSERT(strcmp(items[count - 1].state, "redeemed") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id, 3200, &err) ==
             XA_ALREADY_USED);
    T_ASSERT(expect_status(XA_ALREADY_USED, XA_ALREADY_USED, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Already revoked is idempotent and writes nothing. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 0,
                                 4000, token6, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                4000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id6 = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id6, 4100, &err) ==
             XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id6, 4200, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Unknown id (privileged actor), expired-but-unrevoked (terminal), unknown actor. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", 999999, 5000, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "helper@d.example", 999999, 5000, &err) ==
             XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 1,
                                 6000, token7, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                6000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id, 8000, &err) ==
             XA_OK);
    /* Expired is terminal history: no write, no audit, state stays expired. */
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                8100, &items, &count, &err) == XA_OK);
    T_ASSERT(count > 0);
    T_ASSERT(strcmp(items[count - 1].state, "expired") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token7, "x", "pw", 8200, &err) ==
             XA_EXPIRED);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "nobody@d.example", id_admin, 8300,
                                  &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);

    xa_close(db);
    return 0;
}

static int case_activation(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    static const xa_grant_row manage_grants[] = {
        { "account.manage", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token1[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    char token3[XA_TOKEN_BUF] = { 0 };
    char token4[XA_TOKEN_BUF] = { 0 };
    char token5[XA_TOKEN_BUF] = { 0 };
    char long_password[1026];
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;

    T_ASSERT(setup_base("invitations_activation", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_role(db, "member", NULL, 0) == 0);
    T_ASSERT(add_role(db, "helpdesk", manage_grants,
                      COUNT_OF(manage_grants)) == 0);
    T_ASSERT(add_account_jid(db, "carol@d.example", "member", NULL, 1020) == 0);
    T_ASSERT(add_account_jid(db, "plain@d.example", NULL, "pw", 1020) == 0);
    T_ASSERT(add_account_jid(db, "root@d.example", NULL, "pw", 1020) == 0);
    T_ASSERT(add_account_jid(db, "helpdesk@d.example", "helpdesk", "pw", 1020) ==
             0);
    T_ASSERT(add_account_jid(db, "dave@d.example", NULL, NULL, 1020) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_admin_grant(db, "admin@d.example", "root@d.example", 1030,
                            &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='carol@d.example'") == 0);

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "carol@d.example", 0,
                                 1000, token1, &err) == XA_OK);
    T_ASSERT(token_format_ok(token1) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='activation.issue' "
        "AND actor='admin@d.example' AND target='carol@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE purpose='activate' "
        "AND role_id IS NULL AND role_name IS NULL AND domain='d.example' "
        "AND issued_by='admin@d.example' AND created_at=1000 "
        "AND expires_at=604801000 AND account_id="
        "(SELECT id FROM accounts WHERE jid='carol@d.example')") == 1);

    /* Issuing again revokes the earlier pending activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "carol@d.example", 0,
                                 1100, token2, &err) == XA_OK);
    T_ASSERT(token_format_ok(token2) == 0);
    T_ASSERT(strcmp(token1, token2) != 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token1, "pw", 1200, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "d.example", NULL, 0,
                                1200, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(items[0].activation == 1);
    T_ASSERT(items[0].role == NULL);
    T_ASSERT(items[0].account_jid != NULL &&
             strcmp(items[0].account_jid, "carol@d.example") == 0);
    T_ASSERT(strcmp(items[0].domain, "d.example") == 0);
    T_ASSERT(strcmp(items[0].state, "revoked") == 0);
    T_ASSERT(items[0].redeemed_account == NULL);
    T_ASSERT(strcmp(items[1].state, "pending") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Redeem sets the password, keeps roles, marks the token used. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token2, "pw", 1300, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='activation.redeem' "
        "AND actor='activation' AND target='carol@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='carol@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(DISTINCT sc.mechanism) FROM scram_credentials sc "
        "JOIN accounts a ON a.id=sc.account_id "
        "WHERE a.jid='carol@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a "
        "ON a.id=ar.account_id JOIN roles r ON r.id=ar.role_id "
        "WHERE a.jid='carol@d.example' AND r.name='member' "
        "AND ar.assigned_by='admin@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a "
        "ON a.id=ar.account_id WHERE a.jid='carol@d.example'") == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "d.example", NULL, 0,
                                1300, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(strcmp(items[1].state, "redeemed") == 0);
    T_ASSERT(items[1].redeemed_account != NULL &&
             strcmp(items[1].redeemed_account, "carol@d.example") == 0);
    T_ASSERT(items[1].redeemed_at == 1300);
    xa_invitation_list_free(items, count);
    items = NULL;

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token2, "pw", 1400, &err) ==
             XA_ALREADY_USED);
    T_ASSERT(expect_status(XA_ALREADY_USED, XA_ALREADY_USED, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Expired activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "carol@d.example", 1,
                                 2000, token3, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token3, "pw", 3000, &err) == XA_EXPIRED);
    T_ASSERT(expect_status(XA_EXPIRED, XA_EXPIRED, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token3, "pw", 3500, &err) == XA_EXPIRED);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, NULL, 1, 3000,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Disabling revokes a pending activation token; re-enable does not revive
     * it. A token issued while disabled cannot redeem and leaves the account
     * unchanged. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "dave@d.example", 0,
                                 4000, token4, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "dave@d.example", 4100,
                                &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token4, "pw", 4200, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='dave@d.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE account_id="
        "(SELECT id FROM accounts WHERE jid='dave@d.example') "
        "AND purpose='activate' AND redeemed_at IS NULL "
        "AND revoked_at IS NOT NULL") == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "dave@d.example", 0,
                                 4250, token5, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token5, "pw", 4300, &err) ==
             XA_DISABLED);
    T_ASSERT(expect_status(XA_DISABLED, XA_DISABLED, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='dave@d.example'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE account_id="
        "(SELECT id FROM accounts WHERE jid='dave@d.example') "
        "AND purpose='activate' AND redeemed_at IS NULL "
        "AND revoked_at IS NULL") == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "dave@d.example", 4350,
                               &err) == XA_OK);
    memset(long_password, 'p', 1025);
    long_password[1025] = '\0';
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token5, "", 4400, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token5, long_password, 4400, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token5, NULL, 4400, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE account_id="
        "(SELECT id FROM accounts WHERE jid='dave@d.example') "
        "AND purpose='activate' AND redeemed_at IS NULL "
        "AND revoked_at IS NULL") == 1);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token5, "pw", 4500, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='dave@d.example'") == 2);

    /* Permissions and the target privilege ceiling. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "plain@d.example", "dave@d.example", 0,
                                 5000, token5, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "nobody@d.example", 0,
                                 5000, token5, &err) == XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", NULL, 0, 5000, token5,
                                 &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "helpdesk@d.example", "dave@d.example", 0,
                                 5100, token5, &err) == XA_OK);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "helpdesk@d.example", "root@d.example", 0,
                                 5200, token5, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Helpdesk cannot target an account holding a grant helpdesk lacks. */
    T_ASSERT(add_account_jid(db, "mod@d.example", "guest", NULL, 5300) == 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "helpdesk@d.example", "mod@d.example", 0,
                                 5400, token5, &err) == XA_PERMISSION);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    xa_close(db);
    return 0;
}

static int case_register(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char long_local[1025];
    char long_password[1026];
    long long version;
    long long audit_count;

    T_ASSERT(setup_base("invitations_register", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_role(db, "member", NULL, 0) == 0);

    /* Self-registration is off by default. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", NULL, "pw", 3000, &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='dave@d.example'") == 0);

    /* Enabling self-registration requires a default role. */
    xa_error_clear(&err);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "true",
                            3100, &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.default_role",
                            "guest", 3100, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_setting_set(db, "admin@d.example", "registration.self", "true",
                            3100, &err) == XA_OK);

    /* A stored default_role of 'admin' (written past the write-time guard)
     * is refused at registration time and creates nothing. */
    xa_fx_exec(path,
        "UPDATE settings SET value='admin' WHERE key='registration.default_role';");
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", NULL, "pw", 3150, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='dave@d.example'") == 0);
    xa_fx_exec(path,
        "UPDATE settings SET value='guest' WHERE key='registration.default_role';");

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", NULL, "pw", 3200, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='register.self' "
        "AND actor='self-registration' AND target='dave@d.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='dave@d.example' "
        "AND domain='d.example' AND state='active' AND admin=0") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM account_roles ar JOIN accounts a "
        "ON a.id=ar.account_id JOIN roles r ON r.id=ar.role_id "
        "WHERE a.jid='dave@d.example' AND r.name='guest' "
        "AND ar.assigned_by='self-registration'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM scram_credentials sc JOIN accounts a "
        "ON a.id=sc.account_id WHERE a.jid='dave@d.example'") == 2);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(DISTINCT sc.mechanism) FROM scram_credentials sc "
        "JOIN accounts a ON a.id=sc.account_id "
        "WHERE a.jid='dave@d.example'") == 2);

    /* Same localpart in a different domain is fine. */
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", "b.example", "pw", 3300, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='dave@b.example'") == 1);

    /* Duplicate localpart is a conflict. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", "b.example", "pw", 3400, &err) ==
             XA_CONFLICT);
    T_ASSERT(expect_status(XA_CONFLICT, XA_CONFLICT, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "dave", NULL, "pw", 3400, &err) == XA_CONFLICT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", "nope.example", "pw", 3500, &err) ==
             XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", "", "pw", 3500, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    /* Localpart and password validation. */
    memset(long_local, 'a', 1024);
    long_local[1024] = '\0';
    memset(long_password, 'p', 1025);
    long_password[1025] = '\0';
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "", NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, NULL, NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, long_local, NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "bad name", NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "bad@name", NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_register(db, "bad/name", NULL, "pw", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", NULL, "", 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", NULL, NULL, 3600, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", NULL, long_password, 3600, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE localpart='erin'") == 0);

    /* NULL domain follows the default domain. */
    xa_error_clear(&err);
    T_ASSERT(xa_domain_set_default(db, "admin@d.example", "b.example", 3700,
                                   &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "erin", NULL, "pw", 3800, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM accounts WHERE jid='erin@b.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM audit WHERE action='register.self' "
        "AND target='erin@b.example'") == 1);

    /* Missing or dangling default role refuses registration. */
    xa_fx_exec(path,
        "DELETE FROM settings WHERE key='registration.default_role';");
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "frank", NULL, "pw", 3900, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(expect_status(XA_INVALID_ARGUMENT, XA_INVALID_ARGUMENT, &err) == 0);
    xa_fx_exec(path,
        "INSERT INTO settings(key, value) VALUES('registration.default_role',"
        "'ghost');");
    xa_error_clear(&err);
    T_ASSERT(xa_register(db, "frank", NULL, "pw", 3900, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);

    xa_close(db);
    return 0;
}

static int case_domain_removal(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token_long[XA_TOKEN_BUF] = { 0 };
    char token_short[XA_TOKEN_BUF] = { 0 };
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;

    T_ASSERT(setup_base("invitations_domain_remove", path, sizeof path, &db) ==
             0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "c.example",
                                 60, 5000, token_long, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "c.example", 1,
                                 5000, token_short, &err) == XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE domain='c.example'") == 2);

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "c.example", 7000, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE domain='c.example'") == 1);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE domain='c.example' "
        "AND redeemed_at IS NULL AND revoked_at IS NULL "
        "AND expires_at > 7000") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM domains WHERE name='c.example'") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token_long, "bob", "pw", 7100, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(expect_status(XA_NOT_FOUND, XA_NOT_FOUND, &err) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "c.example", NULL, 0,
                                7100, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(strcmp(items[0].state, "expired") == 0);
    T_ASSERT(strcmp(items[0].domain, "c.example") == 0);
    T_ASSERT(items[0].role != NULL && strcmp(items[0].role, "guest") == 0);
    T_ASSERT(items[0].activation == 0);
    T_ASSERT(items[0].account_jid == NULL);
    xa_invitation_list_free(items, count);
    items = NULL;

    /* A domain with accounts still cannot be removed. */
    xa_error_clear(&err);
    T_ASSERT(xa_domain_add(db, "admin@d.example", "e.example", 8000, &err) ==
             XA_OK);
    T_ASSERT(add_account_jid(db, "x@e.example", NULL, "pw", 8001) == 0);
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_domain_remove(db, "admin@d.example", "e.example", 8100, &err) ==
             XA_CONFLICT);
    T_ASSERT(expect_status(XA_CONFLICT, XA_CONFLICT, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM domains WHERE name='e.example'") == 1);

    xa_close(db);
    return 0;
}

static int case_role_deletion(void) {
    static const xa_grant_row msg_send[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF] = { 0 };
    xa_invitation *items = NULL;
    size_t count = 0;
    long long version;
    long long audit_count;
    int64_t id;

    T_ASSERT(setup_base("invitations_role_delete", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", msg_send, COUNT_OF(msg_send)) == 0);
    T_ASSERT(add_role(db, "member", NULL, 0) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "member", "b.example",
                                 0, 1000, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1,
                                1000, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;

    /* Pending invitation blocks role deletion. */
    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "member", 1100, &err) ==
             XA_CONFLICT);
    T_ASSERT(expect_status(XA_CONFLICT, XA_CONFLICT, &err) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM roles WHERE name='member'") == 1);

    /* Revoking unblocks deletion; history keeps the role label. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id, 1200, &err) ==
             XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_role_delete(db, "admin@d.example", "member", 1300, &err) ==
             XA_OK);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM roles WHERE name='member'") == 0);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE role_name='member' "
        "AND role_id IS NULL") == 1);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 0,
                                1300, &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(items[0].role != NULL && strcmp(items[0].role, "member") == 0);
    T_ASSERT(strcmp(items[0].state, "revoked") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", NULL, "member", 0, 1300,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    T_ASSERT(items[0].role != NULL && strcmp(items[0].role, "member") == 0);
    xa_invitation_list_free(items, count);
    items = NULL;

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token, "bob", "pw", 1400, &err) ==
             XA_NOT_FOUND);

    xa_close(db);
    return 0;
}

/* Timestamps of 0 are real values: redeemed/revoked state comes from SQL NULL
 * flags, not from comparing the stored millisecond value with 0. */
static int case_zero_timestamp(void) {
    static const xa_grant_row guest_grants[] = { { "msg.send", NULL, 0, 0 } };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    xa_invitation *items = NULL;
    size_t count = 0;
    int64_t id = 0;

    T_ASSERT(setup_base("invitations_zero", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", guest_grants, 1) == 0);
    T_ASSERT(add_account_jid(db, "carol@d.example", NULL, "pw", 10) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "guest", "b.example", 60,
                                 0, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_list(db, "admin@d.example", "b.example", NULL, 1, 0,
                                &items, &count, &err) == XA_OK);
    T_ASSERT(count == 1);
    id = items[0].id;
    xa_invitation_list_free(items, count);
    items = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token, "zero", "pw", 0, &err) == XA_OK);
    /* redeemed_at == 0 is still a redemption. */
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_redeem(db, token, "zero2", "pw", 1, &err) ==
             XA_ALREADY_USED);
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_revoke(db, "admin@d.example", id, 2, &err) ==
             XA_ALREADY_USED);

    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "carol@d.example", 60,
                                 0, token2, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token2, "newpw", 0, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token2, "newpw2", 1, &err) ==
             XA_ALREADY_USED);

    xa_close(db);
    return 0;
}

/* The target privilege ceiling compares limit values, not just grant names:
 * an actor may only target an account whose effective limit is no higher
 * than the actor's. A missing value counts as 0; unlimited is the maximum. */
static int case_limit_ceiling(void) {
    static const xa_grant_row low_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 1 }
    };
    static const xa_grant_row high_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, 100 }
    };
    static const xa_grant_row unlimited_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "limit.msg_per_min", NULL, 1, XA_LIMIT_UNLIMITED }
    };
    static const xa_grant_row manage_only_grants[] = {
        { "account.manage", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;

    T_ASSERT(setup_base("invitations_limit_ceiling", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "lowlimit", low_grants, COUNT_OF(low_grants)) == 0);
    T_ASSERT(add_role(db, "highlimit", high_grants, COUNT_OF(high_grants)) == 0);
    T_ASSERT(add_role(db, "unlimited", unlimited_grants,
                      COUNT_OF(unlimited_grants)) == 0);
    T_ASSERT(add_role(db, "nakedlimit", manage_only_grants,
                      COUNT_OF(manage_only_grants)) == 0);
    /* A limit row with no stored value behaves as 0. */
    xa_fx_exec(path,
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) "
        "SELECT id,'limit.msg_per_min',0,NULL FROM roles "
        "WHERE name='nakedlimit';"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");
    T_ASSERT(add_account_jid(db, "actor_low@d.example", "lowlimit", "pw", 2000) ==
             0);
    T_ASSERT(add_account_jid(db, "actor_high@d.example", "highlimit", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "actor_unlim@d.example", "unlimited", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "actor_naked@d.example", "nakedlimit", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "target_low@d.example", "lowlimit", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "target_high@d.example", "highlimit", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "target_unlim@d.example", "unlimited", "pw",
                             2000) == 0);
    T_ASSERT(add_account_jid(db, "target_naked@d.example", "nakedlimit", "pw",
                             2000) == 0);

    /* Actor limit 1 cannot target limit 100. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_low@d.example",
                                     "target_high@d.example", "newpw", 2100,
                                     &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);

    /* Equal and lower target limits are covered. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_high@d.example",
                                     "target_low@d.example", "newpw", 2110,
                                     &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_low@d.example",
                                     "target_low@d.example", "newpw", 2120,
                                     &err) == XA_OK);

    /* Unlimited target is only covered by an unlimited actor. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_high@d.example",
                                     "target_unlim@d.example", "newpw", 2130,
                                     &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_unlim@d.example",
                                     "target_unlim@d.example", "newpw", 2140,
                                     &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_unlim@d.example",
                                     "target_high@d.example", "newpw", 2150,
                                     &err) == XA_OK);

    /* Missing value is 0: an actor with 0 cannot cover a target with 1,
     * but a target with no value is covered by a 0 actor. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_naked@d.example",
                                     "target_low@d.example", "newpw", 2160,
                                     &err) == XA_PERMISSION);
    T_ASSERT(expect_status(XA_PERMISSION, XA_PERMISSION, &err) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_naked@d.example",
                                     "target_naked@d.example", "newpw", 2170,
                                     &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "actor_low@d.example",
                                     "target_naked@d.example", "newpw", 2180,
                                     &err) == XA_OK);

    xa_close(db);
    return 0;
}

/* Pending activation tokens are revoked when credentials or state change. */
static int case_activation_revoked_by_lifecycle(void) {
    static const xa_grant_row selfpw_grants[] = {
        { "account.password", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF] = { 0 };

    T_ASSERT(setup_base("invitations_activation_lifecycle", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "selfpw", selfpw_grants, COUNT_OF(selfpw_grants)) == 0);
    T_ASSERT(add_account_jid(db, "target@d.example", "selfpw", "pw", 1020) == 0);

    /* Admin password reset revokes a pending activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1100, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "admin@d.example", "target@d.example",
                                     "newpw", 1200, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 1300, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);

    /* Self-service password change revokes a pending activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1400, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_change_password(db, "target@d.example", "selfpw", 1500,
                                        &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 1600, &err) ==
             XA_NOT_FOUND);

    /* Disable revokes; re-enable does not revive the token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1700, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "target@d.example", 1800,
                                &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "target@d.example", 1900,
                               &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 2000, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE purpose='activate' "
        "AND revoked_at IS NOT NULL") == 3);
    xa_close(db);
    return 0;
}

/* Failed issue calls leave the token output buffer empty. */
static int case_token_buffers_cleared(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF];

    T_ASSERT(setup_base("invitations_token_buffer", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", NULL, 0) == 0);
    T_ASSERT(add_account_jid(db, "plain@d.example", NULL, "pw", 1020) == 0);

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, NULL, "guest", "b.example", 0, 1000, token,
                                 &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "nosuch", "b.example", 0,
                                 1000, token, &err) == XA_NOT_FOUND);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "plain@d.example", "plain@d.example", 0,
                                 1000, token, &err) == XA_PERMISSION);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "nobody@d.example", 0,
                                 1000, token, &err) == XA_NOT_FOUND);
    T_ASSERT(token[0] == '\0');
    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_issue_and_list() == 0);
    T_ASSERT(case_redeem() == 0);
    T_ASSERT(case_concurrent_redeem() == 0);
    T_ASSERT(case_hostile_tokens() == 0);
    T_ASSERT(case_revoke() == 0);
    T_ASSERT(case_activation() == 0);
    T_ASSERT(case_register() == 0);
    T_ASSERT(case_domain_removal() == 0);
    T_ASSERT(case_role_deletion() == 0);
    T_ASSERT(case_zero_timestamp() == 0);
    T_ASSERT(case_limit_ceiling() == 0);
    T_ASSERT(case_activation_revoked_by_lifecycle() == 0);
    T_ASSERT(case_token_buffers_cleared() == 0);
    return 0;
}
