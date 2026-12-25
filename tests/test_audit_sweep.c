#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

#define EXPECT_MUTATION(call) do { \
    long long version_before = xa_fx_int(path, "SELECT version FROM policy_version"); \
    long long audit_before = xa_fx_int(path, "SELECT COUNT(*) FROM audit"); \
    xa_error_clear(&err); \
    T_ASSERT((call) == XA_OK); \
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == \
             version_before + 1); \
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") >= audit_before + 1); \
} while (0)

int main(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay_input overlay;
    const char *deny[] = { "msg.send" };
    static const xa_grant_row member_grants[] = {
        { "account.password", NULL, 0, 0 }
    };
    char token1[XA_TOKEN_BUF] = { 0 };
    char token2[XA_TOKEN_BUF] = { 0 };
    char act_token[XA_TOKEN_BUF] = { 0 };
    int64_t sid = 0;
    int64_t invitation_id = 0;

    xa_test_path("audit_sweep", path, sizeof path);
    T_ASSERT(xa_test_open("audit_sweep", &db) == XA_OK);

    EXPECT_MUTATION(xa_bootstrap(db, "admin@d.example", "pw", 1000, &err));
    EXPECT_MUTATION(xa_domain_add(db, "admin@d.example", "b.example", 1001,
                                  &err));
    EXPECT_MUTATION(xa_domain_set_default(db, "admin@d.example", "b.example",
                                          1002, &err));

    /* Settings: set then clear (an integer ceiling can be cleared). */
    EXPECT_MUTATION(xa_setting_set(db, "admin@d.example",
                                   "ceiling.msg_per_min", "5", 1003, &err));
    EXPECT_MUTATION(xa_setting_set(db, "admin@d.example",
                                   "ceiling.msg_per_min", NULL, 1004, &err));

    EXPECT_MUTATION(xa_account_create(db, "admin@d.example", "alice@d.example",
                                      NULL, "pw1", 1100, &err));
    EXPECT_MUTATION(xa_account_create(db, "admin@d.example", "bob@d.example",
                                      NULL, "pw", 1101, &err));
    EXPECT_MUTATION(xa_account_disable(db, "admin@d.example", "alice@d.example",
                                       1102, &err));
    EXPECT_MUTATION(xa_account_enable(db, "admin@d.example", "alice@d.example",
                                      1103, &err));
    EXPECT_MUTATION(xa_account_set_password(db, "admin@d.example",
                                            "alice@d.example", "pw2", 1104,
                                            &err));

    EXPECT_MUTATION(xa_role_create(db, "admin@d.example", "member", 1110, &err));
    EXPECT_MUTATION(xa_role_set_grants(db, "admin@d.example", "member",
                                       member_grants, 1, 1111, &err));
    EXPECT_MUTATION(xa_role_create(db, "admin@d.example", "temp", 1112, &err));
    EXPECT_MUTATION(xa_role_delete(db, "admin@d.example", "temp", 1113, &err));
    EXPECT_MUTATION(xa_role_assign(db, "admin@d.example", "alice@d.example",
                                   "member", 1114, &err));

    /* alice now holds account.password through member. */
    EXPECT_MUTATION(xa_account_change_password(db, "alice@d.example", "pw3",
                                               1115, &err));
    EXPECT_MUTATION(xa_role_unassign(db, "admin@d.example", "alice@d.example",
                                     "member", 1116, &err));

    EXPECT_MUTATION(xa_account_bind_cert(db, "admin@d.example",
                                         "alice@d.example", "alice-cn",
                                         "d.example", 1200, &err));
    EXPECT_MUTATION(xa_account_unbind_cert(db, "admin@d.example",
                                           "alice@d.example", "alice-cn",
                                           "d.example", 1201, &err));

    EXPECT_MUTATION(xa_admin_grant(db, "admin@d.example", "bob@d.example", 1300,
                                   &err));
    EXPECT_MUTATION(xa_admin_revoke(db, "admin@d.example", "bob@d.example", 1301,
                                    &err));

    memset(&overlay, 0, sizeof overlay);
    overlay.deny_grants = deny;
    overlay.deny_count = 1;
    EXPECT_MUTATION(xa_restriction_set(db, "admin@d.example", "alice@d.example",
                                       &overlay, 1400, &err));
    EXPECT_MUTATION(xa_restriction_set(db, "admin@d.example", "alice@d.example",
                                       NULL, 1401, &err));
    EXPECT_MUTATION(xa_sanction_issue(db, "admin@d.example", "alice@d.example",
                                      &overlay, "sweep reason", 5000, 1500,
                                      &sid, &err));
    EXPECT_MUTATION(xa_sanction_lift(db, "admin@d.example", sid, 1501, &err));

    EXPECT_MUTATION(xa_invitation_issue(db, "admin@d.example", "member",
                                        "d.example", 0, 1600, token1, &err));
    invitation_id = (int64_t)xa_fx_int(path,
                                       "SELECT MAX(id) FROM invitations");
    EXPECT_MUTATION(xa_invitation_revoke(db, "admin@d.example", invitation_id,
                                         1601, &err));
    EXPECT_MUTATION(xa_invitation_issue(db, "admin@d.example", "member",
                                        "b.example", 0, 1602, token2, &err));
    EXPECT_MUTATION(xa_invitation_redeem(db, token2, "carol", "pw", 1603,
                                         &err));
    EXPECT_MUTATION(xa_activation_issue(db, "admin@d.example", "bob@d.example",
                                        0, 1700, act_token, &err));
    EXPECT_MUTATION(xa_activation_redeem(db, act_token, "newpw", 1701, &err));

    EXPECT_MUTATION(xa_setting_set(db, "admin@d.example",
                                   "registration.default_role", "member", 1800,
                                   &err));
    EXPECT_MUTATION(xa_setting_set(db, "admin@d.example",
                                   "registration.self", "true", 1801, &err));
    EXPECT_MUTATION(xa_register(db, "dave", NULL, "pw", 1802, &err));
    EXPECT_MUTATION(xa_account_delete(db, "admin@d.example", "dave@b.example",
                                      1900, &err));

    EXPECT_MUTATION(xa_domain_add(db, "admin@d.example", "c.example", 2000,
                                  &err));
    EXPECT_MUTATION(xa_domain_remove(db, "admin@d.example", "c.example", 2001,
                                     &err));

    /* A failing call changes neither the version nor the audit log. */
    {
        long long version = xa_fx_int(path, "SELECT version FROM policy_version");
        long long audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");

        xa_error_clear(&err);
        T_ASSERT(xa_role_create(db, "admin@d.example", "member", 2100, &err) ==
                 XA_CONFLICT);
        T_ASSERT(err.code == XA_CONFLICT);
        T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") ==
                 version);
        T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
        xa_error_clear(&err);
        T_ASSERT(xa_domain_add(db, "admin@d.example", "d.example", 2101, &err) ==
                 XA_CONFLICT);
        T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") ==
                 version);
        T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count);
    }

    xa_close(db);
    return 0;
}
