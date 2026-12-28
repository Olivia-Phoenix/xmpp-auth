#include <stdio.h>
#include <string.h>

#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static int seed_audit(xa_db *db, void *ctx) {
    static const xa_grant_row help_grants[] = {
        { "account.manage", NULL, 0, 0 },
        { "account.read", NULL, 0, 0 }
    };
    static const xa_grant_row audit_grants[] = {
        { "audit.read", NULL, 0, 0 }
    };
    xa_error err;

    (void)ctx;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@d.example", "pw", 1000, &err) != XA_OK)
        return 1;
    if (xa_domain_add(db, "admin@d.example", "b.example", 1001, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "helpdesk", 1002, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "helpdesk", help_grants, 2,
                           1003, &err) != XA_OK)
        return 1;
    if (xa_role_create(db, "admin@d.example", "auditor", 1004, &err) != XA_OK)
        return 1;
    if (xa_role_set_grants(db, "admin@d.example", "auditor", audit_grants, 1,
                           1005, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "help@d.example", "helpdesk",
                          "pw", 1006, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "auditor@d.example", "auditor",
                          "pw", 1007, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "plain@d.example", NULL, "pw",
                          1008, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "root@d.example", NULL, "pw",
                          1009, &err) != XA_OK)
        return 1;
    if (xa_admin_grant(db, "admin@d.example", "root@d.example", 1010, &err) !=
        XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "eve@d.example", NULL, "pw",
                          1011, &err) != XA_OK)
        return 1;
    return 0;
}

static int setup_audit(const char *name, char *path, size_t cap, xa_db **db) {
    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open_templated(name, "audit", seed_audit, NULL, db) ==
             XA_OK);
    return 0;
}

static int case_rows_pagination_and_permissions(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_audit_entry *items = NULL;
    size_t count = 0;
    long long total_audit;
    int64_t first_id;
    int64_t second_id;
    int64_t after;
    long long seen = 0;

    T_ASSERT(setup_audit("audit_rows", path, sizeof path, &db) == 0);

    /* First two rows ascending by id with all fields. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 2, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(count == 2);
    T_ASSERT(items != NULL);
    first_id = items[0].id;
    second_id = items[1].id;
    T_ASSERT(first_id > 0);
    T_ASSERT(second_id > first_id);
    T_ASSERT(items[0].ts == 1000);
    T_ASSERT(strcmp(items[0].actor, "bootstrap") == 0);
    T_ASSERT(strcmp(items[0].action, "bootstrap") == 0);
    T_ASSERT(strcmp(items[0].target, "admin@d.example") == 0);
    T_ASSERT(items[0].reason == NULL);
    T_ASSERT(items[0].detail == NULL);
    T_ASSERT(items[1].ts == 1001);
    T_ASSERT(strcmp(items[1].actor, "admin@d.example") == 0);
    T_ASSERT(strcmp(items[1].action, "domain.add") == 0);
    T_ASSERT(strcmp(items[1].target, "b.example") == 0);
    T_ASSERT(items[1].reason == NULL);
    T_ASSERT(items[1].detail == NULL);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    /* after_id pagination: no gaps, no overlap, strictly ascending. */
    total_audit = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    after = 0;
    while (1) {
        size_t i;

        xa_error_clear(&err);
        T_ASSERT(xa_audit_query(db, "admin@d.example", after, 3, 0, &items,
                                &count, &err) == XA_OK);
        T_ASSERT(count <= 3);
        if (count == 0) break;
        for (i = 0; i < count; i++) {
            T_ASSERT(items[i].id > after);
            if (i > 0) T_ASSERT(items[i].id > items[i - 1].id);
        }
        after = items[count - 1].id;
        seen += (long long)count;
        xa_audit_entry_list_free(items, count);
        items = NULL;
        count = 0;
    }
    T_ASSERT(seen == total_audit);
    T_ASSERT(after == xa_fx_int(path, "SELECT MAX(id) FROM audit"));

    /* Permission checks: helpdesk lacks audit.read. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "help@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    T_ASSERT(items == NULL);
    T_ASSERT(count == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "plain@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "nobody@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);

    /* Holder of audit.read passes. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "auditor@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count > 0);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    /* Admin bit alone passes without any role. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "root@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count > 0);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    /* Disabled holders are refused. */
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "auditor@d.example",
                                1100, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "auditor@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "auditor@d.example",
                               1101, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "auditor@d.example", 0, 10, 0, &items, &count,
                            &err) == XA_OK);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    /* Argument validation. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(NULL, "admin@d.example", 0, 1, 0, &items, &count,
                            &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, NULL, 0, 1, 0, &items, &count, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 1, 0, NULL, &count, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 1, 0, &items, NULL, &err) ==
             XA_INVALID_ARGUMENT);

    xa_audit_entry_list_free(NULL, 0);
    xa_close(db);
    return 0;
}

static int case_sanction_row(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_overlay_input overlay;
    const char *deny[] = { "msg.send" };
    int64_t sid = 0;
    xa_audit_entry *items = NULL;
    size_t count = 0;
    int found = 0;
    long long version;
    long long audit_count;

    T_ASSERT(setup_audit("audit_sanction", path, sizeof path, &db) == 0);
    memset(&overlay, 0, sizeof overlay);
    overlay.deny_grants = deny;
    overlay.deny_count = 1;

    version = xa_fx_int(path, "SELECT version FROM policy_version");
    audit_count = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "eve@d.example", &overlay,
                               "spam reason", 50000, 7777, &sid, &err) ==
             XA_OK);
    T_ASSERT(sid > 0);
    T_ASSERT(xa_fx_int(path, "SELECT version FROM policy_version") == version + 1);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == audit_count + 1);

    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 100, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count > 0);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(items[i].action, "sanction.issue") == 0 &&
            strcmp(items[i].target, "eve@d.example") == 0) {
            found = 1;
            T_ASSERT(items[i].ts == 7777);
            T_ASSERT(strcmp(items[i].actor, "admin@d.example") == 0);
            T_ASSERT(items[i].reason != NULL &&
                     strcmp(items[i].reason, "spam reason") == 0);
            T_ASSERT(items[i].detail != NULL &&
                     strcmp(items[i].detail, "deny=msg.send;limits=") == 0);
        }
    }
    T_ASSERT(found == 1);
    xa_audit_entry_list_free(items, count);
    xa_close(db);
    return 0;
}

static int case_limits(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_audit_entry *items = NULL;
    size_t count = 0;

    T_ASSERT(setup_audit("audit_limits", path, sizeof path, &db) == 0);
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") < 100);

    /* Limit 0 means the default of 100. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 0, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count < 100);
    {
        long long before = xa_fx_int(path, "SELECT COUNT(*) FROM audit");
        xa_audit_entry_list_free(items, count);
        items = NULL;
        count = 0;
        xa_fx_exec(path,
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c "
            "WHERE x < 40), d(y) AS (SELECT 1 UNION ALL SELECT y + 1 FROM d "
            "WHERE y < 30) "
            "INSERT INTO audit(ts, actor, action, target) "
            "SELECT 9000, 'fixture', 'bulk', 't' FROM c, d;");
        T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") == before + 1200);
    }
    T_ASSERT(xa_fx_int(path, "SELECT COUNT(*) FROM audit") > 1000);

    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 0, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count == 100);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    /* Limit above 1000 is capped at 1000. */
    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 5000, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count == 1000);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 1001, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count == 1000);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    xa_error_clear(&err);
    T_ASSERT(xa_audit_query(db, "admin@d.example", 0, 1, 0, &items, &count,
                            &err) == XA_OK);
    T_ASSERT(count == 1);
    xa_audit_entry_list_free(items, count);
    items = NULL;
    count = 0;

    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_rows_pagination_and_permissions() == 0);
    T_ASSERT(case_sanction_row() == 0);
    T_ASSERT(case_limits() == 0);
    return 0;
}
