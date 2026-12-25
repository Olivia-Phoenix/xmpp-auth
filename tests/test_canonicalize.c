#include <stdio.h>
#include <string.h>

#include "authz.h"
#include "fixture.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static int case_domain(void) {
    char out[XA_DOMAIN_BUF];
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("B\xC3\x9C" "CHER.Example.", out,
                                  sizeof out, &err) == XA_OK);
    T_ASSERT(strcmp(out, "b\xC3\xBC" "cher.example") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("xn--bcher-kva.de", out, sizeof out,
                                  &err) == XA_OK);
    T_ASSERT(strcmp(out, "b\xC3\xBC" "cher.de") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("Example.COM", NULL, 0, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("a_b.example", out, sizeof out, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("a..b", out, sizeof out, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("\xC3", out, sizeof out, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa__domain_canonical("xn--a.example", out, sizeof out, &err) ==
             XA_INVALID_ARGUMENT);
    return 0;
}

static int case_jid(void) {
    char jid[XA_JID_BUF];
    char local[XA_LOCALPART_BUF];
    char domain[XA_DOMAIN_BUF];
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("Alice@B\xC3\x9C" "CHER.Example", jid,
                               sizeof jid, local, sizeof local, domain,
                               sizeof domain, &err) == XA_OK);
    T_ASSERT(strcmp(jid, "alice@b\xC3\xBC" "cher.example") == 0);
    T_ASSERT(strcmp(local, "alice") == 0);
    T_ASSERT(strcmp(domain, "b\xC3\xBC" "cher.example") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("alice@xn--bcher-kva.example", jid,
                               sizeof jid, local, sizeof local, domain,
                               sizeof domain, &err) == XA_OK);
    T_ASSERT(strcmp(jid, "alice@b\xC3\xBC" "cher.example") == 0);
    T_ASSERT(strcmp(local, "alice") == 0);
    T_ASSERT(strcmp(domain, "b\xC3\xBC" "cher.example") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("Alice@B\xC3\x9C" "CHER.Example", NULL, 0,
                               NULL, 0, NULL, 0, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("a&b@d.example", jid, sizeof jid, local,
                               sizeof local, domain, sizeof domain,
                               &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("foo bar@example.com", jid, sizeof jid, local,
                               sizeof local, domain, sizeof domain,
                               &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa__jid_canonical("alice@d.example/phone", jid, sizeof jid,
                               local, sizeof local, domain, sizeof domain,
                               &err) == XA_INVALID_ARGUMENT);
    return 0;
}

static int case_localpart(void) {
    T_ASSERT(xa__localpart_valid("alice") == 1);
    T_ASSERT(xa__localpart_valid("Alice") == 0);
    T_ASSERT(xa__localpart_valid("a&b") == 0);
    T_ASSERT(xa__localpart_valid("alice ") == 0);
    T_ASSERT(xa__localpart_valid("foo bar") == 0);
    return 0;
}

static int case_integration(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_domain *domains = NULL;
    size_t count = 0;
    size_t i;
    int found = 0;
    xa_account_info info;

    xa_test_path("canonicalize_idn", path, sizeof path);
    T_ASSERT(xa_test_open("canonicalize_idn", &db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_bootstrap(db, "admin@d.example", "pw", 100, &err) == XA_OK);

    xa_error_clear(&err);
    T_ASSERT(xa_domain_add(db, "admin@d.example", "B\xC3\x9C" "cher.Example",
                           110, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_domains_list(db, &domains, &count, &err) == XA_OK);
    for (i = 0; i < count; i++) {
        if (strcmp(domains[i].name, "b\xC3\xBC" "cher.example") == 0) {
            found = 1;
        }
    }
    T_ASSERT(found == 1);
    xa_domain_list_free(domains, count);

    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "admin@d.example",
                               "alice@xn--bcher-kva.example", NULL, "pencil",
                               120, &err) == XA_OK);
    memset(&info, 0, sizeof info);
    xa_error_clear(&err);
    T_ASSERT(xa_account_get(db, "admin@d.example",
                            "alice@B\xC3\x9C" "CHER.example", 130, &info,
                            &err) == XA_OK);
    T_ASSERT(strcmp(info.jid, "alice@b\xC3\xBC" "cher.example") == 0);
    xa_account_info_free(&info);

    xa_error_clear(&err);
    T_ASSERT(xa_domain_add(db, "admin@d.example", "a_b.example", 140, &err) ==
             XA_INVALID_ARGUMENT);
    xa_close(db);
    return 0;
}

int main(void) {
    int failures = 0;

    failures += case_domain() != 0;
    failures += case_jid() != 0;
    failures += case_localpart() != 0;
    failures += case_integration() != 0;
    if (failures != 0) {
        fprintf(stderr, "xa_canonicalize failures: %d\n", failures);
        return 1;
    }
    puts("xa_canonicalize ok");
    return 0;
}
