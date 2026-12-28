#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fixture.h"
#include "scram.h"
#include "test_util.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

static int seed_auth_helpers(xa_db *db, void *ctx) {
    xa_error err;

    (void)ctx;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@d.example", "pw", 1000, &err) != XA_OK)
        return 1;
    if (xa_domain_add(db, "admin@d.example", "b.example", 1001, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "alice@d.example", NULL,
                          "pencil", 1010, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "alice@b.example", NULL,
                          "other", 1011, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "bob@d.example", NULL, "pw",
                          1012, &err) != XA_OK)
        return 1;
    if (xa_account_create(db, "admin@d.example", "off@d.example", NULL, "pw",
                          1013, &err) != XA_OK)
        return 1;
    if (xa_account_disable(db, "admin@d.example", "off@d.example", 1014,
                           &err) != XA_OK)
        return 1;
    return 0;
}

static int setup_store(const char *name, char *path, size_t cap, xa_db **db) {
    xa_test_path(name, path, cap);
    T_ASSERT(xa_test_open_templated(name, "auth_helpers", seed_auth_helpers,
                                    NULL, db) == XA_OK);
    return 0;
}

static int verifier_matches(const xa_scram_verifier *v, const char *password,
                            xa_scram_mech mech) {
    xa_scram_verifier expect;
    xa_error err;

    xa_error_clear(&err);
    T_ASSERT(xa__scram_derive(password, mech, v->salt, v->iterations, &expect,
                              &err) == XA_OK);
    T_ASSERT(v->mech == mech);
    T_ASSERT(v->iterations == 4096);
    T_ASSERT(v->salt_len == 16);
    T_ASSERT(expect.salt_len == v->salt_len);
    T_ASSERT(memcmp(expect.salt, v->salt, 16) == 0);
    T_ASSERT(expect.stored_key_len == v->stored_key_len);
    T_ASSERT(expect.server_key_len == v->server_key_len);
    T_ASSERT(memcmp(expect.stored_key, v->stored_key, v->stored_key_len) == 0);
    T_ASSERT(memcmp(expect.server_key, v->server_key, v->server_key_len) == 0);
    return 0;
}

static int case_scram_lookup(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_scram_verifier v256;
    xa_scram_verifier v1;
    xa_scram_verifier vb;
    xa_scram_verifier v2;
    xa_scram_verifier expect;
    unsigned char old_stored[32];

    T_ASSERT(setup_store("auth_helpers_scram", path, sizeof path, &db) == 0);

    /* SHA-256 on the default domain. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_256, &v256,
                                  &err) == XA_OK);
    T_ASSERT(err.code == XA_OK);
    T_ASSERT(verifier_matches(&v256, "pencil", XA_SCRAM_SHA_256) == 0);
    T_ASSERT(v256.stored_key_len == 32);
    T_ASSERT(v256.server_key_len == 32);

    /* SHA-1 on the default domain, with an independent salt. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_1, &v1,
                                  &err) == XA_OK);
    T_ASSERT(verifier_matches(&v1, "pencil", XA_SCRAM_SHA_1) == 0);
    T_ASSERT(v1.stored_key_len == 20);
    T_ASSERT(v1.server_key_len == 20);
    T_ASSERT(memcmp(v1.salt, v256.salt, 16) != 0);

    /* Explicit domain picks the other alice. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", "b.example", XA_SCRAM_SHA_256,
                                  &vb, &err) == XA_OK);
    T_ASSERT(verifier_matches(&vb, "other", XA_SCRAM_SHA_256) == 0);
    T_ASSERT(memcmp(vb.stored_key, v256.stored_key, 32) != 0);
    T_ASSERT(memcmp(vb.salt, v256.salt, 16) != 0);

    /* Unknown localpart, unknown domain, disabled account. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "nobody", NULL, XA_SCRAM_SHA_256, &v2,
                                  &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", "nope.example",
                                  XA_SCRAM_SHA_256, &v2, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "off", NULL, XA_SCRAM_SHA_256, &v2,
                                  &err) == XA_DISABLED);
    T_ASSERT(err.code == XA_DISABLED);

    /* Invalid mechanism and arguments. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, (xa_scram_mech)0, &v2,
                                  &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, (xa_scram_mech)99, &v2,
                                  &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, NULL, NULL, XA_SCRAM_SHA_256, &v2,
                                  &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "", NULL, XA_SCRAM_SHA_256, &v2, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_256, NULL,
                                  &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(NULL, "alice", NULL, XA_SCRAM_SHA_256, &v2,
                                  &err) == XA_INVALID_ARGUMENT);

    /* Changing the password changes both verifiers. */
    memcpy(old_stored, v256.stored_key, sizeof old_stored);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "admin@d.example", "alice@d.example",
                                     "changedpw", 1100, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_256, &v2,
                                  &err) == XA_OK);
    T_ASSERT(verifier_matches(&v2, "changedpw", XA_SCRAM_SHA_256) == 0);
    T_ASSERT(memcmp(v2.stored_key, old_stored, sizeof old_stored) != 0);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_1, &v2,
                                  &err) == XA_OK);
    T_ASSERT(verifier_matches(&v2, "changedpw", XA_SCRAM_SHA_1) == 0);

    /* Old password no longer derives the stored key (same mechanism as v2). */
    xa_error_clear(&err);
    T_ASSERT(xa__scram_derive("pencil", v2.mech, v2.salt, v2.iterations, &expect,
                              &err) == XA_OK);
    T_ASSERT(memcmp(expect.stored_key, v2.stored_key, v2.stored_key_len) != 0);

    xa_close(db);
    return 0;
}

static int case_scram_no_default_domain(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    xa_scram_verifier v;

    xa_test_path("auth_helpers_nodefault", path, sizeof path);
    T_ASSERT(xa_test_open("auth_helpers_nodefault", &db) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_256, &v,
                                  &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_scram_lookup(db, "alice", "d.example", XA_SCRAM_SHA_256,
                                  &v, &err) == XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);
    xa_close(db);
    return 0;
}

static int external_case(xa_db *db, const char *authzid,
                         const xa_cert_identity *identity, int want,
                         const char *label) {
    xa_error err;
    int allowed = -1;

    xa_error_clear(&err);
    if (xa_auth_external_check(db, authzid, identity, &allowed, &err) != XA_OK) {
        fprintf(stderr, "external case %s: not XA_OK\n", label);
        return 1;
    }
    if (err.code != XA_OK) {
        fprintf(stderr, "external case %s: error set on success\n", label);
        return 1;
    }
    if (allowed != want) {
        fprintf(stderr, "external case %s: allowed %d want %d\n", label,
                allowed, want);
        return 1;
    }
    return 0;
}

static int case_external_check(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int allowed = 7;
    static const xa_cert_identity by_jid = {
        "alice@d.example", "d.example", NULL
    };
    static const xa_cert_identity by_jid_bob = {
        "bob@d.example", "d.example", NULL
    };
    static const xa_cert_identity by_cn = {
        NULL, "d.example", "alice-laptop"
    };
    static const xa_cert_identity precedence = {
        "bob@d.example", "d.example", "alice-laptop"
    };
    static const xa_cert_identity no_domain = {
        NULL, NULL, "alice-laptop"
    };
    static const xa_cert_identity no_cn = {
        NULL, "d.example", NULL
    };
    static const xa_cert_identity wrong_domain = {
        NULL, "other.example", "alice-laptop"
    };
    static const xa_cert_identity off_jid = {
        "off@d.example", "d.example", NULL
    };
    static const xa_cert_identity off_cn = {
        NULL, "d.example", "off-cn"
    };
    static const xa_cert_identity ghost_jid = {
        "ghost@d.example", "d.example", NULL
    };
    static const xa_cert_identity by_jid_mixed = {
        "alice@D.Example", "D.EXAMPLE", NULL
    };
    static const xa_cert_identity by_cn_mixed = {
        NULL, "D.EXAMPLE", "alice-laptop"
    };
    static const xa_cert_identity idn_jid = {
        "alice@xn--bcher-kva.example", "xn--bcher-kva.example", NULL
    };
    static const xa_cert_identity idn_cn = {
        NULL, "B\xC3\x9C" "CHER.EXAMPLE", "alice-idn"
    };
    static const xa_cert_identity idn_cn_alabel = {
        NULL, "xn--bcher-kva.example", "alice-idn"
    };
    static const xa_cert_identity idn_cn_wrong = {
        NULL, "other.example", "alice-idn"
    };

    T_ASSERT(setup_store("auth_helpers_external", path, sizeof path, &db) == 0);
    xa_error_clear(&err);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "alice@d.example",
                                  "alice-laptop", "d.example", 1100, &err) ==
             XA_OK);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example", "off@d.example",
                                  "off-cn", "d.example", 1101, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_domain_add(db, "admin@d.example", "B\xC3\x9C" "cher.Example",
                           1102, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_create(db, "admin@d.example",
                               "alice@xn--bcher-kva.example", NULL, "pencil",
                               1103, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_bind_cert(db, "admin@d.example",
                                  "alice@b\xC3\xBC" "cher.example",
                                  "alice-idn", "XN--BCHER-KVA.EXAMPLE", 1104,
                                  &err) == XA_OK);

    /* XmppAddr match and explicit CN binding match. */
    T_ASSERT(external_case(db, "alice@d.example", &by_jid, 1, "jid") == 0);
    T_ASSERT(external_case(db, "alice@d.example", &by_cn, 1, "cn") == 0);

    /* Certificate identity strings are canonicalized before comparison. */
    T_ASSERT(external_case(db, "alice@d.example", &by_jid_mixed, 1,
                           "jid mixed case") == 0);
    T_ASSERT(external_case(db, "alice@d.example", &by_cn_mixed, 1,
                           "cn mixed-case domain") == 0);
    T_ASSERT(external_case(db, "alice@D.Example", &by_jid, 1,
                           "mixed-case authzid") == 0);

    /* A-label/U-label equivalence for IDN account, authzid and binding. */
    T_ASSERT(external_case(db, "alice@b\xC3\xBC" "cher.example", &idn_jid,
                           1, "idn jid u-label authzid") == 0);
    T_ASSERT(external_case(db, "alice@xn--bcher-kva.example", &idn_cn, 1,
                           "idn cn u-label identity") == 0);
    T_ASSERT(external_case(db, "alice@b\xC3\xBC" "cher.example",
                           &idn_cn_alabel, 1,
                           "idn cn a-label identity") == 0);
    T_ASSERT(external_case(db, "alice@b\xC3\xBC" "cher.example",
                           &idn_cn_wrong, 0, "idn wrong domain") == 0);

    /* XmppAddr takes strict precedence: a mismatched JID denies even when the
     * CN matches an explicit binding, and a matching JID does not help another
     * account. */
    T_ASSERT(external_case(db, "alice@d.example", &precedence, 0,
                           "precedence") == 0);
    T_ASSERT(external_case(db, "bob@d.example", &by_jid, 0,
                           "jid other account") == 0);
    T_ASSERT(external_case(db, "bob@d.example", &by_jid_bob, 1,
                           "bob jid") == 0);
    T_ASSERT(external_case(db, "bob@d.example", &by_cn, 0,
                           "cn other account") == 0);

    /* CN route needs both CN and domain. */
    T_ASSERT(external_case(db, "alice@d.example", &no_domain, 0,
                           "no domain") == 0);
    T_ASSERT(external_case(db, "alice@d.example", &no_cn, 0, "no cn") == 0);
    T_ASSERT(external_case(db, "alice@d.example", &wrong_domain, 0,
                           "wrong domain") == 0);

    /* Disabled and unknown accounts deny without error. */
    T_ASSERT(external_case(db, "off@d.example", &off_jid, 0,
                           "disabled jid") == 0);
    T_ASSERT(external_case(db, "off@d.example", &off_cn, 0,
                           "disabled cn") == 0);
    T_ASSERT(external_case(db, "ghost@d.example", &ghost_jid, 0,
                           "unknown account") == 0);
    T_ASSERT(external_case(db, "ghost@d.example", &by_cn, 0,
                           "unknown account cn") == 0);

    /* Malformed authzid or unknown domain denies without error. */
    T_ASSERT(external_case(db, "notajid", &by_jid, 0, "malformed") == 0);
    T_ASSERT(external_case(db, "", &by_jid, 0, "empty") == 0);
    T_ASSERT(external_case(db, "a@b@c", &by_jid, 0, "two at") == 0);
    T_ASSERT(external_case(db, "alice@nope.example", &by_jid, 0,
                           "unknown domain") == 0);

    /* Argument validation. */
    xa_error_clear(&err);
    T_ASSERT(xa_auth_external_check(db, "alice@d.example", NULL, &allowed,
                                    &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_external_check(db, "alice@d.example", &by_jid, NULL,
                                    &err) == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_external_check(db, NULL, &by_jid, &allowed, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_external_check(NULL, "alice@d.example", &by_jid, &allowed,
                                    &err) == XA_INVALID_ARGUMENT);

    xa_close(db);
    return 0;
}

static int bind_case(xa_db *db, const char *jid, int want, const char *label) {
    xa_error err;
    int allowed = -1;

    xa_error_clear(&err);
    if (xa_auth_bind_check(db, jid, &allowed, &err) != XA_OK) {
        fprintf(stderr, "bind case %s: not XA_OK\n", label);
        return 1;
    }
    if (err.code != XA_OK) {
        fprintf(stderr, "bind case %s: error set on success\n", label);
        return 1;
    }
    if (allowed != want) {
        fprintf(stderr, "bind case %s: allowed %d want %d\n", label, allowed,
                want);
        return 1;
    }
    return 0;
}

static int case_bind_check(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int allowed = 7;

    T_ASSERT(setup_store("auth_helpers_bind", path, sizeof path, &db) == 0);

    T_ASSERT(bind_case(db, "alice@d.example", 1, "active") == 0);
    T_ASSERT(bind_case(db, "admin@d.example", 1, "admin") == 0);
    T_ASSERT(bind_case(db, "off@d.example", 0, "disabled") == 0);
    T_ASSERT(bind_case(db, "ghost@d.example", 0, "unknown") == 0);
    T_ASSERT(bind_case(db, "bad", 0, "malformed") == 0);
    T_ASSERT(bind_case(db, "", 0, "empty") == 0);
    T_ASSERT(bind_case(db, "a@b@c", 0, "two at") == 0);
    T_ASSERT(bind_case(db, "@d.example", 0, "no localpart") == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_auth_bind_check(db, "alice@d.example", NULL, &err) ==
             XA_INVALID_ARGUMENT);
    T_ASSERT(err.code == XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_bind_check(db, NULL, &allowed, &err) ==
             XA_INVALID_ARGUMENT);
    xa_error_clear(&err);
    T_ASSERT(xa_auth_bind_check(NULL, "alice@d.example", &allowed, &err) ==
             XA_INVALID_ARGUMENT);

    xa_close(db);
    return 0;
}

int main(void) {
    T_ASSERT(case_scram_lookup() == 0);
    T_ASSERT(case_scram_no_default_domain() == 0);
    T_ASSERT(case_external_check() == 0);
    T_ASSERT(case_bind_check() == 0);
    return 0;
}
