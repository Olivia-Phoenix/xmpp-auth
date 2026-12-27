#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "sqlite/xa_sqlite.h"

xa_status xa_auth_scram_lookup(xa_db *db, const char *prepared_localpart,
                              const char *domain_or_null, xa_scram_mech mech,
                              xa_scram_verifier *out, xa_error *err) {
    char domain[XA_DOMAIN_BUF];
    char *default_domain = NULL;
    int default_found = 0;
    int found = 0;
    int active = 0;
    int64_t account_id = 0;
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || !xa__localpart_valid(prepared_localpart) || out == NULL ||
        (mech != XA_SCRAM_SHA_1 && mech != XA_SCRAM_SHA_256)) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, localpart, mechanism and out are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        if (domain_or_null != NULL) {
            status = xa__domain_canonical(domain_or_null, domain, sizeof domain,
                                          err);
        } else {
            status = xa__store_domain_get_default(db, &default_domain,
                                                  &default_found, err);
            if (status == XA_OK && !default_found) {
                xa__seterr(err, XA_NOT_FOUND, "no default domain");
                status = XA_NOT_FOUND;
            } else if (status == XA_OK) {
                if (default_domain == NULL ||
                    strlen(default_domain) >= sizeof domain) {
                    xa__seterr(err, XA_UNAVAILABLE,
                               "invalid stored default domain");
                    status = XA_UNAVAILABLE;
                } else {
                    memcpy(domain, default_domain, strlen(default_domain) + 1);
                }
            }
        }
        if (status == XA_OK)
            status = xa__store_auth_account_by_localpart(
                db, domain, prepared_localpart, &found, &account_id, &active,
                err);
        if (status == XA_OK && !found) {
            xa__seterr(err, XA_NOT_FOUND, "unknown account");
            status = XA_NOT_FOUND;
        }
        if (status == XA_OK && !active) {
            xa__seterr(err, XA_DISABLED, "account is disabled");
            status = XA_DISABLED;
        }
        if (status == XA_OK) {
            status = xa__store_auth_scram_load(db, account_id, mech, out,
                                               &found, err);
            if (status == XA_OK && !found) {
                xa__seterr(err, XA_NOT_FOUND, "unknown scram credential");
                status = XA_NOT_FOUND;
            }
        }
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) memset(out, 0, sizeof *out);
        } else {
            memset(out, 0, sizeof *out);
            xa__tx_rollback(db);
        }
    }
    free(default_domain);
    xa__db_unlock(db);
    return status;
}

xa_status xa_auth_external_check(xa_db *db, const char *authzid,
                                 const xa_cert_identity *identity, int *allowed,
                                 xa_error *err) {
    char canon[XA_JID_BUF];
    char cert_jid[XA_JID_BUF];
    char cert_domain[XA_DOMAIN_BUF];
    xa_status status;
    int found = 0;
    int active = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (allowed != NULL) *allowed = 0;
    if (db == NULL || authzid == NULL || identity == NULL || allowed == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, authzid, identity and allowed are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        if (xa__jid_canonical(authzid, canon, sizeof canon, NULL, 0, NULL, 0,
                              NULL) == XA_OK) {
            status = xa__store_auth_account_by_jid(db, canon, &found,
                                                    &account_id, &active, err);
            if (status == XA_OK && found && active) {
                if (identity->jid != NULL) {
                    /* XmppAddr takes strict precedence: no explicit binding
                     * is consulted even when the CN matches one. Both sides
                     * are canonical bare JIDs. */
                    if (xa__jid_canonical(identity->jid, cert_jid,
                                          sizeof cert_jid, NULL, 0, NULL, 0,
                                          NULL) == XA_OK)
                        *allowed = strcmp(cert_jid, canon) == 0 ? 1 : 0;
                } else if (identity->cn != NULL && identity->domain != NULL &&
                           xa__domain_canonical(identity->domain, cert_domain,
                                                sizeof cert_domain, NULL) ==
                               XA_OK) {
                    int exists = 0;

                    status = xa__store_auth_cert_binding_exists(
                        db, account_id, identity->cn, cert_domain, &exists, err);
                    if (status == XA_OK && exists) *allowed = 1;
                }
            }
        }
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) *allowed = 0;
        } else {
            *allowed = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

xa_status xa_auth_bind_check(xa_db *db, const char *bare_jid, int *allowed,
                             xa_error *err) {
    char canon[XA_JID_BUF];
    xa_status status;
    int found = 0;
    int active = 0;
    int64_t account_id = 0;

    if (err != NULL) xa_error_clear(err);
    if (allowed != NULL) *allowed = 0;
    if (db == NULL || bare_jid == NULL || allowed == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, bare JID and allowed are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        if (xa__jid_canonical(bare_jid, canon, sizeof canon, NULL, 0, NULL, 0,
                              NULL) == XA_OK) {
            status = xa__store_auth_account_by_jid(db, canon, &found,
                                                    &account_id, &active, err);
            if (status == XA_OK && found && active) *allowed = 1;
        }
        if (status == XA_OK)
            status = xa__tx_commit(db, err);
        if (status != XA_OK) {
            *allowed = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

xa_status xa_has_active_admin(xa_db *db, int *has_admin, xa_error *err) {
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (has_admin != NULL) *has_admin = 0;
    if (db == NULL || has_admin == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database and has_admin are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__store_has_active_admin(db, has_admin, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) *has_admin = 0;
        } else {
            *has_admin = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}

xa_status xa_account_exists(xa_db *db, const char *bare_jid, int *exists,
                            xa_error *err) {
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (exists != NULL) *exists = 0;
    if (db == NULL || bare_jid == NULL || exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, bare JID and exists are required");
        return XA_INVALID_ARGUMENT;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__store_account_is_active(db, bare_jid, exists, err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) *exists = 0;
        } else {
            *exists = 0;
            xa__tx_rollback(db);
        }
    }
    xa__db_unlock(db);
    return status;
}
