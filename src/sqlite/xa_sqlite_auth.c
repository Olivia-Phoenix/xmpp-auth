#include <string.h>

#include "../db_internal.h"
#include "../internal.h"
#include "../scram.h"
#include "xa_sqlite_internal.h"
#include "xa_sqlite.h"
#include "xa_sqlite_util.h"

static int column_is_active(sqlite3_stmt *st, int col) {
    const unsigned char *state = sqlite3_column_text(st, col);

    return state != NULL && strcmp((const char *)state, "active") == 0;
}

xa_status xa__store_auth_account_by_localpart(xa_db *db, const char *domain,
                                              const char *localpart, int *found,
                                              int64_t *account_id, int *active,
                                              xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (account_id != NULL) *account_id = 0;
    if (active != NULL) *active = 0;
    if (db == NULL || xa__db_conn(db) == NULL || domain == NULL ||
        localpart == NULL || found == NULL || account_id == NULL ||
        active == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid auth request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT id, state FROM accounts WHERE domain = ?1 AND localpart = ?2",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, domain, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, localpart, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *account_id = (int64_t)sqlite3_column_int64(st, 0);
        *active = column_is_active(st, 1) ? 1 : 0;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_auth_account_by_jid(xa_db *db, const char *jid, int *found,
                                        int64_t *account_id, int *active,
                                        xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (account_id != NULL) *account_id = 0;
    if (active != NULL) *active = 0;
    if (db == NULL || xa__db_conn(db) == NULL || jid == NULL || found == NULL ||
        account_id == NULL || active == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid auth request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT id, state FROM accounts WHERE jid = ?1",
                         &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, jid, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *account_id = (int64_t)sqlite3_column_int64(st, 0);
        *active = column_is_active(st, 1) ? 1 : 0;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_auth_scram_load(xa_db *db, int64_t account_id,
                                    xa_scram_mech mech,
                                    xa_scram_verifier *out, int *found,
                                    xa_error *err) {
    const char *mech_name = NULL;
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;
    size_t key_len;

    if (found != NULL) *found = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || xa__db_conn(db) == NULL || out == NULL || found == NULL ||
        xa__scram_mech_name(mech, &mech_name) != 0 || mech_name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid scram request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT salt, iterations, stored_key, server_key "
        "FROM scram_credentials WHERE account_id = ?1 AND mechanism = ?2",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, mech_name, -1, SQLITE_STATIC);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const void *salt = sqlite3_column_blob(st, 0);
        int salt_bytes = sqlite3_column_bytes(st, 0);
        int64_t iterations = (int64_t)sqlite3_column_int64(st, 1);
        const void *stored = sqlite3_column_blob(st, 2);
        int stored_bytes = sqlite3_column_bytes(st, 2);
        const void *server = sqlite3_column_blob(st, 3);
        int server_bytes = sqlite3_column_bytes(st, 3);

        key_len = mech == XA_SCRAM_SHA_1 ? 20 : 32;
        if (salt == NULL || salt_bytes != XA_SCRAM_SALT_LEN || iterations < 1 ||
            iterations > 0xFFFFFFFFLL || stored == NULL ||
            (size_t)stored_bytes != key_len || server == NULL ||
            (size_t)server_bytes != key_len) {
            xa__seterr(err, XA_UNAVAILABLE, "invalid stored scram credential");
            status = XA_UNAVAILABLE;
            goto done;
        }
        memset(out, 0, sizeof *out);
        out->mech = mech;
        memcpy(out->salt, salt, XA_SCRAM_SALT_LEN);
        out->salt_len = XA_SCRAM_SALT_LEN;
        out->iterations = (uint32_t)iterations;
        memcpy(out->stored_key, stored, key_len);
        out->stored_key_len = key_len;
        memcpy(out->server_key, server, key_len);
        out->server_key_len = key_len;
        *found = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_auth_cert_binding_exists(xa_db *db, int64_t account_id,
                                             const char *cn, const char *domain,
                                             int *exists, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || xa__db_conn(db) == NULL || cn == NULL || domain == NULL ||
        exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid auth request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT 1 FROM cert_bindings WHERE account_id = ?1 AND cn = ?2 "
        "AND domain = ?3", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, cn, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, domain, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *exists = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_has_active_admin(xa_db *db, int *has_admin,
                                     xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (has_admin != NULL) *has_admin = 0;
    if (db == NULL || xa__db_conn(db) == NULL || has_admin == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid admin request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT 1 FROM accounts WHERE admin = 1 AND state = 'active' LIMIT 1",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *has_admin = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_is_active(xa_db *db, const char *bare_jid,
                                      int *exists, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || xa__db_conn(db) == NULL || bare_jid == NULL ||
        exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account lookup");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT 1 FROM accounts WHERE jid = ?1 AND state = 'active' LIMIT 1",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, bare_jid, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *exists = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}
