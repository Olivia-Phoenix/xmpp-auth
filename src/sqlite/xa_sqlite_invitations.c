#include <stdlib.h>
#include <string.h>

#include "../db_internal.h"
#include "../internal.h"
#include "sqlite3.h"
#include "xa_sqlite.h"

static char *dup_text(const unsigned char *text, size_t len) {
    char *copy = (char *)malloc(len + 1);

    if (copy == NULL) return NULL;
    if (len > 0) memcpy(copy, text, len);
    copy[len] = '\0';
    return copy;
}

static char *dup_column(sqlite3_stmt *st, int col) {
    const unsigned char *text = sqlite3_column_text(st, col);
    int bytes = sqlite3_column_bytes(st, col);

    if (text == NULL) {
        text = (const unsigned char *)"";
        bytes = 0;
    }
    return dup_text(text, bytes > 0 ? (size_t)bytes : 0);
}

static char *dup_str(const char *s) {
    return dup_text((const unsigned char *)s, strlen(s));
}

static xa_status prepare_sql(xa_db *db, const char *sql, sqlite3_stmt **out,
                             xa_error *err) {
    if (sqlite3_prepare_v2(db->conn, sql, -1, out, NULL) != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return XA_OK;
}

static xa_status step_done(xa_db *db, sqlite3_stmt *st, xa_error *err) {
    int rc = sqlite3_step(st);

    if (rc == SQLITE_DONE) return XA_OK;
    if (rc == SQLITE_CONSTRAINT) {
        xa__seterr(err, XA_CONFLICT, "constraint violation");
        return XA_CONFLICT;
    }
    return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
}

static int bind_nullable_text(sqlite3_stmt *st, int index, const char *value) {
    if (value != NULL)
        return sqlite3_bind_text(st, index, value, -1, SQLITE_TRANSIENT);
    return sqlite3_bind_null(st, index);
}

static int bind_nullable_id(sqlite3_stmt *st, int index, int64_t value) {
    if (value > 0) return sqlite3_bind_int64(st, index, (sqlite3_int64)value);
    return sqlite3_bind_null(st, index);
}

void xa__store_invitation_free(xa__store_invitation *row) {
    if (row == NULL) return;
    free(row->role_name);
    free(row->domain);
    free(row->account_jid);
    free(row->issued_by);
    free(row->revoked_by);
    memset(row, 0, sizeof *row);
}

static xa_status read_invitation_row(xa_db *db, sqlite3_stmt *st,
                                     xa__store_invitation *out, int *found,
                                     xa_error *err) {
    int rc = sqlite3_step(st);
    const unsigned char *purpose;
    const unsigned char *state;

    if (rc == SQLITE_DONE) return XA_OK;
    if (rc != SQLITE_ROW)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);

    memset(out, 0, sizeof *out);
    out->id = (int64_t)sqlite3_column_int64(st, 0);
    purpose = sqlite3_column_text(st, 1);
    out->activation = purpose != NULL &&
                      strcmp((const char *)purpose, "activate") == 0;
    if (sqlite3_column_type(st, 2) != SQLITE_NULL)
        out->role_id = (int64_t)sqlite3_column_int64(st, 2);
    if (sqlite3_column_type(st, 3) != SQLITE_NULL) {
        out->role_name = dup_column(st, 3);
        if (out->role_name == NULL) goto nomem;
    }
    out->domain = dup_column(st, 4);
    if (out->domain == NULL) goto nomem;
    if (sqlite3_column_type(st, 5) != SQLITE_NULL)
        out->account_id = (int64_t)sqlite3_column_int64(st, 5);
    if (sqlite3_column_type(st, 6) != SQLITE_NULL) {
        out->account_jid = dup_column(st, 6);
        if (out->account_jid == NULL) goto nomem;
    }
    state = sqlite3_column_text(st, 7);
    out->account_active = state != NULL && strcmp((const char *)state, "active") == 0;
    out->issued_by = dup_column(st, 8);
    if (out->issued_by == NULL) goto nomem;
    out->created_at = (int64_t)sqlite3_column_int64(st, 9);
    out->expires_at = (int64_t)sqlite3_column_int64(st, 10);
    if (sqlite3_column_type(st, 11) != SQLITE_NULL)
        out->redeemed_at = (int64_t)sqlite3_column_int64(st, 11);
    if (sqlite3_column_type(st, 12) != SQLITE_NULL)
        out->redeemed_account_id = (int64_t)sqlite3_column_int64(st, 12);
    if (sqlite3_column_type(st, 13) != SQLITE_NULL)
        out->revoked_at = (int64_t)sqlite3_column_int64(st, 13);
    if (sqlite3_column_type(st, 14) != SQLITE_NULL) {
        out->revoked_by = dup_column(st, 14);
        if (out->revoked_by == NULL) goto nomem;
    }
    *found = 1;
    return XA_OK;

nomem:
    xa__store_invitation_free(out);
    xa__seterr(err, XA_NO_MEMORY, "out of memory");
    return XA_NO_MEMORY;
}

xa_status xa__store_invitation_insert(xa_db *db, int activation,
                                      const uint8_t hash[32], int64_t role_id,
                                      const char *role_name,
                                      const char *domain, int64_t account_id,
                                      const char *issued_by,
                                      int64_t created_at, int64_t expires_at,
                                      xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL || hash == NULL || domain == NULL ||
        issued_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "INSERT INTO invitations(purpose, token_hash, role_id, role_name, "
        "domain, account_id, issued_by, created_at, expires_at) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", &st, err);
    if (status != XA_OK) return status;

    rc = sqlite3_bind_text(st, 1, activation ? "activate" : "invite", -1,
                           SQLITE_STATIC);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_blob(st, 2, hash, 32, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = bind_nullable_id(st, 3, role_id);
    if (rc == SQLITE_OK) rc = bind_nullable_text(st, 4, role_name);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 5, domain, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = bind_nullable_id(st, 6, account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 7, issued_by, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 8, (sqlite3_int64)created_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 9, (sqlite3_int64)expires_at);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_invitation_get_by_id(xa_db *db, int64_t id,
                                         xa__store_invitation *out, int *found,
                                         xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (found != NULL) *found = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || db->conn == NULL || out == NULL || found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT i.id, i.purpose, i.role_id, i.role_name, i.domain, i.account_id, "
        "a.jid, a.state, i.issued_by, i.created_at, i.expires_at, i.redeemed_at, "
        "i.redeemed_account_id, i.revoked_at, i.revoked_by "
        "FROM invitations i LEFT JOIN accounts a ON a.id = i.account_id "
        "WHERE i.id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = read_invitation_row(db, st, out, found, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_invitation_get_by_token(xa_db *db, int activation,
                                            const uint8_t hash[32],
                                            xa__store_invitation *out,
                                            int *found, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || db->conn == NULL || hash == NULL || out == NULL ||
        found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT i.id, i.purpose, i.role_id, i.role_name, i.domain, i.account_id, "
        "a.jid, a.state, i.issued_by, i.created_at, i.expires_at, i.redeemed_at, "
        "i.redeemed_account_id, i.revoked_at, i.revoked_by "
        "FROM invitations i LEFT JOIN accounts a ON a.id = i.account_id "
        "WHERE i.token_hash = ?1 AND i.purpose = ?2", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_blob(st, 1, hash, 32, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, activation ? "activate" : "invite", -1,
                               SQLITE_STATIC);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = read_invitation_row(db, st, out, found, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_invitation_mark_redeemed(xa_db *db, int64_t id,
                                             int64_t account_id,
                                             int64_t redeemed_at,
                                             xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "UPDATE invitations SET redeemed_at = ?1, redeemed_account_id = ?2 "
        "WHERE id = ?3 AND redeemed_at IS NULL AND revoked_at IS NULL",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)redeemed_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(db->conn) != 1) {
        xa__seterr(err, XA_CONFLICT, "invitation is no longer pending");
        status = XA_CONFLICT;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_invitation_mark_revoked(xa_db *db, int64_t id,
                                            int64_t revoked_at,
                                            const char *revoked_by,
                                            xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL || revoked_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "UPDATE invitations SET revoked_at = ?1, revoked_by = ?2 "
        "WHERE id = ?3 AND redeemed_at IS NULL AND revoked_at IS NULL",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)revoked_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, revoked_by, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(db->conn) != 1) {
        xa__seterr(err, XA_CONFLICT, "invitation is no longer pending");
        status = XA_CONFLICT;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_activation_revoke_pending(xa_db *db, int64_t account_id,
                                              int64_t now_ms,
                                              const char *revoked_by,
                                              xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL || revoked_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid activation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "UPDATE invitations SET revoked_at = ?1, revoked_by = ?2 "
        "WHERE purpose = 'activate' AND account_id = ?3 "
        "AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?1",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)now_ms);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, revoked_by, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)account_id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_invitation_list(xa_db *db, const char *domain_or_null,
                                    const char *role_or_null, int pending_only,
                                    const char *issued_by_or_null,
                                    int64_t now_ms, xa_invitation **out,
                                    size_t *count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_invitation *items = NULL;
    size_t n = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid invitation request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT i.id, i.purpose, i.role_name, i.domain, a.jid, i.issued_by, "
        "i.created_at, i.expires_at, i.revoked_at, i.redeemed_at, r.jid "
        "FROM invitations i "
        "LEFT JOIN accounts a ON a.id = i.account_id "
        "LEFT JOIN accounts r ON r.id = i.redeemed_account_id "
        "WHERE (?1 IS NULL OR i.domain = ?1) "
        "AND (?2 IS NULL OR i.role_name = ?2) "
        "AND (?3 = 0 OR (i.redeemed_at IS NULL AND i.revoked_at IS NULL "
        "AND i.expires_at > ?4)) "
        "AND (?5 IS NULL OR i.issued_by = ?5) "
        "ORDER BY i.id", &st, err);
    if (status != XA_OK) return status;

    rc = bind_nullable_text(st, 1, domain_or_null);
    if (rc == SQLITE_OK) rc = bind_nullable_text(st, 2, role_or_null);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(st, 3, pending_only ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 4, (sqlite3_int64)now_ms);
    if (rc == SQLITE_OK) rc = bind_nullable_text(st, 5, issued_by_or_null);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }

    for (;;) {
        xa_invitation *grown;
        xa_invitation *item;
        const unsigned char *purpose;
        int has_revoked;
        int has_redeemed;
        int64_t redeemed_at = 0;
        const char *state;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        grown = (xa_invitation *)realloc(items, (n + 1) * sizeof *grown);
        if (grown == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        items = grown;
        item = &items[n];
        memset(item, 0, sizeof *item);
        n += 1;

        item->id = (int64_t)sqlite3_column_int64(st, 0);
        purpose = sqlite3_column_text(st, 1);
        item->activation = purpose != NULL &&
                           strcmp((const char *)purpose, "activate") == 0;
        if (sqlite3_column_type(st, 2) != SQLITE_NULL) {
            item->role = dup_column(st, 2);
            if (item->role == NULL) goto nomem_slot;
        }
        item->domain = dup_column(st, 3);
        if (item->domain == NULL) goto nomem_slot;
        if (sqlite3_column_type(st, 4) != SQLITE_NULL) {
            item->account_jid = dup_column(st, 4);
            if (item->account_jid == NULL) goto nomem_slot;
        }
        item->issued_by = dup_column(st, 5);
        if (item->issued_by == NULL) goto nomem_slot;
        item->created_at = (int64_t)sqlite3_column_int64(st, 6);
        item->expires_at = (int64_t)sqlite3_column_int64(st, 7);
        has_revoked = sqlite3_column_type(st, 8) != SQLITE_NULL;
        has_redeemed = sqlite3_column_type(st, 9) != SQLITE_NULL;
        if (has_redeemed)
            redeemed_at = (int64_t)sqlite3_column_int64(st, 9);
        if (has_revoked)
            state = "revoked";
        else if (has_redeemed)
            state = "redeemed";
        else if (now_ms < item->expires_at)
            state = "pending";
        else
            state = "expired";
        item->state = dup_str(state);
        if (item->state == NULL) goto nomem_slot;
        item->redeemed_at = has_redeemed ? redeemed_at : 0;
        if (sqlite3_column_type(st, 10) != SQLITE_NULL) {
            item->redeemed_account = dup_column(st, 10);
            if (item->redeemed_account == NULL) goto nomem_slot;
        }
        continue;

nomem_slot:
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        status = XA_NO_MEMORY;
        goto fail;
    }

    *out = items;
    *count = n;
    status = XA_OK;
    goto done;

fail:
    xa_invitation_list_free(items, n);
done:
    sqlite3_finalize(st);
    return status;
}
