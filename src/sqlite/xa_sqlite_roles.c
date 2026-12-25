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

xa_status xa__store_role_insert(xa_db *db, const char *name, int64_t *id_out,
                                xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (id_out != NULL) *id_out = 0;
    if (db == NULL || db->conn == NULL || name == NULL || id_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "INSERT INTO roles(name, builtin) VALUES(?1, 0)", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK)
        *id_out = (int64_t)sqlite3_last_insert_rowid(db->conn);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_info(xa_db *db, const char *name, int *found,
                              int64_t *id_out, int *builtin_out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (id_out != NULL) *id_out = 0;
    if (builtin_out != NULL) *builtin_out = 0;
    if (db == NULL || db->conn == NULL || name == NULL ||
        found == NULL || id_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db, "SELECT id, builtin FROM roles WHERE name = ?1",
                         &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *id_out = (int64_t)sqlite3_column_int64(st, 0);
        if (builtin_out != NULL)
            *builtin_out = sqlite3_column_int(st, 1) != 0 ? 1 : 0;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

static void role_grants_free(xa_grant_row_owned *rows, size_t count) {
    if (rows == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(rows[i].grant);
        free(rows[i].scope_role);
    }
    free(rows);
}

static xa_status load_role_grants(xa_db *db, int64_t role_id,
                                  xa_grant_row_owned **out, size_t *count,
                                  xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_grant_row_owned *rows = NULL;
    size_t n = 0;
    size_t cap = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    status = prepare_sql(db,
        "SELECT rg.grant_name, r.name, rg.value "
        "FROM role_grants rg LEFT JOIN roles r ON r.id = rg.scope_role_id "
        "WHERE rg.role_id = ?1 "
        "ORDER BY rg.grant_name, COALESCE(r.name, '')", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto fail;
    }

    for (;;) {
        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        if (n == cap) {
            size_t next_cap = cap == 0 ? 8 : cap * 2;
            xa_grant_row_owned *grown = (xa_grant_row_owned *)realloc(
                rows, next_cap * sizeof *grown);
            if (grown == NULL) {
                xa__seterr(err, XA_NO_MEMORY, "out of memory");
                status = XA_NO_MEMORY;
                goto fail;
            }
            rows = grown;
            cap = next_cap;
        }
        memset(&rows[n], 0, sizeof rows[n]);
        rows[n].grant = dup_column(st, 0);
        if (rows[n].grant == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail_slot;
        }
        if (sqlite3_column_type(st, 1) != SQLITE_NULL) {
            rows[n].scope_role = dup_column(st, 1);
            if (rows[n].scope_role == NULL) {
                xa__seterr(err, XA_NO_MEMORY, "out of memory");
                status = XA_NO_MEMORY;
                goto fail_slot;
            }
        }
        if (sqlite3_column_type(st, 2) != SQLITE_NULL) {
            rows[n].has_value = 1;
            rows[n].value = (int64_t)sqlite3_column_int64(st, 2);
        }
        n++;
    }

    *out = rows;
    *count = n;
    rows = NULL;
    n = 0;
    status = XA_OK;
    goto done;

fail_slot:
    free(rows[n].grant);
    free(rows[n].scope_role);
    rows[n].grant = NULL;
    rows[n].scope_role = NULL;
fail:
done:
    sqlite3_finalize(st);
    role_grants_free(rows, n);
    return status;
}

xa_status xa__store_role_get(xa_db *db, const char *name, xa_role *out,
                             int *found, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;
    int64_t role_id = 0;

    if (found != NULL) *found = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || db->conn == NULL || name == NULL || out == NULL ||
        found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db, "SELECT id, name, builtin FROM roles WHERE name = ?1",
                         &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        role_id = (int64_t)sqlite3_column_int64(st, 0);
        out->name = dup_column(st, 1);
        if (out->name == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto done;
        }
        out->builtin = sqlite3_column_int(st, 2) != 0 ? 1 : 0;
    } else if (rc == SQLITE_DONE) {
        status = XA_OK;
        goto done;
    } else {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }

done:
    sqlite3_finalize(st);
    st = NULL;
    if (status != XA_OK || out->name == NULL) {
        xa_role_free(out);
        return status;
    }
    status = load_role_grants(db, role_id, &out->grants, &out->grant_count, err);
    if (status != XA_OK) {
        xa_role_free(out);
        return status;
    }
    *found = 1;
    return XA_OK;
}

xa_status xa__store_role_list(xa_db *db, xa_role **out, size_t *count,
                              xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_role *items = NULL;
    size_t n = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db, "SELECT id, name, builtin FROM roles ORDER BY name",
                         &st, err);
    if (status != XA_OK) return status;

    for (;;) {
        xa_role role;
        xa_role *grown;
        int64_t role_id;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        memset(&role, 0, sizeof role);
        role_id = (int64_t)sqlite3_column_int64(st, 0);
        role.name = dup_column(st, 1);
        if (role.name == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        role.builtin = sqlite3_column_int(st, 2) != 0 ? 1 : 0;
        status = load_role_grants(db, role_id, &role.grants, &role.grant_count,
                                  err);
        if (status != XA_OK) {
            xa_role_free(&role);
            goto fail;
        }
        grown = (xa_role *)realloc(items, (n + 1) * sizeof *items);
        if (grown == NULL) {
            xa_role_free(&role);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        items = grown;
        items[n] = role;
        n++;
    }
    *out = items;
    *count = n;
    sqlite3_finalize(st);
    return XA_OK;

fail:
    sqlite3_finalize(st);
    xa_role_list_free(items, n);
    return status;
}

xa_status xa__store_role_grants_replace(xa_db *db, int64_t role_id,
                                        const xa__store_role_grant *rows,
                                        size_t count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL || (count > 0 && rows == NULL)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role grant request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "DELETE FROM role_grants WHERE role_id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    sqlite3_finalize(st);
    st = NULL;
    if (status != XA_OK || count == 0) return status;

    status = prepare_sql(db,
        "INSERT INTO role_grants(role_id, grant_name, scope_role_id, value) "
        "VALUES(?1, ?2, ?3, ?4)", &st, err);
    if (status != XA_OK) return status;

    for (size_t i = 0; i < count; i++) {
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
        rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(st, 2, rows[i].grant, -1, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)rows[i].scope_role_id);
        if (rc == SQLITE_OK) {
            if (rows[i].has_value)
                rc = sqlite3_bind_int64(st, 4, (sqlite3_int64)rows[i].value);
            else
                rc = sqlite3_bind_null(st, 4);
        }
        if (rc != SQLITE_OK) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto done;
        }
        status = step_done(db, st, err);
        if (status != XA_OK) goto done;
    }

done:
    sqlite3_finalize(st);
    return status;
}

static xa_status role_exists_query(xa_db *db, const char *sql, int64_t key,
                                   int *exists, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || db->conn == NULL || exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db, sql, &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)key) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *exists = sqlite3_column_int(st, 0) != 0 ? 1 : 0;
    } else {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_has_assignments(xa_db *db, int64_t role_id,
                                         int *exists, xa_error *err) {
    return role_exists_query(db,
        "SELECT EXISTS(SELECT 1 FROM account_roles WHERE role_id = ?1)",
        role_id, exists, err);
}

xa_status xa__store_role_has_scope_refs(xa_db *db, int64_t role_id,
                                        int *exists, xa_error *err) {
    return role_exists_query(db,
        "SELECT EXISTS(SELECT 1 FROM role_grants WHERE scope_role_id = ?1)",
        role_id, exists, err);
}

xa_status xa__store_role_is_default(xa_db *db, const char *name,
                                    int *is_default, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (is_default != NULL) *is_default = 0;
    if (db == NULL || db->conn == NULL || name == NULL || is_default == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT EXISTS(SELECT 1 FROM settings WHERE key = "
        "'registration.default_role' AND value = ?1)", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *is_default = sqlite3_column_int(st, 0) != 0 ? 1 : 0;
    } else {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_has_pending_invites(xa_db *db, int64_t role_id,
                                             int64_t now_ms, int *exists,
                                             xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || db->conn == NULL || exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT EXISTS(SELECT 1 FROM invitations WHERE purpose = 'invite' "
        "AND role_id = ?1 AND redeemed_at IS NULL AND revoked_at IS NULL "
        "AND expires_at > ?2)", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)now_ms);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *exists = sqlite3_column_int(st, 0) != 0 ? 1 : 0;
    } else {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_clear_invite_refs(xa_db *db, int64_t role_id,
                                           xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "UPDATE invitations SET role_id = NULL WHERE role_id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_delete_row(xa_db *db, int64_t role_id, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db, "DELETE FROM roles WHERE id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)role_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(db->conn) != 1) {
        xa__seterr(err, XA_NOT_FOUND, "unknown role");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_unassign_row(xa_db *db, int64_t account_id,
                                      int64_t role_id, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "DELETE FROM account_roles WHERE account_id = ?1 AND role_id = ?2",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)role_id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(db->conn) == 0) {
        xa__seterr(err, XA_NOT_FOUND, "role assignment not found");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}
