#include <errno.h>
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

xa_status xa__store_policy_account(xa_db *db, const char *bare_jid,
    int *found, int64_t *account_id, int *active, int *admin, xa_error *err) {
    sqlite3_stmt *st = NULL;
    int rc;

    if (found != NULL) *found = 0;
    if (account_id != NULL) *account_id = 0;
    if (active != NULL) *active = 0;
    if (admin != NULL) *admin = 0;
    if (db == NULL || db->conn == NULL || bare_jid == NULL ||
        found == NULL || account_id == NULL || active == NULL || admin == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy account request");
        return XA_INVALID_ARGUMENT;
    }

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT id, state, admin FROM accounts WHERE jid = ?1",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_bind_text(st, 1, bare_jid, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        xa_status status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *state = sqlite3_column_text(st, 1);
        *found = 1;
        *account_id = (int64_t)sqlite3_column_int64(st, 0);
        *active = state != NULL && strcmp((const char *)state, "active") == 0;
        *admin = sqlite3_column_int(st, 2) != 0;
    } else if (rc != SQLITE_DONE) {
        xa_status status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    sqlite3_finalize(st);
    return XA_OK;
}

xa_status xa__store_policy_setting_bool(xa_db *db, const char *key,
    int *out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    int rc;

    if (out != NULL) *out = 0;
    if (db == NULL || db->conn == NULL || key == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy setting request");
        return XA_INVALID_ARGUMENT;
    }

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT value FROM settings WHERE key = ?1", -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        xa_status status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *value = sqlite3_column_text(st, 0);
        *out = value != NULL && strcmp((const char *)value, "true") == 0;
    } else if (rc != SQLITE_DONE) {
        xa_status status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    sqlite3_finalize(st);
    return XA_OK;
}

xa_status xa__store_policy_setting_int(xa_db *db, const char *key,
    int *present, int64_t *out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status = XA_OK;
    int rc;

    if (present != NULL) *present = 0;
    if (out != NULL) *out = 0;
    if (db == NULL || db->conn == NULL || key == NULL ||
        present == NULL || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy setting request");
        return XA_INVALID_ARGUMENT;
    }

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT value FROM settings WHERE key = ?1", -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        sqlite3_finalize(st);
        return status;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *raw = sqlite3_column_text(st, 0);
        const char *text = raw != NULL ? (const char *)raw : "";
        char *end = NULL;
        long long parsed;

        errno = 0;
        parsed = strtoll(text, &end, 10);
        if (errno != 0 || end == text || *end != '\0') {
            xa__seterr(err, XA_UNAVAILABLE, "invalid integer setting value");
            status = XA_UNAVAILABLE;
        } else {
            *present = 1;
            *out = (int64_t)parsed;
        }
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}

void xa__store_policy_grants_free(xa__store_grant_row *rows, size_t count) {
    if (rows == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(rows[i].grant);
        free(rows[i].scope_role);
    }
    free(rows);
}

xa_status xa__store_policy_grants(xa_db *db, int64_t account_id,
    xa__store_grant_row **out, size_t *count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa__store_grant_row *rows = NULL;
    size_t n = 0;
    size_t cap = 0;
    xa_status status = XA_OK;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy grant request");
        return XA_INVALID_ARGUMENT;
    }

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT rg.grant_name, r.name, rg.value "
        "FROM role_grants rg "
        "JOIN account_roles ar ON ar.role_id = rg.role_id "
        "LEFT JOIN roles r ON r.id = rg.scope_role_id "
        "WHERE ar.account_id = ?1 "
        "ORDER BY rg.grant_name, r.name, rg.scope_role_id",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }

    for (;;) {
        xa__store_grant_row row;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto done;
        }
        if (n == cap) {
            size_t next_cap = cap == 0 ? 8 : cap * 2;
            xa__store_grant_row *grown = (xa__store_grant_row *)realloc(
                rows, next_cap * sizeof *grown);
            if (grown == NULL) {
                xa__seterr(err, XA_NO_MEMORY, "out of memory");
                status = XA_NO_MEMORY;
                goto done;
            }
            rows = grown;
            cap = next_cap;
        }
        memset(&row, 0, sizeof row);
        row.grant = dup_column(st, 0);
        if (row.grant == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto done;
        }
        if (sqlite3_column_type(st, 1) != SQLITE_NULL) {
            row.scope_role = dup_column(st, 1);
            if (row.scope_role == NULL) {
                free(row.grant);
                xa__seterr(err, XA_NO_MEMORY, "out of memory");
                status = XA_NO_MEMORY;
                goto done;
            }
        }
        if (sqlite3_column_type(st, 2) != SQLITE_NULL) {
            row.has_value = 1;
            row.value = (int64_t)sqlite3_column_int64(st, 2);
        }
        rows[n++] = row;
    }

    *out = rows;
    *count = n;
    rows = NULL;
    n = 0;

done:
    sqlite3_finalize(st);
    xa__store_policy_grants_free(rows, n);
    return status;
}

void xa__store_policy_overlays_free(xa__store_overlay *overlays, size_t count) {
    if (overlays == NULL) return;
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < overlays[i].deny_count; j++)
            free(overlays[i].deny[j]);
        free(overlays[i].deny);
        for (size_t j = 0; j < overlays[i].limit_count; j++)
            free(overlays[i].limits[j].grant);
        free(overlays[i].limits);
        for (size_t j = 0; j < overlays[i].room_count; j++)
            free(overlays[i].rooms[j]);
        free(overlays[i].rooms);
    }
    free(overlays);
}

static int append_string(char ***items, size_t *count, char *value) {
    char **grown = (char **)realloc(*items, (*count + 1) * sizeof *grown);
    if (grown == NULL) return 0;
    *items = grown;
    (*items)[*count] = value;
    *count += 1;
    return 1;
}

static int append_cap(xa__store_limit_cap **items, size_t *count,
                      xa__store_limit_cap value) {
    xa__store_limit_cap *grown = (xa__store_limit_cap *)realloc(
        *items, (*count + 1) * sizeof *grown);
    if (grown == NULL) return 0;
    *items = grown;
    (*items)[*count] = value;
    *count += 1;
    return 1;
}

xa_status xa__store_policy_overlays(xa_db *db, int64_t account_id,
    xa__store_overlay **out, size_t *count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa__store_overlay *overlays = NULL;
    size_t n = 0;
    size_t current = 0;
    int have_current = 0;
    int64_t current_id = 0;
    xa_status status = XA_OK;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid policy overlay request");
        return XA_INVALID_ARGUMENT;
    }

    rc = sqlite3_prepare_v2(db->conn,
        "SELECT o.id, o.room_allowlist_active, COALESCE(s.expires_at, 0), "
        "e.kind, e.grant_name, e.value, e.room_jid "
        "FROM overlays o "
        "LEFT JOIN sanctions s ON s.id = o.sanction_id "
        "LEFT JOIN overlay_entries e ON e.overlay_id = o.id "
        "WHERE o.account_id = ?1 "
        "AND (o.sanction_id IS NULL "
        "     OR (s.account_id = ?1 AND s.lifted_at IS NULL)) "
        "ORDER BY CASE WHEN o.sanction_id IS NULL THEN 0 ELSE 1 END, "
        "o.id, e.rowid",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }

    for (;;) {
        int64_t overlay_id;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto done;
        }
        overlay_id = (int64_t)sqlite3_column_int64(st, 0);
        if (!have_current || overlay_id != current_id) {
            xa__store_overlay *grown = (xa__store_overlay *)realloc(
                overlays, (n + 1) * sizeof *grown);
            if (grown == NULL) goto oom;
            overlays = grown;
            memset(&overlays[n], 0, sizeof overlays[n]);
            current = n;
            n += 1;
            current_id = overlay_id;
            have_current = 1;
            overlays[current].expires_at =
                (int64_t)sqlite3_column_int64(st, 2);
            overlays[current].has_room_allowlist =
                sqlite3_column_int(st, 1) != 0;
        }
        if (sqlite3_column_type(st, 3) != SQLITE_NULL) {
            const unsigned char *kind = sqlite3_column_text(st, 3);
            if (kind != NULL && strcmp((const char *)kind, "deny") == 0) {
                char *grant = dup_column(st, 4);
                if (grant == NULL) goto oom;
                if (!append_string(&overlays[current].deny,
                        &overlays[current].deny_count, grant)) {
                    free(grant);
                    goto oom;
                }
            } else if (kind != NULL && strcmp((const char *)kind, "limit") == 0) {
                xa__store_limit_cap cap;
                cap.grant = dup_column(st, 4);
                if (cap.grant == NULL) goto oom;
                cap.value = (int64_t)sqlite3_column_int64(st, 5);
                if (!append_cap(&overlays[current].limits,
                        &overlays[current].limit_count, cap)) {
                    free(cap.grant);
                    goto oom;
                }
            } else if (kind != NULL && strcmp((const char *)kind, "room") == 0) {
                char *room = dup_column(st, 6);
                if (room == NULL) goto oom;
                if (!append_string(&overlays[current].rooms,
                        &overlays[current].room_count, room)) {
                    free(room);
                    goto oom;
                }
            }
        }
    }

    *out = overlays;
    *count = n;
    overlays = NULL;
    n = 0;
    goto done;

oom:
    xa__seterr(err, XA_NO_MEMORY, "out of memory");
    status = XA_NO_MEMORY;

done:
    sqlite3_finalize(st);
    xa__store_policy_overlays_free(overlays, n);
    return status;
}
