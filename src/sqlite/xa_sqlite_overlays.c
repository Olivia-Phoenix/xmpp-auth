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

static int append_string(char ***items, size_t *count, char *value) {
    char **grown = (char **)realloc(*items, (*count + 1) * sizeof *grown);

    if (grown == NULL) return 0;
    *items = grown;
    (*items)[*count] = value;
    *count += 1;
    return 1;
}

static int append_cap(xa_owned_limit_cap **items, size_t *count,
                      xa_owned_limit_cap value) {
    xa_owned_limit_cap *grown = (xa_owned_limit_cap *)realloc(
        *items, (*count + 1) * sizeof *grown);

    if (grown == NULL) return 0;
    *items = grown;
    (*items)[*count] = value;
    *count += 1;
    return 1;
}

static xa_status load_overlay_entries(xa_db *db, int64_t overlay_id,
                                      int has_room_allowlist, xa_overlay *out,
                                      xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    memset(out, 0, sizeof *out);
    out->has_room_allowlist = has_room_allowlist ? 1 : 0;
    status = prepare_sql(db,
        "SELECT kind, grant_name, value, room_jid FROM overlay_entries "
        "WHERE overlay_id = ?1 ORDER BY rowid", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)overlay_id) != SQLITE_OK) {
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
        {
            const unsigned char *kind_raw = sqlite3_column_text(st, 0);
            const char *kind = kind_raw != NULL ? (const char *)kind_raw : "";

            if (strcmp(kind, "deny") == 0) {
                char *grant = dup_column(st, 1);

                if (grant == NULL) goto oom;
                if (!append_string(&out->deny_grants, &out->deny_count,
                                   grant)) {
                    free(grant);
                    goto oom;
                }
            } else if (strcmp(kind, "limit") == 0) {
                xa_owned_limit_cap cap;

                cap.grant = dup_column(st, 1);
                if (cap.grant == NULL) goto oom;
                cap.value = (int64_t)sqlite3_column_int64(st, 2);
                if (!append_cap(&out->limits, &out->limit_count, cap)) {
                    free(cap.grant);
                    goto oom;
                }
            } else if (strcmp(kind, "room") == 0) {
                char *room = dup_column(st, 3);

                if (room == NULL) goto oom;
                if (!append_string(&out->rooms, &out->room_count, room)) {
                    free(room);
                    goto oom;
                }
            }
        }
    }
    sqlite3_finalize(st);
    return XA_OK;

oom:
    xa__seterr(err, XA_NO_MEMORY, "out of memory");
    status = XA_NO_MEMORY;
fail:
    sqlite3_finalize(st);
    xa_overlay_free(out);
    return status;
}

xa_status xa__store_overlay_find_standing(xa_db *db, int64_t account_id,
                                          int *found, int64_t *overlay_id,
                                          xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (overlay_id != NULL) *overlay_id = 0;
    if (db == NULL || db->conn == NULL || found == NULL ||
        overlay_id == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "invalid standing overlay request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT id FROM overlays WHERE account_id = ?1 AND sanction_id IS NULL",
        &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *overlay_id = (int64_t)sqlite3_column_int64(st, 0);
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_overlay_delete_standing(xa_db *db, int64_t account_id,
                                            xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || db->conn == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid overlay request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "DELETE FROM overlays WHERE account_id = ?1 AND sanction_id IS NULL",
        &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

static xa_status insert_entry_row(xa_db *db, sqlite3_stmt *entry,
                                  int64_t overlay_id, const char *kind,
                                  const char *grant, int64_t value,
                                  const char *room, xa_error *err) {
    int rc;

    sqlite3_reset(entry);
    sqlite3_clear_bindings(entry);
    rc = sqlite3_bind_int64(entry, 1, (sqlite3_int64)overlay_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(entry, 2, kind, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(entry, 3, grant, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(entry, 4, (sqlite3_int64)value);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(entry, 5, room, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK)
        return xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    return step_done(db, entry, err);
}

xa_status xa__store_overlay_insert(xa_db *db, int64_t account_id,
                                   int64_t sanction_id_or_zero,
                                   const xa_overlay_input *in,
                                   int64_t *overlay_id_out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    sqlite3_stmt *entry = NULL;
    xa_status status;
    int rc;
    int64_t overlay_id = 0;

    if (overlay_id_out != NULL) *overlay_id_out = 0;
    if (db == NULL || db->conn == NULL || in == NULL ||
        (in->deny_count > 0 && in->deny_grants == NULL) ||
        (in->limit_count > 0 && in->limits == NULL) ||
        (in->room_count > 0 && in->rooms == NULL)) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid overlay request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "INSERT INTO overlays(account_id, sanction_id, room_allowlist_active) "
        "VALUES(?1, ?2, ?3)", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK) {
        if (sanction_id_or_zero != 0)
            rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)sanction_id_or_zero);
        else
            rc = sqlite3_bind_null(st, 2);
    }
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 3, in->has_room_allowlist ? 1 : 0);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status != XA_OK) goto done;
    overlay_id = (int64_t)sqlite3_last_insert_rowid(db->conn);

    status = prepare_sql(db,
        "INSERT INTO overlay_entries(overlay_id, kind, grant_name, value, "
        "room_jid) VALUES(?1, ?2, ?3, ?4, ?5)", &entry, err);
    if (status != XA_OK) goto done;

    for (size_t i = 0; i < in->deny_count; i++) {
        status = insert_entry_row(db, entry, overlay_id, "deny",
                                  in->deny_grants[i], 0, "", err);
        if (status != XA_OK) goto done;
    }
    for (size_t i = 0; i < in->limit_count; i++) {
        status = insert_entry_row(db, entry, overlay_id, "limit",
                                  in->limits[i].grant, in->limits[i].value, "",
                                  err);
        if (status != XA_OK) goto done;
    }
    for (size_t i = 0; i < in->room_count; i++) {
        status = insert_entry_row(db, entry, overlay_id, "room", "", 0,
                                  in->rooms[i], err);
        if (status != XA_OK) goto done;
    }
    if (overlay_id_out != NULL) *overlay_id_out = overlay_id;

done:
    sqlite3_finalize(st);
    if (entry != NULL) sqlite3_finalize(entry);
    return status;
}

xa_status xa__store_overlay_load(xa_db *db, int64_t overlay_id, xa_overlay *out,
                                 int *found, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (out != NULL) memset(out, 0, sizeof *out);
    if (found != NULL) *found = 0;
    if (db == NULL || db->conn == NULL || out == NULL || found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid overlay request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT room_allowlist_active FROM overlays WHERE id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)overlay_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        int allow = sqlite3_column_int(st, 0) != 0;

        sqlite3_finalize(st);
        st = NULL;
        status = load_overlay_entries(db, overlay_id, allow, out, err);
        if (status == XA_OK) *found = 1;
        return status;
    }
    if (rc != SQLITE_DONE)
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_sanction_insert(xa_db *db, int64_t account_id,
                                    const char *issued_by, const char *reason,
                                    int64_t created_at, int64_t expires_at,
                                    int64_t *id_out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (id_out != NULL) *id_out = 0;
    if (db == NULL || db->conn == NULL || issued_by == NULL ||
        reason == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid sanction request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "INSERT INTO sanctions(account_id, issued_by, reason, created_at, "
        "expires_at) VALUES(?1, ?2, ?3, ?4, ?5)", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, issued_by, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, reason, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 4, (sqlite3_int64)created_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 5, (sqlite3_int64)expires_at);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && id_out != NULL)
        *id_out = (int64_t)sqlite3_last_insert_rowid(db->conn);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_sanction_get(xa_db *db, int64_t sanction_id, int *found,
                                 int64_t *account_id, char **account_jid,
                                 int *lifted, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (account_id != NULL) *account_id = 0;
    if (account_jid != NULL) *account_jid = NULL;
    if (lifted != NULL) *lifted = 0;
    if (db == NULL || db->conn == NULL || found == NULL ||
        account_id == NULL || account_jid == NULL || lifted == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid sanction request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT s.account_id, a.jid, s.lifted_at FROM sanctions s "
        "JOIN accounts a ON a.id = s.account_id WHERE s.id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)sanction_id) != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        char *jid = dup_column(st, 1);

        if (jid == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto done;
        }
        *account_id = (int64_t)sqlite3_column_int64(st, 0);
        *account_jid = jid;
        *lifted = sqlite3_column_type(st, 2) != SQLITE_NULL ? 1 : 0;
        *found = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_sanction_mark_lifted(xa_db *db, int64_t sanction_id,
                                         int64_t lifted_at,
                                         const char *lifted_by, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || db->conn == NULL || lifted_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid sanction request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "UPDATE sanctions SET lifted_at = ?2, lifted_by = ?3 "
        "WHERE id = ?1 AND lifted_at IS NULL", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)sanction_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)lifted_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, lifted_by, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto done;
    }
    status = step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(db->conn) != 1) {
        xa__seterr(err, XA_CONFLICT, "sanction is already lifted");
        status = XA_CONFLICT;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_sanction_list(xa_db *db, int64_t account_id_or_zero,
                                  int all, int64_t now_ms,
                                  xa_sanction **out, size_t *count,
                                  xa_error *err) {
    sqlite3_stmt *st = NULL;
    sqlite3_stmt *sel_overlay = NULL;
    xa_sanction *items = NULL;
    size_t n = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || db->conn == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid sanction request");
        return XA_INVALID_ARGUMENT;
    }
    status = prepare_sql(db,
        "SELECT s.id, a.jid, s.issued_by, s.reason, s.created_at, "
        "s.expires_at, s.lifted_at, s.lifted_by "
        "FROM sanctions s JOIN accounts a ON a.id = s.account_id "
        "WHERE (?1 = 0 OR s.account_id = ?1) "
        "AND (?2 != 0 OR (s.lifted_at IS NULL AND s.expires_at > ?3)) "
        "ORDER BY s.id", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id_or_zero);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(st, 2, all ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)now_ms);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
        goto fail;
    }
    status = prepare_sql(db,
        "SELECT id, room_allowlist_active FROM overlays "
        "WHERE sanction_id = ?1", &sel_overlay, err);
    if (status != XA_OK) goto fail;

    for (;;) {
        xa_sanction entry;
        xa_sanction *grown;
        int64_t overlay_id = 0;
        int allow = 0;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        memset(&entry, 0, sizeof entry);
        entry.id = (int64_t)sqlite3_column_int64(st, 0);
        entry.account_jid = dup_column(st, 1);
        entry.issued_by = dup_column(st, 2);
        entry.reason = dup_column(st, 3);
        entry.created_at = (int64_t)sqlite3_column_int64(st, 4);
        entry.expires_at = (int64_t)sqlite3_column_int64(st, 5);
        if (entry.account_jid == NULL || entry.issued_by == NULL ||
            entry.reason == NULL) {
            xa_sanction_free(&entry);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (sqlite3_column_type(st, 6) != SQLITE_NULL) {
            entry.lifted = 1;
            entry.lifted_at = (int64_t)sqlite3_column_int64(st, 6);
            entry.lifted_by = dup_column(st, 7);
            if (entry.lifted_by == NULL) {
                xa_sanction_free(&entry);
                xa__seterr(err, XA_NO_MEMORY, "out of memory");
                status = XA_NO_MEMORY;
                goto fail;
            }
        }
        sqlite3_reset(sel_overlay);
        sqlite3_clear_bindings(sel_overlay);
        rc = sqlite3_bind_int64(sel_overlay, 1, (sqlite3_int64)entry.id);
        if (rc == SQLITE_OK) rc = sqlite3_step(sel_overlay);
        if (rc == SQLITE_ROW) {
            overlay_id = (int64_t)sqlite3_column_int64(sel_overlay, 0);
            allow = sqlite3_column_int(sel_overlay, 1) != 0;
            sqlite3_reset(sel_overlay);
            sqlite3_clear_bindings(sel_overlay);
        } else if (rc == SQLITE_DONE) {
            sqlite3_reset(sel_overlay);
            sqlite3_clear_bindings(sel_overlay);
        } else {
            sqlite3_reset(sel_overlay);
            sqlite3_clear_bindings(sel_overlay);
            xa_sanction_free(&entry);
            status = xa__sqlite_err(db->conn, XA_UNAVAILABLE, err);
            goto fail;
        }
        if (overlay_id != 0) {
            status = load_overlay_entries(db, overlay_id, allow, &entry.overlay,
                                          err);
            if (status != XA_OK) {
                xa_sanction_free(&entry);
                goto fail;
            }
        }
        grown = (xa_sanction *)realloc(items, (n + 1) * sizeof *items);
        if (grown == NULL) {
            xa_sanction_free(&entry);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        items = grown;
        items[n] = entry;
        n++;
    }

    *out = items;
    *count = n;
    items = NULL;
    n = 0;
    status = XA_OK;
    goto done;

fail:
    xa_sanction_list_free(items, n);
done:
    sqlite3_finalize(st);
    if (sel_overlay != NULL) sqlite3_finalize(sel_overlay);
    return status;
}
