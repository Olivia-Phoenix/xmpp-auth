#include <stdlib.h>
#include <string.h>

#include "../db_internal.h"
#include "../internal.h"
#include "../scram.h"
#include "xa_sqlite_internal.h"
#include "xa_sqlite.h"
#include "xa_sqlite_util.h"

/* --- domains ------------------------------------------------------------ */

xa_status xa__store_domain_exists(xa_db *db, const char *name, int *exists,
                                  xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || xa__db_conn(db) == NULL || name == NULL || exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT 1 FROM domains WHERE name = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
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

xa_status xa__store_domain_info(xa_db *db, const char *name, int *found,
                                int *is_default, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (is_default != NULL) *is_default = 0;
    if (db == NULL || xa__db_conn(db) == NULL || name == NULL ||
        found == NULL || is_default == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT is_default FROM domains WHERE name = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *is_default = sqlite3_column_int(st, 0) != 0 ? 1 : 0;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_has_default(xa_db *db, int *has_default, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (has_default != NULL) *has_default = 0;
    if (db == NULL || xa__db_conn(db) == NULL || has_default == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT 1 FROM domains WHERE is_default = 1 LIMIT 1", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *has_default = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_get_default(xa_db *db, char **out, int *found,
                                       xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (found != NULL) *found = 0;
    if (db == NULL || xa__db_conn(db) == NULL || out == NULL || found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT name FROM domains WHERE is_default = 1 LIMIT 1", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = xa__sqlite_dup_column(st, 0);
        if (*out == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
        } else {
            *found = 1;
        }
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_insert(xa_db *db, const char *name, int is_default,
                                  int64_t created_at, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "INSERT INTO domains(name, is_default, created_at) VALUES(?1, ?2, ?3)",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 2, is_default ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)created_at);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_delete(xa_db *db, const char *name, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || xa__db_conn(db) == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "DELETE FROM domains WHERE name = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_set_default(xa_db *db, const char *name, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || xa__db_conn(db) == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "UPDATE domains SET is_default = 0 WHERE is_default = 1", &st, err);
    if (status != XA_OK) return status;
    status = xa__sqlite_step_done(db, st, err);
    sqlite3_finalize(st);
    st = NULL;
    if (status != XA_OK) return status;

    status = xa__sqlite_prepare(db,
        "UPDATE domains SET is_default = 1 WHERE name = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(xa__db_conn(db)) != 1) {
        xa__seterr(err, XA_NOT_FOUND, "unknown domain");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_account_count(xa_db *db, const char *name,
                                         int64_t *count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (count != NULL) *count = 0;
    if (db == NULL || xa__db_conn(db) == NULL || name == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT COUNT(*) FROM accounts WHERE domain = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *count = (int64_t)sqlite3_column_int64(st, 0);
    } else {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domain_delete_pending_invitations(xa_db *db, const char *name,
                                                      int64_t now_ms,
                                                      xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || name == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "DELETE FROM invitations WHERE domain = ?1 "
        "AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?2",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)now_ms);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_domains_list(xa_db *db, xa_domain **out, size_t *count,
                                 xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_domain *items = NULL;
    size_t n = 0;
    size_t cap = 0;
    xa_status status = XA_OK;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || xa__db_conn(db) == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid domain request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT name, is_default FROM domains ORDER BY name", &st, err);
    if (status != XA_OK) return status;

    for (;;) {
        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
        if (n == cap &&
            xa__grow_array((void **)&items, &cap, n + 1, sizeof *items) != 0) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        memset(&items[n], 0, sizeof items[n]);
        items[n].name = xa__sqlite_dup_column(st, 0);
        if (items[n].name == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        items[n].is_default = sqlite3_column_int(st, 1) != 0 ? 1 : 0;
        n += 1;
    }

    *out = items;
    *count = n;
    items = NULL;
    n = 0;

fail:
    sqlite3_finalize(st);
    xa_domain_list_free(items, n);
    return status;
}

/* --- settings ----------------------------------------------------------- */

xa_status xa__store_setting_get(xa_db *db, const char *key, char **out,
                                int *is_set, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (is_set != NULL) *is_set = 0;
    if (db == NULL || xa__db_conn(db) == NULL || key == NULL ||
        out == NULL || is_set == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid setting request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT value FROM settings WHERE key = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = xa__sqlite_dup_column(st, 0);
        if (*out == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
        } else {
            *is_set = 1;
        }
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_setting_set(xa_db *db, const char *key,
                                const char *value_or_null, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || key == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid setting request");
        return XA_INVALID_ARGUMENT;
    }
    if (value_or_null == NULL) {
        status = xa__sqlite_prepare(db, "DELETE FROM settings WHERE key = ?1", &st, err);
        if (status != XA_OK) return status;
        if (sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto done;
        }
    } else {
        status = xa__sqlite_prepare(db,
            "INSERT OR REPLACE INTO settings(key, value) VALUES(?1, ?2)",
            &st, err);
        if (status != XA_OK) return status;
        rc = sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(st, 2, value_or_null, -1, SQLITE_TRANSIENT);
        if (rc != SQLITE_OK) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto done;
        }
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_settings_load(xa_db *db, char ***keys_out,
                                  char ***values_out, size_t *count_out,
                                  xa_error *err) {
    sqlite3_stmt *st = NULL;
    char **keys = NULL;
    char **values = NULL;
    size_t n = 0;
    size_t keys_cap = 0;
    size_t values_cap = 0;
    xa_status status;
    int rc;

    if (keys_out != NULL) *keys_out = NULL;
    if (values_out != NULL) *values_out = NULL;
    if (count_out != NULL) *count_out = 0;
    if (db == NULL || xa__db_conn(db) == NULL || keys_out == NULL ||
        values_out == NULL || count_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid settings request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT key, value FROM settings", &st, err);
    if (status != XA_OK) return status;
    for (;;) {
        char *key;
        char *value;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
        key = xa__sqlite_dup_column(st, 0);
        value = xa__sqlite_dup_column(st, 1);
        if (key == NULL || value == NULL) {
            free(key);
            free(value);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (n == keys_cap &&
            xa__grow_array((void **)&keys, &keys_cap, n + 1,
                           sizeof *keys) != 0) {
            free(key);
            free(value);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (n == values_cap &&
            xa__grow_array((void **)&values, &values_cap, n + 1,
                           sizeof *values) != 0) {
            free(key);
            free(value);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        keys[n] = key;
        values[n] = value;
        n += 1;
    }
    sqlite3_finalize(st);
    *keys_out = keys;
    *values_out = values;
    *count_out = n;
    return XA_OK;

fail:
    sqlite3_finalize(st);
    for (size_t i = 0; i < n; i++) {
        free(keys[i]);
        free(values[i]);
    }
    free(keys);
    free(values);
    return status;
}

/* --- accounts ----------------------------------------------------------- */

xa_status xa__store_accounts_empty(xa_db *db, int *empty, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (empty != NULL) *empty = 0;
    if (db == NULL || xa__db_conn(db) == NULL || empty == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT EXISTS(SELECT 1 FROM accounts)", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *empty = sqlite3_column_int(st, 0) == 0 ? 1 : 0;
    } else {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_id_by_jid(xa_db *db, const char *jid, int *found,
                                      int64_t *id, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (id != NULL) *id = 0;
    if (db == NULL || xa__db_conn(db) == NULL || jid == NULL ||
        found == NULL || id == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT id FROM accounts WHERE jid = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, jid, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *id = (int64_t)sqlite3_column_int64(st, 0);
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_create_row(xa_db *db, const char *domain,
                                       const char *localpart, const char *jid,
                                       int admin, int64_t created_at,
                                       int64_t *id_out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (id_out != NULL) *id_out = 0;
    if (db == NULL || xa__db_conn(db) == NULL || domain == NULL || localpart == NULL ||
        jid == NULL || id_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "INSERT INTO accounts(domain, localpart, jid, state, admin, created_at, "
        "disabled_at) VALUES(?1, ?2, ?3, 'active', ?4, ?5, NULL)",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, domain, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, localpart, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, jid, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 4, admin ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 5, (sqlite3_int64)created_at);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK)
        *id_out = (int64_t)sqlite3_last_insert_rowid(xa__db_conn(db));

done:
    sqlite3_finalize(st);
    return status;
}

static xa_status load_account_roles(xa_db *db, int64_t account_id,
                                    char ***out, size_t *count, xa_error *err) {
    sqlite3_stmt *st = NULL;
    char **roles = NULL;
    size_t n = 0;
    size_t cap = 0;
    xa_status status;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || xa__db_conn(db) == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT r.name FROM account_roles ar "
        "JOIN roles r ON r.id = ar.role_id "
        "WHERE ar.account_id = ?1 ORDER BY r.name",
        &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto fail;
    }
    for (;;) {
        int rc = sqlite3_step(st);
        char *name;

        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
        name = xa__sqlite_dup_column(st, 0);
        if (name == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (!xa__sqlite_append_string(&roles, &n, &cap, name)) {
            free(name);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
    }
    *out = roles;
    *count = n;
    sqlite3_finalize(st);
    return XA_OK;

fail:
    sqlite3_finalize(st);
    for (size_t i = 0; i < n; i++) free(roles[i]);
    free(roles);
    return status;
}

xa_status xa__store_account_get_info(xa_db *db, const char *jid,
                                     xa_account_info *out, int *found,
                                     xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;
    int64_t account_id = 0;

    if (found != NULL) *found = 0;
    if (out != NULL) memset(out, 0, sizeof *out);
    if (db == NULL || xa__db_conn(db) == NULL || jid == NULL ||
        out == NULL || found == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT id, jid, state, admin, created_at, COALESCE(disabled_at, 0) "
        "FROM accounts WHERE jid = ?1",
        &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, jid, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *state = sqlite3_column_text(st, 2);

        account_id = (int64_t)sqlite3_column_int64(st, 0);
        out->jid = xa__sqlite_dup_column(st, 1);
        if (out->jid == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto done;
        }
        out->active = state != NULL && strcmp((const char *)state, "active") == 0;
        out->admin = sqlite3_column_int(st, 3) != 0 ? 1 : 0;
        out->created_at = (int64_t)sqlite3_column_int64(st, 4);
        out->disabled_at = (int64_t)sqlite3_column_int64(st, 5);
        *found = 1;
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    sqlite3_finalize(st);
    st = NULL;
    if (*found) {
        status = load_account_roles(db, account_id, &out->roles,
                                    &out->role_count, err);
        if (status != XA_OK) {
            xa_account_info_free(out);
            return status;
        }
    }
    return status;

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_list(xa_db *db, const char *domain_or_null,
                                 xa_account_info **out, size_t *count,
                                 xa_error *err) {
    static const char SQL_ALL[] =
        "SELECT id, jid, state, admin, created_at, COALESCE(disabled_at, 0) "
        "FROM accounts ORDER BY jid";
    static const char SQL_DOMAIN[] =
        "SELECT id, jid, state, admin, created_at, COALESCE(disabled_at, 0) "
        "FROM accounts WHERE domain = ?1 ORDER BY jid";
    static const char SQL_ROLES_ALL[] =
        "SELECT a.jid, r.name FROM accounts a "
        "JOIN account_roles ar ON ar.account_id = a.id "
        "JOIN roles r ON r.id = ar.role_id ORDER BY a.jid, r.name";
    static const char SQL_ROLES_DOMAIN[] =
        "SELECT a.jid, r.name FROM accounts a "
        "JOIN account_roles ar ON ar.account_id = a.id "
        "JOIN roles r ON r.id = ar.role_id WHERE a.domain = ?1 "
        "ORDER BY a.jid, r.name";
    sqlite3_stmt *st = NULL;
    sqlite3_stmt *rst = NULL;
    xa_account_info *items = NULL;
    size_t *role_caps = NULL;
    size_t items_cap = 0;
    size_t role_caps_cap = 0;
    size_t n = 0;
    size_t idx = 0;
    xa_status status;
    int rc;

    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || xa__db_conn(db) == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, domain_or_null != NULL ? SQL_DOMAIN : SQL_ALL,
                         &st, err);
    if (status != XA_OK) return status;
    if (domain_or_null != NULL) {
        if (sqlite3_bind_text(st, 1, domain_or_null, -1, SQLITE_TRANSIENT) !=
            SQLITE_OK) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
    }
    for (;;) {
        const unsigned char *state;

        rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
        if (n == items_cap &&
            xa__grow_array((void **)&items, &items_cap, n + 1,
                           sizeof *items) != 0) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (n == role_caps_cap &&
            xa__grow_array((void **)&role_caps, &role_caps_cap, n + 1,
                           sizeof *role_caps) != 0) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        role_caps[n] = 0;
        memset(&items[n], 0, sizeof items[n]);
        items[n].jid = xa__sqlite_dup_column(st, 1);
        if (items[n].jid == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        state = sqlite3_column_text(st, 2);
        items[n].active = state != NULL && strcmp((const char *)state, "active") == 0;
        items[n].admin = sqlite3_column_int(st, 3) != 0 ? 1 : 0;
        items[n].created_at = (int64_t)sqlite3_column_int64(st, 4);
        items[n].disabled_at = (int64_t)sqlite3_column_int64(st, 5);
        n += 1;
    }
    sqlite3_finalize(st);
    st = NULL;

    /* One ordered query for all role names; both sides sort by JID. */
    status = xa__sqlite_prepare(db, domain_or_null != NULL ? SQL_ROLES_DOMAIN
                                                           : SQL_ROLES_ALL,
                                &rst, err);
    if (status != XA_OK) goto fail;
    if (domain_or_null != NULL &&
        sqlite3_bind_text(rst, 1, domain_or_null, -1, SQLITE_TRANSIENT) !=
            SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto fail;
    }
    for (;;) {
        const char *jid;
        char *name;

        rc = sqlite3_step(rst);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto fail;
        }
        jid = (const char *)sqlite3_column_text(rst, 0);
        if (jid == NULL) continue;
        while (idx < n && strcmp(items[idx].jid, jid) < 0) idx += 1;
        if (idx >= n || strcmp(items[idx].jid, jid) != 0) continue;
        name = xa__sqlite_dup_column(rst, 1);
        if (name == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
        if (!xa__sqlite_append_string(&items[idx].roles,
                                      &items[idx].role_count, &role_caps[idx],
                                      name)) {
            free(name);
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            goto fail;
        }
    }
    sqlite3_finalize(rst);
    free(role_caps);
    *out = items;
    *count = n;
    return XA_OK;

fail:
    sqlite3_finalize(st);
    sqlite3_finalize(rst);
    free(role_caps);
    xa_account_info_list_free(items, n);
    return status;
}

xa_status xa__store_account_set_state(xa_db *db, int64_t account_id, int active,
                                      int64_t disabled_at, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "UPDATE accounts SET state = ?1, disabled_at = ?2 WHERE id = ?3",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, active ? "active" : "disabled", -1,
                           SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) {
        if (active)
            rc = sqlite3_bind_null(st, 2);
        else
            rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)disabled_at);
    }
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)account_id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(xa__db_conn(db)) != 1) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_delete_row(xa_db *db, int64_t account_id,
                                       xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;

    if (db == NULL || xa__db_conn(db) == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "DELETE FROM accounts WHERE id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(xa__db_conn(db)) != 1) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_account_set_admin(xa_db *db, int64_t account_id, int admin,
                                      xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid account request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "UPDATE accounts SET admin = ?1 WHERE id = ?2", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int(st, 1, admin ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)account_id);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK && sqlite3_changes(xa__db_conn(db)) != 1) {
        xa__seterr(err, XA_NOT_FOUND, "unknown account");
        status = XA_NOT_FOUND;
    }

done:
    sqlite3_finalize(st);
    return status;
}

/* --- roles and admin-bit guard ------------------------------------------ */

xa_status xa__store_role_lookup(xa_db *db, const char *name, int *found,
                                int64_t *id_out, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (found != NULL) *found = 0;
    if (id_out != NULL) *id_out = 0;
    if (db == NULL || xa__db_conn(db) == NULL || name == NULL ||
        found == NULL || id_out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db, "SELECT id FROM roles WHERE name = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *found = 1;
        *id_out = (int64_t)sqlite3_column_int64(st, 0);
    } else if (rc != SQLITE_DONE) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_role_assign_row(xa_db *db, int64_t account_id, int64_t role_id,
                                    int64_t assigned_at, const char *assigned_by,
                                    xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || assigned_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "INSERT INTO account_roles(account_id, role_id, assigned_at, assigned_by) "
        "VALUES(?1, ?2, ?3, ?4)",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)role_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)assigned_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 4, assigned_by, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_other_active_admin_exists(xa_db *db, int64_t account_id,
                                              int *exists, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || xa__db_conn(db) == NULL || exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid admin guard request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT EXISTS(SELECT 1 FROM accounts WHERE id <> ?1 AND admin = 1 "
        "AND state = 'active')",
        &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *exists = sqlite3_column_int(st, 0) != 0 ? 1 : 0;
    } else {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
    }

done:
    sqlite3_finalize(st);
    return status;
}

/* --- SCRAM verifier rows ------------------------------------------------ */

xa_status xa__store_scram_replace(xa_db *db, int64_t account_id,
                                  const xa_scram_verifier *rows, size_t count,
                                  xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || rows == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid scram request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "DELETE FROM scram_credentials WHERE account_id = ?1", &st, err);
    if (status != XA_OK) return status;
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id) != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);
    sqlite3_finalize(st);
    st = NULL;
    if (status != XA_OK) return status;

    status = xa__sqlite_prepare(db,
        "INSERT INTO scram_credentials(account_id, mechanism, salt, iterations, "
        "stored_key, server_key) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        &st, err);
    if (status != XA_OK) return status;

    for (size_t i = 0; i < count; i++) {
        const char *mech_name = NULL;

        if (xa__scram_mech_name(rows[i].mech, &mech_name) != 0 ||
            mech_name == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid scram mechanism");
            status = XA_INVALID_ARGUMENT;
            goto done;
        }
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
        rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(st, 2, mech_name, -1, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_blob(st, 3, rows[i].salt,
                                   (int)rows[i].salt_len, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_int64(st, 4, (sqlite3_int64)rows[i].iterations);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_blob(st, 5, rows[i].stored_key,
                                   (int)rows[i].stored_key_len, SQLITE_TRANSIENT);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_blob(st, 6, rows[i].server_key,
                                   (int)rows[i].server_key_len, SQLITE_TRANSIENT);
        if (rc != SQLITE_OK) {
            status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
            goto done;
        }
        status = xa__sqlite_step_done(db, st, err);
        if (status != XA_OK) goto done;
    }

done:
    sqlite3_finalize(st);
    return status;
}

/* --- certificate bindings ----------------------------------------------- */

xa_status xa__store_cert_binding_exists(xa_db *db, const char *cn,
                                        const char *domain, int *exists,
                                        xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (exists != NULL) *exists = 0;
    if (db == NULL || xa__db_conn(db) == NULL || cn == NULL || domain == NULL ||
        exists == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid certificate request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "SELECT 1 FROM cert_bindings WHERE cn = ?1 AND domain = ?2", &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_text(st, 1, cn, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, domain, -1, SQLITE_TRANSIENT);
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

xa_status xa__store_cert_binding_insert(xa_db *db, int64_t account_id,
                                        const char *cn, const char *domain,
                                        const char *created_by, int64_t created_at,
                                        xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (db == NULL || xa__db_conn(db) == NULL || cn == NULL || domain == NULL ||
        created_by == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid certificate request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "INSERT INTO cert_bindings(account_id, cn, domain, created_by, created_at) "
        "VALUES(?1, ?2, ?3, ?4, ?5)",
        &st, err);
    if (status != XA_OK) return status;
    rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)account_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 2, cn, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 3, domain, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(st, 4, created_by, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 5, (sqlite3_int64)created_at);
    if (rc != SQLITE_OK) {
        status = xa__sqlite_err(xa__db_conn(db), XA_UNAVAILABLE, err);
        goto done;
    }
    status = xa__sqlite_step_done(db, st, err);

done:
    sqlite3_finalize(st);
    return status;
}

xa_status xa__store_cert_binding_delete(xa_db *db, int64_t account_id,
                                        const char *cn, const char *domain,
                                        int *deleted, xa_error *err) {
    sqlite3_stmt *st = NULL;
    xa_status status;
    int rc;

    if (deleted != NULL) *deleted = 0;
    if (db == NULL || xa__db_conn(db) == NULL || cn == NULL || domain == NULL ||
        deleted == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid certificate request");
        return XA_INVALID_ARGUMENT;
    }
    status = xa__sqlite_prepare(db,
        "DELETE FROM cert_bindings WHERE account_id = ?1 AND cn = ?2 "
        "AND domain = ?3",
        &st, err);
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
    status = xa__sqlite_step_done(db, st, err);
    if (status == XA_OK)
        *deleted = sqlite3_changes(xa__db_conn(db)) > 0 ? 1 : 0;

done:
    sqlite3_finalize(st);
    return status;
}
