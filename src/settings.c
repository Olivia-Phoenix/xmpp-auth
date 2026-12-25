#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "sqlite/xa_sqlite.h"

static const xa_setting_info *find_setting_info(const char *key) {
    if (key == NULL) return NULL;
    for (size_t i = 0; i < xa_setting_count(); i++) {
        const xa_setting_info *info = xa_setting_at(i);
        if (info != NULL && strcmp(info->key, key) == 0) return info;
    }
    return NULL;
}

void xa_setting_list_free(xa_setting *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(items[i].key);
        free(items[i].value);
    }
    free(items);
}

static int is_ttl_key(const char *key) {
    return strcmp(key, "invite.default_ttl_seconds") == 0 ||
           strcmp(key, "invite.max_ttl_seconds") == 0;
}

static int parse_int64_strict(const char *text, int64_t *out) {
    int negative = 0;
    size_t i = 0;
    unsigned long long magnitude = 0;

    if (text == NULL || text[0] == '\0') return 0;
    if (text[0] == '-') {
        negative = 1;
        i = 1;
        if (text[i] == '\0') return 0;
    } else if (text[0] == '+') {
        i = 1;
        if (text[i] == '\0') return 0;
    }
    for (; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        unsigned long long digit;
        if (c < '0' || c > '9') return 0;
        digit = (unsigned long long)(c - '0');
        if (magnitude > (9223372036854775807ULL - digit) / 10ULL) return 0;
        magnitude = magnitude * 10ULL + digit;
    }
    if (negative) {
        if (magnitude > 9223372036854775808ULL) return 0;
        if (magnitude == 9223372036854775808ULL) {
            *out = INT64_MIN;
            return 1;
        }
        *out = -(int64_t)magnitude;
    } else {
        *out = (int64_t)magnitude;
    }
    return 1;
}

xa_status xa_setting_get(xa_db *db, const char *key, char *out, size_t cap,
                         int *is_set, xa_error *err) {
    char *value = NULL;
    int set = 0;
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (is_set != NULL) *is_set = 0;
    if (db == NULL || key == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database and key are required");
        return XA_INVALID_ARGUMENT;
    }
    if (find_setting_info(key) == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "unknown setting key");
        return XA_INVALID_ARGUMENT;
    }
    if (out != NULL && cap > 0) out[0] = '\0';

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__store_setting_get(db, key, &value, &set, err);
        if (status == XA_OK) {
            if (set) {
                if (out == NULL || cap == 0 || strlen(value) + 1 > cap) {
                    xa__seterr(err, XA_INVALID_ARGUMENT,
                               "output buffer too small");
                    status = XA_INVALID_ARGUMENT;
                } else {
                    memcpy(out, value, strlen(value) + 1);
                }
            }
            if (status == XA_OK)
                status = xa__tx_commit(db, err);
            else
                xa__tx_rollback(db);
        } else {
            xa__tx_rollback(db);
        }
    }
    free(value);
    if (status == XA_OK && is_set != NULL) *is_set = set;
    xa__db_unlock(db);
    return status;
}

xa_status xa_settings_list(xa_db *db, xa_setting **out, size_t *count,
                           xa_error *err) {
    xa_setting *items = NULL;
    size_t total = xa_setting_count();
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, out and count are required");
        return XA_INVALID_ARGUMENT;
    }
    items = (xa_setting *)calloc(total, sizeof *items);
    if (items == NULL) {
        xa__seterr(err, XA_NO_MEMORY, "out of memory");
        return XA_NO_MEMORY;
    }

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    for (size_t i = 0; status == XA_OK && i < total; i++) {
        const xa_setting_info *info = xa_setting_at(i);
        char *key;
        char *value = NULL;
        int is_set = 0;

        key = (char *)malloc(strlen(info->key) + 1);
        if (key == NULL) {
            xa__seterr(err, XA_NO_MEMORY, "out of memory");
            status = XA_NO_MEMORY;
            break;
        }
        memcpy(key, info->key, strlen(info->key) + 1);
        items[i].key = key;
        status = xa__store_setting_get(db, key, &value, &is_set, err);
        if (status != XA_OK) {
            free(value);
            break;
        }
        items[i].value = is_set ? value : NULL;
        if (!is_set) free(value);
    }
    if (status == XA_OK) {
        status = xa__tx_commit(db, err);
        if (status != XA_OK) {
            xa_setting_list_free(items, total);
            items = NULL;
        }
    } else {
        xa__tx_rollback(db);
        xa_setting_list_free(items, total);
        items = NULL;
    }
    xa__db_unlock(db);
    if (status == XA_OK) {
        *out = items;
        *count = total;
    }
    return status;
}

static xa_status validate_and_write_setting(xa_db *db, const xa_setting_info *info,
                                            const char *value_or_null,
                                            xa_error *err) {
    if (info->kind == XA_SETTING_BOOL) {
        if (value_or_null == NULL) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "boolean setting cannot be cleared");
            return XA_INVALID_ARGUMENT;
        }
        if (strcmp(value_or_null, "true") != 0 &&
            strcmp(value_or_null, "false") != 0) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "boolean value must be true or false");
            return XA_INVALID_ARGUMENT;
        }
        if (strcmp(info->key, "registration.self") == 0 &&
            strcmp(value_or_null, "true") == 0) {
            char *role = NULL;
            int is_set = 0;
            xa_status status = xa__store_setting_get(
                db, "registration.default_role", &role, &is_set, err);
            if (status != XA_OK) return status;
            if (!is_set || role == NULL || role[0] == '\0') {
                free(role);
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "self-registration requires a default role");
                return XA_INVALID_ARGUMENT;
            }
            free(role);
        }
        return xa__store_setting_set(db, info->key, value_or_null, err);
    }

    if (info->kind == XA_SETTING_ROLE) {
        if (value_or_null == NULL) {
            char *self_value = NULL;
            int self_set = 0;
            int self_on = 0;
            xa_status status = xa__store_setting_get(
                db, "registration.self", &self_value, &self_set, err);
            if (status != XA_OK) return status;
            self_on = self_set && self_value != NULL &&
                      strcmp(self_value, "true") == 0;
            free(self_value);
            if (self_on) {
                xa__seterr(err, XA_INVALID_ARGUMENT,
                           "default role cannot be cleared while self-registration is on");
                return XA_INVALID_ARGUMENT;
            }
            return xa__store_setting_set(db, info->key, NULL, err);
        }
        if (!xa__role_name_valid(value_or_null)) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid role name");
            return XA_INVALID_ARGUMENT;
        }
        {
            int found = 0;
            int64_t role_id = 0;
            xa_status status = xa__store_role_lookup(db, value_or_null, &found,
                                                     &role_id, err);
            if (status != XA_OK) return status;
            if (!found) {
                xa__seterr(err, XA_NOT_FOUND, "unknown role");
                return XA_NOT_FOUND;
            }
        }
        return xa__store_setting_set(db, info->key, value_or_null, err);
    }

    /* XA_SETTING_INT */
    if (value_or_null == NULL) {
        if (is_ttl_key(info->key)) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "TTL setting cannot be cleared");
            return XA_INVALID_ARGUMENT;
        }
        return xa__store_setting_set(db, info->key, NULL, err);
    }
    {
        int64_t parsed = 0;
        if (!parse_int64_strict(value_or_null, &parsed)) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "invalid integer value");
            return XA_INVALID_ARGUMENT;
        }
        if (is_ttl_key(info->key)) {
            const char *other = strcmp(info->key, "invite.default_ttl_seconds") == 0
                ? "invite.max_ttl_seconds" : "invite.default_ttl_seconds";
            char *other_value = NULL;
            int other_set = 0;
            int64_t other_parsed = 0;
            xa_status status;

            if (parsed < 1 || parsed > 31536000) {
                xa__seterr(err, XA_INVALID_ARGUMENT, "TTL out of range");
                return XA_INVALID_ARGUMENT;
            }
            status = xa__store_setting_get(db, other, &other_value, &other_set, err);
            if (status != XA_OK) return status;
            if (other_set) {
                if (!parse_int64_strict(other_value, &other_parsed)) {
                    free(other_value);
                    xa__seterr(err, XA_UNAVAILABLE, "invalid stored TTL setting");
                    return XA_UNAVAILABLE;
                }
                if (strcmp(info->key, "invite.default_ttl_seconds") == 0) {
                    if (parsed > other_parsed) {
                        free(other_value);
                        xa__seterr(err, XA_INVALID_ARGUMENT,
                                   "default TTL exceeds max TTL");
                        return XA_INVALID_ARGUMENT;
                    }
                } else if (parsed < other_parsed) {
                    free(other_value);
                    xa__seterr(err, XA_INVALID_ARGUMENT,
                               "max TTL is below default TTL");
                    return XA_INVALID_ARGUMENT;
                }
            }
            free(other_value);
        } else if (parsed < 0 || parsed >= XA_LIMIT_UNLIMITED) {
            xa__seterr(err, XA_INVALID_ARGUMENT, "ceiling out of range");
            return XA_INVALID_ARGUMENT;
        }
    }
    return xa__store_setting_set(db, info->key, value_or_null, err);
}

xa_status xa_setting_set(xa_db *db, const char *actor, const char *key,
                         const char *value_or_null, int64_t now_ms,
                         xa_error *err) {
    char actor_jid[XA_JID_BUF];
    const xa_setting_info *info;
    xa_policy *actor_pol = NULL;
    xa_status status;

    if (err != NULL) xa_error_clear(err);
    if (db == NULL || actor == NULL || key == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "database, actor and key are required");
        return XA_INVALID_ARGUMENT;
    }
    xa__db_lock(db);
    status = xa__tx_begin(db, err);
    if (status != XA_OK) goto done;
    status = xa__actor_require(db, actor, now_ms, 1, NULL, &actor_pol, err);
    if (status == XA_OK)
        (void)xa__jid_canonical(actor, actor_jid, sizeof actor_jid, NULL, 0,
                                NULL, 0, NULL);
    if (status != XA_OK) goto rollback;
    info = find_setting_info(key);
    if (info == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "unknown setting key");
        status = XA_INVALID_ARGUMENT;
        goto rollback;
    }
    status = validate_and_write_setting(db, info, value_or_null, err);
    if (status != XA_OK) goto rollback;
    status = xa__bump_version(db, err);
    if (status != XA_OK) goto rollback;
    status = xa__audit(db, now_ms, actor_jid, "setting.set", key, NULL,
                       value_or_null != NULL ? value_or_null : "(cleared)", err);
    if (status != XA_OK) goto rollback;
    status = xa__tx_commit(db, err);
    if (status != XA_OK) goto rollback;
    goto done;

rollback:
    xa__tx_rollback(db);
done:
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}
