#include <stdlib.h>
#include <string.h>

#include "authz.h"
#include "internal.h"
#include "sqlite/xa_sqlite.h"

void xa_audit_entry_list_free(xa_audit_entry *items, size_t count) {
    if (items == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(items[i].actor);
        free(items[i].action);
        free(items[i].target);
        free(items[i].reason);
        free(items[i].detail);
    }
    free(items);
}

xa_status xa_audit_query(xa_db *db, const char *actor, int64_t after_id,
                         size_t limit, int64_t now_ms, xa_audit_entry **out,
                         size_t *count, xa_error *err) {
    xa_policy *actor_pol = NULL;
    xa_status status;
    size_t effective;

    if (err != NULL) xa_error_clear(err);
    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (db == NULL || actor == NULL || out == NULL || count == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, actor, out and count are required");
        return XA_INVALID_ARGUMENT;
    }
    effective = limit == 0 ? 100 : (limit > 1000 ? 1000 : limit);

    xa__db_lock(db);
    status = xa__tx_begin_read(db, err);
    if (status == XA_OK) {
        status = xa__actor_require(db, actor, now_ms, 0, "audit.read",
                                   &actor_pol, NULL, err);
        if (status == XA_OK)
            status = xa__store_audit_query(db, after_id, effective, out, count,
                                           err);
        if (status == XA_OK) {
            status = xa__tx_commit(db, err);
            if (status != XA_OK) {
                xa_audit_entry_list_free(*out, *count);
                *out = NULL;
                *count = 0;
            }
        } else {
            xa_audit_entry_list_free(*out, *count);
            *out = NULL;
            *count = 0;
            xa__tx_rollback(db);
        }
    }
    xa_policy_free(actor_pol);
    xa__db_unlock(db);
    return status;
}
