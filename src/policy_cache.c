#include <string.h>

#include "db_internal.h"
#include "internal.h"
#include "op_hashtable.h"
#include "policy.h"
#include "policy_cache.h"
#include "sqlite/xa_sqlite.h"
#include "sync.h"

static int cache_release_entry(void *unused, void *key, size_t keylen,
                               void *value, size_t vallen) {
    xa_policy *policy = NULL;
    (void)unused;
    (void)key;
    (void)keylen;
    if (value != NULL && vallen == sizeof policy) {
        memcpy(&policy, value, sizeof policy);
        if (policy != NULL) xa_policy_free(policy);
    }
    return 0;
}

void xa__cache_clear(xa_db *db) {
    if (db == NULL || db->cache_table == NULL) return;
    (void)op_hashtable_foreachpair(db->cache_table, NULL, cache_release_entry);
    op_hashtable_destroy(db->cache_table);
    db->cache_table = NULL;
}

static xa_policy *cache_find(xa_db *db, const char *jid) {
    void *slot;
    size_t vallen = 0;
    xa_policy *policy = NULL;

    if (db->cache_table == NULL) return NULL;
    slot = op_hashtable_get_key_s(db->cache_table, jid, &vallen);
    if (slot == NULL || vallen != sizeof policy) return NULL;
    memcpy(&policy, slot, sizeof policy);
    return policy;
}

static void cache_insert(xa_db *db, const char *jid, xa_policy *policy) {
    void *slot;
    size_t old_len = 0;
    xa_policy *old = NULL;

    if (db->cache_table == NULL) {
        db->cache_table = op_hashtable_create();
        if (db->cache_table == NULL) return;
    }
    slot = op_hashtable_get_key_s(db->cache_table, jid, &old_len);
    if (slot != NULL && old_len == sizeof old)
        memcpy(&old, slot, sizeof old);

    xa__policy_retain(policy);
    if (op_hashtable_add_s(db->cache_table, jid, &policy, sizeof policy) != 0) {
        xa_policy_free(policy);
        return;
    }
    if (old != NULL) xa_policy_free(old);
}

xa_status xa__cache_policy_open(xa_db *db, const char *bare_jid,
                                xa_policy **out, xa_error *err) {
    xa_policy *entry;
    xa_policy *policy = NULL;
    int64_t version = 0;
    xa_status status;

    if (out != NULL) *out = NULL;
    /* Defensive only: xa_policy_open() validates and canonicalizes first. */
    if (db == NULL || bare_jid == NULL || bare_jid[0] == '\0' || out == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT,
                   "database, bare JID and out are required");
        return XA_INVALID_ARGUMENT;
    }

    status = xa__tx_begin_read(db, err);
    if (status != XA_OK) return status;
    status = xa__store_policy_version(db, &version, err);
    if (status != XA_OK) {
        xa__tx_rollback(db);
        return status;
    }
    if (version != db->cache_version) {
        xa__cache_clear(db);
        db->cache_version = version;
    }

    entry = cache_find(db, bare_jid);
    if (entry != NULL) {
        xa__policy_retain(entry);
        status = xa__tx_commit(db, err);
        if (status != XA_OK) {
            xa_policy_free(entry);
            return status;
        }
        *out = entry;
        return XA_OK;
    }

    status = xa__policy_compile(db, bare_jid, &policy, err);
    if (status != XA_OK) {
        xa__tx_rollback(db);
        return status;
    }
    status = xa__tx_commit(db, err);
    if (status != XA_OK) {
        xa_policy_free(policy);
        return status;
    }

    cache_insert(db, bare_jid, policy);
    *out = policy;
    return XA_OK;
}
