#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "db_internal.h"
#include "internal.h"
#include "policy.h"
#include "policy_cache.h"
#include "sqlite/xa_sqlite.h"
#include "sync.h"

/* Each bucket array element is a head whose `next` chains entries. Entry
 * nodes have jid/policy set; heads have both NULL. */
struct xa_cache_bucket {
    char *jid;
    xa_policy *policy;
    struct xa_cache_bucket *next;
};

static uint64_t hash_jid(const char *jid) {
    uint64_t hash = 14695981039346656037ULL;

    for (const unsigned char *p = (const unsigned char *)jid; *p != '\0'; p++) {
        hash ^= (uint64_t)*p;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static size_t bucket_index(const char *jid, size_t nbuckets) {
    return (size_t)(hash_jid(jid) % (uint64_t)nbuckets);
}

void xa__cache_clear(xa_db *db) {
    if (db == NULL) return;
    for (size_t i = 0; i < db->cache_nbuckets; i++) {
        struct xa_cache_bucket *node = db->cache_buckets[i].next;
        while (node != NULL) {
            struct xa_cache_bucket *next = node->next;
            free(node->jid);
            xa_policy_free(node->policy);
            free(node);
            node = next;
        }
    }
    free(db->cache_buckets);
    db->cache_buckets = NULL;
    db->cache_nbuckets = 0;
    db->cache_count = 0;
}

static struct xa_cache_bucket *cache_find(xa_db *db, const char *jid) {
    struct xa_cache_bucket *head;
    struct xa_cache_bucket *node;

    if (db->cache_buckets == NULL || db->cache_nbuckets == 0) return NULL;
    head = &db->cache_buckets[bucket_index(jid, db->cache_nbuckets)];
    for (node = head->next; node != NULL; node = node->next) {
        if (node->jid != NULL && strcmp(node->jid, jid) == 0) return node;
    }
    return NULL;
}

static void cache_rehash(xa_db *db, size_t new_nbuckets) {
    struct xa_cache_bucket *fresh;
    size_t old_nbuckets;

    if (new_nbuckets <= db->cache_nbuckets) return;
    fresh = (struct xa_cache_bucket *)calloc(new_nbuckets, sizeof *fresh);
    if (fresh == NULL) return;

    old_nbuckets = db->cache_nbuckets;
    for (size_t i = 0; i < old_nbuckets; i++) {
        struct xa_cache_bucket *node = db->cache_buckets[i].next;
        while (node != NULL) {
            struct xa_cache_bucket *next = node->next;
            size_t index = bucket_index(node->jid, new_nbuckets);
            node->next = fresh[index].next;
            fresh[index].next = node;
            node = next;
        }
    }
    free(db->cache_buckets);
    db->cache_buckets = fresh;
    db->cache_nbuckets = new_nbuckets;
}

static void cache_insert(xa_db *db, const char *jid, xa_policy *policy) {
    struct xa_cache_bucket *node;
    struct xa_cache_bucket *head;
    char *jid_copy;
    size_t len = strlen(jid);

    if (db->cache_buckets == NULL || db->cache_nbuckets == 0)
        cache_rehash(db, 64);
    if (db->cache_buckets == NULL) return;

    jid_copy = (char *)malloc(len + 1);
    if (jid_copy == NULL) return;
    memcpy(jid_copy, jid, len + 1);

    node = (struct xa_cache_bucket *)malloc(sizeof *node);
    if (node == NULL) {
        free(jid_copy);
        return;
    }
    node->jid = jid_copy;
    node->policy = policy;
    xa__policy_retain(policy);

    head = &db->cache_buckets[bucket_index(jid, db->cache_nbuckets)];
    node->next = head->next;
    head->next = node;
    db->cache_count++;

    if (db->cache_count > 2 * db->cache_nbuckets)
        cache_rehash(db, db->cache_nbuckets * 2);
}

xa_status xa__cache_policy_open(xa_db *db, const char *bare_jid,
                                xa_policy **out, xa_error *err) {
    struct xa_cache_bucket *entry;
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
        xa__policy_retain(entry->policy);
        status = xa__tx_commit(db, err);
        if (status != XA_OK) {
            xa_policy_free(entry->policy);
            return status;
        }
        *out = entry->policy;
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
