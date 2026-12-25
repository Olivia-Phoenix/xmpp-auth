#ifndef XA_DB_INTERNAL_H
#define XA_DB_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "sqlite3.h"
#include "sync.h"

struct xa_cache_bucket;

struct xa_db {
    sqlite3 *conn;
    xa_mutex mu;
    struct xa_cache_bucket *cache_buckets;
    size_t cache_nbuckets;
    size_t cache_count;
    int64_t cache_version;
};

#endif
