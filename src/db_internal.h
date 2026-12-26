#ifndef XA_DB_INTERNAL_H
#define XA_DB_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "sync.h"

struct xa_cache_bucket;
struct xs_db;

struct xa_db {
    struct xs_db *shared;
    xa_mutex mu;
    struct xa_cache_bucket *cache_buckets;
    size_t cache_nbuckets;
    size_t cache_count;
    int64_t cache_version;
};

#endif
