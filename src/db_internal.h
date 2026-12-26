#ifndef XA_DB_INTERNAL_H
#define XA_DB_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "sync.h"

struct xs_db;

struct xa_db {
    struct xs_db *shared;
    xa_mutex mu;
    void *cache_table;
    int64_t cache_version;
};

#endif
