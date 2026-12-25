#ifndef XA_DB_INTERNAL_H
#define XA_DB_INTERNAL_H

#include "sqlite3.h"
#include "sync.h"

struct xa_db {
    sqlite3 *conn;
    xa_mutex mu;
};

#endif
