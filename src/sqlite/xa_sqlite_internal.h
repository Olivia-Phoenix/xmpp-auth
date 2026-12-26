#ifndef XA_SQLITE_INTERNAL_H
#define XA_SQLITE_INTERNAL_H

#include "sqlite3.h"
#include "xmpp_sqlite.h"
#include "../db_internal.h"
#include "../internal.h"

sqlite3 *xa__db_conn(xa_db *db);
xa_status xa__map_xs(xa_error *err, xs_status status, const xs_error *xerr);
xa_status xa__sqlite_err(sqlite3 *conn, xa_status code, xa_error *err);

#endif
