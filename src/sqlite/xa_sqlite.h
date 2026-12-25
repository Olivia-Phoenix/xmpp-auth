#ifndef XA_SQLITE_INTERNAL_H
#define XA_SQLITE_INTERNAL_H

#include <stdint.h>

#include "sqlite3.h"
#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"

/* Internal SQLite store port. Callers hold db->mu around work on a handle;
 * xa__tx_* helpers do not lock and xa__tx_begin issues BEGIN IMMEDIATE. */
xa_status xa__tx_begin(xa_db *db, xa_error *err);
xa_status xa__tx_commit(xa_db *db, xa_error *err);
void xa__tx_rollback(xa_db *db);
xa_status xa__bump_version(xa_db *db, xa_error *err);
xa_status xa__audit(xa_db *db, int64_t ts, const char *actor,
                    const char *action, const char *target,
                    const char *reason_or_null, const char *detail_or_null,
                    xa_error *err);
xa_status xa__sqlite_err(sqlite3 *conn, xa_status code, xa_error *err);

#endif
