#ifndef XMPP_AUTH_SQLITE_H
#define XMPP_AUTH_SQLITE_H

#include "xmpp_auth.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xa_db xa_db;

xa_status xa_sqlite_open(const char *path, xa_db **out, xa_error *err);
/* Terminal call: must not run concurrently with other calls on the same
 * handle. Caller-held xa_policy snapshots stay valid after close. */
void xa_close(xa_db *db);

#ifdef __cplusplus
}
#endif

#endif
