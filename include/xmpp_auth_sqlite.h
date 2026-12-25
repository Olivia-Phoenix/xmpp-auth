#ifndef XMPP_AUTH_SQLITE_H
#define XMPP_AUTH_SQLITE_H

#include "xmpp_auth.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xa_db xa_db;

/* Opens or creates the private store at path. On POSIX the database and its
 * -wal/-shm companion files are restricted to owner read/write (0600) and a
 * symlink at path or in a parent path component is refused (path and its
 * parent components must be symlink-free). On Windows the store inherits the
 * directory ACL; keep it in a directory writable only by the service account
 * and administrators. */
xa_status xa_sqlite_open(const char *path, xa_db **out, xa_error *err);
/* Terminal call: must not run concurrently with other calls on the same
 * handle. Caller-held xa_policy snapshots stay valid after close. */
void xa_close(xa_db *db);

#ifdef __cplusplus
}
#endif

#endif
