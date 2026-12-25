#ifndef XA_POLICY_INTERNAL_H
#define XA_POLICY_INTERNAL_H

#include "xmpp_auth.h"

/* Compiles a policy snapshot inside the caller's open transaction. Takes no
 * lock and never begins, commits or rolls back. */
xa_status xa__policy_compile(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);

#endif
