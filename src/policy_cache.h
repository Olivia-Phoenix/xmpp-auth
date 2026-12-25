#ifndef XA_POLICY_CACHE_INTERNAL_H
#define XA_POLICY_CACHE_INTERNAL_H

#include "xmpp_auth.h"

/* Caller holds db->mu. Opens its own short read transaction, checks the
 * stored policy version, and returns either a cached snapshot (retaining it)
 * or a freshly compiled snapshot kept in the cache. */
xa_status xa__cache_policy_open(xa_db *db, const char *bare_jid,
                                xa_policy **out, xa_error *err);

/* Drops every cached snapshot (freeing its cache reference) and the bucket
 * array. Safe on NULL. */
void xa__cache_clear(xa_db *db);

#endif
