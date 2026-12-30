#ifndef XA_POLICY_INTERNAL_H
#define XA_POLICY_INTERNAL_H

#include "xmpp_auth.h"

/* Compiles a policy snapshot inside the caller's open transaction. Takes no
 * lock and never begins, commits or rolls back. Returns a snapshot holding
 * one caller reference. */
xa_status xa__policy_compile(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);

/* Adds one reference to an immutable snapshot. */
void xa__policy_retain(xa_policy *policy);

/* Internal helpers over a compiled snapshot. */
int xa__policy_is_admin(const xa_policy *policy);
int xa__policy_grants_subset(const xa_policy *target, const xa_policy *actor,
                             int64_t now_ms);
int xa__policy_has_scoped(const xa_policy *policy, const char *grant,
                          const char *role_name, int64_t now_ms);

#ifdef XA_TESTING
/* Test-only seams; compiled only in test builds. */
void xa__policy_test_fail_alloc_after(unsigned n);
int xa__policy_test_shared_refs(const xa_policy *policy);
#endif

#endif
