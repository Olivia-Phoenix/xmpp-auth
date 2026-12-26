#ifndef XA_INTERNAL_H
#define XA_INTERNAL_H

#include "xmpp_auth.h"

void xa__seterr(xa_error *err, xa_status code, const char *detail);

/* Returns the catalogue entry for name, or NULL when name is NULL or not
 * a known grant. */
const xa_grant_info *xa__grant_lookup(const char *name);

/* Strict non-negative decimal integer: digits only, no sign or whitespace. */
int xa__parse_int64_digits(const char *text, int64_t *out);

#endif
