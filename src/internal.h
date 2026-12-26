#ifndef XA_INTERNAL_H
#define XA_INTERNAL_H

#include "xmpp_auth.h"

void xa__seterr(xa_error *err, xa_status code, const char *detail);

/* Returns the catalogue entry for name, or NULL when name is NULL or not
 * a known grant. */
const xa_grant_info *xa__grant_lookup(const char *name);

/* Ensures *cap >= need elements of elem_size bytes in *items. Doubles *cap
 * starting from 8 (at least until need is met), overflow-checked. Returns 0
 * on success (including the no-op when *cap >= need); on allocation or size
 * overflow returns -1 and leaves *items and *cap unchanged. */
int xa__grow_array(void **items, size_t *cap, size_t need, size_t elem_size);

/* Strict non-negative decimal integer: digits only, no sign or whitespace. */
int xa__parse_int64_digits(const char *text, int64_t *out);

#endif
