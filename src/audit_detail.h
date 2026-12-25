#ifndef XA_AUDIT_DETAIL_INTERNAL_H
#define XA_AUDIT_DETAIL_INTERNAL_H

#include <stddef.h>

#include "xmpp_auth.h"

#define XA_AUDIT_DETAIL_MAX 4096

void xa__audit_detail_grants(const xa_grant_row *grants, size_t count,
                             char *out, size_t cap);
void xa__audit_detail_overlay(const xa_overlay_input *overlay,
                              char *out, size_t cap);

#endif
