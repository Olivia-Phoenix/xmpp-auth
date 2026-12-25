#ifndef XA_OVERLAYS_INTERNAL_H
#define XA_OVERLAYS_INTERNAL_H

#include "xmpp_auth.h"

/* Validates in and writes the overlay row plus its overlay_entries rows.
 * sanction_id_or_zero == 0 writes the account's standing overlay. Callers
 * hold the enclosing transaction. */
xa_status xa__overlay_insert(xa_db *db, int64_t account_id,
                             int64_t sanction_id_or_zero,
                             const xa_overlay_input *in, xa_error *err);

/* Loads an overlay by id inside the caller's open transaction. */
xa_status xa__overlay_load(xa_db *db, int64_t overlay_id, xa_overlay *out,
                           xa_error *err);

#endif
