#ifndef XA_SCRAM_H
#define XA_SCRAM_H

#include "xmpp_auth.h"

xa_status xa__scram_derive(const char *prepared_password, xa_scram_mech mech,
                           const uint8_t salt[XA_SCRAM_SALT_LEN],
                           uint32_t iterations,
                           xa_scram_verifier *out, xa_error *err);
int xa__scram_mech_name(xa_scram_mech mech, const char **out);
int xa__scram_mech_parse(const char *name, xa_scram_mech *out);

#endif
