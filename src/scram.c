#include <string.h>

#include "xmpp_crypto.h"
#include "internal.h"
#include "scram.h"

xa_status xa__scram_derive(const char *prepared_password, xa_scram_mech mech,
                           const uint8_t salt[XA_SCRAM_SALT_LEN],
                           uint32_t iterations,
                           xa_scram_verifier *out, xa_error *err) {
    if (prepared_password == NULL || prepared_password[0] == '\0' ||
        strlen(prepared_password) > 1024) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid password");
        return XA_INVALID_ARGUMENT;
    }
    if (out == NULL || salt == NULL) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid output or salt");
        return XA_INVALID_ARGUMENT;
    }
    if (iterations == 0) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid iterations");
        return XA_INVALID_ARGUMENT;
    }
    if (mech != XA_SCRAM_SHA_1 && mech != XA_SCRAM_SHA_256) {
        xa__seterr(err, XA_INVALID_ARGUMENT, "invalid mechanism");
        return XA_INVALID_ARGUMENT;
    }

    const uint8_t *pw = (const uint8_t *)prepared_password;
    size_t pw_len = strlen(prepared_password);

    memset(out, 0, sizeof(*out));
    out->mech = mech;
    memcpy(out->salt, salt, XA_SCRAM_SALT_LEN);
    out->salt_len = XA_SCRAM_SALT_LEN;
    out->iterations = iterations;

    xc_mech xc = (mech == XA_SCRAM_SHA_1) ? XC_SHA1 : XC_SHA256;
    if (xc_scram_derive(xc, pw, pw_len, salt, XA_SCRAM_SALT_LEN, iterations,
                        NULL, out->stored_key, out->server_key) != 0) {
        xa__seterr(err, XA_UNAVAILABLE, "cannot derive SCRAM keys");
        return XA_UNAVAILABLE;
    }
    out->stored_key_len = xc_digest_len(xc);
    out->server_key_len = xc_digest_len(xc);

    if (err != NULL) xa_error_clear(err);
    return XA_OK;
}

int xa__scram_mech_name(xa_scram_mech mech, const char **out) {
    if (out == NULL) return -1;
    if (mech == XA_SCRAM_SHA_1) {
        *out = "scram-sha-1";
        return 0;
    }
    if (mech == XA_SCRAM_SHA_256) {
        *out = "scram-sha-256";
        return 0;
    }
    return -1;
}

int xa__scram_mech_parse(const char *name, xa_scram_mech *out) {
    if (name == NULL || out == NULL) return -1;
    if (strcmp(name, "scram-sha-1") == 0) {
        *out = XA_SCRAM_SHA_1;
        return 0;
    }
    if (strcmp(name, "scram-sha-256") == 0) {
        *out = XA_SCRAM_SHA_256;
        return 0;
    }
    return -1;
}
