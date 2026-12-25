#include <string.h>

#include "crypto.h"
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
    const uint8_t *client_key_msg = (const uint8_t *)"Client Key";
    const uint8_t *server_key_msg = (const uint8_t *)"Server Key";

    memset(out, 0, sizeof(*out));
    out->mech = mech;
    memcpy(out->salt, salt, XA_SCRAM_SALT_LEN);
    out->salt_len = XA_SCRAM_SALT_LEN;
    out->iterations = iterations;

    if (mech == XA_SCRAM_SHA_1) {
        uint8_t salted[20], client_key[20];
        xa__pbkdf2_sha1(pw, pw_len, salt, XA_SCRAM_SALT_LEN, iterations, salted);
        xa__hmac_sha1(salted, sizeof(salted), client_key_msg, 10, client_key);
        xa__sha1(client_key, sizeof(client_key), out->stored_key);
        xa__hmac_sha1(salted, sizeof(salted), server_key_msg, 10, out->server_key);
        out->stored_key_len = 20;
        out->server_key_len = 20;
        memset(salted, 0, sizeof(salted));
        memset(client_key, 0, sizeof(client_key));
    } else {
        uint8_t salted[32], client_key[32];
        xa__pbkdf2_sha256(pw, pw_len, salt, XA_SCRAM_SALT_LEN, iterations, salted);
        xa__hmac_sha256(salted, sizeof(salted), client_key_msg, 10, client_key);
        xa__sha256(client_key, sizeof(client_key), out->stored_key);
        xa__hmac_sha256(salted, sizeof(salted), server_key_msg, 10, out->server_key);
        out->stored_key_len = 32;
        out->server_key_len = 32;
        memset(salted, 0, sizeof(salted));
        memset(client_key, 0, sizeof(client_key));
    }

    if (err != NULL && err->code != XA_OK) xa_error_clear(err);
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
