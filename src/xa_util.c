#include <string.h>

#include "internal.h"

const char *xa_version(void) {
    return XA_VERSION_STRING;
}

void xa_error_clear(xa_error *err) {
    if (err == NULL) return;
    err->code = XA_OK;
    err->detail[0] = '\0';
}

void xa__seterr(xa_error *err, xa_status code, const char *detail) {
    if (err == NULL) return;
    err->code = code;
    if (detail == NULL) {
        err->detail[0] = '\0';
        return;
    }
    size_t len = strlen(detail);
    if (len > XA_ERROR_DETAIL_MAX - 1) len = XA_ERROR_DETAIL_MAX - 1;
    memcpy(err->detail, detail, len);
    err->detail[len] = '\0';
}
