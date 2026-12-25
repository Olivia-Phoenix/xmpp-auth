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

int xa__parse_int64_digits(const char *text, int64_t *out) {
    uint64_t value = 0;

    if (text == NULL || text[0] == '\0') return 0;
    for (size_t i = 0; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        unsigned int digit;

        if (c < '0' || c > '9') return 0;
        digit = (unsigned int)(c - '0');
        if (value > (9223372036854775807ULL - digit) / 10ULL) return 0;
        value = value * 10ULL + digit;
    }
    *out = (int64_t)value;
    return 1;
}
