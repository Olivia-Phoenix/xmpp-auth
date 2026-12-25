#include <stdio.h>

#include "audit_detail.h"

typedef struct {
    char *out;
    size_t cap;
    size_t len;
    int truncated;
} detail_buf;

static void detail_init(detail_buf *b, char *out, size_t cap) {
    b->out = out;
    b->cap = cap;
    b->len = 0;
    b->truncated = 0;
    if (out != NULL && cap > 0) out[0] = '\0';
}

static void detail_append(detail_buf *b, const char *text) {
    if (b->out == NULL || b->cap == 0 || text == NULL) return;
    while (*text != '\0') {
        if (b->len >= b->cap - 1) {
            b->truncated = 1;
            return;
        }
        b->out[b->len++] = *text++;
    }
}

static void detail_append_int(detail_buf *b, int64_t value) {
    char tmp[32];

    (void)snprintf(tmp, sizeof tmp, "%lld", (long long)value);
    detail_append(b, tmp);
}

static void detail_finish(detail_buf *b) {
    if (b->out == NULL || b->cap == 0) return;
    if (b->truncated && b->cap >= 4 && b->len >= 3) {
        b->out[b->len - 3] = '.';
        b->out[b->len - 2] = '.';
        b->out[b->len - 1] = '.';
    }
    b->out[b->len] = '\0';
}

void xa__audit_detail_grants(const xa_grant_row *grants, size_t count,
                             char *out, size_t cap) {
    detail_buf b;
    int first = 1;

    detail_init(&b, out, cap);
    detail_append(&b, "grants=");
    if (grants == NULL) count = 0;
    for (size_t i = 0; i < count; i++) {
        const xa_grant_row *row = &grants[i];

        if (row->grant == NULL) continue;
        if (!first) detail_append(&b, ",");
        first = 0;
        detail_append(&b, row->grant);
        if (row->scope_role != NULL) {
            detail_append(&b, "@");
            detail_append(&b, row->scope_role);
        }
        if (row->has_value) {
            detail_append(&b, "=");
            detail_append_int(&b, row->value);
        }
    }
    detail_finish(&b);
}

void xa__audit_detail_overlay(const xa_overlay_input *overlay,
                              char *out, size_t cap) {
    detail_buf b;
    int first = 1;

    detail_init(&b, out, cap);
    detail_append(&b, "deny=");
    if (overlay != NULL && overlay->deny_grants != NULL) {
        for (size_t i = 0; i < overlay->deny_count; i++) {
            const char *grant = overlay->deny_grants[i];

            if (grant == NULL) continue;
            if (!first) detail_append(&b, ",");
            first = 0;
            detail_append(&b, grant);
        }
    }
    detail_append(&b, ";limits=");
    first = 1;
    if (overlay != NULL && overlay->limits != NULL) {
        for (size_t i = 0; i < overlay->limit_count; i++) {
            const xa_limit_cap *limit = &overlay->limits[i];

            if (limit->grant == NULL) continue;
            if (!first) detail_append(&b, ",");
            first = 0;
            detail_append(&b, limit->grant);
            detail_append(&b, "=");
            detail_append_int(&b, limit->value);
        }
    }
    if (overlay != NULL && overlay->has_room_allowlist != 0) {
        detail_append(&b, ";rooms=");
        first = 1;
        if (overlay->rooms != NULL) {
            for (size_t i = 0; i < overlay->room_count; i++) {
                const char *room = overlay->rooms[i];

                if (room == NULL) continue;
                if (!first) detail_append(&b, ",");
                first = 0;
                detail_append(&b, room);
            }
        }
    }
    detail_finish(&b);
}
