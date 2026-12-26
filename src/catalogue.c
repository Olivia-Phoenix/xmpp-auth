#include <string.h>

#include "internal.h"

static const xa_grant_info XA_GRANTS[] = {
    { "msg.send", XA_GRANT_BOOL },
    { "msg.federate", XA_GRANT_BOOL },
    { "msg.roster", XA_GRANT_BOOL },
    { "mam.query", XA_GRANT_BOOL },
    { "room.join", XA_GRANT_BOOL },
    { "room.send", XA_GRANT_BOOL },
    { "room.create", XA_GRANT_BOOL },
    { "room.invite", XA_GRANT_BOOL },
    { "account.password", XA_GRANT_BOOL },
    { "invite.create", XA_GRANT_SCOPED },
    { "invite.revoke", XA_GRANT_BOOL },
    { "account.read", XA_GRANT_BOOL },
    { "account.manage", XA_GRANT_BOOL },
    { "role.manage", XA_GRANT_BOOL },
    { "role.assign", XA_GRANT_SCOPED },
    { "restriction.manage", XA_GRANT_BOOL },
    { "sanction.manage", XA_GRANT_BOOL },
    { "audit.read", XA_GRANT_BOOL },
    { "limit.msg_per_min", XA_GRANT_LIMIT },
    { "limit.room_join_per_min", XA_GRANT_LIMIT },
    { "limit.rooms_joined", XA_GRANT_LIMIT },
    { "limit.rooms_owned", XA_GRANT_LIMIT },
    { "limit.sessions", XA_GRANT_LIMIT },
    { "limit.roster_size", XA_GRANT_LIMIT },
    { "limit.archive_retention_days", XA_GRANT_LIMIT }
};

static const xa_setting_info XA_SETTINGS[] = {
    { "registration.self", XA_SETTING_BOOL },
    { "registration.default_role", XA_SETTING_ROLE },
    { "federation.enabled", XA_SETTING_BOOL },
    { "ceiling.msg_per_min", XA_SETTING_INT },
    { "ceiling.room_join_per_min", XA_SETTING_INT },
    { "ceiling.rooms_joined", XA_SETTING_INT },
    { "ceiling.rooms_owned", XA_SETTING_INT },
    { "ceiling.sessions", XA_SETTING_INT },
    { "ceiling.roster_size", XA_SETTING_INT },
    { "ceiling.archive_retention_days", XA_SETTING_INT },
    { "invite.default_ttl_seconds", XA_SETTING_INT },
    { "invite.max_ttl_seconds", XA_SETTING_INT }
};

#define XA_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

size_t xa_grant_count(void) {
    return XA_ARRAY_LEN(XA_GRANTS);
}

const xa_grant_info *xa_grant_at(size_t index) {
    if (index >= XA_ARRAY_LEN(XA_GRANTS)) return NULL;
    return &XA_GRANTS[index];
}

const xa_grant_info *xa__grant_lookup(const char *name) {
    if (name == NULL) return NULL;
    for (size_t i = 0; i < XA_ARRAY_LEN(XA_GRANTS); i++) {
        if (strcmp(XA_GRANTS[i].name, name) == 0) return &XA_GRANTS[i];
    }
    return NULL;
}

int xa_grant_is_known(const char *name) {
    return xa__grant_lookup(name) != NULL;
}

size_t xa_setting_count(void) {
    return XA_ARRAY_LEN(XA_SETTINGS);
}

const xa_setting_info *xa_setting_at(size_t index) {
    if (index >= XA_ARRAY_LEN(XA_SETTINGS)) return NULL;
    return &XA_SETTINGS[index];
}
