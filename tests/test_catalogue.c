#include <string.h>
#include "xmpp_auth.h"
#include "test_util.h"

static xa_grant_kind kind_of(const char *name) {
    for (size_t i = 0; i < xa_grant_count(); i++)
        if (strcmp(xa_grant_at(i)->name, name) == 0) return xa_grant_at(i)->kind;
    return (xa_grant_kind)-1;
}

int main(void) {
    T_ASSERT(strcmp(xa_version(), "0.1.0") == 0);
    T_ASSERT(xa_grant_count() == 25);
    T_ASSERT(strcmp(xa_grant_at(0)->name, "msg.send") == 0);
    T_ASSERT(kind_of("msg.federate") == XA_GRANT_BOOL);
    T_ASSERT(kind_of("invite.create") == XA_GRANT_SCOPED);
    T_ASSERT(kind_of("role.assign") == XA_GRANT_SCOPED);
    T_ASSERT(kind_of("limit.msg_per_min") == XA_GRANT_LIMIT);
    T_ASSERT(kind_of("limit.archive_retention_days") == XA_GRANT_LIMIT);
    T_ASSERT(xa_grant_is_known("mam.query") == 1);
    T_ASSERT(xa_grant_is_known("nope") == 0);
    T_ASSERT(xa_grant_is_known(NULL) == 0);
    T_ASSERT(xa_setting_count() == 12);
    T_ASSERT(strcmp(xa_setting_at(0)->key, "registration.self") == 0);
    T_ASSERT(xa_setting_at(0)->kind == XA_SETTING_BOOL);
    T_ASSERT(strcmp(xa_setting_at(1)->key, "registration.default_role") == 0);
    T_ASSERT(xa_setting_at(1)->kind == XA_SETTING_ROLE);
    T_ASSERT(strcmp(xa_setting_at(2)->key, "federation.enabled") == 0);
    T_ASSERT(strcmp(xa_setting_at(3)->key, "ceiling.msg_per_min") == 0);
    T_ASSERT(xa_setting_at(3)->kind == XA_SETTING_INT);
    T_ASSERT(strcmp(xa_setting_at(11)->key, "invite.max_ttl_seconds") == 0);
    T_ASSERT(xa_grant_at(xa_grant_count()) == NULL);
    T_ASSERT(xa_setting_at(xa_setting_count()) == NULL);
    return 0;
}
