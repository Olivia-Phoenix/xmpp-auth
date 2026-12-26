#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "test_util.h"

static int test_grant_lookup(void) {
    const xa_grant_info *info;

    T_ASSERT(xa__grant_lookup(NULL) == NULL);
    T_ASSERT(xa__grant_lookup("") == NULL);
    T_ASSERT(xa__grant_lookup("nope") == NULL);
    info = xa__grant_lookup("msg.send");
    T_ASSERT(info != NULL);
    T_ASSERT(strcmp(info->name, "msg.send") == 0);
    T_ASSERT(info->kind == XA_GRANT_BOOL);
    info = xa__grant_lookup("invite.create");
    T_ASSERT(info != NULL && info->kind == XA_GRANT_SCOPED);
    info = xa__grant_lookup("limit.msg_per_min");
    T_ASSERT(info != NULL && info->kind == XA_GRANT_LIMIT);
    return 0;
}

int main(void) {
    if (test_grant_lookup() != 0) return 1;
    return 0;
}
