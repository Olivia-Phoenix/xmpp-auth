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

static int test_grow_array(void) {
    int *items = NULL;
    int *before;
    size_t cap = 0;
    size_t cap_before;

    T_ASSERT(xa__grow_array(NULL, &cap, 1, sizeof(int)) == -1);
    T_ASSERT(xa__grow_array((void **)&items, NULL, 1, sizeof(int)) == -1);
    T_ASSERT(xa__grow_array((void **)&items, &cap, 1, 0) == -1);
    T_ASSERT(xa__grow_array((void **)&items, &cap, 0, sizeof(int)) == 0);
    T_ASSERT(items == NULL && cap == 0);

    T_ASSERT(xa__grow_array((void **)&items, &cap, 1, sizeof(int)) == 0);
    T_ASSERT(items != NULL && cap == 8);
    for (size_t i = 0; i < cap; i++) items[i] = (int)(i + 1);

    before = items;
    cap_before = cap;
    T_ASSERT(xa__grow_array((void **)&items, &cap, cap, sizeof(int)) == 0);
    T_ASSERT(items == before && cap == cap_before);

    T_ASSERT(xa__grow_array((void **)&items, &cap, 9, sizeof(int)) == 0);
    T_ASSERT(items != NULL && cap == 16);
    T_ASSERT(items[0] == 1 && items[7] == 8);

    before = items;
    cap_before = cap;
    T_ASSERT(xa__grow_array((void **)&items, &cap, SIZE_MAX, sizeof(int)) == -1);
    T_ASSERT(items == before && cap == cap_before);

    free(items);
    items = NULL;
    cap = 0;
    T_ASSERT(xa__grow_array((void **)&items, &cap, 1, SIZE_MAX) == -1);
    T_ASSERT(items == NULL && cap == 0);
    return 0;
}

int main(void) {
    if (test_grant_lookup() != 0) return 1;
    if (test_grow_array() != 0) return 1;
    return 0;
}
