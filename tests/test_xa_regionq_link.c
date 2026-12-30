#include "regionq.h"

#include <string.h>

int main(void)
{
    rq_arena *a;
    rq_shared *s;
    char *p;

    if (rq_global_init() != 0) {
        return 1;
    }
    a = rq_arena_new(256);
    if (a == NULL) {
        rq_global_cleanup();
        return 2;
    }
    p = (char *)rq_alloc(a, 16, 8);
    if (p == NULL) {
        rq_arena_destroy(a);
        rq_global_cleanup();
        return 3;
    }
    memcpy(p, "hello", 6);
    rq_set_root(a, p);
    s = rq_shared_new(a);
    if (s == NULL) {
        rq_arena_destroy(a);
        rq_global_cleanup();
        return 4;
    }
    if (rq_shared_refs(s) != 1) {
        rq_shared_release(s);
        rq_global_cleanup();
        return 5;
    }
    rq_shared_retain(s);
    if (rq_shared_refs(s) != 2) {
        rq_shared_release(s);
        rq_shared_release(s);
        rq_global_cleanup();
        return 6;
    }
    if (strcmp((const char *)rq_shared_root(s), "hello") != 0) {
        rq_shared_release(s);
        rq_shared_release(s);
        rq_global_cleanup();
        return 7;
    }
    rq_shared_release(s);
    rq_shared_release(s);
    rq_global_cleanup();
    return 0;
}
