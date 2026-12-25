#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdlib.h>

#include "sync.h"

#ifndef _WIN32
#include <errno.h>
#include <time.h>
#endif

typedef struct {
    xa_thread_fn fn;
    void *arg;
} xa_thread_start_arg;

#ifdef _WIN32

void xa_mutex_init(xa_mutex *m) {
    InitializeSRWLock(m);
}

void xa_mutex_lock(xa_mutex *m) {
    AcquireSRWLockExclusive(m);
}

void xa_mutex_unlock(xa_mutex *m) {
    ReleaseSRWLockExclusive(m);
}

void xa_mutex_destroy(xa_mutex *m) {
    (void)m;
}

void xa_sleep_ms(unsigned ms) {
    Sleep(ms);
}

void xa_ref_init(xa_refcount *r, long value) {
    (void)InterlockedExchange(r, value);
}

long xa_ref_inc(xa_refcount *r) {
    return (long)InterlockedIncrement(r);
}

long xa_ref_dec(xa_refcount *r) {
    return (long)InterlockedDecrement(r);
}

static DWORD WINAPI thread_trampoline(LPVOID param) {
    xa_thread_start_arg *a = (xa_thread_start_arg *)param;
    xa_thread_fn fn = a->fn;
    void *arg = a->arg;
    free(a);
    return (DWORD)fn(arg);
}

int xa_thread_start(xa_thread *t, xa_thread_fn fn, void *arg) {
    xa_thread_start_arg *a;
    HANDLE h;

    if (t == NULL || fn == NULL) return -1;
    a = (xa_thread_start_arg *)malloc(sizeof *a);
    if (a == NULL) return -1;
    a->fn = fn;
    a->arg = arg;
    h = CreateThread(NULL, 0, thread_trampoline, a, 0, NULL);
    if (h == NULL) {
        free(a);
        return -1;
    }
    *t = h;
    return 0;
}

void xa_thread_join(xa_thread *t) {
    if (t == NULL || *t == NULL) return;
    (void)WaitForSingleObject(*t, INFINITE);
    (void)CloseHandle(*t);
    *t = NULL;
}

#else

void xa_mutex_init(xa_mutex *m) {
    (void)pthread_mutex_init(m, NULL);
}

void xa_mutex_lock(xa_mutex *m) {
    (void)pthread_mutex_lock(m);
}

void xa_mutex_unlock(xa_mutex *m) {
    (void)pthread_mutex_unlock(m);
}

void xa_mutex_destroy(xa_mutex *m) {
    (void)pthread_mutex_destroy(m);
}

void xa_sleep_ms(unsigned ms) {
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        /* Interrupted: nanosleep wrote the remaining time back into ts. */
    }
}

void xa_ref_init(xa_refcount *r, long value) {
    *r = value;
}

long xa_ref_inc(xa_refcount *r) {
    return __atomic_add_fetch(r, 1, __ATOMIC_ACQ_REL);
}

long xa_ref_dec(xa_refcount *r) {
    return __atomic_sub_fetch(r, 1, __ATOMIC_ACQ_REL);
}

static void *thread_trampoline(void *param) {
    xa_thread_start_arg *a = (xa_thread_start_arg *)param;
    xa_thread_fn fn = a->fn;
    void *arg = a->arg;
    free(a);
    (void)fn(arg);
    return NULL;
}

int xa_thread_start(xa_thread *t, xa_thread_fn fn, void *arg) {
    xa_thread_start_arg *a;

    if (t == NULL || fn == NULL) return -1;
    a = (xa_thread_start_arg *)malloc(sizeof *a);
    if (a == NULL) return -1;
    a->fn = fn;
    a->arg = arg;
    if (pthread_create(t, NULL, thread_trampoline, a) != 0) {
        free(a);
        return -1;
    }
    return 0;
}

void xa_thread_join(xa_thread *t) {
    if (t == NULL) return;
    (void)pthread_join(*t, NULL);
}

#endif
