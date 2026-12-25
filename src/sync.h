#ifndef XA_SYNC_H
#define XA_SYNC_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef _WIN32
typedef SRWLOCK xa_mutex;
#define XA_THREAD_CALL __stdcall
typedef HANDLE xa_thread;
#else
typedef pthread_mutex_t xa_mutex;
#define XA_THREAD_CALL
typedef pthread_t xa_thread;
#endif

void xa_mutex_init(xa_mutex *m);
void xa_mutex_lock(xa_mutex *m);
void xa_mutex_unlock(xa_mutex *m);
void xa_mutex_destroy(xa_mutex *m);

/* Sleeps for the given number of milliseconds (>= 0). */
void xa_sleep_ms(unsigned ms);

typedef long xa_refcount;

void xa_ref_init(xa_refcount *r, long value);
long xa_ref_inc(xa_refcount *r);
long xa_ref_dec(xa_refcount *r);

typedef unsigned (XA_THREAD_CALL *xa_thread_fn)(void *);

int xa_thread_start(xa_thread *t, xa_thread_fn fn, void *arg);
/* Joins once. A handle must not be joined twice (POSIX does not reset *t). */
void xa_thread_join(xa_thread *t);

#endif
