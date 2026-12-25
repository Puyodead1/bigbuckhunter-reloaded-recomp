/* pthread.c - NPTL pthreads (glibc i386 ABI) on Win32.
 * The game owns the pthread_* objects (sizes and the mutex kind word as in NPTL); the first
 * word of each mutex/cond/rwlock holds a pointer to our Win32 object, created lazily so
 * statically initialized (all-zero) objects work. */
#include "lx.h"

void lx_fpu_init(void) {
    unsigned short cw = 0x037F;              /* Linux default: 64-bit precision, all masked */
    __asm__ volatile("fldcw %0" :: "m"(cw));
}

/* ---- threads ------------------------------------------------------------ */
typedef struct Thr {
    void *(*fn)(void *);
    void *arg;
    DWORD tid;
    volatile LONG cancel;
    HANDLE h;                      /* for join; closed by join or detach */
    void *ret;
    volatile LONG detached;
} Thr;
static DWORD thr_tls = TLS_OUT_OF_INDEXES;
static Thr main_thr;

#define MAX_KEYS 256
static struct { DWORD idx; void (*dtor)(void *); int used; } keys[MAX_KEYS];
static CRITICAL_SECTION key_cs;

void lx_thread_init_main(void) {
    thr_tls = TlsAlloc();
    main_thr.tid = GetCurrentThreadId();
    TlsSetValue(thr_tls, &main_thr);
    InitializeCriticalSection(&key_cs);
}
static Thr *self_thr(void) {
    Thr *t = TlsGetValue(thr_tls);
    if (!t) {                                 /* a thread we didn't create (audio callback, etc.) */
        t = calloc(1, sizeof *t);
        t->tid = GetCurrentThreadId();
        TlsSetValue(thr_tls, t);
    }
    return t;
}
static void run_key_dtors(void) {
    for (int pass = 0; pass < 4; pass++) {
        int any = 0;
        for (int k = 0; k < MAX_KEYS; k++) {
            if (!keys[k].used || !keys[k].dtor) continue;
            void *v = TlsGetValue(keys[k].idx);
            if (v) { TlsSetValue(keys[k].idx, NULL); keys[k].dtor(v); any = 1; }
        }
        if (!any) break;
    }
}
static DWORD WINAPI thr_start(void *p) {
    Thr *t = p;
    TlsSetValue(thr_tls, t);
    lx_fpu_init();
    t->ret = t->fn(t->arg);
    run_key_dtors();
    return 0;
}
static void __cdecl lx_pthread_exit(void *ret) {
    Thr *t = self_thr();
    t->ret = ret;
    run_key_dtors();
    if (t == &main_thr) lx_exit(0);
    ExitThread(0);
}

struct lx_pthread_attr { int detachstate, schedpolicy, sched_priority, inheritsched, scope;
                         size_t guardsize; int stackaddr_set; void *stackaddr; size_t stacksize; };

static int __cdecl lx_pthread_create(unsigned long *th, const struct lx_pthread_attr *attr, void *(*fn)(void *), void *arg) {
    Thr *t = calloc(1, sizeof *t);
    t->fn = fn; t->arg = arg;
#ifdef LX_RECOMP
    /* the guest stack is separate; the host stack holds one C frame per active guest call */
    size_t stack = 32u << 20;
#else
    size_t stack = attr && attr->stacksize ? attr->stacksize : 4u << 20;
#endif
    HANDLE h = CreateThread(NULL, stack, thr_start, t, CREATE_SUSPENDED | STACK_SIZE_PARAM_IS_A_RESERVATION, &t->tid);
    if (!h) { free(t); return LX_EAGAIN; }
    *th = (unsigned long)t;
    t->detached = attr && attr->detachstate == 1;
    ResumeThread(h);
    if (t->detached) CloseHandle(h); else t->h = h;
    VLOG("pthread_create -> thread %lu (fn %p)\n", t->tid, (void *)fn);
    return 0;
}
static unsigned long __cdecl lx_pthread_self(void) { return (unsigned long)self_thr(); }
static int __cdecl lx_pthread_equal(unsigned long a, unsigned long b) { return a == b; }
static int __cdecl lx_pthread_cancel(unsigned long th) { ((Thr *)th)->cancel = 1; return 0; }
static void __cdecl lx_pthread_testcancel(void) {
    Thr *t = self_thr();
    if (t->cancel && t != &main_thr) { run_key_dtors(); ExitThread(0); }
}
static int __cdecl lx_pthread_kill(unsigned long th, int sig) { (void)th; if (sig) VLOG("pthread_kill(sig %d) ignored\n", sig); return 0; }

static int join_ms(unsigned long th, void **ret, DWORD ms) {
    Thr *t = (Thr *)th;
    if (!t || t->detached || !t->h) return LX_EINVAL;
    if (t->tid == GetCurrentThreadId()) return LX_EDEADLK;
    if (WaitForSingleObject(t->h, ms) == WAIT_TIMEOUT) return LX_ETIMEDOUT;
    CloseHandle(t->h);
    t->h = NULL;
    if (ret) *ret = t->ret;
    return 0;
}
static int __cdecl lx_pthread_join(unsigned long th, void **ret) { return join_ms(th, ret, INFINITE); }
static int __cdecl lx_pthread_timedjoin_np(unsigned long th, void **ret, const int32_t *abstime) {
    int64_t left = (int64_t)abstime[0] * 1000000000LL + abstime[1] - lx_realtime_ns();
    return join_ms(th, ret, left <= 0 ? 0 : (DWORD)((left + 999999) / 1000000));
}
static int __cdecl lx_pthread_detach(unsigned long th) {
    Thr *t = (Thr *)th;
    if (!t || InterlockedExchange(&t->detached, 1)) return LX_EINVAL;
    if (t->h) { CloseHandle(t->h); t->h = NULL; }
    return 0;
}
static int __cdecl lx_pthread_attr_init(struct lx_pthread_attr *a) { memset(a, 0, sizeof *a); return 0; }
static int __cdecl lx_pthread_attr_setsched(struct lx_pthread_attr *a, int v) { (void)a; (void)v; return 0; }
static int __cdecl lx_pthread_mutexattr_init(int *a) { *a = 0; return 0; }
static int __cdecl lx_pthread_mutexattr_destroy(int *a) { (void)a; return 0; }
static int __cdecl lx_pthread_mutexattr_settype(int *a, int kind) {
    if (kind < 0 || kind > 3) return LX_EINVAL;
    *a = kind == 3 ? 0 : kind;                 /* PTHREAD_MUTEX_ADAPTIVE_NP behaves as normal */
    return 0;
}
static int __cdecl lx_pthread_key_delete(unsigned key) {
    if (key >= MAX_KEYS || !keys[key].used) return LX_EINVAL;
    EnterCriticalSection(&key_cs);
    TlsFree(keys[key].idx);
    keys[key].used = 0;
    LeaveCriticalSection(&key_cs);
    return 0;
}
static int __cdecl lx_pthread_attr_destroy(struct lx_pthread_attr *a) { (void)a; return 0; }
static int __cdecl lx_pthread_attr_setdetachstate(struct lx_pthread_attr *a, int d) { a->detachstate = d; return 0; }

static int __cdecl lx_pthread_key_create(unsigned *key, void (*dtor)(void *)) {
    EnterCriticalSection(&key_cs);
    for (int k = 0; k < MAX_KEYS; k++) if (!keys[k].used) {
        keys[k].idx = TlsAlloc();
        keys[k].dtor = dtor;
        keys[k].used = 1;
        *key = (unsigned)k;
        LeaveCriticalSection(&key_cs);
        return 0;
    }
    LeaveCriticalSection(&key_cs);
    return LX_EAGAIN;
}
static void *__cdecl lx_pthread_getspecific(unsigned key) { return key < MAX_KEYS ? TlsGetValue(keys[key].idx) : NULL; }
static int __cdecl lx_pthread_setspecific(unsigned key, const void *v) {
    if (key >= MAX_KEYS || !keys[key].used) return LX_EINVAL;
    TlsSetValue(keys[key].idx, (void *)v);
    return 0;
}
static int __cdecl lx_pthread_once(volatile LONG *once, void (*fn)(void)) {
    if (*once == 2) return 0;
    if (InterlockedCompareExchange(once, 1, 0) == 0) { fn(); InterlockedExchange(once, 2); return 0; }
    while (*once != 2) Sleep(0);
    return 0;
}

/* ---- mutexes -------------------------------------------------------------- */
typedef struct { CRITICAL_SECTION cs; int kind; volatile DWORD owner; int count; } Mtx;
enum { MK_FAST = 0, MK_RECURSIVE = 1, MK_ERRORCHECK = 2 };

static Mtx *mtx_get(void *m) {
    Mtx *volatile *slot = (Mtx *volatile *)m;
    Mtx *x = *slot;
    if (x) return x;
    Mtx *n = calloc(1, sizeof *n);
    InitializeCriticalSectionAndSpinCount(&n->cs, 2000);
    n->kind = ((int *)m)[3];
    if (InterlockedCompareExchangePointer((void *volatile *)slot, n, NULL) != NULL) {
        DeleteCriticalSection(&n->cs); free(n);
    }
    return *slot;
}
static int __cdecl lx_pthread_mutex_init(void *m, const int *attr) {
    memset(m, 0, 24);
    ((int *)m)[3] = attr ? attr[0] : 0;
    mtx_get(m);
    return 0;
}
static int __cdecl lx_pthread_mutex_destroy(void *m) {
    Mtx *x = *(Mtx **)m;
    if (x) { DeleteCriticalSection(&x->cs); free(x); *(Mtx **)m = NULL; }
    return 0;
}
static int __cdecl lx_pthread_mutex_lock(void *m) {
    Mtx *x = mtx_get(m);
    DWORD me = GetCurrentThreadId();
    if (x->owner == me) {
        if (x->kind == MK_ERRORCHECK) return LX_EDEADLK;
        if (x->kind != MK_RECURSIVE) LOG("warning: non-recursive mutex %p relocked by its owner\n", m);
    }
    EnterCriticalSection(&x->cs);
    x->owner = me; x->count++;
    return 0;
}
static int __cdecl lx_pthread_mutex_trylock(void *m) {
    Mtx *x = mtx_get(m);
    DWORD me = GetCurrentThreadId();
    if (x->owner == me && x->kind != MK_RECURSIVE) return LX_EBUSY;
    if (!TryEnterCriticalSection(&x->cs)) return LX_EBUSY;
    x->owner = me; x->count++;
    return 0;
}
static int __cdecl lx_pthread_mutex_unlock(void *m) {
    Mtx *x = mtx_get(m);
    if (x->owner != GetCurrentThreadId()) {
        if (x->kind == MK_ERRORCHECK) return LX_EPERM;
        return 0;                              /* unlocking an unowned mutex: ignore */
    }
    if (--x->count == 0) x->owner = 0;
    LeaveCriticalSection(&x->cs);
    return 0;
}

/* ---- condition variables ------------------------------------------------ */
typedef struct { CONDITION_VARIABLE cv; } Cnd;
static Cnd *cnd_get(void *c) {
    Cnd *volatile *slot = (Cnd *volatile *)c;
    Cnd *x = *slot;
    if (x) return x;
    Cnd *n = calloc(1, sizeof *n);
    InitializeConditionVariable(&n->cv);
    if (InterlockedCompareExchangePointer((void *volatile *)slot, n, NULL) != NULL) free(n);
    return *slot;
}
static int __cdecl lx_pthread_cond_init(void *c, const void *a) { (void)a; memset(c, 0, 48); cnd_get(c); return 0; }
static int cond_wait_ms(void *c, void *m, DWORD ms) {
    Cnd *cv = cnd_get(c);
    Mtx *x = mtx_get(m);
    int saved = x->count;
    x->owner = 0; x->count = 0;
    BOOL ok = SleepConditionVariableCS(&cv->cv, &x->cs, ms);
    x->owner = GetCurrentThreadId(); x->count = saved;
    if (!ok && GetLastError() == ERROR_TIMEOUT) return LX_ETIMEDOUT;
    return 0;
}
static int __cdecl lx_pthread_cond_wait(void *c, void *m) { return cond_wait_ms(c, m, INFINITE); }
static int __cdecl lx_pthread_cond_timedwait(void *c, void *m, const int32_t *abstime) {
    int64_t target = (int64_t)abstime[0] * 1000000000LL + abstime[1];
    int64_t left = target - lx_realtime_ns();
    DWORD ms = left <= 0 ? 0 : (DWORD)((left + 999999) / 1000000);
    return cond_wait_ms(c, m, ms);
}
static int __cdecl lx_pthread_cond_destroy(void *c) {
    Cnd *x = *(Cnd **)c;
    free(x);
    *(Cnd **)c = NULL;
    return 0;
}
static int __cdecl lx_pthread_cond_signal(void *c) { WakeConditionVariable(&cnd_get(c)->cv); return 0; }
static int __cdecl lx_pthread_cond_broadcast(void *c) { WakeAllConditionVariable(&cnd_get(c)->cv); return 0; }

/* ---- rwlocks -------------------------------------------------------------- */
typedef struct { SRWLOCK l; volatile DWORD writer; } Rw;
static Rw *rw_get(void *r) {
    Rw *volatile *slot = (Rw *volatile *)r;
    Rw *x = *slot;
    if (x) return x;
    Rw *n = calloc(1, sizeof *n);
    InitializeSRWLock(&n->l);
    if (InterlockedCompareExchangePointer((void *volatile *)slot, n, NULL) != NULL) free(n);
    return *slot;
}
static int __cdecl lx_pthread_rwlock_init(void *r, const void *a) { (void)a; memset(r, 0, 32); rw_get(r); return 0; }
static int __cdecl lx_pthread_rwlock_destroy(void *r) { Rw *x = *(Rw **)r; free(x); *(Rw **)r = NULL; return 0; }
static int __cdecl lx_pthread_rwlock_rdlock(void *r) { AcquireSRWLockShared(&rw_get(r)->l); return 0; }
static int __cdecl lx_pthread_rwlock_wrlock(void *r) { Rw *x = rw_get(r); AcquireSRWLockExclusive(&x->l); x->writer = GetCurrentThreadId(); return 0; }
static int __cdecl lx_pthread_rwlock_unlock(void *r) {
    Rw *x = rw_get(r);
    if (x->writer == GetCurrentThreadId()) { x->writer = 0; ReleaseSRWLockExclusive(&x->l); }
    else ReleaseSRWLockShared(&x->l);
    return 0;
}

const LxSym lx_syms_pthread[] = {
    LXSYM("pthread_create", lx_pthread_create), LXSYM("pthread_self", lx_pthread_self),
    LXSYM("pthread_equal", lx_pthread_equal), LXSYM("pthread_cancel", lx_pthread_cancel),
    LXSYM("pthread_testcancel", lx_pthread_testcancel), LXSYM("pthread_kill", lx_pthread_kill),
    LXSYM("pthread_attr_init", lx_pthread_attr_init), LXSYM("pthread_attr_destroy", lx_pthread_attr_destroy),
    LXSYM("pthread_attr_setdetachstate", lx_pthread_attr_setdetachstate),
    LXSYM("pthread_key_create", lx_pthread_key_create), LXSYM("pthread_getspecific", lx_pthread_getspecific),
    LXSYM("pthread_setspecific", lx_pthread_setspecific), LXSYM("pthread_once", lx_pthread_once),
    LXSYM("pthread_mutex_init", lx_pthread_mutex_init), LXSYM("pthread_mutex_destroy", lx_pthread_mutex_destroy),
    LXSYM("pthread_mutex_lock", lx_pthread_mutex_lock), LXSYM("pthread_mutex_trylock", lx_pthread_mutex_trylock),
    LXSYM("pthread_mutex_unlock", lx_pthread_mutex_unlock),
    LXSYM("pthread_cond_init", lx_pthread_cond_init), LXSYM("pthread_cond_wait", lx_pthread_cond_wait),
    LXSYM("pthread_cond_timedwait", lx_pthread_cond_timedwait), LXSYM("pthread_cond_signal", lx_pthread_cond_signal),
    LXSYM("pthread_cond_broadcast", lx_pthread_cond_broadcast),
    LXSYM("pthread_rwlock_init", lx_pthread_rwlock_init), LXSYM("pthread_rwlock_destroy", lx_pthread_rwlock_destroy),
    LXSYM("pthread_rwlock_rdlock", lx_pthread_rwlock_rdlock), LXSYM("pthread_rwlock_wrlock", lx_pthread_rwlock_wrlock),
    LXSYM("pthread_rwlock_unlock", lx_pthread_rwlock_unlock),
    LXSYM("pthread_join", lx_pthread_join), LXSYM("pthread_timedjoin_np", lx_pthread_timedjoin_np),
    LXSYM("pthread_detach", lx_pthread_detach), LXSYM("pthread_exit", lx_pthread_exit),
    LXSYM("pthread_attr_setinheritsched", lx_pthread_attr_setsched),
    LXSYM("pthread_attr_setschedpolicy", lx_pthread_attr_setsched),
    LXSYM("pthread_attr_setschedparam", lx_pthread_attr_setsched),
    LXSYM("pthread_mutexattr_init", lx_pthread_mutexattr_init),
    LXSYM("pthread_mutexattr_destroy", lx_pthread_mutexattr_destroy),
    LXSYM("pthread_mutexattr_settype", lx_pthread_mutexattr_settype),
    LXSYM("pthread_key_delete", lx_pthread_key_delete), LXSYM("__pthread_key_create", lx_pthread_key_create),
    LXSYM("pthread_cond_destroy", lx_pthread_cond_destroy),
    { 0, 0 }
};
