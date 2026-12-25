/* libc.c - glibc ABI on Win32: startup/exit, errno, strings, printf/scanf,
 * random numbers, time, process and signal stubs, setjmp/longjmp, iconv. */
#define __USE_MINGW_ANSI_STDIO 1
#include "lx.h"
#include <math.h>
#include <time.h>
#include <io.h>
#include <errno.h>
#include <ctype.h>
#include <mmsystem.h>
#include <malloc.h>

int lx_verbose;
char **lx_environ;
static CRITICAL_SECTION log_cs;
static int log_cs_init;
static FILE *log_file;

void lx_log(const char *fmt, ...) {
    if (!log_cs_init) { InitializeCriticalSection(&log_cs); log_cs_init = 1; }
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    EnterCriticalSection(&log_cs);
    fputs("[bbhr] ", stderr); fputs(buf, stderr); fflush(stderr);
    if (log_file) { fputs(buf, log_file); fflush(log_file); }
    LeaveCriticalSection(&log_cs);
}
void lx_log_to_file(const char *path) { log_file = fopen(path, "w"); }

char *lx_strdup(const char *s) { size_t n = strlen(s) + 1; char *p = malloc(n); memcpy(p, s, n); return p; }

/* The game's heap. Some of its code writes a little past the end of a block (the video-texture
 * unpacker copies whole 16-byte blocks into buffers of any size). glibc leaves slack after each
 * block that absorbs this; the Windows heap keeps its bookkeeping there, gets corrupted, and a
 * later malloc fails. So every block gets GUARD spare bytes at the end. The pointer is the one
 * the CRT returned, so free() and realloc() take it as is. */
#define GUARD 32
static void heap_fail(const char *fn, size_t n) {
    char mem[160];
    lx_mem_summary(mem, sizeof mem);
    LOG("%s(%u) failed: heap check %d (-2 ok, -3 bad), %s", fn, (unsigned)n, _heapchk(), mem);
}
static void *__cdecl g_malloc(size_t n) {
    void *p = malloc(n + GUARD);
    if (!p) heap_fail("malloc", n);
    return p;
}
static void *__cdecl g_calloc(size_t a, size_t b) {
    if (b && a > (SIZE_MAX - GUARD) / b) return NULL;
    void *p = calloc(1, a * b + GUARD);
    if (!p) heap_fail("calloc", a * b);
    return p;
}
static void *__cdecl g_realloc(void *o, size_t n) {
    if (o && !n) { free(o); return NULL; }                  /* glibc: realloc(p, 0) frees */
    void *p = realloc(o, n + GUARD);
    if (!p) heap_fail("realloc", n);
    return p;
}

/* ------------------------------------------------------------------------ */
/* errno                                                                     */
/* ------------------------------------------------------------------------ */
int *lx_errno_location(void) { return _errno(); }   /* CRT errno; same numbers for the common codes */
static int *__cdecl lx___errno_location(void) { return _errno(); }
static __thread int h_errno_tls;
static int *__cdecl lx___h_errno_location(void) { return &h_errno_tls; }

int lx_errno_from_crt(int e) {
    switch (e) {
    case EDEADLK: return LX_EDEADLK;          /* 36 on msvcrt */
    case ENOSYS: return LX_ENOSYS;
    case ENOTEMPTY: return LX_ENOTEMPTY;
    case ERANGE: return LX_ERANGE;
    }
    return e;
}
int lx_errno_from_win32(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME: case ERROR_INVALID_DRIVE: return LX_ENOENT;
    case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION: return LX_EACCES;
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: return LX_EEXIST;
    case ERROR_DIR_NOT_EMPTY: return LX_ENOTEMPTY;
    case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: return LX_ENOMEM;
    case ERROR_DISK_FULL: return LX_ENOSPC;
    case ERROR_DIRECTORY: return LX_ENOTDIR;
    case ERROR_BROKEN_PIPE: case ERROR_NO_DATA: return LX_EPIPE;
    case ERROR_INVALID_HANDLE: return LX_EBADF;
    case WSAEWOULDBLOCK: return LX_EAGAIN;
    case WSAEINPROGRESS: return LX_EINPROGRESS;
    case WSAEALREADY: return LX_EALREADY;
    case WSAENOTSOCK: return LX_ENOTSOCK;
    case WSAEADDRINUSE: return LX_EADDRINUSE;
    case WSAEADDRNOTAVAIL: return LX_EADDRNOTAVAIL;
    case WSAENETUNREACH: return LX_ENETUNREACH;
    case WSAECONNABORTED: return LX_ECONNABORTED;
    case WSAECONNRESET: return LX_ECONNRESET;
    case WSAENOBUFS: return LX_ENOBUFS;
    case WSAEISCONN: return LX_EISCONN;
    case WSAENOTCONN: return LX_ENOTCONN;
    case WSAETIMEDOUT: return LX_ETIMEDOUT;
    case WSAECONNREFUSED: return LX_ECONNREFUSED;
    case WSAEHOSTUNREACH: return LX_EHOSTUNREACH;
    case WSAEAFNOSUPPORT: return LX_EAFNOSUPPORT;
    case WSAEINVAL: return LX_EINVAL;
    case WSAEINTR: return LX_EINTR;
    }
    return LX_EIO;
}

static const char *const lx_errstr[] = {
    "Success", "Operation not permitted", "No such file or directory", "No such process",
    "Interrupted system call", "Input/output error", "No such device or address",
    "Argument list too long", "Exec format error", "Bad file descriptor", "No child processes",
    "Resource temporarily unavailable", "Cannot allocate memory", "Permission denied",
    "Bad address", "Block device required", "Device or resource busy", "File exists",
    "Invalid cross-device link", "No such device", "Not a directory", "Is a directory",
    "Invalid argument", "Too many open files in system", "Too many open files",
    "Inappropriate ioctl for device", "Text file busy", "File too large",
    "No space left on device", "Illegal seek", "Read-only file system", "Too many links",
    "Broken pipe", "Numerical argument out of domain", "Numerical result out of range",
    "Resource deadlock avoided", "File name too long", "No locks available",
    "Function not implemented", "Directory not empty" };
static char *__cdecl lx_strerror(int e) {
    static char buf[64];
    if (e >= 0 && e < (int)(sizeof lx_errstr / sizeof lx_errstr[0])) return (char *)lx_errstr[e];
    switch (e) {
    case LX_ETIMEDOUT: return "Connection timed out";
    case LX_ECONNREFUSED: return "Connection refused";
    case LX_EINPROGRESS: return "Operation now in progress";
    case LX_ENOTCONN: return "Transport endpoint is not connected";
    case LX_ECONNRESET: return "Connection reset by peer";
    }
    snprintf(buf, sizeof buf, "Unknown error %d", e);
    return buf;
}
static void __cdecl lx_perror(const char *s) {
    if (s && *s) fprintf(stderr, "%s: %s\n", s, lx_strerror(errno));
    else fprintf(stderr, "%s\n", lx_strerror(errno));
}

/* ------------------------------------------------------------------------ */
/* startup and exit                                                          */
/* ------------------------------------------------------------------------ */
typedef struct { void (*fn)(void *); void *arg; void *dso; } AtExit;
static AtExit *atexits;
static int n_atexit, cap_atexit;
static CRITICAL_SECTION atexit_cs;
static void (*game_fini)(void);

static int __cdecl lx___cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
    static int init;
    if (!init) { InitializeCriticalSection(&atexit_cs); init = 1; }
    EnterCriticalSection(&atexit_cs);
    if (n_atexit == cap_atexit) {
        cap_atexit = cap_atexit ? cap_atexit * 2 : 64;
        atexits = realloc(atexits, cap_atexit * sizeof *atexits);
    }
    atexits[n_atexit++] = (AtExit){ fn, arg, dso };
    LeaveCriticalSection(&atexit_cs);
    return 0;
}
static void __cdecl lx___cxa_finalize(void *dso) { (void)dso; }

void lx_exit(int code) {
    static volatile LONG exiting;
    if (InterlockedExchange(&exiting, 1)) { ExitThread(code); }
    LOG("exit(%d)\n", code);
    prof_dump();
    if (lx_env_int("EXIT_DTORS", 0)) {
        while (n_atexit > 0) { AtExit a = atexits[--n_atexit]; a.fn(a.arg); }
        if (game_fini) game_fini();
    }
    fflush(NULL);
    /* everything the game wrote is with the OS now; skip DLL teardown (the GL driver's takes up
     * to a second) and the other threads, which may be in the middle of anything */
    TerminateProcess(GetCurrentProcess(), (UINT)code);
    ExitProcess(code);
}
static void __cdecl lx_exit_c(int code) { lx_exit(code); }

static int __cdecl lx___libc_start_main(int (*main_fn)(int, char **, char **), int argc, char **argv,
                                        void (*init)(int, char **, char **), void (*fini)(void),
                                        void (*rtld_fini)(void), void *stack_end) {
    (void)rtld_fini; (void)stack_end;
    game_fini = fini;
    lx_fpu_init();
    if (init) init(argc, argv, lx_environ);
    VLOG("entering game main()\n");
    lx_exit(main_fn(argc, argv, lx_environ));
}

static void __cdecl lx_abort(void) {
    LOG("abort() called\n");
    fflush(NULL);
    ExitProcess(134);
}
static void __cdecl lx___assert_fail(const char *a, const char *file, unsigned line, const char *fn) {
    LOG("assertion failed: %s (%s:%u %s)\n", a, file, line, fn ? fn : "");
    lx_abort();
}

/* ------------------------------------------------------------------------ */
/* strings and conversions                                                   */
/* ------------------------------------------------------------------------ */
static void __cdecl lx_bzero(void *p, size_t n) { memset(p, 0, n); }
static void __cdecl lx_bcopy(const void *s, void *d, size_t n) { memmove(d, s, n); }
static int __cdecl lx_strcasecmp(const char *a, const char *b) { return _stricmp(a, b); }
static int __cdecl lx_strncasecmp(const char *a, const char *b, size_t n) { return _strnicmp(a, b, n); }
static char *__cdecl lx_strdup_c(const char *s) { return s ? lx_strdup(s) : NULL; }
static long __cdecl lx___strtol_internal(const char *s, char **e, int b, int g) { (void)g; return strtol(s, e, b); }
static unsigned long __cdecl lx___strtoul_internal(const char *s, char **e, int b, int g) { (void)g; return strtoul(s, e, b); }
static double __cdecl lx___strtod_internal(const char *s, char **e, int g) { (void)g; return strtod(s, e); }
static unsigned long long __cdecl lx_strtoull(const char *s, char **e, int b) { return strtoull(s, e, b); }
static long long __cdecl lx_atoll(const char *s) { return atoll(s); }
static char *__cdecl lx_strtok(char *s, const char *d) { return strtok(s, d); }
static float __cdecl lx_expf(float x) { return expf(x); }

/* ------------------------------------------------------------------------ */
/* printf / scanf (mingw's C99 implementation: 80-bit long double, %lld, %zu) */
/* ------------------------------------------------------------------------ */
static int __cdecl lx_vsnprintf(char *b, size_t n, const char *f, va_list ap) { return __mingw_vsnprintf(b, n, f, ap); }
static int __cdecl lx_vsprintf(char *b, const char *f, va_list ap) { return __mingw_vsprintf(b, f, ap); }
static int __cdecl lx_vfprintf(FILE *fp, const char *f, va_list ap) { return __mingw_vfprintf(fp, f, ap); }
static int __cdecl lx_vprintf(const char *f, va_list ap) { return __mingw_vfprintf(stdout, f, ap); }
static int __cdecl lx_snprintf(char *b, size_t n, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vsnprintf(b, n, f, ap); va_end(ap); return r;
}
static int __cdecl lx_sprintf(char *b, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vsprintf(b, f, ap); va_end(ap); return r;
}
static int __cdecl lx_fprintf(FILE *fp, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vfprintf(fp, f, ap); va_end(ap); return r;
}
static int __cdecl lx_printf(const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vfprintf(stdout, f, ap); va_end(ap); return r;
}
static int __cdecl lx_sscanf(const char *s, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vsscanf(s, f, ap); va_end(ap); return r;
}
static int __cdecl lx_fscanf(FILE *fp, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vfscanf(fp, f, ap); va_end(ap); return r;
}

/* ------------------------------------------------------------------------ */
/* qsort: glibc 2.27's merge sort (stable, so equal elements keep the order    */
/* they have on the cabinet), calling the comparator straight into guest code  */
/* ------------------------------------------------------------------------ */
uint32_t rt_call2(uint32_t fn, uint32_t a, uint32_t b);
static void msort_rec(char *b, size_t n, size_t s, uint32_t cmp, char *tmp) {
    if (n <= 1) return;
    size_t n1 = n / 2, n2 = n - n1;
    char *b1 = b, *b2 = b + n1 * s, *t = tmp;
    msort_rec(b1, n1, s, cmp, tmp);
    msort_rec(b2, n2, s, cmp, tmp);
    while (n1 > 0 && n2 > 0) {
        if ((int)rt_call2(cmp, (uint32_t)(uintptr_t)b1, (uint32_t)(uintptr_t)b2) <= 0) { memcpy(t, b1, s); b1 += s; n1--; }
        else { memcpy(t, b2, s); b2 += s; n2--; }
        t += s;
    }
    if (n1 > 0) memcpy(t, b1, n1 * s);
    memcpy(b, tmp, (n - n2) * s);
}
static void __cdecl lx_qsort(void *base, size_t n, size_t s, uint32_t cmp) {
    if (n <= 1 || !s) return;
    char stackbuf[1024];
    char *tmp = n * s <= sizeof stackbuf ? stackbuf : malloc(n * s);
    if (!tmp) { LOG("qsort: out of memory\n"); return; }
    msort_rec(base, n, s, cmp, tmp);
    if (tmp != stackbuf) free(tmp);
}

/* ------------------------------------------------------------------------ */
/* glibc random(): TYPE_3 additive feedback generator (rand() == random())   */
/* ------------------------------------------------------------------------ */
static int32_t rnd_tab[34];
static int rnd_i;
static CRITICAL_SECTION rnd_cs;
static int rnd_ready;
static void rnd_seed(unsigned seed) {
    int32_t r[344];
    if (seed == 0) seed = 1;
    r[0] = (int32_t)seed;
    for (int i = 1; i < 31; i++) {
        int32_t hi = r[i - 1] / 127773, lo = r[i - 1] % 127773;
        int32_t w = 16807 * lo - 2836 * hi;
        if (w < 0) w += 2147483647;
        r[i] = w;
    }
    for (int i = 31; i < 34; i++) r[i] = r[i - 31];
    for (int i = 34; i < 344; i++) r[i] = (int32_t)((uint32_t)r[i - 31] + (uint32_t)r[i - 3]);
    for (int i = 0; i < 34; i++) rnd_tab[i] = r[310 + i];
    rnd_i = 0;
}
static void rnd_lock(void) {
    if (!rnd_ready) { InitializeCriticalSection(&rnd_cs); rnd_seed(1); rnd_ready = 1; }
    EnterCriticalSection(&rnd_cs);
}
static void __cdecl lx_srand(unsigned s) { rnd_lock(); rnd_seed(s); LeaveCriticalSection(&rnd_cs); }
static int __cdecl lx_rand(void) {
    rnd_lock();
    /* ring of the last 34 outputs: o[n] = o[n-31] + o[n-3] */
    int32_t v = (int32_t)((uint32_t)rnd_tab[(rnd_i + 3) % 34] + (uint32_t)rnd_tab[(rnd_i + 31) % 34]);
    rnd_tab[rnd_i] = v;
    rnd_i = (rnd_i + 1) % 34;
    LeaveCriticalSection(&rnd_cs);
    return (int)((uint32_t)v >> 1);
}

/* ------------------------------------------------------------------------ */
/* time                                                                      */
/* ------------------------------------------------------------------------ */
static LARGE_INTEGER qpf;
int64_t lx_now_ns(void) {
    LARGE_INTEGER c;
    if (!qpf.QuadPart) QueryPerformanceFrequency(&qpf);
    QueryPerformanceCounter(&c);
    return (int64_t)((double)c.QuadPart * 1e9 / (double)qpf.QuadPart);
}
int64_t lx_realtime_ns(void) {
    FILETIME ft; GetSystemTimePreciseAsFileTime(&ft);
    int64_t t = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (t - 116444736000000000LL) * 100;
}
static __thread HANDLE sleep_timer;
void lx_sleep_ns(int64_t ns) {
    if (ns <= 0) { SwitchToThread(); return; }
    if (!sleep_timer) {
        sleep_timer = CreateWaitableTimerExW(NULL, NULL, 0x2 /* HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
        if (!sleep_timer) sleep_timer = CreateWaitableTimerW(NULL, TRUE, NULL);
    }
    LARGE_INTEGER due; due.QuadPart = -(ns / 100 ? ns / 100 : 1);
    if (sleep_timer && SetWaitableTimer(sleep_timer, &due, 0, NULL, NULL, FALSE))
        WaitForSingleObject(sleep_timer, INFINITE);
    else Sleep((DWORD)((ns + 999999) / 1000000));
}

typedef int32_t lx_time_t;
struct lx_timeval { int32_t tv_sec, tv_usec; };
struct lx_timespec { int32_t tv_sec, tv_nsec; };
struct lx_tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
               int32_t tm_gmtoff; const char *tm_zone; };

static lx_time_t __cdecl lx_time(lx_time_t *t) {
    lx_time_t v = (lx_time_t)(lx_realtime_ns() / 1000000000LL);
    if (t) *t = v;
    return v;
}
static int __cdecl lx_gettimeofday(struct lx_timeval *tv, void *tz) {
    if (tv) { int64_t n = lx_realtime_ns(); tv->tv_sec = (int32_t)(n / 1000000000LL); tv->tv_usec = (int32_t)(n / 1000 % 1000000); }
    if (tz) memset(tz, 0, 8);
    return 0;
}
static int __cdecl lx_settimeofday(const struct lx_timeval *tv, const void *tz) {
    (void)tz;
    LOG("settimeofday(%d) ignored (the Windows clock is not changed)\n", tv ? tv->tv_sec : 0);
    return 0;
}
static int64_t proc_cpu_ns(void) {
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return ((((int64_t)k.dwHighDateTime << 32) | k.dwLowDateTime) + (((int64_t)u.dwHighDateTime << 32) | u.dwLowDateTime)) * 100;
}
static int __cdecl lx_clock_gettime(int clk, struct lx_timespec *ts) {
    int64_t n;
    switch (clk) {
    case 0: n = lx_realtime_ns(); break;
    case 2: case 3: n = proc_cpu_ns(); break;
    default: n = lx_now_ns(); break;
    }
    ts->tv_sec = (int32_t)(n / 1000000000LL);
    ts->tv_nsec = (int32_t)(n % 1000000000LL);
    return 0;
}
static int __cdecl lx_clock_getres(int clk, struct lx_timespec *ts) {
    (void)clk;
    if (ts) { ts->tv_sec = 0; ts->tv_nsec = 1; }
    return 0;
}
static long __cdecl lx_clock(void) { return (long)(proc_cpu_ns() / 1000); }   /* CLOCKS_PER_SEC = 1e6 */
static int __cdecl lx_nanosleep(const struct lx_timespec *req, struct lx_timespec *rem) {
    lx_sleep_ns((int64_t)req->tv_sec * 1000000000LL + req->tv_nsec);
    if (rem) rem->tv_sec = rem->tv_nsec = 0;
    return 0;
}
static int __cdecl lx_usleep(unsigned us) { lx_sleep_ns((int64_t)us * 1000); return 0; }

static CRITICAL_SECTION tm_cs;
static char *tz_names[2] = { "UTC", "UTC" };
static char tz_std[64], tz_dst[64];
static int tz_ready;
static void tz_init(void) {
    if (tz_ready) return;
    InitializeCriticalSection(&tm_cs);
    TIME_ZONE_INFORMATION tzi;
    GetTimeZoneInformation(&tzi);
    WideCharToMultiByte(CP_UTF8, 0, tzi.StandardName, -1, tz_std, sizeof tz_std, NULL, NULL);
    WideCharToMultiByte(CP_UTF8, 0, tzi.DaylightName, -1, tz_dst, sizeof tz_dst, NULL, NULL);
    tz_names[0] = tz_std; tz_names[1] = tz_dst;
    _tzset();
    tz_ready = 1;
}
static void tm_from_crt(struct lx_tm *o, const struct tm *t, int32_t gmtoff, int utc) {
    o->tm_sec = t->tm_sec; o->tm_min = t->tm_min; o->tm_hour = t->tm_hour; o->tm_mday = t->tm_mday;
    o->tm_mon = t->tm_mon; o->tm_year = t->tm_year; o->tm_wday = t->tm_wday; o->tm_yday = t->tm_yday;
    o->tm_isdst = utc ? 0 : t->tm_isdst;
    o->tm_gmtoff = gmtoff;
    o->tm_zone = utc ? "GMT" : tz_names[t->tm_isdst > 0];
}
static void tm_to_crt(struct tm *t, const struct lx_tm *i) {
    t->tm_sec = i->tm_sec; t->tm_min = i->tm_min; t->tm_hour = i->tm_hour; t->tm_mday = i->tm_mday;
    t->tm_mon = i->tm_mon; t->tm_year = i->tm_year; t->tm_wday = i->tm_wday; t->tm_yday = i->tm_yday;
    t->tm_isdst = i->tm_isdst;
}
static struct lx_tm *__cdecl lx_localtime_r(const lx_time_t *tp, struct lx_tm *o) {
    tz_init();
    __time64_t t = *tp;
    EnterCriticalSection(&tm_cs);
    struct tm *r = _localtime64(&t);
    if (r) {
        struct tm lt = *r, tmp = *r;
        int32_t off = (int32_t)(_mkgmtime64(&tmp) - t);   /* local wall clock minus UTC */
        tm_from_crt(o, &lt, off, 0);
    }
    LeaveCriticalSection(&tm_cs);
    return r ? o : NULL;
}
static struct lx_tm *__cdecl lx_gmtime_r(const lx_time_t *tp, struct lx_tm *o) {
    tz_init();
    __time64_t t = *tp;
    EnterCriticalSection(&tm_cs);
    struct tm *r = _gmtime64(&t);
    if (r) tm_from_crt(o, r, 0, 1);
    LeaveCriticalSection(&tm_cs);
    return r ? o : NULL;
}
static struct lx_tm static_tm;
static struct lx_tm *__cdecl lx_localtime(const lx_time_t *t) { return lx_localtime_r(t, &static_tm); }
static struct lx_tm *__cdecl lx_gmtime(const lx_time_t *t) { return lx_gmtime_r(t, &static_tm); }
static lx_time_t __cdecl lx_mktime(struct lx_tm *i) {
    tz_init();
    struct tm t; tm_to_crt(&t, i);
    EnterCriticalSection(&tm_cs);
    __time64_t r = _mktime64(&t);
    LeaveCriticalSection(&tm_cs);
    if (r == -1) return -1;
    lx_time_t v = (lx_time_t)r;
    lx_localtime_r(&v, i);
    return v;
}
static void __cdecl lx_tzset(void) { tz_init(); }

static const char *const wday_ab[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
static const char *const wday_full[7] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
static const char *const mon_ab[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
static const char *const mon_full[12] = { "January", "February", "March", "April", "May", "June", "July",
                                          "August", "September", "October", "November", "December" };

static char *__cdecl lx_asctime_r(const struct lx_tm *t, char *buf) {
    sprintf(buf, "%.3s %.3s%3d %.2d:%.2d:%.2d %d\n", wday_ab[(unsigned)t->tm_wday % 7], mon_ab[(unsigned)t->tm_mon % 12],
            t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec, 1900 + t->tm_year);
    return buf;
}
static char *__cdecl lx_asctime(const struct lx_tm *t) { static char b[64]; return lx_asctime_r(t, b); }
static char *__cdecl lx_ctime(const lx_time_t *t) { struct lx_tm tm; lx_localtime_r(t, &tm); return lx_asctime(&tm); }

static int iso_weeks_in(int y) {
    int p = (y + y / 4 - y / 100 + y / 400) % 7, q = ((y - 1) + (y - 1) / 4 - (y - 1) / 100 + (y - 1) / 400) % 7;
    return 52 + (p == 4 || q == 3);
}
static int iso_week(const struct lx_tm *t, int *year) {
    int wd = (t->tm_wday + 6) % 7;              /* Monday = 0 */
    int y = t->tm_year + 1900;
    int wk = (t->tm_yday - wd + 10) / 7;
    if (wk < 1) wk = iso_weeks_in(--y);
    else if (wk > iso_weeks_in(y)) { wk = 1; y++; }
    if (year) *year = y;
    return wk;
}

size_t lx_strftime_impl(char *s, size_t max, const char *f, const struct lx_tm *t) {
    size_t n = 0;
    char tmp[128];
#define PUT(str) do { const char *_p = (str); while (*_p) { if (n + 1 >= max) return 0; s[n++] = *_p++; } } while (0)
    for (; *f; f++) {
        if (*f != '%') { if (n + 1 >= max) return 0; s[n++] = *f; continue; }
        f++;
        while (*f == 'E' || *f == 'O' || *f == '_' || *f == '-' || *f == '0' || *f == '^' || *f == '#') f++;
        int y;
        switch (*f) {
        case 'a': PUT(wday_ab[(unsigned)t->tm_wday % 7]); break;
        case 'A': PUT(wday_full[(unsigned)t->tm_wday % 7]); break;
        case 'b': case 'h': PUT(mon_ab[(unsigned)t->tm_mon % 12]); break;
        case 'B': PUT(mon_full[(unsigned)t->tm_mon % 12]); break;
        case 'c': lx_strftime_impl(tmp, sizeof tmp, "%a %b %e %H:%M:%S %Y", t); PUT(tmp); break;
        case 'C': sprintf(tmp, "%02d", (1900 + t->tm_year) / 100); PUT(tmp); break;
        case 'd': sprintf(tmp, "%02d", t->tm_mday); PUT(tmp); break;
        case 'D': lx_strftime_impl(tmp, sizeof tmp, "%m/%d/%y", t); PUT(tmp); break;
        case 'e': sprintf(tmp, "%2d", t->tm_mday); PUT(tmp); break;
        case 'F': lx_strftime_impl(tmp, sizeof tmp, "%Y-%m-%d", t); PUT(tmp); break;
        case 'g': iso_week(t, &y); sprintf(tmp, "%02d", y % 100); PUT(tmp); break;
        case 'G': iso_week(t, &y); sprintf(tmp, "%d", y); PUT(tmp); break;
        case 'H': sprintf(tmp, "%02d", t->tm_hour); PUT(tmp); break;
        case 'I': sprintf(tmp, "%02d", (t->tm_hour + 11) % 12 + 1); PUT(tmp); break;
        case 'j': sprintf(tmp, "%03d", t->tm_yday + 1); PUT(tmp); break;
        case 'k': sprintf(tmp, "%2d", t->tm_hour); PUT(tmp); break;
        case 'l': sprintf(tmp, "%2d", (t->tm_hour + 11) % 12 + 1); PUT(tmp); break;
        case 'm': sprintf(tmp, "%02d", t->tm_mon + 1); PUT(tmp); break;
        case 'M': sprintf(tmp, "%02d", t->tm_min); PUT(tmp); break;
        case 'n': PUT("\n"); break;
        case 'p': PUT(t->tm_hour < 12 ? "AM" : "PM"); break;
        case 'P': PUT(t->tm_hour < 12 ? "am" : "pm"); break;
        case 'r': lx_strftime_impl(tmp, sizeof tmp, "%I:%M:%S %p", t); PUT(tmp); break;
        case 'R': lx_strftime_impl(tmp, sizeof tmp, "%H:%M", t); PUT(tmp); break;
        case 's': { struct lx_tm c = *t; sprintf(tmp, "%d", (int)lx_mktime(&c)); PUT(tmp); break; }
        case 'S': sprintf(tmp, "%02d", t->tm_sec); PUT(tmp); break;
        case 't': PUT("\t"); break;
        case 'T': lx_strftime_impl(tmp, sizeof tmp, "%H:%M:%S", t); PUT(tmp); break;
        case 'u': sprintf(tmp, "%d", t->tm_wday ? t->tm_wday : 7); PUT(tmp); break;
        case 'U': sprintf(tmp, "%02d", (t->tm_yday + 7 - t->tm_wday) / 7); PUT(tmp); break;
        case 'V': sprintf(tmp, "%02d", iso_week(t, NULL)); PUT(tmp); break;
        case 'w': sprintf(tmp, "%d", t->tm_wday); PUT(tmp); break;
        case 'W': sprintf(tmp, "%02d", (t->tm_yday + 7 - (t->tm_wday + 6) % 7) / 7); PUT(tmp); break;
        case 'x': lx_strftime_impl(tmp, sizeof tmp, "%m/%d/%y", t); PUT(tmp); break;
        case 'X': lx_strftime_impl(tmp, sizeof tmp, "%H:%M:%S", t); PUT(tmp); break;
        case 'y': sprintf(tmp, "%02d", (1900 + t->tm_year) % 100); PUT(tmp); break;
        case 'Y': sprintf(tmp, "%d", 1900 + t->tm_year); PUT(tmp); break;
        case 'z': { int o = t->tm_gmtoff; sprintf(tmp, "%c%02d%02d", o < 0 ? '-' : '+', abs(o) / 3600, abs(o) / 60 % 60); PUT(tmp); break; }
        case 'Z': PUT(t->tm_zone ? t->tm_zone : ""); break;
        case '%': PUT("%"); break;
        case 0: f--; break;
        default: tmp[0] = '%'; tmp[1] = *f; tmp[2] = 0; PUT(tmp); break;
        }
    }
#undef PUT
    if (n >= max) return 0;
    s[n] = 0;
    return n;
}
static size_t __cdecl lx_strftime(char *s, size_t max, const char *f, const struct lx_tm *t) {
    return lx_strftime_impl(s, max, f, t);
}

/* ------------------------------------------------------------------------ */
/* processes, users, signals                                                 */
/* ------------------------------------------------------------------------ */
/* fork(): the ptrace guardian is an override (override.c); the other callers fork to run a
 * network script (dhcp_client.sh and the connection scripts), which has no counterpart here.
 * Answer as the parent, with a child that exits 0 at once. */
static int fake_child_next = 0x7100;
static int __cdecl lx_fork(void) {
    VLOG("fork() -> fake child\n");
    return fake_child_next++;
}
static int __cdecl lx_waitpid(int pid, int *status, int opt) {
    (void)opt;
    if (pid >= 0x7100 && pid < fake_child_next) { if (status) *status = 0; return pid; }
    errno = LX_ECHILD;
    return -1;
}
static long __cdecl lx_ptrace(int req, int pid, void *a, void *d) {
    (void)pid; (void)a; (void)d;
    if (req == 0) return 0;                    /* PTRACE_TRACEME */
    errno = LX_EPERM; return -1;
}
static int __cdecl lx_kill(int pid, int sig) { VLOG("kill(%d, %d)\n", pid, sig); return 0; }
static int __cdecl lx_system(const char *cmd) { LOG("system(\"%s\") skipped\n", cmd ? cmd : ""); return 0; }
static FILE *__cdecl lx_popen(const char *cmd, const char *mode) {
    LOG("popen(\"%s\") -> empty stream\n", cmd ? cmd : "");
    return fopen("NUL", mode && mode[0] == 'w' ? "wb" : "rb");
}
static int __cdecl lx_getpid(void) { return (int)GetCurrentProcessId(); }
static int __cdecl lx_getppid(void) { return 1; }
static unsigned __cdecl lx_getuid(void) { return 0; }
static unsigned __cdecl lx_getgid(void) { return 0; }
static int __cdecl lx_setuid(unsigned u) { (void)u; return 0; }
static int __cdecl lx_setrlimit(int r, const void *l) { (void)r; (void)l; return 0; }
static int __cdecl lx_klogctl(int t, char *b, int n) { (void)t; (void)b; (void)n; return 0; }

struct lx_utsname { char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65]; };
static int __cdecl lx_uname(struct lx_utsname *u) {
    memset(u, 0, sizeof *u);
    strcpy(u->sysname, "Linux");
    strcpy(u->nodename, "bbhr");
    strcpy(u->release, "2.6.27");
    strcpy(u->version, "#1 SMP Windows port");
    strcpy(u->machine, "i686");
    strcpy(u->domainname, "(none)");
    return 0;
}
struct lx_passwd { char *pw_name, *pw_passwd; unsigned pw_uid, pw_gid; char *pw_gecos, *pw_dir, *pw_shell; };
static int __cdecl lx_getpwuid_r(unsigned uid, struct lx_passwd *pw, char *buf, size_t len, struct lx_passwd **res) {
    static const char s[] = "root\0x\0root\0/root\0/bin/sh";
    if (len < sizeof s) { *res = NULL; return LX_ERANGE; }
    memcpy(buf, s, sizeof s);
    pw->pw_name = buf; pw->pw_passwd = buf + 5; pw->pw_uid = uid; pw->pw_gid = 0;
    pw->pw_gecos = buf + 7; pw->pw_dir = buf + 12; pw->pw_shell = buf + 18;
    *res = pw;
    return 0;
}

static void *sig_handlers[65];
static void *__cdecl lx_signal(int sig, void *h) {
    void *old = (sig > 0 && sig < 65) ? sig_handlers[sig] : NULL;
    if (sig > 0 && sig < 65) sig_handlers[sig] = h;
    return old;
}
static int __cdecl lx_sigaction(int sig, const void *act, void *oact) {
    if (oact) memset(oact, 0, 140);
    if (act && sig > 0 && sig < 65) sig_handlers[sig] = *(void *const *)act;
    return 0;
}
static int __cdecl lx_sigemptyset(void *set) { memset(set, 0, 128); return 0; }

/* ------------------------------------------------------------------------ */
/* setjmp / longjmp with glibc's i386 __jmp_buf layout                       */
/* ------------------------------------------------------------------------ */
int __cdecl lx__setjmp(void *buf);
void __cdecl lx_longjmp(void *buf, int val) __attribute__((noreturn));
__asm__(
    ".text\n"
    ".globl _lx__setjmp\n"
    "_lx__setjmp:\n"
    "  movl 4(%esp), %eax\n"
    "  movl %ebx, 0(%eax)\n"
    "  movl %esi, 4(%eax)\n"
    "  movl %edi, 8(%eax)\n"
    "  movl %ebp, 12(%eax)\n"
    "  leal 4(%esp), %ecx\n"
    "  movl %ecx, 16(%eax)\n"
    "  movl 0(%esp), %ecx\n"
    "  movl %ecx, 20(%eax)\n"
    "  movl $0, 24(%eax)\n"
    "  xorl %eax, %eax\n"
    "  ret\n"
    ".globl _lx_longjmp\n"
    "_lx_longjmp:\n"
    "  movl 4(%esp), %ecx\n"
    "  movl 8(%esp), %eax\n"
    "  testl %eax, %eax\n"
    "  jnz 1f\n"
    "  incl %eax\n"
    "1:\n"
    "  movl 0(%ecx), %ebx\n"
    "  movl 4(%ecx), %esi\n"
    "  movl 8(%ecx), %edi\n"
    "  movl 12(%ecx), %ebp\n"
    "  movl 16(%ecx), %esp\n"
    "  jmp *20(%ecx)\n");

/* ------------------------------------------------------------------------ */
/* iconv: the handful of encodings a 2012 game asks for                      */
/* ------------------------------------------------------------------------ */
enum { ENC_UTF8, ENC_UCS4LE, ENC_UCS4BE, ENC_UTF16LE, ENC_UTF16BE, ENC_LATIN1, ENC_ASCII };
typedef struct { int from, to; } Iconv;
static int enc_of(const char *n) {
    char u[32]; int i = 0;
    for (; n[i] && i < 31 && n[i] != '/'; i++) u[i] = (char)toupper((unsigned char)n[i]);
    u[i] = 0;
    if (!strcmp(u, "UTF-8") || !strcmp(u, "UTF8")) return ENC_UTF8;
    if (!strcmp(u, "WCHAR_T") || !strcmp(u, "UCS-4LE") || !strcmp(u, "UTF-32LE") || !strcmp(u, "UCS-4") ||
        !strcmp(u, "UTF-32") || !strcmp(u, "UCS4") || !strcmp(u, "INTERNAL")) return ENC_UCS4LE;
    if (!strcmp(u, "UCS-4BE") || !strcmp(u, "UTF-32BE")) return ENC_UCS4BE;
    if (!strcmp(u, "UTF-16LE") || !strcmp(u, "UCS-2LE") || !strcmp(u, "UTF-16") || !strcmp(u, "UCS-2") ||
        !strcmp(u, "UNICODELITTLE")) return ENC_UTF16LE;
    if (!strcmp(u, "UTF-16BE") || !strcmp(u, "UCS-2BE") || !strcmp(u, "UNICODEBIG")) return ENC_UTF16BE;
    if (!strcmp(u, "ISO-8859-1") || !strcmp(u, "LATIN1") || !strcmp(u, "ISO8859-1") || !strcmp(u, "CP1252")) return ENC_LATIN1;
    if (!strcmp(u, "ASCII") || !strcmp(u, "ANSI_X3.4-1968") || !strcmp(u, "US-ASCII") || !strcmp(u, "C")) return ENC_ASCII;
    return -1;
}
static void *__cdecl lx_iconv_open(const char *to, const char *from) {
    int t = enc_of(to), f = enc_of(from);
    VLOG("iconv_open(%s <- %s)\n", to, from);
    if (t < 0 || f < 0) { LOG("iconv_open(%s, %s): unsupported\n", to, from); errno = LX_EINVAL; return (void *)-1; }
    Iconv *c = malloc(sizeof *c);
    c->from = f; c->to = t;
    return c;
}
static int __cdecl lx_iconv_close(void *cd) { if (cd && cd != (void *)-1) free(cd); return 0; }
static size_t __cdecl lx_iconv(void *cd, char **in, size_t *inleft, char **out, size_t *outleft) {
    Iconv *c = cd;
    if (!in || !*in) return 0;
    while (*inleft) {
        unsigned char *p = (unsigned char *)*in;
        uint32_t cp; size_t used;
        switch (c->from) {
        case ENC_UTF8:
            if (p[0] < 0x80) { cp = p[0]; used = 1; }
            else if ((p[0] & 0xE0) == 0xC0 && *inleft >= 2) { cp = ((p[0] & 31) << 6) | (p[1] & 63); used = 2; }
            else if ((p[0] & 0xF0) == 0xE0 && *inleft >= 3) { cp = ((p[0] & 15) << 12) | ((p[1] & 63) << 6) | (p[2] & 63); used = 3; }
            else if ((p[0] & 0xF8) == 0xF0 && *inleft >= 4) { cp = ((p[0] & 7) << 18) | ((p[1] & 63) << 12) | ((p[2] & 63) << 6) | (p[3] & 63); used = 4; }
            else { errno = (p[0] & 0xC0) == 0xC0 ? LX_EINVAL : 84 /* EILSEQ */; return (size_t)-1; }
            break;
        case ENC_UCS4LE: if (*inleft < 4) { errno = LX_EINVAL; return (size_t)-1; } cp = p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; used = 4; break;
        case ENC_UCS4BE: if (*inleft < 4) { errno = LX_EINVAL; return (size_t)-1; } cp = p[3] | p[2] << 8 | p[1] << 16 | (uint32_t)p[0] << 24; used = 4; break;
        case ENC_UTF16LE: if (*inleft < 2) { errno = LX_EINVAL; return (size_t)-1; } cp = p[0] | p[1] << 8; used = 2; break;
        case ENC_UTF16BE: if (*inleft < 2) { errno = LX_EINVAL; return (size_t)-1; } cp = p[1] | p[0] << 8; used = 2; break;
        default: cp = p[0]; used = 1; break;
        }
        unsigned char o[4]; size_t on;
        switch (c->to) {
        case ENC_UTF8:
            if (cp < 0x80) { o[0] = (unsigned char)cp; on = 1; }
            else if (cp < 0x800) { o[0] = 0xC0 | cp >> 6; o[1] = 0x80 | (cp & 63); on = 2; }
            else if (cp < 0x10000) { o[0] = 0xE0 | cp >> 12; o[1] = 0x80 | (cp >> 6 & 63); o[2] = 0x80 | (cp & 63); on = 3; }
            else { o[0] = 0xF0 | cp >> 18; o[1] = 0x80 | (cp >> 12 & 63); o[2] = 0x80 | (cp >> 6 & 63); o[3] = 0x80 | (cp & 63); on = 4; }
            break;
        case ENC_UCS4LE: o[0] = cp; o[1] = cp >> 8; o[2] = cp >> 16; o[3] = cp >> 24; on = 4; break;
        case ENC_UCS4BE: o[3] = cp; o[2] = cp >> 8; o[1] = cp >> 16; o[0] = cp >> 24; on = 4; break;
        case ENC_UTF16LE: o[0] = cp; o[1] = cp >> 8; on = 2; break;
        case ENC_UTF16BE: o[1] = cp; o[0] = cp >> 8; on = 2; break;
        default:
            if (cp > (c->to == ENC_ASCII ? 0x7Fu : 0xFFu)) { errno = 84; return (size_t)-1; }
            o[0] = (unsigned char)cp; on = 1; break;
        }
        if (*outleft < on) { errno = 7 /* E2BIG */; return (size_t)-1; }
        memcpy(*out, o, on);
        *out += on; *outleft -= on;
        *in += used; *inleft -= used;
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* data the executable copies at load time (R_386_COPY)                      */
/* ------------------------------------------------------------------------ */
static FILE *std_in, *std_out, *std_err;
void *lx_copy_source(const char *name, uint32_t *size) {
    std_in = stdin; std_out = stdout; std_err = stderr;
    if (!strcmp(name, "stdin")) { *size = 4; return &std_in; }
    if (!strcmp(name, "stdout")) { *size = 4; return &std_out; }
    if (!strcmp(name, "stderr")) { *size = 4; return &std_err; }
    if (!strcmp(name, "__tzname") || !strcmp(name, "tzname")) { tz_init(); *size = 8; return tz_names; }
    return NULL;
}

static char *__cdecl lx_getenv(const char *n) { return getenv(n); }

const LxSym lx_syms_libc[] = {
    LXSYM("__libc_start_main", lx___libc_start_main),
    LXSYM("__cxa_atexit", lx___cxa_atexit), LXSYM("__cxa_finalize", lx___cxa_finalize),
    LXSYM("exit", lx_exit_c), LXSYM("abort", lx_abort), LXSYM("__assert_fail", lx___assert_fail),
    LXSYM("__errno_location", lx___errno_location), LXSYM("__h_errno_location", lx___h_errno_location),
    LXSYM("strerror", lx_strerror), LXSYM("perror", lx_perror),
    /* memory and strings: msvcrt matches the C ABI */
    LXSYM("malloc", g_malloc), LXSYM("calloc", g_calloc), LXSYM("realloc", g_realloc), LXSYM("free", free),
    LXSYM("memcpy", memcpy), LXSYM("memmove", memmove), LXSYM("memset", memset), LXSYM("memcmp", memcmp),
    LXSYM("memchr", memchr), LXSYM("strlen", strlen), LXSYM("strcpy", strcpy), LXSYM("strncpy", strncpy),
    LXSYM("strcat", strcat), LXSYM("strncat", strncat), LXSYM("strcmp", strcmp), LXSYM("strncmp", strncmp),
    LXSYM("strchr", strchr), LXSYM("strrchr", strrchr), LXSYM("strstr", strstr), LXSYM("strspn", strspn),
    LXSYM("strcspn", strcspn), LXSYM("strtok", lx_strtok), LXSYM("strcoll", strcmp), LXSYM("strdup", lx_strdup_c),
    LXSYM("strcasecmp", lx_strcasecmp), LXSYM("strncasecmp", lx_strncasecmp),
    LXSYM("bzero", lx_bzero), LXSYM("bcopy", lx_bcopy),
    LXSYM("atoi", atoi), LXSYM("atol", atol), LXSYM("atoll", lx_atoll), LXSYM("atof", atof),
    LXSYM("strtol", strtol), LXSYM("strtoul", strtoul), LXSYM("strtoull", lx_strtoull),
    LXSYM("__strtol_internal", lx___strtol_internal), LXSYM("__strtoul_internal", lx___strtoul_internal),
    LXSYM("__strtod_internal", lx___strtod_internal),
    LXSYM("qsort", lx_qsort), LXSYM("rand", lx_rand), LXSYM("srand", lx_srand), LXSYM("srandom", lx_srand),
    LXSYM("random", lx_rand),
    LXSYM("getenv", lx_getenv),
    /* math */
    LXSYM("sin", sin), LXSYM("cos", cos), LXSYM("tan", tan), LXSYM("asin", asin), LXSYM("acos", acos),
    LXSYM("pow", pow), LXSYM("floor", floor), LXSYM("ceil", ceil), LXSYM("log10", log10), LXSYM("expf", lx_expf),
    /* formatted I/O */
    LXSYM("printf", lx_printf), LXSYM("fprintf", lx_fprintf), LXSYM("sprintf", lx_sprintf),
    LXSYM("snprintf", lx_snprintf), LXSYM("vprintf", lx_vprintf), LXSYM("vfprintf", lx_vfprintf),
    LXSYM("vsprintf", lx_vsprintf), LXSYM("vsnprintf", lx_vsnprintf),
    LXSYM("sscanf", lx_sscanf), LXSYM("fscanf", lx_fscanf),
    /* time */
    LXSYM("time", lx_time), LXSYM("gettimeofday", lx_gettimeofday), LXSYM("settimeofday", lx_settimeofday),
    LXSYM("clock_gettime", lx_clock_gettime), LXSYM("clock_getres", lx_clock_getres), LXSYM("clock", lx_clock),
    LXSYM("nanosleep", lx_nanosleep), LXSYM("usleep", lx_usleep),
    LXSYM("localtime", lx_localtime), LXSYM("localtime_r", lx_localtime_r), LXSYM("gmtime", lx_gmtime),
    LXSYM("gmtime_r", lx_gmtime_r), LXSYM("mktime", lx_mktime), LXSYM("tzset", lx_tzset),
    LXSYM("asctime", lx_asctime), LXSYM("asctime_r", lx_asctime_r), LXSYM("ctime", lx_ctime),
    LXSYM("strftime", lx_strftime),
    /* processes and signals */
    LXSYM("fork", lx_fork), LXSYM("waitpid", lx_waitpid), LXSYM("ptrace", lx_ptrace), LXSYM("kill", lx_kill),
    LXSYM("system", lx_system), LXSYM("popen", lx_popen), LXSYM("getpid", lx_getpid), LXSYM("getppid", lx_getppid),
    LXSYM("getuid", lx_getuid), LXSYM("getgid", lx_getgid), LXSYM("setuid", lx_setuid),
    LXSYM("setrlimit", lx_setrlimit), LXSYM("klogctl", lx_klogctl), LXSYM("uname", lx_uname),
    LXSYM("getpwuid_r", lx_getpwuid_r),
    LXSYM("signal", lx_signal), LXSYM("__sysv_signal", lx_signal), LXSYM("sigaction", lx_sigaction),
    LXSYM("sigemptyset", lx_sigemptyset),
    LXSYM("_setjmp", lx__setjmp), LXSYM("longjmp", lx_longjmp),
    LXSYM("iconv_open", lx_iconv_open), LXSYM("iconv", lx_iconv), LXSYM("iconv_close", lx_iconv_close),
    { 0, 0 }
};
