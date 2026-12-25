/* glibc.c - the rest of the glibc ABI the game (glibc 2.27), the cabinet's OpenSSL and the
 * recompiled libstdc++/libgcc_s (glibc 2.38) import: fortified (_chk) and ISO C99/C23 aliases,
 * math, 64-bit file calls, mmap, timerfd, wide characters (UTF-32, glibc's wchar_t), locale and
 * gettext stubs, futex for libstdc++'s atomic waits, and process calls a PC has no use for. */
#define __USE_MINGW_ANSI_STDIO 1
#define _CRT_RAND_S                       /* rand_s */
#include "lx.h"
#include <math.h>
#include <io.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>

typedef uint32_t wc32;                    /* glibc's wchar_t / wint_t */

/* call another layer function by its Linux name (first use looks it up) */
#define LAYER(var, name) do { if (!(var)) (var) = (typeof(var))lx_lookup(name); } while (0)

int rt_describe(char *out, int n);
static void __attribute__((noreturn)) chk_fail(const char *what) {
    char where[512];
    rt_describe(where, sizeof where);
    LOG("FATAL: buffer overflow detected in %s\n%s", what, where);
    /* the caller's frame, to see what overwrote it */
    extern uint32_t rt_guest_reg(int r);
    uint32_t bp = rt_guest_reg(5);
    MEMORY_BASIC_INFORMATION mi;
    if (bp && VirtualQuery((void *)(bp - 0x90), &mi, sizeof mi) && mi.State == MEM_COMMIT)
        for (uint32_t a = bp - 0x90; a < bp + 0x30; a += 16) {
            const uint8_t *p = (const uint8_t *)a;
            char asc[17];
            for (int i = 0; i < 16; i++) asc[i] = p[i] >= 32 && p[i] < 127 ? p[i] : '.';
            asc[16] = 0;
            LOG("  %08x: %08x %08x %08x %08x  %s\n", a, ((uint32_t *)p)[0], ((uint32_t *)p)[1], ((uint32_t *)p)[2], ((uint32_t *)p)[3], asc);
        }
    lx_exit(127);
}

/* ------------------------------------------------------------------ fortified functions */
static void *__cdecl c_memcpy_chk(void *d, const void *s, size_t n, size_t dl) { if (n > dl) chk_fail("memcpy"); return memcpy(d, s, n); }
static void *__cdecl c_memmove_chk(void *d, const void *s, size_t n, size_t dl) { if (n > dl) chk_fail("memmove"); return memmove(d, s, n); }
static void *__cdecl c_memset_chk(void *d, int c, size_t n, size_t dl) { if (n > dl) chk_fail("memset"); return memset(d, c, n); }
static char *__cdecl c_strcpy_chk(char *d, const char *s, size_t dl) { size_t n = strlen(s); if (n >= dl) chk_fail("strcpy"); return memcpy(d, s, n + 1); }
static char *__cdecl c_stpcpy(char *d, const char *s) { size_t n = strlen(s); memcpy(d, s, n + 1); return d + n; }
static char *__cdecl c_stpcpy_chk(char *d, const char *s, size_t dl) { size_t n = strlen(s); if (n >= dl) chk_fail("stpcpy"); memcpy(d, s, n + 1); return d + n; }
static char *__cdecl c_strcat_chk(char *d, const char *s, size_t dl) { size_t a = strlen(d), n = strlen(s); if (a + n >= dl) chk_fail("strcat"); memcpy(d + a, s, n + 1); return d; }
static char *__cdecl c_strncpy_chk(char *d, const char *s, size_t n, size_t dl) { if (n > dl) chk_fail("strncpy"); return strncpy(d, s, n); }
static char *__cdecl c_strncat_chk(char *d, const char *s, size_t n, size_t dl) {
    size_t a = strlen(d), k = strnlen(s, n);
    if (a + k >= dl) chk_fail("strncat");
    memcpy(d + a, s, k); d[a + k] = 0;
    return d;
}
static int __cdecl c_vsprintf_chk(char *s, int flag, size_t sl, const char *f, va_list ap);
static int __cdecl c_sprintf_chk(char *s, int flag, size_t sl, const char *f, ...) {
    (void)flag; va_list ap; va_start(ap, f); int r = c_vsprintf_chk(s, flag, sl, f, ap); va_end(ap);
    return r;
}
static int __cdecl c_vsprintf_chk(char *s, int flag, size_t sl, const char *f, va_list ap) {
    (void)flag;
    if (sl > 0x7fffffff) return __mingw_vsprintf(s, f, ap);   /* (size_t)-1: size not known */
    int r = __mingw_vsnprintf(s, sl, f, ap);
    if (r >= 0 && (size_t)r >= sl) chk_fail("vsprintf");
    return r;
}
static int __cdecl c_snprintf_chk(char *s, size_t n, int flag, size_t sl, const char *f, ...) {
    (void)flag; (void)sl; va_list ap; va_start(ap, f); int r = __mingw_vsnprintf(s, n, f, ap); va_end(ap); return r;
}
static int __cdecl c_vsnprintf_chk(char *s, size_t n, int flag, size_t sl, const char *f, va_list ap) {
    (void)flag; (void)sl; return __mingw_vsnprintf(s, n, f, ap);
}
static int __cdecl c_printf_chk(int flag, const char *f, ...) {
    (void)flag; va_list ap; va_start(ap, f); int r = __mingw_vfprintf(stdout, f, ap); va_end(ap); return r;
}
static int __cdecl c_fprintf_chk(FILE *fp, int flag, const char *f, ...) {
    (void)flag; va_list ap; va_start(ap, f); int r = __mingw_vfprintf(fp, f, ap); va_end(ap); return r;
}
static int __cdecl c_vfprintf_chk(FILE *fp, int flag, const char *f, va_list ap) { (void)flag; return __mingw_vfprintf(fp, f, ap); }
static size_t __cdecl c_fread_chk(void *p, size_t pl, size_t sz, size_t n, FILE *fp) {
    static size_t (__cdecl *rd)(void *, size_t, size_t, FILE *);
    LAYER(rd, "fread");
    if (sz && n > pl / sz) chk_fail("fread");
    return rd(p, sz, n, fp);
}
static long __cdecl c_fdelt_chk(long d) { if (d < 0 || d >= 1024) chk_fail("FD_SET"); return d / 32; }
static void __cdecl c_syslog_chk(int pri, int flag, const char *f, ...) {
    (void)flag; char b[512]; va_list ap; va_start(ap, f); __mingw_vsnprintf(b, sizeof b, f, ap); va_end(ap);
    LOG("syslog(%d): %s\n", pri, b);
}
static void __cdecl c_stack_chk_fail(void) { chk_fail("stack protector"); }
static void __cdecl c_openlog(const char *id, int o, int fac) { (void)id; (void)o; (void)fac; }
static void __cdecl c_closelog(void) {}

/* ------------------------------------------------------------------ wide characters (UTF-32) */
static size_t w32len(const wc32 *s) { size_t n = 0; while (s[n]) n++; return n; }
static wc32 *__cdecl c_wcscpy_chk(wc32 *d, const wc32 *s, size_t dl) { size_t n = w32len(s); if (n >= dl) chk_fail("wcscpy"); memcpy(d, s, (n + 1) * 4); return d; }
static wc32 *__cdecl c_wcscat_chk(wc32 *d, const wc32 *s, size_t dl) { size_t a = w32len(d), n = w32len(s); if (a + n >= dl) chk_fail("wcscat"); memcpy(d + a, s, (n + 1) * 4); return d; }
static wc32 *__cdecl c_wcsncpy_chk(wc32 *d, const wc32 *s, size_t n, size_t dl) {
    if (n > dl) chk_fail("wcsncpy");
    size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d;
}
static wc32 *__cdecl c_wcsncat_chk(wc32 *d, const wc32 *s, size_t n, size_t dl) {
    size_t a = w32len(d), i = 0;
    for (; i < n && s[i]; i++) { if (a + i + 1 >= dl) chk_fail("wcsncat"); d[a + i] = s[i]; }
    d[a + i] = 0; return d;
}
static wc32 *__cdecl c_wmemcpy_chk(wc32 *d, const wc32 *s, size_t n, size_t dl) { if (n > dl) chk_fail("wmemcpy"); return memcpy(d, s, n * 4); }
static wc32 *__cdecl c_wmemset_chk(wc32 *d, wc32 c, size_t n, size_t dl) { if (n > dl) chk_fail("wmemset"); for (size_t i = 0; i < n; i++) d[i] = c; return d; }
static wc32 __cdecl c_towlower(wc32 c) { return c < 0x10000 ? (wc32)towlower((wchar_t)c) : c; }
static wc32 __cdecl c_towupper(wc32 c) { return c < 0x10000 ? (wc32)towupper((wchar_t)c) : c; }
static int __cdecl c_iswalpha(wc32 c) { return c < 0x10000 ? iswalpha((wchar_t)c) != 0 : 1; }
static int __cdecl c_iswdigit(wc32 c) { return c >= '0' && c <= '9'; }
static int __cdecl c_iswspace(wc32 c) { return c == ' ' || (c >= 9 && c <= 13) || c == 0x85 || c == 0xA0 || c == 0x2028 || c == 0x3000; }
static int __cdecl c_wcscasecmp(const wc32 *a, const wc32 *b) {
    for (;; a++, b++) { wc32 x = c_towlower(*a), y = c_towlower(*b); if (x != y || !x) return x < y ? -1 : x > y; }
}
static wc32 *__cdecl c_wcschr(const wc32 *s, wc32 c) { for (;; s++) { if (*s == c) return (wc32 *)s; if (!*s) return NULL; } }
static int __cdecl c_wcsncmp(const wc32 *a, const wc32 *b, size_t n) {
    for (; n; n--, a++, b++) { if (*a != *b) return *a < *b ? -1 : 1; if (!*a) return 0; }
    return 0;
}
static unsigned long __cdecl c_wcstoul(const wc32 *s, wc32 **end, int base) {
    char b[128]; int i = 0;
    const wc32 *p = s;
    while (c_iswspace(*p)) p++;
    for (; i < 127 && *p && *p < 128; i++, p++) b[i] = (char)*p;
    b[i] = 0;
    char *e;
    unsigned long v = strtoul(b, &e, base);
    if (end) *end = (wc32 *)((e == b) ? s : (const wc32 *)(p - (i - (e - b))));
    return v;
}
/* the C locale's multibyte conversion: one byte, one character (bytes >= 0x80 as Latin-1) */
static size_t __cdecl c_mbrtowc(wc32 *pwc, const char *s, size_t n, void *ps) {
    (void)ps;
    if (!s) return 0;
    if (!n) return (size_t)-2;
    if (pwc) *pwc = (unsigned char)*s;
    return *s ? 1 : 0;
}
static size_t __cdecl c_wcrtomb(char *s, wc32 wc, void *ps) {
    (void)ps;
    if (!s) return 1;
    if (wc > 0xFF) { errno = 84; return (size_t)-1; }   /* EILSEQ */
    *s = (char)wc;
    return 1;
}
static size_t __cdecl c_mbsnrtowcs(wc32 *d, const char **src, size_t nms, size_t len, void *ps) {
    (void)ps;
    const unsigned char *s = (const unsigned char *)*src;
    size_t i = 0;
    for (; i < nms && (!d || i < len); i++) {
        if (d) d[i] = s[i];
        if (!s[i]) { if (d) *src = NULL; return i; }
    }
    if (d) *src = (const char *)s + i;
    return i;
}
static size_t __cdecl c_wcsnrtombs(char *d, const wc32 **src, size_t nwc, size_t len, void *ps) {
    (void)ps;
    const wc32 *s = *src;
    size_t i = 0;
    for (; i < nwc && (!d || i < len); i++) {
        if (s[i] > 0xFF) { errno = 84; return (size_t)-1; }
        if (d) d[i] = (char)s[i];
        if (!s[i]) { if (d) *src = NULL; return i; }
    }
    if (d) *src = s + i;
    return i;
}
static size_t __cdecl c_mbsnrtowcs_chk(wc32 *d, const char **s, size_t n, size_t l, void *ps, size_t dl) { (void)dl; return c_mbsnrtowcs(d, s, n, l, ps); }
static size_t __cdecl c_mbsrtowcs_chk(wc32 *d, const char **s, size_t l, void *ps, size_t dl) {
    static size_t (__cdecl *f)(wc32 *, const char **, size_t, void *);
    (void)dl; LAYER(f, "mbsrtowcs"); return f(d, s, l, ps);
}
static size_t __cdecl c_ctype_get_mb_cur_max(void) { return 1; }
static int __cdecl c_swprintf_chk(wc32 *s, size_t n, int flag, size_t sl, const wc32 *f, ...) {
    static int (__cdecl *vsw)(wc32 *, size_t, const wc32 *, va_list);
    (void)flag; (void)sl;
    LAYER(vsw, "vswprintf");
    va_list ap; va_start(ap, f); int r = vsw(s, n, f, ap); va_end(ap); return r;
}
static wc32 __cdecl c_getwc(FILE *f) { int c = fgetc(f); return c == EOF ? (wc32)-1 : (wc32)(unsigned char)c; }
static wc32 __cdecl c_putwc(wc32 c, FILE *f) { return fputc((int)(c & 0xFF), f) == EOF ? (wc32)-1 : c; }
static wc32 __cdecl c_ungetwc(wc32 c, FILE *f) { return ungetc((int)(c & 0xFF), f) == EOF ? (wc32)-1 : c; }

/* ------------------------------------------------------------------ ISO C99 / C23 aliases */
static int __cdecl c_isoc99_sscanf(const char *s, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vsscanf(s, f, ap); va_end(ap); return r;
}
static int __cdecl c_isoc99_fscanf(FILE *fp, const char *f, ...) {
    va_list ap; va_start(ap, f); int r = __mingw_vfscanf(fp, f, ap); va_end(ap); return r;
}
/* swscanf on UTF-32 text: narrowed to bytes (the game parses numbers) */
static int __cdecl c_isoc99_swscanf(const wc32 *s, const wc32 *f, ...) {
    char sb[1024], fb[256]; size_t i;
    for (i = 0; i < sizeof sb - 1 && s[i]; i++) sb[i] = s[i] < 128 ? (char)s[i] : '?';
    sb[i] = 0;
    for (i = 0; i < sizeof fb - 1 && f[i]; i++) fb[i] = f[i] < 128 ? (char)f[i] : '?';
    fb[i] = 0;
    for (char *p = fb; *p; p++) if (p[0] == '%' && p[1] == 'l' && (p[2] == 's' || p[2] == 'c' || p[2] == '[')) {
        LOG("swscanf: wide string conversions (%s) are not supported\n", fb); return 0;
    }
    va_list ap; va_start(ap, f); int r = __mingw_vsscanf(sb, fb, ap); va_end(ap); return r;
}
static unsigned long __cdecl c_strtoul(const char *s, char **e, int b) { return strtoul(s, e, b); }
static double __cdecl c_strtod(const char *s, char **e) { return __mingw_strtod(s, e); }
static long double __cdecl c_strtold(const char *s, char **e) { return __mingw_strtold(s, e); }
static long double __cdecl c_strtold_l(const char *s, char **e, void *l) { (void)l; return __mingw_strtold(s, e); }
static size_t __cdecl c_strnlen(const char *s, size_t n) { return strnlen(s, n); }
static char *__cdecl c_strtok_r(char *s, const char *d, char **save) { return strtok_s(s, d, save); }
static int __cdecl c_isspace(int c) { return c == ' ' || (c >= 9 && c <= 13); }
static char *__cdecl c_strerror_r(int e, char *buf, size_t n) {
    static char *(__cdecl *se)(int);
    LAYER(se, "strerror");
    (void)buf; (void)n;
    return se(e);
}

/* ------------------------------------------------------------------ math */
static double __cdecl c_sqrt(double x) { return sqrt(x); }
static float __cdecl c_sqrtf(float x) { return sqrtf(x); }
static double __cdecl c_atan(double x) { return atan(x); }
static float __cdecl c_atanf(float x) { return atanf(x); }
static double __cdecl c_atan2(double y, double x) { return atan2(y, x); }
static float __cdecl c_atan2f(float y, float x) { return atan2f(y, x); }
static float __cdecl c_acosf(float x) { return acosf(x); }
static float __cdecl c_asinf(float x) { return asinf(x); }
static float __cdecl c_ceilf(float x) { return ceilf(x); }
static float __cdecl c_floorf(float x) { return floorf(x); }
static float __cdecl c_cosf(float x) { return cosf(x); }
static float __cdecl c_sinf(float x) { return sinf(x); }
static float __cdecl c_tanf(float x) { return tanf(x); }
static double __cdecl c_exp(double x) { return exp(x); }
static double __cdecl c_log(double x) { return log(x); }
static float __cdecl c_logf(float x) { return logf(x); }
static float __cdecl c_powf(float x, float y) { return powf(x, y); }
static float __cdecl c_fmodf(float x, float y) { return fmodf(x, y); }
static double __cdecl c_modf(double x, double *ip) { return modf(x, ip); }
static float __cdecl c_modff(float x, float *ip) { return modff(x, ip); }
static double __cdecl c_trunc(double x) { return trunc(x); }
static long __cdecl c_lrint(double x) { return lrint(x); }
static void __cdecl c_sincos(double x, double *s, double *c) { *s = sin(x); *c = cos(x); }
static void __cdecl c_sincosf(float x, float *s, float *c) { *s = sinf(x); *c = cosf(x); }
static long double __cdecl c_frexpl(long double x, int *e) { return frexpl(x, e); }
static int __cdecl c_fegetround(void) { return 0; }                 /* FE_TONEAREST */
static int __cdecl c_fesetround(int r) { return r == 0 ? 0 : -1; }

/* ------------------------------------------------------------------ files (64-bit offsets) */
static int __cdecl c_fseeko64(FILE *f, int64_t off, int wh) { return _fseeki64(f, off, wh); }
static int64_t __cdecl c_ftello64(FILE *f) { return _ftelli64(f); }
static int64_t __cdecl c_lseek64(int fd, int64_t off, int wh) {
    if (lx_fd_get(fd)) { errno = LX_ESPIPE; return -1; }
    int64_t r = _lseeki64(fd, off, wh);
    if (r < 0) errno = lx_errno_from_crt(errno);
    return r;
}
static int __cdecl c_open_2(const char *p, int flags) {
    static int (__cdecl *op)(const char *, int, ...);
    LAYER(op, "open");
    return op(p, flags);
}
static int __cdecl c_openat64(int dirfd, const char *p, int flags, int mode) {
    static int (__cdecl *op)(const char *, int, ...);
    LAYER(op, "open");
    if (p[0] != '/' && dirfd != -100) { errno = LX_ENOSYS; return -1; }   /* AT_FDCWD only */
    return op(p, flags, mode);
}
static int __cdecl c_openat64_2(int dirfd, const char *p, int flags) { return c_openat64(dirfd, p, flags, 0); }
static int __cdecl c_read_chk(int fd, void *b, size_t n, size_t bl) {
    static int (__cdecl *rd)(int, void *, unsigned);
    if (n > bl) chk_fail("read");
    LAYER(rd, "read");
    return rd(fd, b, (unsigned)n);
}
struct lx_iovec { void *base; size_t len; };
static int __cdecl c_writev(int fd, const struct lx_iovec *iov, int n) {
    static int (__cdecl *wr)(int, const void *, unsigned);
    LAYER(wr, "write");
    int tot = 0;
    for (int i = 0; i < n; i++) {
        if (!iov[i].len) continue;
        int r = wr(fd, iov[i].base, (unsigned)iov[i].len);
        if (r < 0) return tot ? tot : -1;
        tot += r;
        if ((size_t)r < iov[i].len) break;
    }
    return tot;
}
static int __cdecl c_putc(int c, FILE *f) { return fputc(c, f); }

/* realpath: normalized absolute Linux path of something that exists */
static char *__cdecl c_realpath(const char *p, char *out) {
    if (!p) { errno = LX_EINVAL; return NULL; }
    char buf[1024], *parts[128]; int np = 0;
    if (p[0] == '/') snprintf(buf, sizeof buf, "%s", p); else snprintf(buf, sizeof buf, "%s/%s", lx_cwd, p);
    char *save = NULL;
    for (char *t = strtok_s(buf, "/", &save); t && np < 128; t = strtok_s(NULL, "/", &save)) {
        if (!strcmp(t, ".")) continue;
        if (!strcmp(t, "..")) { if (np) np--; continue; }
        parts[np++] = t;
    }
    char res[1024]; size_t o = 0; res[0] = 0;
    for (int i = 0; i < np && o + 2 < sizeof res; i++) o += snprintf(res + o, sizeof res - o, "/%s", parts[i]);
    if (!np) strcpy(res, "/");
    char w[MAX_PATH * 2];
    if (lx_path(res, w, sizeof w, LX_PATH_READ) || GetFileAttributesA(w) == INVALID_FILE_ATTRIBUTES) { errno = LX_ENOENT; return NULL; }
    if (!out) return lx_strdup(res);
    snprintf(out, 4096, "%s", res);
    return out;
}
static char *__cdecl c_realpath_chk(const char *p, char *out, size_t ol) { (void)ol; return c_realpath(p, out); }
static int __cdecl c_readlink(const char *p, char *buf, size_t n) {
    const char *t = NULL;
    if (p && (!strcmp(p, "/proc/self/exe") || !strncmp(p, "/proc/", 6))) t = "/pm/game";
    if (!t) { errno = LX_EINVAL; return -1; }
    size_t k = strlen(t); if (k > n) k = n;
    memcpy(buf, t, k);
    return (int)k;
}
static int __cdecl c_chdir(const char *p) {
    char w[MAX_PATH * 2], *r = c_realpath(p, NULL);
    if (!r) return -1;
    if (lx_path(r, w, sizeof w, LX_PATH_READ) || !(GetFileAttributesA(w) & FILE_ATTRIBUTE_DIRECTORY)) { free(r); errno = LX_ENOTDIR; return -1; }
    snprintf(lx_cwd, sizeof lx_cwd, "%s", r);
    free(r);
    return 0;
}

/* readdir64 on top of the layer's readdir */
struct lx_dirent32 { uint32_t d_ino; int32_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; };
struct lx_dirent64 { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; } __attribute__((packed, aligned(4)));
static __thread struct lx_dirent64 de64;
static struct lx_dirent64 *__cdecl c_readdir64(void *d) {
    static struct lx_dirent32 *(__cdecl *rd)(void *);
    LAYER(rd, "readdir");
    struct lx_dirent32 *e = rd(d);
    if (!e) return NULL;
    de64.d_ino = e->d_ino; de64.d_off = e->d_off; de64.d_reclen = sizeof de64; de64.d_type = e->d_type;
    memcpy(de64.d_name, e->d_name, sizeof de64.d_name);
    return &de64;
}
static int __cdecl c_dirfd(void *d) { (void)d; errno = LX_ENOSYS; return -1; }
static void *__cdecl c_fdopendir(int fd) { (void)fd; errno = LX_ENOSYS; return NULL; }

/* statvfs: the free space of the game folder's drive */
static void disk_space(uint64_t *total, uint64_t *avail) {
    ULARGE_INTEGER fa, tot, fr;
    if (GetDiskFreeSpaceExA(lx_game_dir, &fa, &tot, &fr)) { *total = tot.QuadPart; *avail = fa.QuadPart; }
    else { *total = 64ull << 30; *avail = 32ull << 30; }
}
static int __cdecl c_statvfs(const char *p, uint32_t *o) {
    (void)p; uint64_t t, a; disk_space(&t, &a);
    memset(o, 0, 72);
    o[0] = o[1] = 4096;
    uint64_t bt = t / 4096, ba = a / 4096;
    o[2] = bt > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)bt;
    o[3] = o[4] = ba > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)ba;
    o[5] = 1000000; o[6] = o[7] = 900000;
    o[11] = 255;
    return 0;
}
static int __cdecl c_statvfs64(const char *p, uint32_t *o) {
    (void)p; uint64_t t, a; disk_space(&t, &a);
    memset(o, 0, 96);
    o[0] = o[1] = 4096;
    uint64_t *q = (uint64_t *)(o + 2);
    q[0] = t / 4096; q[1] = q[2] = a / 4096; q[3] = 1000000; q[4] = q[5] = 900000;
    o[17] = 255;
    return 0;
}
static int __cdecl c_ok(void) { return 0; }
static int __cdecl c_enosys(void) { errno = LX_ENOSYS; return -1; }
static int __cdecl c_chmod(const char *p, unsigned m) { (void)p; (void)m; return 0; }
static int __cdecl c_flock(int fd, int op) { (void)fd; (void)op; return 0; }
static void __cdecl c_sync(void) { _flushall(); }

/* ------------------------------------------------------------------ memory mapping */
#define LX_MAP_ANONYMOUS 0x20
typedef struct { uint32_t base, len; } Map;
static Map maps[256];
static SRWLOCK map_lock = SRWLOCK_INIT;
static void *__cdecl c_mmap(void *addr, size_t len, int prot, int flags, int fd, long off) {
    (void)addr; (void)prot;
    void *p = VirtualAlloc(NULL, len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) { errno = LX_ENOMEM; return (void *)-1; }
    if (!(flags & LX_MAP_ANONYMOUS) && fd >= 0) {           /* a private copy of the file */
        int64_t save = _lseeki64(fd, 0, SEEK_CUR);
        _lseeki64(fd, off, SEEK_SET);
        size_t got = 0;
        while (got < len) { int r = _read(fd, (char *)p + got, (unsigned)(len - got > 1u << 20 ? 1u << 20 : len - got)); if (r <= 0) break; got += r; }
        _lseeki64(fd, save, SEEK_SET);
        if ((flags & 1) && (prot & 2)) LOG("mmap: MAP_SHARED writes are not written back\n");
    }
    AcquireSRWLockExclusive(&map_lock);
    for (int i = 0; i < 256; i++) if (!maps[i].base) { maps[i].base = (uint32_t)p; maps[i].len = (uint32_t)len; break; }
    ReleaseSRWLockExclusive(&map_lock);
    return p;
}
static int __cdecl c_munmap(void *addr, size_t len) {
    (void)len;
    AcquireSRWLockExclusive(&map_lock);
    for (int i = 0; i < 256; i++) if (maps[i].base == (uint32_t)addr) {
        maps[i].base = 0;
        ReleaseSRWLockExclusive(&map_lock);
        VirtualFree(addr, 0, MEM_RELEASE);
        return 0;
    }
    ReleaseSRWLockExclusive(&map_lock);
    return 0;                                   /* part of a mapping: kept */
}
static int __cdecl c_getpagesize(void) { return 4096; }
static int __cdecl c_posix_memalign(void **out, size_t align, size_t size) {
    if (align <= 8) { *out = malloc(size ? size : 1); return *out ? 0 : LX_ENOMEM; }
    /* free() cannot release an over-aligned block from the CRT heap: these leak if freed */
    static int said;
    if (!said++) LOG("posix_memalign(%u): over-aligned allocations come from VirtualAlloc\n", (unsigned)align);
    void *p = VirtualAlloc(NULL, size ? size : 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return LX_ENOMEM;
    *out = p;
    return 0;
}

/* ------------------------------------------------------------------ timerfd */
typedef struct { int64_t next, period; int clock; } TimerFd;
static int64_t clk_now(int clk) { return clk == 0 ? lx_realtime_ns() : lx_now_ns(); }
static int tfd_read(LxFd *f, void *b, int len) {
    TimerFd *t = f->dev;
    if (len < 8) { errno = LX_EINVAL; return -1; }
    for (;;) {
        if (!t->next) {
            if (f->flags & LX_O_NONBLOCK) { errno = LX_EAGAIN; return -1; }
            Sleep(10); continue;
        }
        int64_t now = clk_now(t->clock), d = t->next - now;
        if (d <= 0) break;
        if (f->flags & LX_O_NONBLOCK) { errno = LX_EAGAIN; return -1; }
        lx_sleep_ns(d);
    }
    int64_t now = clk_now(t->clock);
    uint64_t n = 1;
    if (t->period) { n = (uint64_t)((now - t->next) / t->period) + 1; t->next += (int64_t)n * t->period; }
    else t->next = 0;
    memcpy(b, &n, 8);
    return 8;
}
static int tfd_poll(LxFd *f, int ev) {
    TimerFd *t = f->dev;
    return (ev & LX_POLLIN) && t->next && clk_now(t->clock) >= t->next ? LX_POLLIN : 0;
}
static void tfd_close(LxFd *f) { free(f->dev); }
static int __cdecl c_timerfd_create(int clk, int flags) {
    LxFd *f;
    int fd = lx_fd_alloc(&f);
    if (fd < 0) return -1;
    TimerFd *t = calloc(1, sizeof *t);
    t->clock = clk;
    f->kind = LXFD_DEV; f->dev = t;
    f->flags = flags & LX_O_NONBLOCK;
    f->read = tfd_read; f->poll = tfd_poll; f->close = tfd_close;
    return fd;
}
static int __cdecl c_timerfd_settime(int fd, int flags, const int32_t *nv, int32_t *old) {
    LxFd *f = lx_fd_get(fd);
    if (!f || f->read != tfd_read) { errno = LX_EBADF; return -1; }
    TimerFd *t = f->dev;
    if (old) {
        int64_t left = t->next ? t->next - clk_now(t->clock) : 0;
        if (left < 0) left = 0;
        old[0] = (int32_t)(t->period / 1000000000); old[1] = (int32_t)(t->period % 1000000000);
        old[2] = (int32_t)(left / 1000000000); old[3] = (int32_t)(left % 1000000000);
    }
    int64_t per = (int64_t)nv[0] * 1000000000 + nv[1], val = (int64_t)nv[2] * 1000000000 + nv[3];
    t->period = per;
    if (!val) t->next = 0;
    else t->next = (flags & 1) ? val : clk_now(t->clock) + val;
    return 0;
}

/* ------------------------------------------------------------------ processes, signals, misc */
static void __cdecl c__exit(int code) { LOG("_exit(%d)\n", code); fflush(NULL); ExitProcess(code); }
static int __cdecl c_backtrace(void **b, int n) { (void)b; (void)n; return 0; }
static char **__cdecl c_backtrace_symbols(void *const *b, int n) { (void)b; (void)n; return calloc(1, sizeof(char *)); }
static int __cdecl c_execvp(const char *f, char *const *argv) { (void)argv; LOG("exec(%s) refused\n", f ? f : ""); errno = LX_ENOENT; return -1; }
static int __cdecl c_execlp(const char *f, const char *a, ...) { (void)a; return c_execvp(f, NULL); }
static int __cdecl c_pclose(FILE *f) { if (f) fclose(f); return 0; }
static int __cdecl c_sigprocmask(int how, const void *set, void *old) { (void)how; (void)set; if (old) memset(old, 0, 128); return 0; }
static unsigned __cdecl c_sleep(unsigned s) { lx_sleep_ns((int64_t)s * 1000000000); return 0; }
static int __cdecl c_sched_max(int p) { (void)p; return 99; }
static int __cdecl c_sched_min(int p) { (void)p; return 1; }
static int __cdecl c_sched_yield(void) { SwitchToThread(); return 0; }
static unsigned __cdecl c_geteuid(void) { return 0; }
static int __cdecl c_get_nprocs(void) { SYSTEM_INFO si; GetSystemInfo(&si); return (int)si.dwNumberOfProcessors; }
static unsigned __cdecl c_cfgetispeed(const void *t) { (void)t; return 0x1002; /* B115200 */ }
static int64_t __cdecl c_timegm(struct tm *t) { return _mkgmtime64(t); }
static int __cdecl c_syscall(long n, long a, long b, long c, long d) {
    switch (n) {
    case 224: return (int)GetCurrentThreadId();                  /* gettid */
    case 240: {                                                    /* futex */
        int op = (int)b & 0x7F;
        if (op == 0 || op == 9) {                                  /* FUTEX_WAIT(_BITSET) */
            int32_t want = (int32_t)c;
            const int32_t *ts = (const int32_t *)d;
            DWORD ms = INFINITE;
            if (ts && op == 0) ms = (DWORD)((int64_t)ts[0] * 1000 + ts[1] / 1000000);
            if (*(volatile int32_t *)a != want) { errno = LX_EAGAIN; return -1; }
            if (!WaitOnAddress((volatile void *)a, &want, 4, ms)) { errno = LX_ETIMEDOUT; return -1; }
            return 0;
        }
        if (op == 1 || op == 10) {                                 /* FUTEX_WAKE(_BITSET) */
            if (c == 1) WakeByAddressSingle((void *)a); else WakeByAddressAll((void *)a);
            return (int)c;
        }
        errno = LX_ENOSYS; return -1;
    }
    }
    LOG("syscall(%ld) not supported\n", n);
    errno = LX_ENOSYS;
    return -1;
}
static uint32_t __cdecl c_arc4random(void) { unsigned v = 0; rand_s(&v); return v; }
static int __cdecl c_getentropy(void *b, size_t n) {
    for (size_t i = 0; i < n; i += 4) { unsigned v = 0; rand_s(&v); memcpy((char *)b + i, &v, n - i < 4 ? n - i : 4); }
    return 0;
}
static char *__cdecl c_secure_getenv(const char *n) { return getenv(n); }
static int __cdecl c_cxa_thread_atexit_impl(void (*dtor)(void *), void *obj, void *dso) { (void)dtor; (void)obj; (void)dso; return 0; }
static char lx_libc_single_threaded = 0;

/* gettext: no translations */
static char *__cdecl c_gettext(const char *m) { return (char *)m; }
static char *__cdecl c_dgettext(const char *d, const char *m) { (void)d; return (char *)m; }
static char *__cdecl c_bind_textdomain_codeset(const char *d, const char *c) { (void)d; return (char *)c; }

/* locale: the C locale under the plain names of the __*_l functions */
static char *__cdecl c_nl_langinfo(int item) { return item == 14 ? "ANSI_X3.4-1968" : ""; }
#define LOCALE_ALIAS(name, target, ret, params, args) \
    static ret __cdecl c_##name params { static ret (__cdecl *f) params; LAYER(f, target); return f args; }
LOCALE_ALIAS(newlocale, "__newlocale", void *, (int m, const char *l, void *b), (m, l, b))
LOCALE_ALIAS(uselocale, "__uselocale", void *, (void *l), (l))
static void __cdecl c_freelocale(void *l) { static void (__cdecl *f)(void *); LAYER(f, "__freelocale"); f(l); }

/* libcsv: the game's only use is csv_write2, which writes src as one quoted CSV field (the quote
 * character doubled inside it) into at most dest_size bytes and returns the field's full length */
static size_t __cdecl c_csv_write2(void *dest, size_t dest_size, const void *src, size_t src_size,
                                   unsigned char quote) {
    unsigned char *d = dest;
    const unsigned char *s = src;
    size_t n = 0;
    if (!s) return 0;
    if (!d) dest_size = 0;
#define PUT(ch) do { if (n < dest_size) d[n] = (ch); n++; } while (0)
    PUT(quote);
    for (size_t k = 0; k < src_size; k++) {
        if (s[k] == quote) PUT(quote);
        PUT(s[k]);
    }
    PUT(quote);
#undef PUT
    return n;
}

const LxSym lx_syms_glibc[] = {
    LXSYM("csv_write2", c_csv_write2),
    LXSYM("__memcpy_chk", c_memcpy_chk), LXSYM("__memmove_chk", c_memmove_chk), LXSYM("__memset_chk", c_memset_chk),
    LXSYM("__strcpy_chk", c_strcpy_chk), LXSYM("__stpcpy_chk", c_stpcpy_chk), LXSYM("stpcpy", c_stpcpy),
    LXSYM("__strcat_chk", c_strcat_chk), LXSYM("__strncpy_chk", c_strncpy_chk), LXSYM("__strncat_chk", c_strncat_chk),
    LXSYM("__sprintf_chk", c_sprintf_chk), LXSYM("__vsprintf_chk", c_vsprintf_chk),
    LXSYM("__snprintf_chk", c_snprintf_chk), LXSYM("__vsnprintf_chk", c_vsnprintf_chk),
    LXSYM("__printf_chk", c_printf_chk), LXSYM("__fprintf_chk", c_fprintf_chk), LXSYM("__vfprintf_chk", c_vfprintf_chk),
    LXSYM("__fread_chk", c_fread_chk), LXSYM("__fdelt_chk", c_fdelt_chk), LXSYM("__syslog_chk", c_syslog_chk),
    LXSYM("__stack_chk_fail", c_stack_chk_fail), LXSYM("openlog", c_openlog), LXSYM("closelog", c_closelog),
    LXSYM("__wcscpy_chk", c_wcscpy_chk), LXSYM("__wcscat_chk", c_wcscat_chk), LXSYM("__wcsncpy_chk", c_wcsncpy_chk),
    LXSYM("__wcsncat_chk", c_wcsncat_chk), LXSYM("__wmemcpy_chk", c_wmemcpy_chk), LXSYM("__wmemset_chk", c_wmemset_chk),
    LXSYM("__swprintf_chk", c_swprintf_chk),
    LXSYM("towlower", c_towlower), LXSYM("towupper", c_towupper), LXSYM("iswalpha", c_iswalpha),
    LXSYM("iswdigit", c_iswdigit), LXSYM("iswspace", c_iswspace), LXSYM("wcscasecmp", c_wcscasecmp),
    LXSYM("wcschr", c_wcschr), LXSYM("wcsncmp", c_wcsncmp), LXSYM("wcstoul", c_wcstoul),
    LXSYM("mbrtowc", c_mbrtowc), LXSYM("wcrtomb", c_wcrtomb), LXSYM("mbsnrtowcs", c_mbsnrtowcs),
    LXSYM("wcsnrtombs", c_wcsnrtombs), LXSYM("__mbsnrtowcs_chk", c_mbsnrtowcs_chk),
    LXSYM("__mbsrtowcs_chk", c_mbsrtowcs_chk), LXSYM("__ctype_get_mb_cur_max", c_ctype_get_mb_cur_max),
    LXSYM("getwc", c_getwc), LXSYM("putwc", c_putwc), LXSYM("ungetwc", c_ungetwc),
    LXSYM("__isoc99_sscanf", c_isoc99_sscanf), LXSYM("__isoc99_fscanf", c_isoc99_fscanf),
    LXSYM("__isoc99_swscanf", c_isoc99_swscanf), LXSYM("__isoc23_strtoul", c_strtoul),
    LXSYM("strtod", c_strtod), LXSYM("strtold", c_strtold), LXSYM("strtold_l", c_strtold_l),
    LXSYM("strnlen", c_strnlen), LXSYM("strtok_r", c_strtok_r), LXSYM("isspace", c_isspace),
    LXSYM("strerror_r", c_strerror_r),
    LXSYM("sqrt", c_sqrt), LXSYM("sqrtf", c_sqrtf), LXSYM("atan", c_atan), LXSYM("atanf", c_atanf),
    LXSYM("atan2", c_atan2), LXSYM("atan2f", c_atan2f), LXSYM("acosf", c_acosf), LXSYM("asinf", c_asinf),
    LXSYM("ceilf", c_ceilf), LXSYM("floorf", c_floorf), LXSYM("cosf", c_cosf), LXSYM("sinf", c_sinf),
    LXSYM("tanf", c_tanf), LXSYM("exp", c_exp), LXSYM("log", c_log), LXSYM("logf", c_logf), LXSYM("powf", c_powf),
    LXSYM("fmodf", c_fmodf), LXSYM("modf", c_modf), LXSYM("modff", c_modff), LXSYM("trunc", c_trunc),
    LXSYM("lrint", c_lrint), LXSYM("sincos", c_sincos), LXSYM("sincosf", c_sincosf), LXSYM("frexpl", c_frexpl),
    LXSYM("fegetround", c_fegetround), LXSYM("fesetround", c_fesetround),
    LXSYM("fseeko64", c_fseeko64), LXSYM("ftello64", c_ftello64), LXSYM("lseek64", c_lseek64),
    LXSYM("__open_2", c_open_2), LXSYM("openat64", c_openat64), LXSYM("__openat64_2", c_openat64_2),
    LXSYM("__read_chk", c_read_chk), LXSYM("writev", c_writev), LXSYM("putc", c_putc),
    LXSYM("realpath", c_realpath), LXSYM("__realpath_chk", c_realpath_chk), LXSYM("readlink", c_readlink),
    LXSYM("chdir", c_chdir), LXSYM("readdir64", c_readdir64), LXSYM("dirfd", c_dirfd), LXSYM("fdopendir", c_fdopendir),
    LXSYM("statvfs", c_statvfs), LXSYM("statvfs64", c_statvfs64),
    LXSYM("chmod", c_chmod), LXSYM("fchmod", c_ok), LXSYM("fchmodat", c_ok), LXSYM("utimensat", c_ok),
    LXSYM("link", c_enosys), LXSYM("unlinkat", c_enosys), LXSYM("truncate64", c_enosys), LXSYM("sendfile64", c_enosys),
    LXSYM("flock", c_flock), LXSYM("sync", c_sync), LXSYM("tcdrain", c_ok),
    LXSYM("mmap", c_mmap), LXSYM("munmap", c_munmap), LXSYM("getpagesize", c_getpagesize),
    LXSYM("posix_memalign", c_posix_memalign),
    LXSYM("timerfd_create", c_timerfd_create), LXSYM("timerfd_settime", c_timerfd_settime),
    LXSYM("_exit", c__exit), LXSYM("backtrace", c_backtrace), LXSYM("backtrace_symbols", c_backtrace_symbols),
    LXSYM("execvp", c_execvp), LXSYM("execlp", c_execlp), LXSYM("pclose", c_pclose),
    LXSYM("sigprocmask", c_sigprocmask), LXSYM("sleep", c_sleep),
    LXSYM("sched_get_priority_max", c_sched_max), LXSYM("sched_get_priority_min", c_sched_min),
    LXSYM("sched_yield", c_sched_yield), LXSYM("geteuid", c_geteuid), LXSYM("getegid", c_geteuid),
    LXSYM("get_nprocs", c_get_nprocs), LXSYM("cfgetispeed", c_cfgetispeed), LXSYM("timegm", c_timegm),
    LXSYM("syscall", c_syscall), LXSYM("arc4random", c_arc4random), LXSYM("getentropy", c_getentropy),
    LXSYM("secure_getenv", c_secure_getenv), LXSYM("__cxa_thread_atexit_impl", c_cxa_thread_atexit_impl),
    LXSYM("__libc_single_threaded", &lx_libc_single_threaded),
    LXSYM("gettext", c_gettext), LXSYM("dgettext", c_dgettext), LXSYM("bind_textdomain_codeset", c_bind_textdomain_codeset),
    LXSYM("nl_langinfo", c_nl_langinfo), LXSYM("newlocale", c_newlocale), LXSYM("uselocale", c_uselocale),
    LXSYM("freelocale", c_freelocale),
    { 0, 0 }
};
