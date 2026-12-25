/* wchar.c - wide-character functions with Linux's 32-bit wchar_t (Windows' is
 * 16-bit, so none of msvcrt's wcs* functions can be used directly). */
#define __USE_MINGW_ANSI_STDIO 1
#include "lx.h"
#include <errno.h>

typedef uint32_t wc_t;

uint32_t *lx_wcs_from_utf8(const char *s) {
    size_t n = strlen(s);
    uint32_t *w = malloc((n + 1) * 4), *o = w;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t c = *p++;
        if (c >= 0xC0 && (*p & 0xC0) == 0x80) {
            int extra = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : 1;
            c &= 0x3F >> extra;
            while (extra-- && (*p & 0xC0) == 0x80) c = (c << 6) | (*p++ & 0x3F);
        }
        *o++ = c;
    }
    *o = 0;
    return w;
}

static size_t __cdecl lx_wcslen(const wc_t *s) { const wc_t *p = s; while (*p) p++; return (size_t)(p - s); }
static wc_t *__cdecl lx_wcscpy(wc_t *d, const wc_t *s) { wc_t *r = d; while ((*d++ = *s++)); return r; }
static wc_t *__cdecl lx_wcsncpy(wc_t *d, const wc_t *s, size_t n) {
    size_t i = 0;
    for (; i < n && s[i]; i++) d[i] = s[i];
    for (; i < n; i++) d[i] = 0;
    return d;
}
static wc_t *__cdecl lx_wcscat(wc_t *d, const wc_t *s) { lx_wcscpy(d + lx_wcslen(d), s); return d; }
static int __cdecl lx_wcscmp(const wc_t *a, const wc_t *b) {
    while (*a && *a == *b) a++, b++;
    return *a < *b ? -1 : *a > *b;
}
static wc_t *__cdecl lx_wcsstr(const wc_t *h, const wc_t *n) {
    if (!*n) return (wc_t *)h;
    for (; *h; h++) {
        const wc_t *a = h, *b = n;
        while (*a && *b && *a == *b) a++, b++;
        if (!*b) return (wc_t *)h;
    }
    return NULL;
}
static int in_set(wc_t c, const wc_t *set) { for (; *set; set++) if (*set == c) return 1; return 0; }
static wc_t *__cdecl lx_wcstok(wc_t *s, const wc_t *delim, wc_t **save) {
    if (!s) s = *save;
    if (!s) return NULL;
    while (*s && in_set(*s, delim)) s++;
    if (!*s) { *save = NULL; return NULL; }
    wc_t *tok = s;
    while (*s && !in_set(*s, delim)) s++;
    if (*s) { *s = 0; *save = s + 1; } else *save = s;
    return tok;
}
static wc_t *__cdecl lx_wmemchr(const wc_t *s, wc_t c, size_t n) { for (size_t i = 0; i < n; i++) if (s[i] == c) return (wc_t *)s + i; return NULL; }
static int __cdecl lx_wmemcmp(const wc_t *a, const wc_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
static wc_t *__cdecl lx_wmemcpy(wc_t *d, const wc_t *s, size_t n) { memcpy(d, s, n * 4); return d; }
static wc_t *__cdecl lx_wmemmove(wc_t *d, const wc_t *s, size_t n) { memmove(d, s, n * 4); return d; }
static wc_t *__cdecl lx_wmemset(wc_t *d, wc_t c, size_t n) { for (size_t i = 0; i < n; i++) d[i] = c; return d; }

/* numeric conversions: narrow the ASCII prefix and reuse the C library */
static char *narrow_prefix(const wc_t *s, char *buf, size_t n) {
    size_t i = 0;
    for (; s[i] && s[i] < 128 && i + 1 < n; i++) buf[i] = (char)s[i];
    buf[i] = 0;
    return buf;
}
#define WCONV(name, type, fn, ...)                                                   \
    static type __cdecl name(const wc_t *s, wc_t **end, ##__VA_ARGS__) {             \
        char b[256], *e; narrow_prefix(s, b, sizeof b);                              \
        type r = fn;                                                                 \
        if (end) *end = (wc_t *)s + (e - b);                                         \
        return r;                                                                    \
    }
WCONV(lx_wcstod, double, strtod(b, &e))
WCONV(lx_wcstol, long, strtol(b, &e, base), int base)
WCONV(lx_wcstoll, long long, strtoll(b, &e, base), int base)
WCONV(lx_wcstoull, unsigned long long, strtoull(b, &e, base), int base)
static double __cdecl lx___wcstod_internal(const wc_t *s, wc_t **e, int g) { (void)g; return lx_wcstod(s, e); }

/* multibyte <-> wide: the C locale; bytes >= 0x80 are taken as Latin-1 */
static size_t __cdecl lx_mbstowcs(wc_t *d, const char *s, size_t n) {
    size_t i = 0;
    for (; s[i]; i++) { if (d) { if (i >= n) return n; d[i] = (unsigned char)s[i]; } }
    if (d && i < n) d[i] = 0;
    return i;
}
static size_t __cdecl lx_wcstombs(char *d, const wc_t *s, size_t n) {
    size_t i = 0;
    for (; s[i]; i++) {
        if (s[i] > 0xFF) { errno = 84; return (size_t)-1; }
        if (d) { if (i >= n) return n; d[i] = (char)s[i]; }
    }
    if (d && i < n) d[i] = 0;
    return i;
}
static size_t __cdecl lx_mbsrtowcs(wc_t *d, const char **src, size_t n, void *ps) {
    (void)ps;
    const char *s = *src; size_t i = 0;
    for (; s[i]; i++) { if (d) { if (i >= n) { *src = s + i; return i; } d[i] = (unsigned char)s[i]; } }
    if (d) { if (i < n) { d[i] = 0; *src = NULL; } else *src = s + i; }
    return i;
}
static size_t __cdecl lx_wcsrtombs(char *d, const wc_t **src, size_t n, void *ps) {
    (void)ps;
    const wc_t *s = *src; size_t i = 0;
    for (; s[i]; i++) {
        if (s[i] > 0xFF) { errno = 84; *src = s + i; return (size_t)-1; }
        if (d) { if (i >= n) { *src = s + i; return i; } d[i] = (char)s[i]; }
    }
    if (d) { if (i < n) { d[i] = 0; *src = NULL; } else *src = s + i; }
    return i;
}
static wc_t __cdecl lx_btowc(int c) { return c == -1 ? 0xFFFFFFFFu : (wc_t)(unsigned char)c; }
static int __cdecl lx_wctob(wc_t c) { return c <= 0xFF ? (int)c : -1; }
static int __cdecl lx___wcscoll_l(const wc_t *a, const wc_t *b, void *l) { (void)l; return lx_wcscmp(a, b); }
static size_t __cdecl lx___wcsxfrm_l(wc_t *d, const wc_t *s, size_t n, void *l) {
    (void)l; size_t len = lx_wcslen(s);
    if (n) { lx_wcsncpy(d, s, n); if (len >= n) d[n - 1] = 0; }
    return len;
}
extern size_t lx_strftime_impl(char *s, size_t max, const char *f, const void *t);
static size_t __cdecl lx___wcsftime_l(wc_t *s, size_t max, const wc_t *f, const void *t, void *l) {
    (void)l;
    char nf[512], out[1024];
    size_t i = 0;
    for (; f[i] && i + 1 < sizeof nf; i++) nf[i] = f[i] < 128 ? (char)f[i] : '?';
    nf[i] = 0;
    size_t n = lx_strftime_impl(out, sizeof out, nf, t);
    if (n >= max) return 0;
    for (size_t k = 0; k <= n; k++) s[k] = (unsigned char)out[k];
    return n;
}

/* ------------------------------------------------------------------------ */
/* wide printf: walk the format, format each conversion with the narrow       */
/* printf, widen the result; %ls / %lc take 32-bit characters                 */
/* ------------------------------------------------------------------------ */
typedef struct { wc_t *buf; size_t cap, len; int overflow; } WOut;
static void wput(WOut *o, wc_t c) {
    if (o->len + 1 < o->cap) o->buf[o->len] = c;
    else o->overflow = 1;
    o->len++;
}
static void wput_padded(WOut *o, const wc_t *s, size_t n, int width, int left) {
    int pad = width > (int)n ? width - (int)n : 0;
    if (!left) while (pad-- > 0) wput(o, ' ');
    for (size_t i = 0; i < n; i++) wput(o, s[i]);
    if (left) while (pad-- > 0) wput(o, ' ');
}

static int wformat(WOut *o, const wc_t *f, va_list ap) {
    while (*f) {
        if (*f != '%') { wput(o, *f++); continue; }
        f++;
        if (*f == '%') { wput(o, '%'); f++; continue; }
        char spec[64]; int sp = 0;
        spec[sp++] = '%';
        int left = 0, width = -1, prec = -1;
        while (*f && strchr("-+ #0'", (int)*f)) { if (*f == '-') left = 1; if (*f != '\'') spec[sp++] = (char)*f; f++; }
        if (*f == '*') { width = va_arg(ap, int); if (width < 0) { left = 1; width = -width; spec[sp++] = '-'; } sp += sprintf(spec + sp, "%d", width); f++; }
        else { if (*f >= '0' && *f <= '9') width = 0; while (*f >= '0' && *f <= '9') { width = width * 10 + (int)(*f - '0'); spec[sp++] = (char)*f++; } }
        if (*f == '.') {
            spec[sp++] = '.'; f++; prec = 0;
            if (*f == '*') { prec = va_arg(ap, int); sp += sprintf(spec + sp, "%d", prec < 0 ? 0 : prec); f++; }
            else while (*f >= '0' && *f <= '9') { prec = prec * 10 + (int)(*f - '0'); spec[sp++] = (char)*f++; }
        }
        int lng = 0, ll = 0, ldbl = 0, sz = 0;
        for (;;) {
            if (*f == 'l') { if (lng) ll = 1; lng = 1; f++; }
            else if (*f == 'h') f++;
            else if (*f == 'L' || *f == 'q') { ldbl = 1; ll = 1; f++; }
            else if (*f == 'j') { ll = 1; f++; }
            else if (*f == 'z' || *f == 't') { sz = 1; f++; }
            else break;
        }
        (void)sz;
        wc_t conv = *f++;
        char tmp[512];
        int n = 0;
        switch (conv) {
        case 'd': case 'i': case 'o': case 'u': case 'x': case 'X':
            if (ll) { strcpy(spec + sp, "ll"); sp += 2; spec[sp++] = (char)conv; spec[sp] = 0; n = snprintf(tmp, sizeof tmp, spec, va_arg(ap, long long)); }
            else { spec[sp++] = (char)conv; spec[sp] = 0; n = snprintf(tmp, sizeof tmp, spec, va_arg(ap, int)); }
            break;
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A':
            if (ldbl) { spec[sp++] = 'L'; spec[sp++] = (char)conv; spec[sp] = 0; n = snprintf(tmp, sizeof tmp, spec, va_arg(ap, long double)); }
            else { spec[sp++] = (char)conv; spec[sp] = 0; n = snprintf(tmp, sizeof tmp, spec, va_arg(ap, double)); }
            break;
        case 'p': spec[sp++] = 'p'; spec[sp] = 0; n = snprintf(tmp, sizeof tmp, spec, va_arg(ap, void *)); break;
        case 'c': case 'C': {
            wc_t c = (lng || conv == 'C') ? (wc_t)va_arg(ap, unsigned) : (wc_t)(unsigned char)va_arg(ap, int);
            wput_padded(o, &c, 1, width, left);
            continue;
        }
        case 's': case 'S':
            if (lng || conv == 'S') {
                const wc_t *s = va_arg(ap, const wc_t *);
                static const wc_t nul[] = { '(', 'n', 'u', 'l', 'l', ')', 0 };
                if (!s) s = nul;
                size_t len = 0; while (s[len] && (prec < 0 || (int)len < prec)) len++;
                wput_padded(o, s, len, width, left);
            } else {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t len = 0; while (s[len] && (prec < 0 || (int)len < prec)) len++;
                wc_t *w = malloc((len + 1) * 4);
                for (size_t i = 0; i < len; i++) w[i] = (unsigned char)s[i];
                wput_padded(o, w, len, width, left);
                free(w);
            }
            continue;
        case 'n': *va_arg(ap, int *) = (int)o->len; continue;
        default:
            wput(o, '%'); wput(o, conv);
            continue;
        }
        if (n < 0) n = 0;
        if (n >= (int)sizeof tmp) n = sizeof tmp - 1;
        for (int i = 0; i < n; i++) wput(o, (unsigned char)tmp[i]);
    }
    return (int)o->len;
}

static int __cdecl lx_vswprintf(wc_t *buf, size_t n, const wc_t *fmt, va_list ap) {
    WOut o = { buf, n, 0, 0 };
    wformat(&o, fmt, ap);
    if (n) buf[o.len < n ? o.len : n - 1] = 0;
    return (o.overflow || o.len >= n) ? -1 : (int)o.len;     /* glibc: -1 when it doesn't fit */
}
static int __cdecl lx_swprintf(wc_t *buf, size_t n, const wc_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = lx_vswprintf(buf, n, fmt, ap); va_end(ap); return r;
}
static int __cdecl lx_fwprintf(FILE *fp, const wc_t *fmt, ...) {
    WOut o = { NULL, 0, 0, 0 };
    va_list ap; va_start(ap, fmt);
    va_list ap2; va_copy(ap2, ap);
    wformat(&o, fmt, ap);
    va_end(ap);
    wc_t *b = malloc((o.len + 1) * 4);
    WOut o2 = { b, o.len + 1, 0, 0 };
    wformat(&o2, fmt, ap2);
    va_end(ap2);
    char *u = malloc(o.len * 4 + 1);
    size_t k = 0;
    for (size_t i = 0; i < o.len; i++) {
        wc_t c = b[i];
        if (c < 0x80) u[k++] = (char)c;
        else if (c < 0x800) { u[k++] = (char)(0xC0 | c >> 6); u[k++] = (char)(0x80 | (c & 63)); }
        else { u[k++] = (char)(0xE0 | (c >> 12 & 15)); u[k++] = (char)(0x80 | (c >> 6 & 63)); u[k++] = (char)(0x80 | (c & 63)); }
    }
    fwrite(u, 1, k, fp);
    free(u); free(b);
    return (int)o.len;
}

const LxSym lx_syms_wchar[] = {
    LXSYM("wcslen", lx_wcslen), LXSYM("wcscpy", lx_wcscpy), LXSYM("wcsncpy", lx_wcsncpy),
    LXSYM("wcscat", lx_wcscat), LXSYM("wcscmp", lx_wcscmp), LXSYM("wcsstr", lx_wcsstr), LXSYM("wcstok", lx_wcstok),
    LXSYM("wmemchr", lx_wmemchr), LXSYM("wmemcmp", lx_wmemcmp), LXSYM("wmemcpy", lx_wmemcpy),
    LXSYM("wmemmove", lx_wmemmove), LXSYM("wmemset", lx_wmemset),
    LXSYM("wcstod", lx_wcstod), LXSYM("wcstol", lx_wcstol), LXSYM("wcstoll", lx_wcstoll),
    LXSYM("wcstoull", lx_wcstoull), LXSYM("__wcstod_internal", lx___wcstod_internal),
    LXSYM("mbstowcs", lx_mbstowcs), LXSYM("wcstombs", lx_wcstombs), LXSYM("mbsrtowcs", lx_mbsrtowcs),
    LXSYM("wcsrtombs", lx_wcsrtombs), LXSYM("btowc", lx_btowc), LXSYM("wctob", lx_wctob),
    LXSYM("__wcscoll_l", lx___wcscoll_l), LXSYM("__wcsxfrm_l", lx___wcsxfrm_l), LXSYM("__wcsftime_l", lx___wcsftime_l),
    LXSYM("swprintf", lx_swprintf), LXSYM("vswprintf", lx_vswprintf), LXSYM("fwprintf", lx_fwprintf),
    { 0, 0 }
};
