/* locale.c - the glibc "C" locale as libstdc++.so.6 sees it: ctype tables in
 * glibc's bit layout, __locale_struct, nl_langinfo items, *_l functions. */
#include "lx.h"
#include <ctype.h>
#include <wctype.h>

/* glibc little-endian ctype bits */
enum { B_UPPER = 0x100, B_LOWER = 0x200, B_ALPHA = 0x400, B_DIGIT = 0x800, B_XDIGIT = 0x1000,
       B_SPACE = 0x2000, B_PRINT = 0x4000, B_GRAPH = 0x8000, B_BLANK = 0x1, B_CNTRL = 0x2,
       B_PUNCT = 0x4, B_ALNUM = 0x8 };

static unsigned short ctype_b[384];
static int32_t ctype_lower[384], ctype_upper[384];
static const unsigned short *ctype_b_ptr = ctype_b + 128;
static const int32_t *ctype_lower_ptr = ctype_lower + 128;
static const int32_t *ctype_upper_ptr = ctype_upper + 128;

static unsigned short class_of(int c) {
    unsigned short m = 0;
    if (c < 0 || c > 127) return 0;
    if (c >= 'A' && c <= 'Z') m |= B_UPPER | B_ALPHA | B_ALNUM;
    if (c >= 'a' && c <= 'z') m |= B_LOWER | B_ALPHA | B_ALNUM;
    if (c >= '0' && c <= '9') m |= B_DIGIT | B_XDIGIT | B_ALNUM;
    if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) m |= B_XDIGIT;
    if ((c >= 9 && c <= 13) || c == ' ') m |= B_SPACE;
    if (c == 9 || c == ' ') m |= B_BLANK;
    if (c < 32 || c == 127) m |= B_CNTRL;
    if (c >= 32 && c < 127) m |= B_PRINT;
    if (c > 32 && c < 127) m |= B_GRAPH;
    if ((m & B_GRAPH) && !(m & B_ALNUM)) m |= B_PUNCT;
    return m;
}

struct lx_locale {                       /* glibc 2.3 struct __locale_struct */
    void *locales[13];
    const unsigned short *ctype_b;
    const int32_t *ctype_tolower;
    const int32_t *ctype_toupper;
    const char *names[13];
};
static struct lx_locale c_locale;

static void ctype_init(void) {
    static int done;
    if (done) return;
    done = 1;
    for (int i = -128; i < 256; i++) {
        int c = i & 0xFF;
        ctype_b[i + 128] = i == -1 ? 0 : class_of(c);
        ctype_lower[i + 128] = (c >= 'A' && c <= 'Z' && i >= 0) ? c + 32 : i;
        ctype_upper[i + 128] = (c >= 'a' && c <= 'z' && i >= 0) ? c - 32 : i;
    }
    c_locale.ctype_b = ctype_b + 128;
    c_locale.ctype_tolower = ctype_lower + 128;
    c_locale.ctype_toupper = ctype_upper + 128;
    for (int i = 0; i < 13; i++) c_locale.names[i] = "C";
}

static const unsigned short **__cdecl lx___ctype_b_loc(void) { ctype_init(); return &ctype_b_ptr; }
static const int32_t **__cdecl lx___ctype_tolower_loc(void) { ctype_init(); return &ctype_lower_ptr; }
static const int32_t **__cdecl lx___ctype_toupper_loc(void) { ctype_init(); return &ctype_upper_ptr; }
static int cls(int c, unsigned short m) { ctype_init(); return (c >= -128 && c < 256) ? (ctype_b[c + 128] & m) : 0; }
static int __cdecl lx_isalnum(int c) { return cls(c, B_ALNUM); }
static int __cdecl lx_isalpha(int c) { return cls(c, B_ALPHA); }
static int __cdecl lx_isdigit(int c) { return cls(c, B_DIGIT); }
static int __cdecl lx_tolower(int c) { ctype_init(); return (c >= -128 && c < 256) ? ctype_lower[c + 128] : c; }
static int __cdecl lx_toupper(int c) { ctype_init(); return (c >= -128 && c < 256) ? ctype_upper[c + 128] : c; }

static void *__cdecl lx___newlocale(int mask, const char *name, void *base) {
    (void)mask; (void)base;
    ctype_init();
    if (name && strcmp(name, "C") && strcmp(name, "POSIX") && *name)
        VLOG("newlocale(%s) -> C\n", name);
    return &c_locale;
}
static void *__cdecl lx___duplocale(void *l) { (void)l; ctype_init(); return &c_locale; }
static void __cdecl lx___freelocale(void *l) { (void)l; }
static void *__cdecl lx___uselocale(void *l) { (void)l; ctype_init(); return &c_locale; }
static char *__cdecl lx_setlocale(int cat, const char *name) {
    (void)cat;
    if (name && *name && strcmp(name, "C") && strcmp(name, "POSIX")) VLOG("setlocale(%s) -> C\n", name);
    return "C";
}

struct lx_lconv {
    char *decimal_point, *thousands_sep, *grouping, *int_curr_symbol, *currency_symbol,
         *mon_decimal_point, *mon_thousands_sep, *mon_grouping, *positive_sign, *negative_sign;
    char int_frac_digits, frac_digits, p_cs_precedes, p_sep_by_space, n_cs_precedes, n_sep_by_space,
         p_sign_posn, n_sign_posn, int_p_cs_precedes, int_p_sep_by_space, int_n_cs_precedes,
         int_n_sep_by_space, int_p_sign_posn, int_n_sign_posn;
};
static struct lx_lconv c_lconv = { ".", "", "", "", "", "", "", "", "", "",
                                   127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127 };
static struct lx_lconv *__cdecl lx_localeconv(void) { return &c_lconv; }

/* nl_langinfo: items are (category << 16) | index, glibc 2.3 numbering */
static const char *const time_strs[] = {
    "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
    "AM", "PM", "%a %b %e %H:%M:%S %Y", "%m/%d/%y", "%H:%M:%S", "%I:%M:%S %p",
    "", "", "", "", "", "" };                       /* ERA .. ERA_T_FMT (44..49) */
static uint32_t *wtime_strs[50];
static const char *__cdecl lx___nl_langinfo_l(int item, void *loc) {
    (void)loc;
    int cat = item >> 16, idx = item & 0xFFFF;
    switch (cat) {
    case 0:                                         /* LC_CTYPE */
        if (idx == 14) return "ANSI_X3.4-1968";     /* CODESET */
        break;
    case 1:                                         /* LC_NUMERIC */
        switch (idx) {
        case 0: return ".";
        case 1: return "";
        case 2: return "";
        case 3: return (const char *)(uintptr_t)'.';   /* _NL_NUMERIC_DECIMAL_POINT_WC */
        case 4: return (const char *)(uintptr_t)0;     /* _NL_NUMERIC_THOUSANDS_SEP_WC */
        case 5: return "ANSI_X3.4-1968";
        }
        break;
    case 2:                                         /* LC_TIME */
        if (idx < 50) return time_strs[idx];
        if (idx == 50) return (const char *)(uintptr_t)0;      /* ERA_NUM_ENTRIES */
        if (idx >= 52 && idx <= 100) {                       /* wide variants of 0..43 / 45..49 */
            int n = idx - 52;
            int src = n < 44 ? n : n + 1;
            if (src >= 50) return "";
            if (!wtime_strs[src]) wtime_strs[src] = lx_wcs_from_utf8(time_strs[src]);
            return (const char *)wtime_strs[src];
        }
        break;
    case 4:                                         /* LC_MONETARY */
        if (idx <= 6) return "";
        if (idx <= 22) return "\x7f";
        if (idx == 23 || idx == 24) return (const char *)(uintptr_t)0;   /* *_WC */
        return "";
    case 5:                                         /* LC_MESSAGES */
        switch (idx) { case 0: return "^[yY]"; case 1: return "^[nN]"; case 2: return ""; case 3: return ""; }
        break;
    }
    static int warned[8];
    if (cat < 8 && warned[cat]++ < 4) VLOG("nl_langinfo(%#x) unknown\n", item);
    return "";
}

/* collation / conversion with an explicit locale: the C locale is byte order */
static int __cdecl lx___strcoll_l(const char *a, const char *b, void *l) { (void)l; return strcmp(a, b); }
static size_t __cdecl lx___strxfrm_l(char *d, const char *s, size_t n, void *l) {
    (void)l; size_t len = strlen(s);
    if (n) { strncpy(d, s, n); if (len >= n) d[n - 1] = 0; }
    return len;
}
static double __cdecl lx___strtod_l(const char *s, char **e, void *l) { (void)l; return strtod(s, e); }
static float __cdecl lx___strtof_l(const char *s, char **e, void *l) { (void)l; return strtof(s, e); }
static long double __cdecl lx___strtold_l(const char *s, char **e, void *l) { (void)l; return strtold(s, e); }
static long __cdecl lx___strtol_l(const char *s, char **e, int b, void *l) { (void)l; return strtol(s, e, b); }
static unsigned long __cdecl lx___strtoul_l(const char *s, char **e, int b, void *l) { (void)l; return strtoul(s, e, b); }
static long long __cdecl lx___strtoll_l(const char *s, char **e, int b, void *l) { (void)l; return strtoll(s, e, b); }
static unsigned long long __cdecl lx___strtoull_l(const char *s, char **e, int b, void *l) { (void)l; return strtoull(s, e, b); }
extern size_t lx_strftime_impl(char *s, size_t max, const char *f, const void *t);
static size_t __cdecl lx___strftime_l(char *s, size_t m, const char *f, const void *t, void *l) { (void)l; return lx_strftime_impl(s, m, f, t); }

/* wide classification: wctype_t is an index into this list */
static const char *const wclass_names[] = { "", "alnum", "alpha", "blank", "cntrl", "digit", "graph",
                                            "lower", "print", "punct", "space", "upper", "xdigit" };
static const unsigned short wclass_bits[] = { 0, B_ALNUM, B_ALPHA, B_BLANK, B_CNTRL, B_DIGIT, B_GRAPH,
                                              B_LOWER, B_PRINT, B_PUNCT, B_SPACE, B_UPPER, B_XDIGIT };
static unsigned long __cdecl lx___wctype_l(const char *name, void *l) {
    (void)l;
    for (unsigned i = 1; i < sizeof wclass_names / sizeof wclass_names[0]; i++)
        if (!strcmp(name, wclass_names[i])) return i;
    return 0;
}
static int __cdecl lx___iswctype_l(uint32_t wc, unsigned long desc, void *l) {
    (void)l;
    if (!desc || desc >= sizeof wclass_bits / sizeof wclass_bits[0]) return 0;
    if (wc < 128) return cls((int)wc, wclass_bits[desc]);
    /* outside ASCII: use the Windows classification for letters/digits/space */
    WORD t = 0;
    if (wc < 0x10000) { wchar_t w = (wchar_t)wc; GetStringTypeW(CT_CTYPE1, &w, 1, &t); }
    switch (desc) {
    case 1: return t & (C1_ALPHA | C1_DIGIT);
    case 2: return t & C1_ALPHA;
    case 3: return t & C1_BLANK;
    case 4: return t & C1_CNTRL;
    case 5: return 0;
    case 6: case 8: return !(t & C1_CNTRL) && wc != 0;
    case 7: return t & C1_LOWER;
    case 9: return t & C1_PUNCT;
    case 10: return t & C1_SPACE;
    case 11: return t & C1_UPPER;
    }
    return 0;
}
static uint32_t __cdecl lx___towlower_l(uint32_t c, void *l) { (void)l; return (c < 0x10000) ? (uint32_t)(uintptr_t)CharLowerW((LPWSTR)(uintptr_t)c) & 0xFFFF : c; }
static uint32_t __cdecl lx___towupper_l(uint32_t c, void *l) { (void)l; return (c < 0x10000) ? (uint32_t)(uintptr_t)CharUpperW((LPWSTR)(uintptr_t)c) & 0xFFFF : c; }

/* gettext: no message catalogs */
static char *__cdecl lx_dcgettext(const char *dom, const char *msg, int cat) { (void)dom; (void)cat; return (char *)msg; }
static char *__cdecl lx_bindtextdomain(const char *dom, const char *dir) { (void)dom; return (char *)dir; }
static char *__cdecl lx_textdomain(const char *dom) { return (char *)(dom ? dom : "messages"); }

const LxSym lx_syms_locale[] = {
    LXSYM("__ctype_b_loc", lx___ctype_b_loc), LXSYM("__ctype_tolower_loc", lx___ctype_tolower_loc),
    LXSYM("__ctype_toupper_loc", lx___ctype_toupper_loc),
    LXSYM("isalnum", lx_isalnum), LXSYM("isalpha", lx_isalpha), LXSYM("isdigit", lx_isdigit),
    LXSYM("tolower", lx_tolower), LXSYM("toupper", lx_toupper),
    LXSYM("__newlocale", lx___newlocale), LXSYM("__duplocale", lx___duplocale),
    LXSYM("__freelocale", lx___freelocale), LXSYM("__uselocale", lx___uselocale),
    LXSYM("setlocale", lx_setlocale), LXSYM("localeconv", lx_localeconv),
    LXSYM("__nl_langinfo_l", lx___nl_langinfo_l),
    LXSYM("__strcoll_l", lx___strcoll_l), LXSYM("__strxfrm_l", lx___strxfrm_l),
    LXSYM("__strtod_l", lx___strtod_l), LXSYM("__strtof_l", lx___strtof_l), LXSYM("__strtold_l", lx___strtold_l),
    LXSYM("__strtol_l", lx___strtol_l), LXSYM("__strtoul_l", lx___strtoul_l),
    LXSYM("__strtoll_l", lx___strtoll_l), LXSYM("__strtoull_l", lx___strtoull_l),
    LXSYM("__strftime_l", lx___strftime_l),
    LXSYM("__wctype_l", lx___wctype_l), LXSYM("__iswctype_l", lx___iswctype_l),
    LXSYM("__towlower_l", lx___towlower_l), LXSYM("__towupper_l", lx___towupper_l),
    LXSYM("dcgettext", lx_dcgettext), LXSYM("bindtextdomain", lx_bindtextdomain), LXSYM("textdomain", lx_textdomain),
    { 0, 0 }
};
