/* MMX / SSE2 integer operations on Vec registers. n = register width in bytes (8 MMX, 16 XMM). */
#pragma once

#define VLANES(T, n) ((n) / (int)sizeof(T))
#define VOP(name, field, T, expr) \
    static inline void v_##name(Vec *d, const Vec *s, int n) { \
        for (int k = 0; k < VLANES(T, n); k++) { T a = d->field[k], b = s->field[k]; d->field[k] = (T)(expr); } }

/* cvt(t)ps2dq / cvt(t)pd2dq lane: out of range or NaN gives the integer indefinite 0x80000000;
 * the rounding mode is the default (MXCSR nearest-even) */
static inline u32 rt_cvt_i32(double v, int trunc) {
    if (!(v > -2147483649.0 && v < 2147483648.0)) return 0x80000000u;
    return (u32)(s32)(trunc ? v : __builtin_rint(v));
}

static inline s32 sat_s8(s32 v) { return v > 127 ? 127 : v < -128 ? -128 : v; }
static inline s32 sat_u8(s32 v) { return v > 255 ? 255 : v < 0 ? 0 : v; }
static inline s32 sat_s16(s32 v) { return v > 32767 ? 32767 : v < -32768 ? -32768 : v; }
static inline s32 sat_u16(s32 v) { return v > 65535 ? 65535 : v < 0 ? 0 : v; }

VOP(paddb, b, u8, a + b)
VOP(paddw, w, u16, a + b)
VOP(paddd, d, u32, a + b)
VOP(paddq, q, u64, a + b)
VOP(psubb, b, u8, a - b)
VOP(psubw, w, u16, a - b)
VOP(psubd, d, u32, a - b)
VOP(psubq, q, u64, a - b)
VOP(paddusb, b, u8, sat_u8((s32)a + b))
VOP(paddusw, w, u16, sat_u16((s32)a + b))
VOP(paddsb, sb, s8, sat_s8((s32)a + b))
VOP(paddsw, sw, s16, sat_s16((s32)a + b))
VOP(psubusb, b, u8, sat_u8((s32)a - b))
VOP(psubusw, w, u16, sat_u16((s32)a - b))
VOP(psubsb, sb, s8, sat_s8((s32)a - b))
VOP(psubsw, sw, s16, sat_s16((s32)a - b))
VOP(pand, q, u64, a & b)
VOP(pandn, q, u64, ~a & b)
VOP(por, q, u64, a | b)
VOP(pxor, q, u64, a ^ b)
VOP(pcmpeqb, b, u8, a == b ? 0xff : 0)
VOP(pcmpeqw, w, u16, a == b ? 0xffff : 0)
VOP(pcmpeqd, d, u32, a == b ? 0xffffffffu : 0)
VOP(pcmpgtb, sb, s8, a > b ? -1 : 0)
VOP(pcmpgtw, sw, s16, a > b ? -1 : 0)
VOP(pcmpgtd, sd, s32, a > b ? -1 : 0)
VOP(pmullw, w, u16, (u32)a * b)
VOP(pmulhw, sw, s16, ((s32)a * b) >> 16)
VOP(pmulhuw, w, u16, ((u32)a * b) >> 16)
VOP(pavgb, b, u8, ((u32)a + b + 1) >> 1)
VOP(pavgw, w, u16, ((u32)a + b + 1) >> 1)
VOP(pminub, b, u8, a < b ? a : b)
VOP(pmaxub, b, u8, a > b ? a : b)
VOP(pminsw, sw, s16, a < b ? a : b)
VOP(pmaxsw, sw, s16, a > b ? a : b)

static inline void v_pmuludq(Vec *d, const Vec *s, int n) {
    for (int k = 0; k < n / 8; k++) d->q[k] = (u64)d->d[2 * k] * s->d[2 * k];
}
static inline void v_pmaddwd(Vec *d, const Vec *s, int n) {
    Vec r;
    for (int k = 0; k < n / 4; k++)
        r.sd[k] = (s32)d->sw[2 * k] * s->sw[2 * k] + (s32)d->sw[2 * k + 1] * s->sw[2 * k + 1];
    for (int k = 0; k < n / 4; k++) d->sd[k] = r.sd[k];
}
static inline void v_psadbw(Vec *d, const Vec *s, int n) {
    for (int k = 0; k < n / 8; k++) {
        u32 t = 0;
        for (int j = 0; j < 8; j++) { int x = d->b[8 * k + j] - s->b[8 * k + j]; t += x < 0 ? -x : x; }
        d->q[k] = t;
    }
}
/* unpack low/high halves, interleaving lanes of d and s */
#define VUNPCK(name, field, T, hi) \
    static inline void v_##name(Vec *d, const Vec *s, int n) { \
        Vec r; int L = VLANES(T, n), o = (hi) ? L / 2 : 0; \
        for (int k = 0; k < L / 2; k++) { r.field[2 * k] = d->field[o + k]; r.field[2 * k + 1] = s->field[o + k]; } \
        for (int k = 0; k < L; k++) d->field[k] = r.field[k]; }
VUNPCK(punpcklbw, b, u8, 0)
VUNPCK(punpcklwd, w, u16, 0)
VUNPCK(punpckldq, d, u32, 0)
VUNPCK(punpcklqdq, q, u64, 0)
VUNPCK(punpckhbw, b, u8, 1)
VUNPCK(punpckhwd, w, u16, 1)
VUNPCK(punpckhdq, d, u32, 1)
VUNPCK(punpckhqdq, q, u64, 1)
/* pack: d's lanes then s's lanes, narrowed with saturation */
#define VPACK(name, sf, sT, df, dT, sat) \
    static inline void v_##name(Vec *d, const Vec *s, int n) { \
        Vec r; int L = VLANES(sT, n); \
        for (int k = 0; k < L; k++) { r.df[k] = (dT)sat(d->sf[k]); r.df[L + k] = (dT)sat(s->sf[k]); } \
        for (int k = 0; k < 2 * L; k++) d->df[k] = r.df[k]; }
VPACK(packsswb, sw, s16, sb, s8, sat_s8)
VPACK(packuswb, sw, s16, b, u8, sat_u8)
VPACK(packssdw, sd, s32, sw, s16, sat_s16)

/* shifts by a count (immediate or register); counts past the lane width clear (or fill, psra) */
#define VSHIFT(name, field, T, bits, expr, big) \
    static inline void v_##name(Vec *d, u32 cnt, int n) { \
        for (int k = 0; k < VLANES(T, n); k++) { T a = d->field[k]; d->field[k] = cnt >= (bits) ? (T)(big) : (T)(expr); } }
VSHIFT(psllw, w, u16, 16, a << cnt, 0)
VSHIFT(pslld, d, u32, 32, a << cnt, 0)
VSHIFT(psllq, q, u64, 64, a << cnt, 0)
VSHIFT(psrlw, w, u16, 16, a >> cnt, 0)
VSHIFT(psrld, d, u32, 32, a >> cnt, 0)
VSHIFT(psrlq, q, u64, 64, a >> cnt, 0)
VSHIFT(psraw, sw, s16, 16, a >> cnt, a >> 15)
VSHIFT(psrad, sd, s32, 32, a >> cnt, a >> 31)
