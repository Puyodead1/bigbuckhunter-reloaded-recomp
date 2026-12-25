/* Guest CPU model for the recompiled i386 code. Guest addresses are host addresses
 * (32-bit process): the runtime maps each module's data where it was recompiled for. */
#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>

typedef uint8_t u8;   typedef int8_t s8;
typedef uint16_t u16; typedef int16_t s16;
typedef uint32_t u32; typedef int32_t s32;
typedef uint64_t u64; typedef int64_t s64;
typedef long double f80;

typedef union { u32 d; u16 w; struct { u8 l, h; } b; } Reg;
/* an MMX (low 8 bytes) or SSE register */
typedef union { u8 b[16]; s8 sb[16]; u16 w[8]; s16 sw[8]; u32 d[4]; s32 sd[4]; u64 q[2]; s64 sq[2];
                float f[4]; double dd[2]; } Vec;

typedef struct CPU {
    Reg r[8];                 /* eax ecx edx ebx esp ebp esi edi */
    Vec x[8];                 /* xmm0-7 */
    Vec mm[8];                /* mm0-7 (kept apart from the x87 stack) */
    f80 st[8];
    u32 top;
    u16 fcw, fsw;
    u32 df;                   /* direction flag */
    u32 cur;                  /* current guest function (crash reports) */
    u32 trace[64];
    u32 ti;
    u32 lj_val;               /* value passed to longjmp */
    void *stack_base;
    u32 stack_size;
    struct EHRec *eh;         /* innermost function with C++ landing pads (rt.c) */
} CPU;

#define M8(a)  (*(u8  *)(uintptr_t)(a))
#define M16(a) (*(u16 *)(uintptr_t)(a))
#define M32(a) (*(u32 *)(uintptr_t)(a))
#define M64(a) (*(u64 *)(uintptr_t)(a))
#define MF32(a) (*(float *)(uintptr_t)(a))
#define MF64(a) (*(double *)(uintptr_t)(a))
#define MF80(a) (*(long double *)(uintptr_t)(a))

/* ---- lazy flags: fop = kind*4 + size(0=8,1=16,2=32); fa, fb operands, fr result, fcf carry
 * K_FLAGS: fr holds materialised eflags bits (CF 0, PF 2, ZF 6, SF 7, OF 11), fcf = CF */
enum { K_ADD, K_ADC, K_SUB, K_SBB, K_LOGIC, K_INC, K_DEC, K_SHL, K_SHR, K_SAR, K_MUL, K_BT, K_FLAGS };

static inline u32 f_mask(u32 op) { return (op & 3) == 0 ? 0xffu : (op & 3) == 1 ? 0xffffu : 0xffffffffu; }
static inline u32 f_sign(u32 op) { return (op & 3) == 0 ? 0x80u : (op & 3) == 1 ? 0x8000u : 0x80000000u; }
static inline u32 f_bits(u32 op) { return (op & 3) == 0 ? 8 : (op & 3) == 1 ? 16 : 32; }

static inline u32 CF(u32 op, u32 a, u32 b, u32 r, u32 cf) {
    u32 M = f_mask(op);
    a &= M; b &= M; r &= M;
    switch (op >> 2) {
    case K_ADD: return r < a;
    case K_ADC: return cf ? r <= a : r < a;
    case K_SUB: return a < b;
    case K_SBB: return cf ? a <= b : a < b;
    case K_LOGIC: return 0;
    case K_SHL: return b <= f_bits(op) ? (a >> (f_bits(op) - b)) & 1 : 0;
    case K_SHR: return b <= f_bits(op) ? (a >> (b - 1)) & 1 : 0;
    case K_SAR: {
        s32 sa = (op & 3) == 0 ? (s32)(s8)a : (op & 3) == 1 ? (s32)(s16)a : (s32)a;
        return (u32)(sa >> (b - 1 > 31 ? 31 : b - 1)) & 1;
    }
    default: return cf & 1;   /* K_INC, K_DEC, K_MUL, K_BT, K_FLAGS */
    }
}
static inline u32 ZF(u32 op, u32 a, u32 b, u32 r, u32 cf) { (void)a; (void)b; (void)cf; if ((op >> 2) == K_FLAGS) return (r >> 6) & 1; return (r & f_mask(op)) == 0; }
static inline u32 SF(u32 op, u32 a, u32 b, u32 r, u32 cf) { (void)a; (void)b; (void)cf; if ((op >> 2) == K_FLAGS) return (r >> 7) & 1; return (r & f_sign(op)) != 0; }
static inline u32 PF(u32 op, u32 a, u32 b, u32 r, u32 cf) { (void)a; (void)b; (void)cf; if ((op >> 2) == K_FLAGS) return (r >> 2) & 1; return !__builtin_parity(r & 0xff); }
static inline u32 OF(u32 op, u32 a, u32 b, u32 r, u32 cf) {
    u32 S = f_sign(op), M = f_mask(op);
    switch (op >> 2) {
    case K_ADD: case K_ADC: return ((a ^ r) & (b ^ r) & S) != 0;
    case K_SUB: case K_SBB: return ((a ^ b) & (a ^ r) & S) != 0;
    case K_INC: return (r & M) == S;
    case K_DEC: return (r & M) == S - 1;
    case K_SHL: return ((r & S) != 0) ^ CF(op, a, b, r, cf);
    case K_SHR: return (a & S) != 0;
    case K_MUL: return cf;
    case K_FLAGS: return (r >> 11) & 1;
    default: return 0;
    }
}
/* all flags as an eflags value */
static inline u32 EFL(u32 op, u32 a, u32 b, u32 r, u32 cf) {
    if ((op >> 2) == K_FLAGS) return (r & 0x8d4u) | (cf & 1);
    return CF(op, a, b, r, cf) | (PF(op, a, b, r, cf) << 2) | (ZF(op, a, b, r, cf) << 6) |
           (SF(op, a, b, r, cf) << 7) | (OF(op, a, b, r, cf) << 11);
}
/* SF, ZF and PF of a result of the given width */
static inline u32 SZP(u32 r, u32 bits) {
    u32 m = bits == 32 ? 0xffffffffu : (1u << bits) - 1;
    r &= m;
    return ((r == 0) << 6) | (((r >> (bits - 1)) & 1) << 7) | ((u32)!__builtin_parity(r & 0xff) << 2);
}
#define FARGS u32 op, u32 a, u32 b, u32 r, u32 cf
#define FPASS op, a, b, r, cf
static inline int CC_E(FARGS)  { return ZF(FPASS); }
static inline int CC_NE(FARGS) { return !ZF(FPASS); }
static inline int CC_B(FARGS)  { return CF(FPASS); }
static inline int CC_AE(FARGS) { return !CF(FPASS); }
static inline int CC_BE(FARGS) { return CF(FPASS) | ZF(FPASS); }
static inline int CC_A(FARGS)  { return !(CF(FPASS) | ZF(FPASS)); }
static inline int CC_S(FARGS)  { return SF(FPASS); }
static inline int CC_NS(FARGS) { return !SF(FPASS); }
static inline int CC_L(FARGS)  { return SF(FPASS) != OF(FPASS); }
static inline int CC_GE(FARGS) { return SF(FPASS) == OF(FPASS); }
static inline int CC_LE(FARGS) { return ZF(FPASS) | (SF(FPASS) != OF(FPASS)); }
static inline int CC_G(FARGS)  { return !ZF(FPASS) && (SF(FPASS) == OF(FPASS)); }
static inline int CC_P(FARGS)  { return PF(FPASS); }
static inline int CC_NP(FARGS) { return !PF(FPASS); }
static inline int CC_O(FARGS)  { return OF(FPASS); }
static inline int CC_NO(FARGS) { return !OF(FPASS); }

/* ---- x87 */
#define ST(i) c->st[(c->top + (i)) & 7]
#define FPUSH(v) do { f80 v_ = (v); c->top = (c->top - 1) & 7; c->st[c->top] = v_; } while (0)
#define FPOP() (c->top = (c->top + 1) & 7)
#define FSW() ((u16)((c->fsw & ~0x3800) | ((c->top & 7) << 11)))
static inline void FCOM_(struct CPU *c, f80 a, f80 b) {
    u16 s = c->fsw & ~0x4500;
    if (a != a || b != b) s |= 0x4500;
    else if (a < b) s |= 0x0100;
    else if (a == b) s |= 0x4000;
    c->fsw = s;
}
#define FCOM(a, b) FCOM_(c, (a), (b))
/* fcomi: ZF PF CF */
static inline u32 FCOMI(f80 a, f80 b) { return (a != a || b != b) ? 0x45u : a < b ? 0x01u : a == b ? 0x40u : 0u; }
s32 rt_fist32(struct CPU *c, f80 v);
s64 rt_fist64(struct CPU *c, f80 v);
s32 rt_fist32t(f80 v);
s64 rt_fist64t(f80 v);
s16 rt_fist16(s32 v);
f80 rt_frndint(struct CPU *c, f80 v);
void rt_fxam(struct CPU *c);
void rt_fbstp(struct CPU *c, u32 a);
void rt_fnstenv(struct CPU *c, u32 a);
void rt_fldenv(struct CPU *c, u32 a);
void rt_fnsave(struct CPU *c, u32 a);
void rt_frstor(struct CPU *c, u32 a);

/* ---- runtime services used by generated code */
/* the current guest function, for crash reports; build with -DRT_TRACE to also keep a ring of
 * the last 64 function entries (costs about 2 MB of code and a little speed) */
#ifdef RT_TRACE
#define ENTER(c, a) do { (c)->cur = (a); (c)->trace[(c)->ti++ & 63] = (a); } while (0)
#else
#define ENTER(c, a) ((c)->cur = (a))
#endif

void rt_call_ind(CPU *c, u32 target);
void rt_jmp_ind(CPU *c, u32 target, u32 from);
void rt_divzero(CPU *c, u32 at) __attribute__((noreturn));
void rt_unimpl(CPU *c, u32 at) __attribute__((noreturn));
void rt_trap(CPU *c, u32 at) __attribute__((noreturn));
void rt_portio(CPU *c, u32 at);
void rt_cpuid(CPU *c);
void rt_rdtsc(CPU *c);
void rt_lock(void);
void rt_unlock(void);
void rt_rep_movs(CPU *c, int size);
void rt_rep_stos(CPU *c, int size);
u32 rt_gs_base(void);
u32 rt_fs_base(void);
void **rt_setjmp_prep(CPU *c, u32 env, int sig);
void rt_setjmp_back(CPU *c);
void rt_eh_return(CPU *c);

/* C++ landing pads: functions that have them register their host frame on entry, so the
 * unwinder's final jump (rt_eh_return) can resume the right function at the landing pad */
typedef struct EHRec { void *buf[5]; struct EHRec *prev; u32 esp0, fn; u32 target; } EHRec;
EHRec *rt_eh_push(CPU *c, EHRec *r, u32 fn);
static inline void rt_eh_pop(CPU *c, EHRec *r) { c->eh = r->prev; }

/* ---- tables produced by the recompiler */
typedef void (*GFn)(CPU *c);
typedef struct { u32 addr; GFn fn; } DispEnt;
typedef struct { const char *name; int is_exe; u32 base, size, hash, code_lo, code_hi, lo, hi; } GuestModule;
extern const DispEnt guest_dispatch[];
extern const int guest_dispatch_n;
extern const GuestModule guest_modules[];
extern const int guest_nmodules;

#include "vec.h"
