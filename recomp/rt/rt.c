/* Runtime for the recompiled game and libraries: guest contexts, dispatch, and the boundary between
 * recompiled guest code and the Win32 implementation of the Linux interfaces (../../src).
 *
 * Guest -> host: the guest calls an import through its PLT stub, which is recompiled like any
 * other code and jumps through the GOT. A GOT slot holds either a recompiled guest function
 * (another module's export) or a host function; rt_jmp_ind() tells them apart. Host functions
 * use the same i386 System V calling convention, so the guest's stack arguments are copied to
 * the host stack and the function is called directly.
 *
 * Host -> guest: the host calls guest addresses it was given (main, init functions, callbacks,
 * thread start routines). The guest modules are mapped without execute permission, so such a
 * call faults with an execute violation; a vectored exception handler redirects it to
 * rt_h2g_tramp, which runs the recompiled function on the thread's guest stack.
 */
#include "cpu.h"
#include "lx.h"                   /* src (on the include path) */
#include <intrin.h>

/* ------------------------------------------------------------------ fatal errors */
static void rt_fatal(const char *fmt, ...) __attribute__((noreturn, format(gnu_printf, 1, 2)));
static __thread CPU *cur_cpu;

static void rt_fatal(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    CPU *c = cur_cpu;
    if (c && n > 0 && n < (int)sizeof msg) {
        n += snprintf(msg + n, sizeof msg - n, "\n\nguest function %08x, recent calls:", c->cur);
        for (int i = 1; i <= 12 && n < (int)sizeof msg; i++)
            n += snprintf(msg + n, sizeof msg - n, " %08x", c->trace[(c->ti - i) & 63]);
    }
    LOG("FATAL: %s\n", msg);
    MessageBoxA(NULL, msg, LX_TITLE, MB_ICONERROR);
    ExitProcess(3);
}

u32 rt_guest_reg(int r) { return cur_cpu ? cur_cpu->r[r & 7].d : 0; }
u32 rt_cur_func(void) { return cur_cpu ? cur_cpu->cur : 0; }
u32 rt_recent_call(int i) { return cur_cpu ? cur_cpu->trace[(cur_cpu->ti - i) & 63] : 0; }

/* for the crash report in main.c */
int rt_describe(char *out, int n) {
    CPU *c = cur_cpu;
    if (!c) return snprintf(out, n, "  (no guest code on this thread)\n");
    int k = snprintf(out, n, "  guest function %08x, recent calls:", c->cur);
    for (int i = 1; i <= 16 && k < n; i++) k += snprintf(out + k, n - k, " %08x", c->trace[(c->ti - i) & 63]);
    if (k < n) k += snprintf(out + k, n - k, "\n  eax=%08x ecx=%08x edx=%08x ebx=%08x esp=%08x ebp=%08x esi=%08x edi=%08x\n",
                             c->r[0].d, c->r[1].d, c->r[2].d, c->r[3].d, c->r[4].d, c->r[5].d, c->r[6].d, c->r[7].d);
    /* return addresses: [esp] (inside a call just made) and [ebp+4] (frame-pointer chain) */
    MEMORY_BASIC_INFORMATION mi;
    u32 sp = c->r[4].d, bp = c->r[5].d;
    if (k < n && VirtualQuery((void *)sp, &mi, sizeof mi) && mi.State == MEM_COMMIT)
        k += snprintf(out + k, n - k, "  [esp]=%08x", *(u32 *)sp);
    for (int i = 0; i < 6 && k < n && bp && VirtualQuery((void *)bp, &mi, sizeof mi) && mi.State == MEM_COMMIT; i++) {
        k += snprintf(out + k, n - k, " ret%d=%08x", i, *(u32 *)(bp + 4));
        bp = *(u32 *)bp;
    }
    if (k < n) k += snprintf(out + k, n - k, "\n");
    /* the top of the guest stack (locals, arguments, return addresses), with any word that points at
     * a short printable string shown as that string: names the caller and its arguments */
    for (u32 i = 0; i < 64 && k < n - 200; i++) {
        u32 a = sp + i * 4;
        if (!VirtualQuery((void *)(uintptr_t)a, &mi, sizeof mi) || mi.State != MEM_COMMIT) break;
        u32 w = *(u32 *)(uintptr_t)a;
        if (i % 8 == 0) k += snprintf(out + k, n - k, "  esp+%03x:", i * 4);
        k += snprintf(out + k, n - k, " %08x", w);
        if (i % 8 == 7) k += snprintf(out + k, n - k, "\n");
    }
    for (u32 i = 0; i < 64 && k < n - 120; i++) {
        u32 a = sp + i * 4, w;
        if (!VirtualQuery((void *)(uintptr_t)a, &mi, sizeof mi) || mi.State != MEM_COMMIT) break;
        w = *(u32 *)(uintptr_t)a;
        if (w < 0x08048000u || !VirtualQuery((void *)(uintptr_t)w, &mi, sizeof mi) || mi.State != MEM_COMMIT ||
            (mi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) continue;
        const char *s = (const char *)(uintptr_t)w;
        int len = 0;
        while (len < 80 && (uintptr_t)(s + len) < (uintptr_t)mi.BaseAddress + mi.RegionSize && s[len] >= 32 && s[len] < 127) len++;
        if (len >= 4 && ((uintptr_t)(s + len) >= (uintptr_t)mi.BaseAddress + mi.RegionSize || s[len] == 0))
            k += snprintf(out + k, n - k, "  esp+%03x -> \"%.*s\"\n", i * 4, len, s);
    }
    return k;
}

/* ------------------------------------------------------------------ guest contexts */
#define GUEST_STACK (16u << 20)

/* Contexts of threads that have exited are reused: the game starts many short-lived threads.
 * A fiber-local slot's callback runs when its thread exits and puts the context back. */
static CPU *free_cpus;
static SRWLOCK cpu_lock = SRWLOCK_INIT;
static DWORD cpu_fls = FLS_OUT_OF_INDEXES;
static int ncpus;

static VOID WINAPI release_cpu(void *p) {
    CPU *c = p;
    if (!c) return;
    AcquireSRWLockExclusive(&cpu_lock);
    c->eh = (EHRec *)free_cpus;            /* free-list link */
    free_cpus = c;
    ReleaseSRWLockExclusive(&cpu_lock);
}

static CPU *new_cpu(void) {
    AcquireSRWLockExclusive(&cpu_lock);
    CPU *c = free_cpus;
    if (c) free_cpus = (CPU *)c->eh;
    else ncpus++;
    ReleaseSRWLockExclusive(&cpu_lock);
    if (c) {
        void *stack = c->stack_base;
        memset(c, 0, sizeof *c);
        c->stack_base = stack;
    } else {
        c = calloc(1, sizeof *c);
        if (!c) rt_fatal("Out of memory for a guest context");
        c->stack_base = VirtualAlloc(NULL, GUEST_STACK, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!c->stack_base) rt_fatal("Out of memory for a guest stack (%d contexts)", ncpus);
        if (lx_verbose) LOG("guest context %d\n", ncpus);
    }
    c->fcw = 0x37f;
    c->stack_size = GUEST_STACK;
    c->r[4].d = (u32)(uintptr_t)c->stack_base + c->stack_size - 256;   /* slack: bridges read 32 words */
    cur_cpu = c;
    if (cpu_fls != FLS_OUT_OF_INDEXES) FlsSetValue(cpu_fls, c);
    return c;
}

static CPU *get_cpu(void) {
    CPU *c = cur_cpu;
    return c ? c : new_cpu();
}

/* ------------------------------------------------------------------ dispatch */
#define CACHE_BITS 12
/* one 64-bit word per slot (function << 32 | address), so threads never see a torn pair */
static u64 dcache[1 << CACHE_BITS];

static GFn lookup(u32 a) {
    u32 h = (a ^ (a >> CACHE_BITS)) & ((1 << CACHE_BITS) - 1);
    u64 e = __atomic_load_n(&dcache[h], __ATOMIC_RELAXED);
    if ((u32)e == a && (u32)(e >> 32)) return (GFn)(uintptr_t)(u32)(e >> 32);
    int lo = 0, hi = guest_dispatch_n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        u32 m = guest_dispatch[mid].addr;
        if (m == a) {
            GFn f = guest_dispatch[mid].fn;
            __atomic_store_n(&dcache[h], (u64)(uintptr_t)f << 32 | a, __ATOMIC_RELAXED);
            return f;
        }
        if (m < a) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}

/* debugging: the guest function whose recompiled code contains host address p (0 if none) */
u32 rt_host_to_guest(uintptr_t p) {
    uintptr_t best = 0; u32 g = 0;
    for (int i = 0; i < guest_dispatch_n; i++) {
        uintptr_t f = (uintptr_t)guest_dispatch[i].fn;
        if (f <= p && f > best) { best = f; g = guest_dispatch[i].addr; }
    }
    return p - best < 0x100000 ? g : 0;
}

static const GuestModule *guest_module_at(u32 a) {
    for (int i = 0; i < guest_nmodules; i++)
        if (a >= guest_modules[i].lo && a < guest_modules[i].hi) return &guest_modules[i];
    return NULL;
}

const GuestModule *rt_module(const char *name) {
    for (int i = 0; i < guest_nmodules; i++)
        if (!strcmp(guest_modules[i].name, name)) return &guest_modules[i];
    return NULL;
}

/* ------------------------------------------------------------------ guest -> host */
/* rt_bridge(fn, args, out): copy 32 argument words to an aligned host frame and call fn.
 * Records edx:eax, whether st(0) holds a return value (x87 stack not empty afterwards), and
 * how many extra bytes the callee popped (4 for a function returning a struct in memory). */
typedef struct { u32 eax, edx, fp, pop; long double st0; } BridgeOut;
__asm__(".text\n"
        ".globl _rt_bridge\n"
        "_rt_bridge:\n"
        "  push %ebp\n  mov %esp, %ebp\n  push %esi\n  push %edi\n  push %ebx\n"
        "  sub $128, %esp\n  and $-16, %esp\n"
        "  mov 12(%ebp), %esi\n  mov %esp, %edi\n  mov $32, %ecx\n  cld\n  rep movsl\n"
        "  mov %esp, %ebx\n"
        "  call *8(%ebp)\n"
        "  mov 16(%ebp), %ecx\n"
        "  mov %eax, 0(%ecx)\n  mov %edx, 4(%ecx)\n"
        "  mov %esp, %eax\n  sub %ebx, %eax\n  mov %eax, 12(%ecx)\n"
        "  fxam\n  fnstsw %ax\n  and $0x4500, %ax\n  cmp $0x4100, %ax\n  je 1f\n"
        "  fstpt 16(%ecx)\n  movl $1, 8(%ecx)\n  jmp 2f\n"
        "1:\n  movl $0, 8(%ecx)\n"
        "2:\n  lea -12(%ebp), %esp\n  pop %ebx\n  pop %edi\n  pop %esi\n  pop %ebp\n  ret\n"
        /* the same for a function known not to return in st(0): no x87 status read, which waits
         * for the FPU and was the costliest part of a host call */
        ".globl _rt_bridge_int\n"
        "_rt_bridge_int:\n"
        "  push %ebp\n  mov %esp, %ebp\n  push %esi\n  push %edi\n  push %ebx\n"
        "  sub $128, %esp\n  and $-16, %esp\n"
        "  mov 12(%ebp), %esi\n  mov %esp, %edi\n  mov $32, %ecx\n  cld\n  rep movsl\n"
        "  mov %esp, %ebx\n"
        "  call *8(%ebp)\n"
        "  mov 16(%ebp), %ecx\n"
        "  mov %eax, 0(%ecx)\n  mov %edx, 4(%ecx)\n"
        "  mov %esp, %eax\n  sub %ebx, %eax\n  mov %eax, 12(%ecx)\n"
        "  movl $0, 8(%ecx)\n"
        "  lea -12(%ebp), %esp\n  pop %ebx\n  pop %edi\n  pop %esi\n  pop %ebp\n  ret\n");
void rt_bridge(void *fn, const u32 *args, BridgeOut *out);
void rt_bridge_int(void *fn, const u32 *args, BridgeOut *out);

/* host call targets seen before: address in the low half, 1 (returns in eax) or 2 (returns in
 * st(0)) in the high half. One 64-bit word per slot, so threads never see a torn entry. */
#define HOSTC 4096
static uint64_t hostc[HOSTC];

/* ------------------------------------------------------------------ dynamic TLS */
/* General-dynamic TLS of the shared libraries: ___tls_get_addr(tls_index *ti in eax) returns the
 * thread's copy of module ti[0]'s block plus offset ti[1]. Blocks are made on first use. */
typedef struct { u32 image, filesz, memsz, align; } TlsMod;
#define TLS_MAX 8
static TlsMod tls_mods[TLS_MAX + 1];
static int tls_n;
static __thread u8 *tls_blocks[TLS_MAX + 1];

int rt_tls_register(u32 image, u32 filesz, u32 memsz, u32 align) {
    if (tls_n >= TLS_MAX) rt_fatal("Too many modules with thread-local storage");
    tls_mods[++tls_n] = (TlsMod){ image, filesz, memsz, align ? align : 4 };
    return tls_n;
}

static u32 tls_addr(u32 mod, u32 off) {
    if (!mod || mod > (u32)tls_n) rt_fatal("Thread-local storage of unknown module %u", mod);
    u8 *b = tls_blocks[mod];
    if (!b) {
        TlsMod *t = &tls_mods[mod];
        b = _aligned_malloc(t->memsz ? t->memsz : 1, t->align < 16 ? 16 : t->align);
        if (!b) rt_fatal("Out of memory for thread-local storage");
        memcpy(b, (void *)(uintptr_t)t->image, t->filesz);
        memset(b + t->filesz, 0, t->memsz - t->filesz);
        tls_blocks[mod] = b;
    }
    return (u32)(uintptr_t)b + off;
}

/* a CPU-level host function: called with the return address pushed, argument in eax */
static void __cdecl rt_tls_get_addr_gnu(void) {}
static u32 __cdecl rt_tls_get_addr(u32 ti) { return tls_addr(M32(ti), M32(ti + 4)); }

/* jump (or call: the return address is already pushed either way) to t */
static void go(CPU *c, u32 t, u32 from) {
    BridgeOut o;
    uint64_t *slot = &hostc[(t ^ (t >> 12)) & (HOSTC - 1)];
    uint64_t e = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if ((u32)e == t && t) {                    /* a known host function: no table search */
        if ((e >> 32) == 1) rt_bridge_int((void *)(uintptr_t)t, (const u32 *)(uintptr_t)(c->r[4].d + 4), &o);
        else rt_bridge((void *)(uintptr_t)t, (const u32 *)(uintptr_t)(c->r[4].d + 4), &o);
        c->r[0].d = o.eax;
        c->r[2].d = o.edx;
        if (o.fp) FPUSH(o.st0);
        c->r[4].d += 4 + o.pop;
        return;
    }
    GFn f = lookup(t);
    if (f) { f(c); return; }
    if (t == (u32)(uintptr_t)rt_tls_get_addr_gnu) {
        u32 ti = c->r[0].d;
        c->r[0].d = tls_addr(M32(ti), M32(ti + 4));
        c->r[4].d += 4;
        return;
    }
    if (guest_module_at(t))
        rt_fatal("Recompiled code: control transfer from %08x to %08x, which has no recompiled function", from, t);
    if (t < 0x10000) rt_fatal("Recompiled code: call through a null pointer (%08x) at %08x", t, from);
    rt_bridge((void *)(uintptr_t)t, (const u32 *)(uintptr_t)(c->r[4].d + 4), &o);
    __atomic_store_n(slot, (uint64_t)t | ((uint64_t)(o.fp ? 2 : 1) << 32), __ATOMIC_RELAXED);
    c->r[0].d = o.eax;
    c->r[2].d = o.edx;
    if (o.fp) FPUSH(o.st0);
    c->r[4].d += 4 + o.pop;
}

void rt_jmp_ind(CPU *c, u32 t, u32 from) { go(c, t, from); }
void rt_call_ind(CPU *c, u32 t) { go(c, t, c->cur); }

/* ------------------------------------------------------------------ host -> guest */
typedef struct { u32 eax, edx, fp, pop; long double st0; } H2GOut;

void __cdecl rt_h2g(u32 target, const u32 *args, H2GOut *out) {
    CPU *c = get_cpu();
    GFn f = lookup(target);
    if (!f) rt_fatal("Host code called guest address %08x, which has no recompiled function", target);
    Reg saved[8];
    memcpy(saved, c->r, sizeof saved);
    EHRec *eh = c->eh;
    u32 cur = c->cur;
    u32 sp = (c->r[4].d - 160) & ~15u;
    memcpy((void *)(uintptr_t)sp, args, 32 * 4);
    sp -= 4;
    M32(sp) = 0;                                   /* return address */
    c->r[4].d = sp;
    u32 top0 = c->top;
    f(c);
    out->eax = c->r[0].d;
    out->edx = c->r[2].d;
    out->pop = c->r[4].d - sp > 4;                 /* ret $4: struct return */
    out->fp = c->top == ((top0 - 1) & 7);
    if (out->fp) { out->st0 = ST(0); FPOP(); }
    memcpy(c->r, saved, sizeof saved);
    c->eh = eh;
    c->cur = cur;
}

/* call fn(a, b), which may be guest code, without the exception round trip a host call into
 * guest code takes otherwise (for callbacks run in tight loops: qsort comparators) */
u32 rt_call2(u32 fn, u32 a, u32 b) {
    if (!lookup(fn)) return ((u32 (__cdecl *)(u32, u32))(uintptr_t)fn)(a, b);
    u32 args[32] = { a, b };
    H2GOut o;
    rt_h2g(fn, args, &o);
    return o.eax;
}

/* entered from the exception handler with eax = guest target, the host's call frame intact */
__asm__(".text\n"
        ".globl _rt_h2g_tramp\n"
        "_rt_h2g_tramp:\n"
        "  push %ebp\n  mov %esp, %ebp\n  push %ebx\n  push %esi\n  push %edi\n"
        "  sub $60, %esp\n  and $-16, %esp\n"
        "  lea 16(%esp), %ecx\n  mov %ecx, 8(%esp)\n"
        "  lea 8(%ebp), %ecx\n  mov %ecx, 4(%esp)\n"
        "  mov %eax, 0(%esp)\n"
        "  cld\n"
        "  call _rt_h2g\n"
        "  cmpl $0, 24(%esp)\n  je 1f\n  fldt 32(%esp)\n"
        "1:\n  mov 28(%esp), %ecx\n  mov 16(%esp), %eax\n  mov 20(%esp), %edx\n"
        "  lea -12(%ebp), %esp\n  pop %edi\n  pop %esi\n  pop %ebx\n  pop %ebp\n"
        "  test %ecx, %ecx\n  jnz 2f\n  ret\n"
        "2:\n  ret $4\n");
void rt_h2g_tramp(void);

static LONG CALLBACK h2g_veh(EXCEPTION_POINTERS *e) {
    EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->NumberParameters < 2 || r->ExceptionInformation[0] != 8)
        return EXCEPTION_CONTINUE_SEARCH;
    u32 t = (u32)r->ExceptionInformation[1];
    if (!guest_module_at(t) || !lookup(t)) return EXCEPTION_CONTINUE_SEARCH;
    e->ContextRecord->Eax = t;
    e->ContextRecord->Eip = (DWORD)(uintptr_t)rt_h2g_tramp;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ------------------------------------------------------------------ setjmp / longjmp */
/* glibc's i386 jmp_buf: 6 words of registers, mask_was_saved, then 128 bytes of signal mask.
 * The call site saved the guest registers in the first words and its host context (for
 * __builtin_longjmp) in the signal mask area, which nothing else uses here. */
/* The game's task scheduler is a stack-copying coroutine system built on setjmp/longjmp: a task
 * yields with setjmp(task) + longjmp(scheduler) after copying its stack away, and the scheduler
 * later copies that stack back into place and longjmps into the task. The guest does the guest
 * stack itself; the host frames of the recompiled task functions are treated the same way here.
 * When a longjmp unwinds past the frame of the latest setjmp, those host frames are copied to the
 * heap ([lo, hi), hi being the target's frame) and put back when something longjmps into that
 * buffer. The copy hangs off the jmp_buf itself: the game qsorts its task table, which moves the
 * jmp_bufs, so nothing may be keyed by their address. */
typedef struct {
    u32 ebx, esi, edi, ebp, esp, magic, mask_saved;
    void *host[5];                 /* __builtin_setjmp: frame, label, stack pointer */
    EHRec *eh;
    u32 lo, len, hi;               /* host frames kept while unwound (len 0: none) */
    u8 *frozen;                    /* their copy (malloc), freed when put back */
} GuestJmp;
_Static_assert(sizeof(GuestJmp) <= 156, "GuestJmp must fit in glibc's i386 jmp_buf");
#define JMP_MAGIC 0x52534a42u
static __thread GuestJmp *last_jb;

void **rt_setjmp_prep(CPU *c, u32 env, int sig) {
    (void)sig;
    GuestJmp *j = (GuestJmp *)(uintptr_t)env;
    if (j->magic == JMP_MAGIC && j->len && j->frozen) free(j->frozen);   /* reused while suspended */
    j->ebx = c->r[3].d; j->esi = c->r[6].d; j->edi = c->r[7].d; j->ebp = c->r[5].d;
    j->esp = c->r[4].d;            /* with the return address pushed: the call site pops it */
    j->magic = JMP_MAGIC;
    j->mask_saved = 0;
    j->eh = c->eh;
    j->len = 0;
    j->frozen = NULL;
    last_jb = j;
    return j->host;
}

void rt_setjmp_back(CPU *c) {
    c->r[0].d = c->lj_val;
}

static void __attribute__((noinline, noreturn)) thaw_and_jump(GuestJmp *j) {
    u8 *buf = j->frozen;
    memcpy((void *)(uintptr_t)j->lo, buf, j->len);
    j->len = 0;
    j->frozen = NULL;
    free(buf);
    __builtin_longjmp(j->host, 1);
}

static void __cdecl rt_longjmp(u32 env, int val) {
    CPU *c = cur_cpu;
    GuestJmp *j = (GuestJmp *)(uintptr_t)env;
    if (!c || j->magic != JMP_MAGIC) rt_fatal("longjmp to a jmp_buf that setjmp did not fill (%08x)", env);
    c->r[3].d = j->ebx; c->r[6].d = j->esi; c->r[7].d = j->edi; c->r[5].d = j->ebp; c->r[4].d = j->esp;
    c->lj_val = val ? (u32)val : 1;
    c->eh = j->eh;
    u32 here = (u32)(uintptr_t)__builtin_frame_address(0);
    if (!j->len) {
        /* the target frame is live; keep the frames of a setjmp this jump abandons */
        GuestJmp *f = last_jb;
        u32 tsp = (u32)(uintptr_t)j->host[2];
        if (f && f != j && f->magic == JMP_MAGIC) {
            u32 lo = (u32)(uintptr_t)f->host[2];
            if (lo > here && lo < tsp) {
                u8 *buf = malloc(tsp - lo);
                if (!buf) rt_fatal("Out of memory suspending a guest task");
                memcpy(buf, (void *)(uintptr_t)lo, tsp - lo);
                if (f->len && f->frozen) free(f->frozen);
                f->lo = lo; f->hi = tsp; f->len = tsp - lo; f->frozen = buf;
            }
        }
        last_jb = NULL;
        __builtin_longjmp(j->host, 1);
    }
    /* resuming a suspended task: its host frames go back where they were, below the frame the
     * scheduler is running in now, which must be where it was when the task was suspended */
    GuestJmp *s = last_jb;
    if (s && s != j && s->magic == JMP_MAGIC && (u32)(uintptr_t)s->host[2] != j->hi)
        rt_fatal("Guest task %08x resumed at host stack %08x, suspended at %08x", env,
                 (u32)(uintptr_t)s->host[2], j->hi);
    if (here >= j->hi) rt_fatal("Guest task %08x resumed from above its scheduler", env);
    if (!j->frozen) rt_fatal("Guest task %08x resumed but its host frames were not kept", env);
    last_jb = NULL;
    if (here + 512 > j->lo) {          /* step below the frames being put back */
        volatile u8 *pad = __builtin_alloca(here + 512 - j->lo + 256);
        pad[0] = 0;
    }
    thaw_and_jump(j);
}
/* host implementations that take precedence over the layer's (elf.c adds these first) */
const LxSym rt_syms[] = {
    LXSYM("longjmp", rt_longjmp),
    LXSYM("_longjmp", rt_longjmp),
    LXSYM("siglongjmp", rt_longjmp),
    LXSYM("__longjmp_chk", rt_longjmp),
    LXSYM("___tls_get_addr", rt_tls_get_addr_gnu),
    LXSYM("__tls_get_addr", rt_tls_get_addr),
    { 0, 0 }
};

/* ------------------------------------------------------------------ C++ exceptions */
/* landing pad -> function, sorted (gen/dispatch.c) */
typedef struct { u32 pad, fn; } LandingPad;
extern const LandingPad guest_lpads[];
extern const int guest_lpads_n;

EHRec *rt_eh_push(CPU *c, EHRec *r, u32 fn) {
    r->prev = c->eh;
    r->esp0 = c->r[4].d;
    r->fn = fn;
    r->target = 0;
    c->eh = r;
    return r;
}

/* the unwinder's final 'mov esp, ecx; ret': esp points at the landing pad's address */
void rt_eh_return(CPU *c) {
    u32 t = M32(c->r[4].d);
    c->r[4].d += 4;
    u32 fn = 0;
    int lo = 0, hi = guest_lpads_n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (guest_lpads[mid].pad == t) { fn = guest_lpads[mid].fn; break; }
        if (guest_lpads[mid].pad < t) lo = mid + 1; else hi = mid - 1;
    }
    if (!fn) rt_fatal("C++ exception: landing pad %08x is not known to the recompiler", t);
    for (EHRec *r = c->eh; r; r = r->prev)
        if (r->fn == fn && r->esp0 > c->r[4].d) {
            r->target = t;
            c->eh = r;
            __builtin_longjmp(r->buf, 1);
        }
    rt_fatal("C++ exception: no active frame of %08x for landing pad %08x", fn, t);
}

/* ------------------------------------------------------------------ traps and odd instructions */
void rt_divzero(CPU *c, u32 at) { (void)c; rt_fatal("Recompiled code: integer divide error at %08x", at); }
void rt_unimpl(CPU *c, u32 at) { (void)c; rt_fatal("Recompiled code: instruction at %08x was not translated", at); }
void rt_trap(CPU *c, u32 at) { (void)c; rt_fatal("Recompiled code: trap instruction at %08x", at); }

void rt_portio(CPU *c, u32 at) {
    static int said;
    if (!said++) LOG("guest port I/O at %08x ignored\n", at);
    c->r[0].d = 0xffffffffu;
}

void rt_cpuid(CPU *c) {
    int r[4];
    __cpuid(r, (int)c->r[0].d);
    c->r[0].d = r[0]; c->r[3].d = r[1]; c->r[1].d = r[2]; c->r[2].d = r[3];
}

void rt_rdtsc(CPU *c) {
    u64 t = __rdtsc();
    c->r[0].d = (u32)t;
    c->r[2].d = (u32)(t >> 32);
}

static SRWLOCK bus_lock = SRWLOCK_INIT;
void rt_lock(void) { AcquireSRWLockExclusive(&bus_lock); }
void rt_unlock(void) { ReleaseSRWLockExclusive(&bus_lock); }

/* %gs: glibc's thread control block. gs:0 points to itself, gs:0x14 is the stack guard. */
static __thread u32 tcb[64];
u32 rt_gs_base(void) {
    if (!tcb[0]) { tcb[0] = (u32)(uintptr_t)tcb; tcb[5] = 0x2a5fe10cu; }
    return (u32)(uintptr_t)tcb;
}
u32 rt_fs_base(void) { return rt_gs_base(); }

/* ------------------------------------------------------------------ string instructions */
void rt_rep_movs(CPU *c, int sz) {
    u32 n = c->r[1].d, s = c->r[6].d, d = c->r[7].d;
    if (!n) return;
    u32 bytes = n * (u32)sz;
    if (!c->df) {
        if (d <= s || d >= s + bytes) memmove((void *)(uintptr_t)d, (void *)(uintptr_t)s, bytes);
        else for (u32 k = 0; k < bytes; k++) M8(d + k) = M8(s + k);   /* overlapping forward copy repeats */
        s += bytes; d += bytes;
    } else {
        for (u32 k = 0; k < n; k++, s -= sz, d -= sz) {
            if (sz == 1) M8(d) = M8(s); else if (sz == 2) M16(d) = M16(s); else M32(d) = M32(s);
        }
    }
    c->r[1].d = 0; c->r[6].d = s; c->r[7].d = d;
}

void rt_rep_stos(CPU *c, int sz) {
    u32 n = c->r[1].d, d = c->r[7].d, v = c->r[0].d;
    if (!n) return;
    if (!c->df) {
        if (sz == 1) memset((void *)(uintptr_t)d, (int)(v & 0xff), n);
        else if (sz == 2) for (u32 k = 0; k < n; k++) M16(d + 2 * k) = (u16)v;
        else for (u32 k = 0; k < n; k++) M32(d + 4 * k) = v;
        d += n * (u32)sz;
    } else {
        for (u32 k = 0; k < n; k++, d -= sz) {
            if (sz == 1) M8(d) = (u8)v; else if (sz == 2) M16(d) = (u16)v; else M32(d) = v;
        }
    }
    c->r[1].d = 0; c->r[7].d = d;
}

/* ------------------------------------------------------------------ x87 */
static f80 round_rc(u32 rc, f80 v) {
    switch (rc) {
    case 0: return rintl(v);            /* host rounding is round-to-nearest-even */
    case 1: return floorl(v);
    case 2: return ceill(v);
    default: return truncl(v);
    }
}

s64 rt_fist64(CPU *c, f80 v) {
    if (v != v) return (s64)0x8000000000000000ull;
    f80 r = round_rc((c->fcw >> 10) & 3, v);
    if (r >= 9223372036854775808.0L || r < -9223372036854775808.0L) return (s64)0x8000000000000000ull;
    return (s64)r;
}

s32 rt_fist32(CPU *c, f80 v) {
    s64 r = rt_fist64(c, v);
    return (r > 2147483647LL || r < -2147483648LL) ? (s32)0x80000000 : (s32)r;
}

s64 rt_fist64t(f80 v) {
    if (v != v || v >= 9223372036854775808.0L || v <= -9223372036854775809.0L) return (s64)0x8000000000000000ull;
    return (s64)truncl(v);
}

s32 rt_fist32t(f80 v) {
    s64 r = rt_fist64t(v);
    return (r > 2147483647LL || r < -2147483648LL) ? (s32)0x80000000 : (s32)r;
}

s16 rt_fist16(s32 v) { return (v > 32767 || v < -32768) ? (s16)0x8000 : (s16)v; }

f80 rt_frndint(CPU *c, f80 v) { return round_rc((c->fcw >> 10) & 3, v); }

void rt_fxam(CPU *c) {
    f80 v = ST(0);
    u16 s = c->fsw & ~0x4700;
    if (signbit(v)) s |= 0x0200;
    switch (fpclassify(v)) {
    case FP_NAN: s |= 0x0100; break;
    case FP_INFINITE: s |= 0x0500; break;
    case FP_ZERO: s |= 0x4000; break;
    case FP_SUBNORMAL: s |= 0x4400; break;
    default: s |= 0x0400; break;
    }
    c->fsw = s;
}

void rt_fbstp(CPU *c, u32 a) {
    s64 v = rt_fist64(c, ST(0));
    u8 *p = (u8 *)(uintptr_t)a;
    u64 m = v < 0 ? (u64)-v : (u64)v;
    for (int k = 0; k < 9; k++) { p[k] = (u8)((m % 10) | ((m / 10 % 10) << 4)); m /= 100; }
    p[9] = v < 0 ? 0x80 : 0;
}

void rt_fnstenv(CPU *c, u32 a) {
    u32 *e = (u32 *)(uintptr_t)a;
    e[0] = 0xffff0000u | c->fcw;
    e[1] = 0xffff0000u | FSW();
    e[2] = 0xffff0000u;            /* tag word: not tracked, all registers valid */
    e[3] = e[4] = e[5] = e[6] = 0;
    c->fcw |= 0x3f;                /* fnstenv masks all exceptions */
}

void rt_fldenv(CPU *c, u32 a) {
    const u32 *e = (const u32 *)(uintptr_t)a;
    c->fcw = (u16)e[0];
    c->fsw = (u16)e[1];
    c->top = (e[1] >> 11) & 7;
}

void rt_fnsave(CPU *c, u32 a) {
    u16 cw = c->fcw;
    rt_fnstenv(c, a);
    for (int k = 0; k < 8; k++) MF80(a + 28 + 10 * k) = ST(k);
    (void)cw;
    c->fcw = 0x37f; c->fsw = 0; c->top = 0;
}

void rt_frstor(CPU *c, u32 a) {
    rt_fldenv(c, a);
    for (int k = 0; k < 8; k++) ST(k) = MF80(a + 28 + 10 * k);
}

/* ------------------------------------------------------------------ startup */
void rt_init(void) {
    /* guest modules are mapped without execute permission: host calls into them fault and
     * h2g_veh runs the recompiled function instead */
    typedef BOOL (WINAPI *SetDEP)(DWORD);
    SetDEP set = (SetDEP)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetProcessDEPPolicy");
    if (set) set(1 /* PROCESS_DEP_ENABLE */ | 2 /* PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION */);
    AddVectoredExceptionHandler(1, h2g_veh);
    cpu_fls = FlsAlloc(release_cpu);
    LOG("recompiled code: %d functions in %d modules\n", guest_dispatch_n, guest_nmodules);
}

/* Linux process entry: argc, argv, NULL, envp, NULL, auxv on the guest stack, then _start */
void rt_start(int argc, char **argv, char **envp, u32 entry) {
    CPU *c = get_cpu();
    int envc = 0;
    while (envp[envc]) envc++;
    u32 words = 1 + argc + 1 + envc + 1 + 2;
    u32 sp = (c->r[4].d - words * 4) & ~15u;
    u32 *w = (u32 *)(uintptr_t)sp;
    *w++ = argc;
    for (int i = 0; i < argc; i++) *w++ = (u32)(uintptr_t)argv[i];
    *w++ = 0;
    for (int i = 0; i < envc; i++) *w++ = (u32)(uintptr_t)envp[i];
    *w++ = 0;
    *w++ = 0; *w++ = 0;            /* AT_NULL */
    c->r[4].d = sp;
    c->r[2].d = 0;                 /* no rtld_fini */
    c->r[5].d = 0;
    GFn f = lookup(entry);
    if (!f) rt_fatal("No recompiled code for the entry point %08x", entry);
    f(c);
    rt_fatal("The game's _start returned");
}
