/* override.c - guest functions of Big Buck Hunter Reloaded 10.22 replaced with C.
 *
 * The recompiler leaves these addresses untranslated (recomp.py, BUILDS) and links the F_<addr>
 * functions here in their place. Guest arguments are on the guest stack (cdecl): ARG(0) is the
 * first. Nothing in the original binary is patched.
 *
 * 1. The HASP dongle. The game talks to two Aladdin/Sentinel HASP keys through a small wrapper
 *    layer (0x82ED000-0x82EE300) over the statically linked Sentinel API. That layer is replaced
 *    by a software dongle: login always succeeds, the dongle's memory (feature file 0xFFF2,
 *    serial, cabinet type, region, setup state) is a 4 KB image kept in pmuser, and
 *    hasp_encrypt/hasp_decrypt are the identity. The Sentinel library itself is never reached.
 *    The game derives its own file keys from dongle answers; with the identity transform those
 *    keys are still consistent for everything the game encrypts and decrypts itself (saves,
 *    audits). The dongle watchdog thread has nothing to watch.
 *
 * 2. Encrypted data files. The cabinet's scripts, scenes and configs are AES-encrypted with keys
 *    from the dongle. This build is installed with those files already decrypted, so the
 *    encrypted-file reader reads them as plain files, and the eFileMaps (lists of files with
 *    SHA-1 digests of the encrypted bytes) are not loaded.
 *
 * 3. The ptrace guardian. main() forks; the parent watches the child with ptrace and the game runs
 *    in the child. Here there is one process: the guardian answers as the child would.
 *
 * 4. Input. The cabinet has two IR-camera guns (FTDI serial over USB) and a RIO I/O board for
 *    coins, start, test and volume. The game keeps a development mode, selected by bit 8 of a
 *    flags function that this build compiles to 0, in which the mouse aims and its buttons fire
 *    and pump; that bit is set here and the USB gun scanner is not started. The I/O board's
 *    buttons get keyboard keys added to the game's own input mapping table.
 */
#include "cpu.h"
#include "guest.h"
#include "lx.h"

#define ARG(n)  M32(c->r[4].d + 4 + 4 * (n))
#define RET(v)  do { c->r[0].d = (u32)(v); c->r[4].d += 4; return; } while (0)

/* call a recompiled guest function (cdecl) from here */
static u32 gcall(CPU *c, GFn f, int n, ...) {
    va_list ap;
    u32 a[8];
    va_start(ap, n);
    for (int i = 0; i < n; i++) a[i] = va_arg(ap, u32);
    va_end(ap);
    for (int i = n - 1; i >= 0; i--) { c->r[4].d -= 4; M32(c->r[4].d) = a[i]; }
    c->r[4].d -= 4; M32(c->r[4].d) = 0;        /* return address */
    f(c);                                      /* pops the return address */
    c->r[4].d += 4 * n;
    return c->r[0].d;
}

/* ------------------------------------------------------------------ software dongle */
/* the wrapper's handle: {type (0 HASP4, 1/2 HASP HL), logged in, context, vendor code, error} */
enum { H_TYPE, H_OPEN, H_CTX, H_VC, H_ERR };
#define HW(h, k) M32((h) + 4 * (k))

#define DONGLE_FILE "/pm/g6/bbh2019/pmuser/dongle.bin"
#define DONGLE_SIZE 4096
#define HASP_ID 100000001u

static u8 dmem[DONGLE_SIZE];
static int dmem_loaded;
static SRWLOCK dlock = SRWLOCK_INIT;
static u8 hctx[2][32];                         /* contexts handed out by open */

static void dongle_load(void) {
    if (dmem_loaded) return;
    dmem_loaded = 1;
    memset(dmem, 0xFF, sizeof dmem);           /* blank HASP memory reads as 0xFF here */
    char p[MAX_PATH];
    if (!lx_path(DONGLE_FILE, p, sizeof p, LX_PATH_READ)) {
        FILE *f = fopen(p, "rb");
        if (f) { size_t n = fread(dmem, 1, sizeof dmem, f); fclose(f); if (n) { VLOG("dongle: %s\n", p); return; } }
    }
    /* a new dongle: offline cabinet (offset 4: 1), factory setup done (offset 57: 1, which the
     * attract screen checks), serial 0; country code (59) stays 0xFF, which the game reads as 0 */
    dmem[4] = 1;
    dmem[57] = 1;
    memset(dmem + 60, 0, 4);
    LOG("dongle: new software dongle\n");
}

static void dongle_save(void) {
    char p[MAX_PATH];
    if (lx_path(DONGLE_FILE, p, sizeof p, LX_PATH_CREATE)) return;
    FILE *f = fopen(p, "wb");
    if (!f) { LOG("dongle: cannot write %s\n", p); return; }
    fwrite(dmem, 1, sizeof dmem, f);
    fclose(f);
}

/* status checks shared by the wrapper functions: 3 = no handle, 8 = not logged in */
static int hcheck(u32 h) {
    if (!h) return 3;
    if (!HW(h, H_OPEN)) return 8;
    return 0;
}

static void hopen(u32 h) {
    int k = h == 0x09232AB4u;                  /* the game's second handle */
    HW(h, H_TYPE) = 1;
    HW(h, H_OPEN) = 1;
    HW(h, H_CTX) = (u32)(uintptr_t)hctx[k];
    HW(h, H_VC) = 0;
    HW(h, H_ERR) = 0;
}

static int mem_rw(u32 off, u32 len, u32 buf, int write) {
    if (off >= DONGLE_SIZE || len > DONGLE_SIZE - off) return 9;
    AcquireSRWLockExclusive(&dlock);
    dongle_load();
    if (write) { memcpy(dmem + off, (void *)(uintptr_t)buf, len); dongle_save(); }
    else memcpy((void *)(uintptr_t)buf, dmem + off, len);
    ReleaseSRWLockExclusive(&dlock);
    return 0;
}

/* open(h, type, vendor code, size) */
void F_082ed260(CPU *c) { u32 h = ARG(0); if (!h) RET(3); hopen(h); RET(0); }
/* login(h, feature, vendor code, size): 1 if already logged in */
void F_082ed480(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (HW(h, H_OPEN)) RET(1); hopen(h); RET(0); }
/* read(h, offset, length, buffer, file id) */
void F_082ed5a0(CPU *c) {
    u32 h = ARG(0); int e = hcheck(h); if (e) RET(e);
    RET(mem_rw(ARG(1), ARG(2), ARG(3), 0));
}
/* read flag cell n (4 bytes at 4n-4): FF FF FF FF -> 0, 00 00 FF FF -> 1, else 2 */
void F_082ed6a0(CPU *c) {
    u32 h = ARG(0); int e = hcheck(h); if (e) RET(e);
    u8 v[4];
    if (mem_rw(4 * ARG(1) - 4, 4, (u32)(uintptr_t)v, 0)) RET(9);
    u32 r = 2;
    if (v[0] == 0xFF && v[1] == 0xFF && v[2] == 0xFF && v[3] == 0xFF) r = 0;
    else if (!v[0] && !v[1] && v[2] == 0xFF && v[3] == 0xFF) r = 1;
    M32(ARG(2)) = r;
    c->r[2].d = 0;
    RET(0);
}
/* read cell n (4 bytes at 4n-4) into buffer */
void F_082ed7d0(CPU *c) {
    u32 h = ARG(0); int e = hcheck(h); if (e) RET(e);
    RET(mem_rw(4 * ARG(1) - 4, 4, ARG(2), 0) ? 9 : 0);
}
/* write(h, offset, length, buffer, file id) */
void F_082ed850(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    RET(mem_rw(ARG(1), ARG(2), ARG(3), 1) ? 10 : 0);
}
/* write flag cell n: 1 -> 00 00 FF FF, 0 -> FF FF FF FF */
void F_082ed930(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    static const u8 set[4] = { 0, 0, 0xFF, 0xFF }, clr[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    u32 v = ARG(2);
    if (v > 1) RET(0xFFFFFFFFu);
    RET(mem_rw(4 * ARG(1) - 4, 4, (u32)(uintptr_t)(v ? set : clr), 1) ? 10 : 0);
}
/* write cell n from the varargs (the 4 bytes that follow n on the stack) */
void F_082eda10(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    RET(mem_rw(4 * ARG(1) - 4, 4, c->r[4].d + 12, 1) ? 10 : 0);
}
/* logout */
void F_082eda90(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); HW(h, H_OPEN) = 0; RET(0); }
/* dongle id */
void F_082edbb0(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    M32(ARG(1)) = HASP_ID;
    RET(0);
}
/* HASP4 memory read: not a HASP4 */
void F_082edd80(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11); RET(19); }
/* hasp_decrypt / hasp_encrypt(h, buffer, length): the identity */
void F_082eded0(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); if (!HW(h, H_CTX)) RET(11); RET(0); }
void F_082ee050(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); if (!HW(h, H_CTX)) RET(11); RET(0); }
/* alive check */
void F_082edf40(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_OPEN)) RET(8); RET(0); }
/* dongle noise watchdog (a thread): nothing to watch */
void F_081f5a70(CPU *c) { RET(0); }
/* ReInitAladdinDongles(reset usb): the handles never go bad */
void F_081f57a0(CPU *c) { RET(0); }

/* ------------------------------------------------------------------ data files */
#define J_FREE      0x082063e0u      /* the game's free() and malloc() thunks */
#define J_MALLOC_62 0x081f4a60u

/* ReadEncryptedFile(path, &buf, &len, add_terminator, use_dongle) -> plain read
 * (sub_83739B6(path, &buf, &len, malloc, free, add_terminator)) */
void F_081f4d10(CPU *c) {
    u32 path = ARG(0), pbuf = ARG(1), plen = ARG(2), term = ARG(3);
    if (!path || !pbuf || !plen) RET(0xFFFFFFFFu);
    M32(pbuf) = 0;
    u32 r = gcall(c, F_083739b6, 6, path, pbuf, plen, J_MALLOC_62, J_FREE, term);
    RET((s32)r < 0 ? 0xFFFFFFFFu : 0);
}

/* FileTestInit(dir): only the file tables are set up; the eFileMaps list digests of the
 * encrypted files, which are not installed */
void F_081f9cb0(CPU *c) {
    if (!M32(0x08CCC798u)) {
        gcall(c, F_0836641a, 4, 0x08CCC7C4u, 0u, 0x081f9370u, J_FREE);
        gcall(c, F_0836641a, 4, 0x08CCC7B0u, 0u, 0x081f9380u, J_FREE);
        gcall(c, F_0836641a, 4, 0x08CCC79Cu, 100000u, 0x081f9390u, J_FREE);
        gcall(c, F_0836641a, 4, 0x08CCC784u, 0u, 0x081f93a0u, J_FREE);
        gcall(c, F_083637dd, 1, 0x08CCC7D8u);
        gcall(c, F_083641ce, 3, 0x08CCC7D8u, 0x081f93b0u, J_FREE);
        M32(0x08CCC798u) = 1;
        gcall(c, F_081ed480, 0);
    }
    VLOG("FileTestInit(%s): eFileMaps not loaded (data installed decrypted)\n", (const char *)(uintptr_t)ARG(0));
    RET(0);
}

/* FileTest(path, data, size): no eFileMap entry (-2), which the readers ignore */
void F_081f97b0(CPU *c) { RET(ARG(0) ? 0xFFFFFFFEu : 0xFFFFFFFFu); }

/* ------------------------------------------------------------------ ptrace guardian */
/* Guardian(log): the child side of the fork: record our pid, no parent to watch, return 1 */
void F_083622bd(CPU *c) {
    M32(0x09352A64u) = (u32)GetCurrentProcessId();       /* the guardian's own pid */
    M32(0x09352A60u) = 0;                       /* pid: fork() returned 0 in the child */
    RET(1);
}

/* ------------------------------------------------------------------ input */
/* development flags: 8 = mouse instead of IR guns (also skips the guns' connected checks);
 * 0x10 = no setup wizard (gun calibration, monitor latency, colour) and no online sync at boot */
void F_080cda40(CPU *c) { RET(0x18); }

/* cmgr_thread_main: no USB guns to find; flag the thread as stopped so shutdown doesn't wait */
void F_085225c3(CPU *c) { M32(0x08F750ACu) = 1; RET(0); }

/* the developers' free camera, run each frame while a mouse button is held: left turns the hunt
 * camera, right moves it in and out, middle slides it, and it then stays off its scripted path.
 * The cabinet's guns never reach it; with the mouse aiming it gets in the way. */
void F_0822bb00(CPU *c) { RET(0); }

/* InputMapSetup: the game's mappings, then keys for the I/O board's buttons. Channels below 0x143
 * are SDL keysyms (the game's SDL input device); each key feeds the same logical channels as the
 * board input it stands for (RIO 336..341). */
void G_081359d0(CPU *c);
void F_081359d0(CPU *c) {
    G_081359d0(c);                             /* pops the return address */
    u32 ret = c->r[0].d;
    static const struct { u32 key, ch; } map[] = {
        { '5', 381 }, { '5', 390 },            /* coin 1 (coin drop, menu) */
        { '6', 383 },                          /* coin 2 */
        { '1', 375 }, { '1', 389 },            /* player 1 start (start, menu select) */
        { '2', 376 }, { '2', 389 },            /* player 2 start */
        { 283, 382 }, { 283, 389 },            /* F2: test (operator menu) */
        { 273, 379 }, { 273, 387 },            /* up: volume up, menu up */
        { 274, 380 }, { 274, 388 },            /* down: volume down, menu down */
        { 326, 345 }, { 327, 346 },            /* mouse buttons also fire and pump gun 2 (the game maps them to gun 1 only) */
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) gcall(c, F_081f7790, 2, map[i].key, map[i].ch);
    LOG("input: %u mappings (keys for coin, start, test, volume added)\n", M32(0x08CC3F74u));
    c->r[0].d = ret;
}
