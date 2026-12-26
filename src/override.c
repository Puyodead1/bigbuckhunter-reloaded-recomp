/* override.c - guest functions of Big Buck Hunter Reloaded replaced with C.
 *
 * The recompiler leaves these functions untranslated and links the ones here in their place. They
 * are named, not addressed: recomp.py has a table per game build (BUILDS) and writes the build's
 * addresses into guest.h as O_<name> (a function replaced here), W_<name> (the original of a
 * wrapped one), C_<name> (a guest function called from here) and A_<name> (a guest address).
 * Guest arguments are on the guest stack (cdecl): ARG(0) is the first. Nothing in the original
 * binary is patched.
 *
 * 1. The HASP dongle. The game talks to two Aladdin/Sentinel HASP keys through a small wrapper
 *    layer over the statically linked Sentinel API. That layer is replaced by a software dongle: login always succeeds, the dongle's memory (feature file 0xFFF2,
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
 *    flags function that cabinet builds compile to 0, in which the mouse aims and its buttons fire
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
    int k = h == A_hasp_handle2;                  /* the game's second handle */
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
void O_hasp_open(CPU *c) { u32 h = ARG(0); if (!h) RET(3); hopen(h); RET(0); }
/* login(h, feature, vendor code, size): 1 if already logged in */
void O_hasp_login_vc(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (HW(h, H_OPEN)) RET(1); hopen(h); RET(0); }
/* read(h, offset, length, buffer, file id) */
void O_hasp_read(CPU *c) {
    u32 h = ARG(0); int e = hcheck(h); if (e) RET(e);
    RET(mem_rw(ARG(1), ARG(2), ARG(3), 0));
}
/* read flag cell n (4 bytes at 4n-4): FF FF FF FF -> 0, 00 00 FF FF -> 1, else 2 */
void O_hasp_read_flag(CPU *c) {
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
void O_hasp_read_cell(CPU *c) {
    u32 h = ARG(0); int e = hcheck(h); if (e) RET(e);
    RET(mem_rw(4 * ARG(1) - 4, 4, ARG(2), 0) ? 9 : 0);
}
/* write(h, offset, length, buffer, file id) */
void O_hasp_write(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    RET(mem_rw(ARG(1), ARG(2), ARG(3), 1) ? 10 : 0);
}
/* write flag cell n: 1 -> 00 00 FF FF, 0 -> FF FF FF FF */
void O_hasp_write_flag(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    static const u8 set[4] = { 0, 0, 0xFF, 0xFF }, clr[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    u32 v = ARG(2);
    if (v > 1) RET(0xFFFFFFFFu);
    RET(mem_rw(4 * ARG(1) - 4, 4, (u32)(uintptr_t)(v ? set : clr), 1) ? 10 : 0);
}
/* write cell n from the varargs (the 4 bytes that follow n on the stack) */
void O_hasp_write_cell(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    RET(mem_rw(4 * ARG(1) - 4, 4, c->r[4].d + 12, 1) ? 10 : 0);
}
/* logout */
void O_hasp_logout(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); HW(h, H_OPEN) = 0; RET(0); }
/* dongle id */
void O_hasp_id(CPU *c) {
    u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11);
    M32(ARG(1)) = HASP_ID;
    RET(0);
}
/* HASP4 memory read: not a HASP4 */
void O_hasp4_read(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_CTX)) RET(11); RET(19); }
/* hasp_decrypt / hasp_encrypt(h, buffer, length): the identity */
void O_hasp_decrypt(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); if (!HW(h, H_CTX)) RET(11); RET(0); }
void O_hasp_encrypt(CPU *c) { u32 h = ARG(0); int e = hcheck(h); if (e) RET(e); if (!HW(h, H_CTX)) RET(11); RET(0); }
/* alive check */
void O_hasp_alive(CPU *c) { u32 h = ARG(0); if (!h) RET(3); if (!HW(h, H_OPEN)) RET(8); RET(0); }
/* dongle noise watchdog (a thread): nothing to watch */
void O_dongle_watchdog(CPU *c) { RET(0); }
/* ReInitAladdinDongles(reset usb): the handles never go bad */
void O_dongle_reinit(CPU *c) { RET(0); }

/* ------------------------------------------------------------------ data files */

/* ReadEncryptedFile(path, &buf, &len, add_terminator, use_dongle) -> plain read
 * (read_file(path, &buf, &len, malloc, free, add_terminator)) */
void O_read_encrypted(CPU *c) {
    u32 path = ARG(0), pbuf = ARG(1), plen = ARG(2), term = ARG(3);
    if (!path || !pbuf || !plen) RET(0xFFFFFFFFu);
    M32(pbuf) = 0;
    u32 r = gcall(c, C_read_file, 6, path, pbuf, plen, A_malloc, A_free, term);
    RET((s32)r < 0 ? 0xFFFFFFFFu : 0);
}

/* FileTestInit(dir): only the file tables are set up; the eFileMaps list digests of the
 * encrypted files, which are not installed */
void O_filetest_init(CPU *c) {
    if (!M32(A_filetest_ready)) {
        gcall(c, C_table_init, 4, A_filetest_t1, 0u, A_filetest_fn1, A_free);
        gcall(c, C_table_init, 4, A_filetest_t2, 0u, A_filetest_fn2, A_free);
        gcall(c, C_table_init, 4, A_filetest_t3, 100000u, A_filetest_fn3, A_free);
        gcall(c, C_table_init, 4, A_filetest_t4, 0u, A_filetest_fn4, A_free);
        gcall(c, C_list_init, 1, A_filetest_list);
        gcall(c, C_list_setup, 3, A_filetest_list, A_filetest_fn5, A_free);
        M32(A_filetest_ready) = 1;
        gcall(c, C_filetest_init_done, 0);
    }
    VLOG("FileTestInit(%s): eFileMaps not loaded (data installed decrypted)\n", (const char *)(uintptr_t)ARG(0));
    RET(0);
}

/* FileTest(path, data, size): no eFileMap entry (-2), which the readers ignore */
void O_filetest(CPU *c) { RET(ARG(0) ? 0xFFFFFFFEu : 0xFFFFFFFFu); }

/* ------------------------------------------------------------------ ptrace guardian */
/* Guardian(log): the child side of the fork: record our pid, no parent to watch, return 1 */
void O_guardian(CPU *c) {
    M32(A_guardian_pid) = (u32)GetCurrentProcessId();    /* the guardian's own pid */
    M32(A_fork_pid) = 0;                        /* pid: fork() returned 0 in the child */
    RET(1);
}

/* ------------------------------------------------------------------ input */
/* development flags: 8 = mouse instead of IR guns (also skips the guns' connected checks);
 * 0x10 = no setup wizard (gun calibration, monitor latency, colour) and no online sync at boot */
void O_dev_flags(CPU *c) { RET(0x18); }

/* cmgr_thread_main: no USB guns to find; flag the thread as stopped so shutdown doesn't wait */
void O_gun_thread(CPU *c) { M32(A_gun_thread_stopped) = 1; RET(0); }

/* the developers' free camera, run each frame while a mouse button is held: left turns the hunt
 * camera, right moves it in and out, middle slides it, and it then stays off its scripted path.
 * The cabinet's guns never reach it; with the mouse aiming it gets in the way. */
void O_free_camera(CPU *c) { RET(0); }

/* InputMapSetup: the game's mappings, then keys for the I/O board's buttons. Channels below 0x143
 * are SDL keysyms (the game's SDL input device); each key feeds the same logical channels as the
 * board input it stands for (RIO 336..341). */
void O_input_map_setup(CPU *c) {
    W_input_map_setup(c);                      /* pops the return address */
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
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) gcall(c, C_input_map_add, 2, map[i].key, map[i].ch);
    LOG("input: %u mappings (keys for coin, start, test, volume added)\n", M32(A_input_map_count));
    c->r[0].d = ret;
}
