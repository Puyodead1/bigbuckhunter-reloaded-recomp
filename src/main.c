/* main.c - bbhr.exe: the recompiled Big Buck Hunter Reloaded. Sets up the Linux-like
 * environment, puts the program's data at its addresses, and starts the game.
 *
 * Layout: bbhr.exe sits in the game folder, where `game` sat on the cabinet (/pm):
 *   .\g6\bbh2019\...           the cabinet's /pm data (read and written in place)
 *   .\bbhr.log                 log of the last run, only with BBHR_LOG=1
 * The game and its libraries (libstdc++, libgcc_s) are part of the exe: their code was
 * recompiled to C, their data sections were built in (recomp/image.py).
 *
 * Options (not passed to the game): --windowed, --window=WxH, --fullscreen.
 * Other arguments replace the cabinet's own (-n -f<W>x<H> -e -wd).
 */
#include "lx.h"
#include <mmsystem.h>

void lx_log_to_file(const char *path);

static void join(char *out, const char *a, const char *b) {
    char tmp[MAX_PATH * 2];
    snprintf(tmp, sizeof tmp, "%s\\%s", a, b);
    if (!GetFullPathNameA(tmp, MAX_PATH, out, NULL)) strcpy(out, tmp);
}
static int is_file(const char *p) {
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static const char *exc_name(DWORD c) {
    switch (c) {
    case EXCEPTION_ACCESS_VIOLATION: return "access violation";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "illegal instruction";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "integer divide by zero";
    case EXCEPTION_PRIV_INSTRUCTION: return "privileged instruction";
    case EXCEPTION_STACK_OVERFLOW: return "stack overflow";
    case EXCEPTION_BREAKPOINT: return "breakpoint";
    }
    return "exception";
}
static void describe(char *out, size_t n, void *addr) {
    const char *mod = NULL, *sym = NULL; void *sa = NULL, *base = NULL;
    if (elf_addr_info(addr, &mod, &sym, &sa, &base)) {
        if (sym) snprintf(out, n, "%p %s!%s+0x%x", addr, mod, sym, (unsigned)((char *)addr - (char *)sa));
        else snprintf(out, n, "%p %s+0x%x", addr, mod, (unsigned)((char *)addr - (char *)base));
        return;
    }
    HMODULE hm = NULL;
    char name[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           addr, &hm) && hm) {
        GetModuleFileNameA(hm, name, sizeof name);
        const char *b = strrchr(name, '\\');
        snprintf(out, n, "%p %s+0x%x", addr, b ? b + 1 : name, (unsigned)((char *)addr - (char *)hm));
        return;
    }
    snprintf(out, n, "%p", addr);
}
void rt_init(void);
int rt_describe(char *out, int n);

/* A 32-bit process can run out of address space long before memory: a failed malloc then
 * looks like a crash on a null pointer. This says how much is left and in how big a piece. */
int lx_mem_summary(char *out, int n) {
    size_t freeb = 0, big = 0, priv = 0, reserved = 0;
    MEMORY_BASIC_INFORMATION mi;
    for (uintptr_t a = 0x10000; a < 0xFFFF0000u && VirtualQuery((void *)a, &mi, sizeof mi); ) {
        if (mi.State == MEM_FREE) { freeb += mi.RegionSize; if (mi.RegionSize > big) big = mi.RegionSize; }
        else if (mi.State == MEM_RESERVE) reserved += mi.RegionSize;
        else if (mi.Type == MEM_PRIVATE) priv += mi.RegionSize;
        uintptr_t next = (uintptr_t)mi.BaseAddress + mi.RegionSize;
        if (next <= a) break;
        a = next;
    }
    return snprintf(out, n, "memory: %u MB private, %u MB reserved, %u MB free (largest %u MB)\n",
                    (unsigned)(priv >> 20), (unsigned)(reserved >> 20), (unsigned)(freeb >> 20), (unsigned)(big >> 20));
}

/* BBHR_WATCH=page,page,... (hex guest addresses): debugging aid. Guards those pages once the game
 * is running (lx_watch_arm) and logs each guest function that touches them, with the address,
 * once per pair. Finds the code behind a behaviour from the data it reads. */
uint32_t rt_cur_func(void);
uint32_t rt_recent_call(int i);
uint32_t rt_host_to_guest(uintptr_t p);
static uintptr_t watch_pg[8];
static int nwatch;
static __thread uintptr_t watch_rearm;
static LONG WINAPI watch_veh(EXCEPTION_POINTERS *ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        uintptr_t a = ep->ExceptionRecord->ExceptionInformation[1], pg = a & ~(uintptr_t)0xFFF;
        int ours = 0;
        for (int i = 0; i < nwatch; i++) if (watch_pg[i] == pg) ours = 1;
        if (!ours) return EXCEPTION_CONTINUE_SEARCH;
        static uintptr_t eips[8192], img_lo, img_hi;
        static int neips;
        uintptr_t eip = ep->ContextRecord->Eip;
        int seen = 0;
        for (int i = 0; i < neips; i++) if (eips[i] == eip) { seen = 1; break; }
        if (!seen && neips < 8192) {
            eips[neips++] = eip;
            if (!img_lo) {
                HMODULE hm = GetModuleHandleA(NULL);
                IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((char *)hm + ((IMAGE_DOS_HEADER *)hm)->e_lfanew);
                img_lo = (uintptr_t)hm; img_hi = img_lo + nt->OptionalHeader.SizeOfImage;
            }
            /* the recompiled function holding the instruction; inside a C library call, the guest
             * function last entered (roughly its caller) */
            uint32_t fn = (eip >= img_lo && eip < img_hi) ? rt_host_to_guest(eip) : 0;
            int lib = !fn;
            if (!fn) { fn = rt_cur_func(); for (int k = 1; k < 8 && fn < 0x08053000u; k++) fn = rt_recent_call(k); }
            if (!((fn >= 0x081F6000u && fn < 0x081FA000u) || (fn >= 0x082D0000u && fn < 0x082D6000u)))
                LOG("watch: %08x%s %s %08x\n", fn, lib ? " (in a library call)" : "",
                    ep->ExceptionRecord->ExceptionInformation[0] ? "writes" : "reads", (uint32_t)a);
        }
        watch_rearm = pg;
        ep->ContextRecord->EFlags |= 0x100;                 /* single step, then guard again */
        return EXCEPTION_CONTINUE_EXECUTION;
    }    if (code == STATUS_SINGLE_STEP && watch_rearm) {
        DWORD old;
        VirtualProtect((void *)watch_rearm, 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old);
        watch_rearm = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
void lx_watch_arm(void) {
    static int done;
    const char *w = getenv("BBHR_WATCH");
    if (done || !w) return;
    done = 1;
    for (const char *p = w; *p && nwatch < 8; ) {
        char *e; unsigned long v = strtoul(p, &e, 16);
        if (e == p) break;
        watch_pg[nwatch++] = v & ~0xFFFul;
        p = *e ? e + 1 : e;
    }
    AddVectoredExceptionHandler(1, watch_veh);
    for (int i = 0; i < nwatch; i++) {
        DWORD old;
        VirtualProtect((void *)watch_pg[i], 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old);
        LOG("watch: guarding %08x\n", (uint32_t)watch_pg[i]);
    }
}

static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep) {
    static volatile LONG once;
    if (InterlockedExchange(&once, 1)) return EXCEPTION_EXECUTE_HANDLER;
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    char where[300], msg[4096];
    describe(where, sizeof where, er->ExceptionAddress);
    int o = snprintf(msg, sizeof msg, LX_TITLE " crashed: %s (0x%08lx) at %s\n", exc_name(er->ExceptionCode),
                     er->ExceptionCode, where);
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2)
        o += snprintf(msg + o, sizeof msg - o, "  %s address 0x%08lx\n",
                      er->ExceptionInformation[0] == 8 ? "executing" : er->ExceptionInformation[0] ? "writing" : "reading",
                      (unsigned long)er->ExceptionInformation[1]);
    o += snprintf(msg + o, sizeof msg - o,
                  "  eax=%08lx ebx=%08lx ecx=%08lx edx=%08lx esi=%08lx edi=%08lx\n  ebp=%08lx esp=%08lx thread %lu\n",
                  c->Eax, c->Ebx, c->Ecx, c->Edx, c->Esi, c->Edi, c->Ebp, c->Esp, GetCurrentThreadId());
    o += rt_describe(msg + o, sizeof msg - o);
    if (o < (int)sizeof msg) o += lx_mem_summary(msg + o, sizeof msg - o);
    LOG("%s", msg);
    fflush(NULL);
    MessageBoxA(NULL, msg, LX_TITLE, MB_ICONERROR | MB_OK);
    TerminateProcess(GetCurrentProcess(), 3);
    return EXCEPTION_EXECUTE_HANDLER;
}

/* ---- synthetic /proc and /sys files, served from memory (io.c) ---- */
static void write_overlay(const char *lpath, const char *text) { lx_vfile_set(lpath, text); }
static double measure_tsc_mhz(void) {
    LARGE_INTEGER fq, a, b;
    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&a);
    uint64_t t0 = __builtin_ia32_rdtsc();
    Sleep(50);
    QueryPerformanceCounter(&b);
    uint64_t t1 = __builtin_ia32_rdtsc();
    return (double)(t1 - t0) / ((double)(b.QuadPart - a.QuadPart) / fq.QuadPart) / 1e6;
}
static void make_proc_files(void) {
    char cpu[64] = "Intel(R) Core(TM) i5 CPU";
    unsigned max_ext;
    __asm__ volatile("cpuid" : "=a"(max_ext) : "a"(0x80000000) : "ebx", "ecx", "edx");
    if (max_ext >= 0x80000004) {
        unsigned *u = (unsigned *)cpu;
        for (unsigned i = 0; i < 3; i++)
            __asm__ volatile("cpuid" : "=a"(u[i * 4]), "=b"(u[i * 4 + 1]), "=c"(u[i * 4 + 2]), "=d"(u[i * 4 + 3])
                             : "a"(0x80000002 + i));
        cpu[48] = 0;
        char *s = cpu; while (*s == ' ') s++;
        memmove(cpu, s, strlen(s) + 1);
    }
    double mhz = measure_tsc_mhz();
    SYSTEM_INFO si; GetSystemInfo(&si);
    int ncpu = si.dwNumberOfProcessors > 8 ? 8 : (int)si.dwNumberOfProcessors;
    char buf[16384]; int o = 0;
    for (int i = 0; i < ncpu; i++)
        o += snprintf(buf + o, sizeof buf - o,
            "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 58\nmodel name\t: %s\n"
            "stepping\t: 9\ncpu MHz\t\t: %.3f\ncache size\t: 6144 KB\nphysical id\t: 0\nsiblings\t: %d\n"
            "core id\t\t: %d\ncpu cores\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n"
            "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi "
            "mmx fxsr sse sse2 ss ht tm pbe nx constant_tsc pni monitor ssse3 sse4_1 sse4_2\nbogomips\t: %.2f\n"
            "clflush size\t: 64\n\n", i, cpu, mhz, ncpu, i, ncpu, mhz * 2);
    write_overlay("/proc/cpuinfo", buf);
    LOG("cpu: %s, TSC %.1f MHz\n", cpu, mhz);

    MEMORYSTATUSEX ms = { sizeof ms };
    GlobalMemoryStatusEx(&ms);
    unsigned long long tot = ms.ullTotalPhys / 1024, fr = ms.ullAvailPhys / 1024;
    if (tot > 4194304) { fr = fr * 4194304 / tot; tot = 4194304; }   /* report <= 4 GB */
    snprintf(buf, sizeof buf, "MemTotal:     %8llu kB\nMemFree:      %8llu kB\nMemAvailable: %8llu kB\n"
             "Buffers:             0 kB\nCached:              0 kB\nSwapTotal:           0 kB\nSwapFree:            0 kB\n",
             tot, fr, fr);
    write_overlay("/proc/meminfo", buf);
    write_overlay("/proc/net/dev",
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n"
        "  eth0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n");
    write_overlay("/proc/net/route",
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n");
    write_overlay("/proc/net/wireless", "Inter-| sta-|   Quality        |   Discarded packets\n"
                  " face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n");
    snprintf(buf, sizeof buf, "%.2f %.2f\n", GetTickCount64() / 1000.0, GetTickCount64() / 1000.0);
    write_overlay("/proc/uptime", buf);
    write_overlay("/proc/loadavg", "0.00 0.00 0.00 1/50 1000\n");
    write_overlay("/sys/class/dmi/id/bios_vendor", "Windows\n");
    write_overlay("/sys/class/dmi/id/bios_version", "1.0\n");
    write_overlay("/sys/class/dmi/id/bios_date", "01/01/2020\n");
}

#define GAME_STACK (64u << 20)
static int game_argc;
static char **game_argv;
static void start_game(int argc, char **argv) __attribute__((noreturn));
static VOID CALLBACK game_fiber(void *arg) { (void)arg; start_game(game_argc, game_argv); }

int main(int argc, char **argv) {
    char exe[MAX_PATH], *p;
    const char *e;

    SetProcessDPIAware();
    SetUnhandledExceptionFilter(crash_filter);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);

    GetModuleFileNameA(NULL, exe, sizeof exe);
    if ((p = strrchr(exe, '\\'))) *p = 0;
    strcpy(lx_base_dir, exe);

    /* The port writes no files of its own unless asked: BBHR_LOG=1 (or BBHR_VERBOSE) writes
     * bbhr.log (the port's log) and game_output.log (what the game prints to stdout). Started from
     * a terminal, both go to it as well. */
    if ((e = getenv("BBHR_VERBOSE"))) lx_verbose = atoi(e) > 0 ? atoi(e) : 1;
    int want_log = lx_verbose || ((e = getenv("BBHR_LOG")) && *e && strcmp(e, "0"));
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        freopen("CONOUT$", "w", stdout);
        freopen("CONOUT$", "w", stderr);
    } else {
        char out[MAX_PATH];
        join(out, lx_base_dir, "game_output.log");
        if (want_log && freopen(out, "w", stdout)) setvbuf(stdout, NULL, _IOLBF, 4096);
        else freopen("NUL", "w", stdout);
        freopen("NUL", "w", stderr);
    }
    if (want_log) {
        char logp[MAX_PATH];
        join(logp, lx_base_dir, "bbhr.log");
        lx_log_to_file(logp);
    }

    /* /pm is the exe's folder. /proc and /sys are synthetic (in memory); anything else the game
     * writes outside /pm would go to an overlay folder, created only if that ever happens. */
    strcpy(lx_game_dir, lx_base_dir);
    join(lx_overlay_dir, lx_base_dir, "linuxroot");
    strcpy(lx_root_dir, lx_overlay_dir);
    strcpy(lx_user_dir, lx_game_dir);
    LOG("game folder %s\n", lx_game_dir);

    /* the program is the exe (its code recompiled, its data built in); the folder holds the
     * game's assets, g6\ */
    char g6[MAX_PATH];
    join(g6, lx_game_dir, "g6");
    DWORD ga = GetFileAttributesA(g6);
    if (ga == INVALID_FILE_ATTRIBUTES || !(ga & FILE_ATTRIBUTE_DIRECTORY)) {
        char m[1024];
        snprintf(m, sizeof m, "Game data not found (%s).\n\nPut bbhr.exe in the game folder, next to the "
                 "g6 folder.", g6);
        MessageBoxA(NULL, m, LX_TITLE, MB_ICONERROR | MB_OK);
        return 1;
    }
    SetCurrentDirectoryA(lx_game_dir);
    srand(GetTickCount());
    make_proc_files();

    timeBeginPeriod(1);
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    lx_thread_init_main();
    lx_fpu_init();

    /* OPENSSL_ia32cap: libcrypto's PCLMUL, SSSE3, XOP, FMA, SSE4.1/4.2, AES-NI, XSAVE and AVX
     * paths (CPUID.1:ECX bits 1 9 11 12 19 20 25-28) are not recompiled: clear them */
    static char *envv[] = { "HOME=/root", "USER=root", "TERM=linux", "DISPLAY=:0", "LANG=C",
                            "PATH=/usr/local/bin:/bin:/usr/X11R6/bin:/usr/sbin:/sbin:/usr/bin",
                            "OPENSSL_ia32cap=~0x1E181A0200000000", "PWD=/pm", NULL };
    for (int i = 0; envv[i]; i++) _putenv(envv[i]);
    lx_environ = envv;

    rt_init();
    if (elf_load_all() < 0) {
        MessageBoxA(NULL, "Could not set up the game's memory (run with BBHR_LOG=1 for bbhr.log).", LX_TITLE,
                    MB_ICONERROR | MB_OK);
        return 1;
    }
    /* Every guest call is a host call in the recompiled code, so the game needs a deep host stack.
     * The exe's default stack stays small (threads Windows starts before main get that size); the
     * game runs on a fiber with a big stack instead. */
    game_argc = argc;
    game_argv = argv;
    prof_start();
    if (ConvertThreadToFiber(NULL)) {
        void *f = CreateFiberEx(0, GAME_STACK, 0, game_fiber, NULL);
        if (f) SwitchToFiber(f);
    }
    LOG("cannot create the game fiber (error %lu)\n", GetLastError());
    MessageBoxA(NULL, "Could not create the game's stack (run with BBHR_LOG=1 for bbhr.log).", LX_TITLE, MB_ICONERROR | MB_OK);
    return 1;
}

static void start_game(int argc, char **argv) {
    elf_run_inits();

    static char *gargv[64];
    static char res[64];
    int gargc = 0, own = 0;
    gargv[gargc++] = "/pm/game";
    for (int i = 1; i < argc && gargc < 60; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--windowed")) { _putenv("BBHR_WINDOWED=1"); continue; }
        if (!strcmp(a, "--fullscreen")) { _putenv("BBHR_WINDOWED=0"); continue; }
        if (!strncmp(a, "--window=", 9)) { char b[64]; snprintf(b, sizeof b, "BBHR_WINDOW=%s", a + 9); _putenv(b); continue; }
        gargv[gargc++] = argv[i];
        own = 1;
    }
    if (!own) {
        /* the cabinet's command line, at the size the window will have */
        int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
        const char *ws = getenv("BBHR_WINDOW");
        if (ws && sscanf(ws, "%dx%d", &w, &h) == 2) {}
        else if (lx_env_int("WINDOWED", 0)) {
            w = 1360; h = 768;
            char b[64]; snprintf(b, sizeof b, "BBHR_WINDOW=%dx%d", w, h); _putenv(b);
        }
        snprintf(res, sizeof res, "-f%dx%d", w, h);
        gargv[gargc++] = "-n";
        gargv[gargc++] = res;
        gargv[gargc++] = "-e";
        gargv[gargc++] = "-wd";
    }
    gargv[gargc] = NULL;
    LOG("starting game:");
    for (int i = 0; i < gargc; i++) LOG(" %s", gargv[i]);
    LOG("\n");
    elf_start(gargc, gargv);
}
