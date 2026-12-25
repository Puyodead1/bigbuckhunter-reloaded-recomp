/* profile.c - a sampling profiler for the game thread (BBHR_PROFILE=1).
 * A helper thread stops the game thread about once a millisecond and records where it is: the
 * instruction pointer and, when that is outside bbhr.exe (a driver, a kernel wait), the nearest
 * return address into bbhr.exe on its stack, so a wait is charged to the code that waits.
 * profile.txt (in the game folder) lists the samples by address, most first; map the addresses
 * to the exe's symbols (nm) to get recompiled guest functions F_<addr> and runtime functions. */
#include "lx.h"
#include <psapi.h>
#include <stdint.h>
typedef uint32_t u32;

#define PN 65536
static struct { u32 ip, ret; u32 n; } prof[PN];
static volatile LONG prof_total, prof_on;
static HANDLE prof_thread_h;
static u32 exe_lo, exe_hi;

static void prof_add(u32 ip, u32 ret) {
    u32 h = ((ip * 2654435761u) ^ (ret * 40503u)) & (PN - 1);
    for (int k = 0; k < 64; k++, h = (h + 1) & (PN - 1)) {
        if (prof[h].n && (prof[h].ip != ip || prof[h].ret != ret)) continue;
        prof[h].ip = ip; prof[h].ret = ret; prof[h].n++;
        return;
    }
}

static DWORD WINAPI prof_loop(void *arg) {
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    while (prof_on) {
        Sleep(1);
        if (SuspendThread(prof_thread_h) == (DWORD)-1) break;
        CONTEXT ctx;
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(prof_thread_h, &ctx)) {
            u32 ip = ctx.Eip, ret = 0;
            if (ip < exe_lo || ip >= exe_hi) {
                /* outside the exe: find the innermost return address into it */
                MEMORY_BASIC_INFORMATION mi;
                u32 sp = ctx.Esp;
                if (VirtualQuery((void *)(uintptr_t)sp, &mi, sizeof mi) && mi.State == MEM_COMMIT) {
                    u32 end = (u32)(uintptr_t)mi.BaseAddress + (u32)mi.RegionSize;
                    for (u32 a = sp; a + 4 <= end && a < sp + 16384; a += 4) {
                        u32 v = *(u32 *)(uintptr_t)a;
                        if (v >= exe_lo && v < exe_hi) { ret = v; break; }
                    }
                }
            }
            prof_add(ip, ret);
            InterlockedIncrement(&prof_total);
        }
        ResumeThread(prof_thread_h);
    }
    return 0;
}

/* called on the game thread before the game starts */
void prof_start(void) {
    if (!lx_env_int("PROFILE", 0)) return;
    MODULEINFO mi;
    GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(NULL), &mi, sizeof mi);
    exe_lo = (u32)(uintptr_t)mi.lpBaseOfDll;
    exe_hi = exe_lo + mi.SizeOfImage;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &prof_thread_h,
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, 0);
    prof_on = 1;
    CloseHandle(CreateThread(NULL, 0, prof_loop, NULL, 0, NULL));
    LOG("profiling the game thread\n");
}

static int prof_cmp(const void *a, const void *b) {
    u32 x = ((const u32 *)a)[2], y = ((const u32 *)b)[2];
    return x < y ? 1 : x > y ? -1 : 0;
}

/* called at exit */
void prof_dump(void) {
    if (!prof_on) return;
    prof_on = 0;
    Sleep(5);
    qsort(prof, PN, sizeof prof[0], prof_cmp);
    char p[MAX_PATH];
    snprintf(p, sizeof p, "%s\\profile.txt", lx_game_dir);
    FILE *f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "# %ld samples of the game thread; count ip [return address into the exe] module\n", prof_total);
    for (int i = 0; i < PN && prof[i].n; i++) {
        char mod[MAX_PATH] = "bbhr.exe";
        if (prof[i].ip < exe_lo || prof[i].ip >= exe_hi) {
            HMODULE m;
            mod[0] = 0;
            if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   (const char *)(uintptr_t)prof[i].ip, &m)) {
                char full[MAX_PATH];
                GetModuleFileNameA(m, full, sizeof full);
                const char *b = strrchr(full, '\\');
                snprintf(mod, sizeof mod, "%s", b ? b + 1 : full);
            } else snprintf(mod, sizeof mod, "?");
        }
        fprintf(f, "%u %08x %08x %s\n", prof[i].n, prof[i].ip, prof[i].ret, mod);
    }
    fclose(f);
}
