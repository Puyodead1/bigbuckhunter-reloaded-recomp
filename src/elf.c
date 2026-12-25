/* elf.c - sets up the guest program's memory and links it: puts the game's and its libraries'
 * data at their addresses (the tables recomp/image.py built into the exe), binds their imports
 * to the lx_* layer and each other, and provides the dynamic-linker services the game uses
 * (dl_iterate_phdr and _dl_find_object for the C++ unwinder, dladdr, dlopen/dlsym). */
#include "lx.h"
#include "image.h"

typedef ImgPhdr Phdr;

enum { R_386_NONE = 0, R_386_32 = 1, R_386_PC32 = 2, R_386_COPY = 5, R_386_GLOB_DAT = 6,
       R_386_JMP_SLOT = 7, R_386_TLS_DTPMOD32 = 35, R_386_TLS_DTPOFF32 = 36 };
#define STB_LOCAL 0
#define STB_WEAK 2

typedef struct Module {
    const GuestImage *img;
    const char *name;
    uint32_t bias;                 /* load address - link address */
    uint32_t lo, hi;               /* mapped range */
    int tls_id;                    /* dynamic TLS module id, 0: none */
    int is_exe;
} Module;

#ifdef LX_RECOMP
int rt_tls_register(uint32_t image, uint32_t filesz, uint32_t memsz, uint32_t align);
#endif

#define MAX_MODS 8
static Module mods[MAX_MODS];
static int nmods;
static uint32_t exe_entry;

/* ------------------------------------------------------------------------ */
/* global symbol scope: name -> address, first definition wins               */
/* ------------------------------------------------------------------------ */
#define HBITS 16
#define HSIZE (1u << HBITS)
typedef struct { const char *name; void *addr; uint32_t size; Module *mod; } HEnt;
static HEnt *htab;

static uint32_t hname(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) h = (h ^ (unsigned char)*s++) * 16777619u;
    return h;
}
static HEnt *hfind(const char *name, int create) {
    uint32_t i = hname(name) & (HSIZE - 1);
    for (;;) {
        HEnt *e = &htab[i];
        if (!e->name) return create ? e : NULL;
        if (!strcmp(e->name, name)) return e;
        i = (i + 1) & (HSIZE - 1);
    }
}
static void hadd(const char *name, void *addr, uint32_t size, Module *m) {
    HEnt *e = hfind(name, 1);
    if (e->name) return;          /* first definition wins (ELF global scope order) */
    e->name = name; e->addr = addr; e->size = size; e->mod = m;
}
void *lx_lookup(const char *name) {
    HEnt *e = hfind(name, 0);
    return e ? e->addr : NULL;
}

/* trap stubs for imports nobody implements: report the name when called */
static unsigned char *stub_mem;
static int stub_used;
static void __cdecl missing_called(const char *name) {
    LOG("FATAL: the game called %s, which the Windows port does not implement\n", name);
    char msg[256];
    snprintf(msg, sizeof msg, "The game called an unimplemented Linux function:\n\n%s", name);
    MessageBoxA(NULL, msg, LX_TITLE, MB_ICONERROR);
    ExitProcess(3);
}
static void *make_stub(const char *name) {
    if (!stub_mem) stub_mem = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (stub_used + 16 > 65536) return (void *)missing_called;
    unsigned char *p = stub_mem + stub_used;
    stub_used += 16;
    p[0] = 0x68; *(uint32_t *)(p + 1) = (uint32_t)name;                     /* push name */
    p[5] = 0xE8; *(int32_t *)(p + 6) = (int32_t)((uint8_t *)missing_called - (p + 10)); /* call */
    p[10] = 0xCC;
    return p;
}

/* ------------------------------------------------------------------------ */
/* memory                                                                    */
/* ------------------------------------------------------------------------ */
#ifdef LX_RECOMP
#include "cpu.h"                  /* recomp/rt (on the include path) */
const GuestModule *rt_module(const char *name);
extern const LxSym rt_syms[];
void rt_start(int argc, char **argv, char **envp, uint32_t entry) __attribute__((noreturn));
#endif

/* The recompiled code has each module's addresses built in: reserve its range exactly there and
 * fill in its data. Nothing in this memory is executed (it is not executable). */
static Module *map_module(const GuestImage *g) {
    const GuestModule *gm = rt_module(g->name);
    if (!gm || gm->size != g->size || gm->hash != g->hash) {
        LOG("%s: the recompiled code and the built-in data come from different files\n", g->name);
        return NULL;
    }
    uint32_t lo64 = g->lo & ~0xFFFFu;
    uint8_t *base = VirtualAlloc((void *)lo64, g->hi - lo64, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (base != (uint8_t *)lo64) {
        DWORD err = GetLastError();
        MEMORY_BASIC_INFORMATION mbi;
        LOG("cannot reserve %s's memory at %#x (error %lu)\n", g->name, g->lo, err);
        for (uint32_t a = lo64; a < g->hi && VirtualQuery((void *)a, &mbi, sizeof mbi);
             a = (uint32_t)mbi.BaseAddress + mbi.RegionSize)
            if (mbi.State != MEM_FREE)
                LOG("  %08x..%08x in use (allocation %08x, type %#lx)\n", (uint32_t)mbi.BaseAddress,
                    (uint32_t)mbi.BaseAddress + (uint32_t)mbi.RegionSize, (uint32_t)mbi.AllocationBase, mbi.Type);
        return NULL;
    }
    for (int i = 0; i < g->nchunks; i++)
        memcpy((void *)g->chunks[i].vaddr, g->data + g->chunks[i].offset, g->chunks[i].size);

    Module *m = &mods[nmods++];
    memset(m, 0, sizeof *m);
    m->img = g; m->name = g->name; m->is_exe = g->is_exe;
    m->bias = g->bias; m->lo = g->lo; m->hi = g->hi;
    if (m->is_exe) exe_entry = g->entry;
#ifdef LX_RECOMP
    if (g->has_tls) m->tls_id = rt_tls_register(g->tls_image, g->tls_filesz, g->tls_memsz, g->tls_align);
#endif
    VLOG("mapped %-16s at %#010x-%#010x (%d symbols, %d bindings)\n", g->name, m->lo, m->hi, g->nsyms, g->nrels);
    return m;
}

/* default (non-hidden) symbol versions first, so a name with several versions resolves to the
 * one ld.so would bind an unversioned reference to */
static void add_module_symbols(Module *m) {
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < m->img->nsyms; i++) {
            const ImgSym *s = &m->img->syms[i];
            if (s->hidden == pass) hadd(s->name, (void *)s->addr, s->size, m);
        }
}

static void add_layer_symbols(const LxSym *t) {
    for (; t->name; t++) hadd(t->name, t->addr, 0, NULL);
}

static int unresolved_count;

static uint32_t resolve(Module *m, const ImgRel *r) {
    if (r->bind == STB_LOCAL || !r->name)
        return r->value + m->bias;
    HEnt *e = hfind(r->name, 0);
    if (e) return (uint32_t)e->addr;
    if (r->defined) return r->value + m->bias;
    if (r->bind == STB_WEAK) return 0;
    if (lx_verbose) LOG("unresolved import %s (%s)\n", r->name, m->name);
    unresolved_count++;
    void *st = make_stub(r->name);
    hadd(r->name, st, 0, NULL);
    return (uint32_t)st;
}

/* data the executable copies out of a library (R_386_COPY): stdin/stdout/stderr,
 * __tzname. The executable's copy then becomes the definition for everyone. */
static void *copy_source(const char *name, uint32_t *size) {
    extern void *lx_copy_source(const char *name, uint32_t *size);
    void *p = lx_copy_source(name, size);
    if (p) return p;
    for (int i = 0; i < nmods; i++) {
        if (mods[i].is_exe) continue;
        const GuestImage *g = mods[i].img;
        for (int k = 0; k < g->nsyms; k++)
            if (!strcmp(g->syms[k].name, name)) { *size = g->syms[k].size; return (void *)g->syms[k].addr; }
    }
    return NULL;
}

static void bind_module(Module *m) {
    const GuestImage *g = m->img;
    for (int n = 0; n < g->nrels; n++) {
        const ImgRel *r = &g->rels[n];
        uint32_t *P = (uint32_t *)r->where;
        switch (r->type) {
        case R_386_NONE: break;
        case R_386_32: *P += resolve(m, r); break;
        case R_386_PC32: *P += resolve(m, r) - (uint32_t)P; break;
        case R_386_GLOB_DAT:
        case R_386_JMP_SLOT: *P = resolve(m, r); break;
        /* general-dynamic TLS (libstdc++, libgcc_s): {module id, offset} pairs for ___tls_get_addr.
         * Only module-local TLS symbols are used, so the symbol's module is this one. */
        case R_386_TLS_DTPMOD32: *P = (uint32_t)m->tls_id; break;
        case R_386_TLS_DTPOFF32: if (r->name) *P += r->value; break;
        case R_386_COPY: {
            uint32_t size = r->size, srcsz = size;
            void *src = copy_source(r->name, &srcsz);
            if (src) memcpy(P, src, size < srcsz || !srcsz ? size : srcsz);
            else LOG("COPY relocation for %s has no source\n", r->name);
            break;
        }
        default:
            LOG("unsupported relocation type %u in %s\n", r->type, m->name);
        }
    }
}

int elf_load_all(void) {
    htab = calloc(HSIZE, sizeof *htab);
    /* the game, then its NEEDED libraries in ld.so's search order (libstdc++, libgcc_s: part of the
     * cabinet's OS, recompiled with the game); initialisers run in reverse, dependencies first.
     * OpenSSL (native, ssl.c), libcsv's one function the game uses, SDL, GLU, GL, X11, libc, libm,
     * pthread and libdl are this layer. */
    for (const GuestImage *g = guest_images; g->name; g++)
        if (!map_module(g)) return -1;
    if (!nmods || !mods[0].is_exe) { LOG("no program image\n"); return -1; }
    Module *game = &mods[0];
    /* scope order mirrors ld.so: the executable, then its NEEDED libraries
     * (SDL/GL/GLU/X11/pthread/c/dl/m are this layer), then theirs. */
#ifdef LX_RECOMP
    add_layer_symbols(rt_syms);           /* longjmp: restores recompiled-code state */
#endif
    add_module_symbols(game);
    add_layer_symbols(lx_syms_sdl);
    add_layer_symbols(lx_syms_gl);
    add_layer_symbols(lx_syms_x11);
    add_layer_symbols(lx_syms_pthread);
    add_layer_symbols(lx_syms_libc);
    add_layer_symbols(lx_syms_io);
    add_layer_symbols(lx_syms_wchar);
    add_layer_symbols(lx_syms_locale);
    add_layer_symbols(lx_syms_net);
    add_layer_symbols(lx_syms_dl);
    add_layer_symbols(lx_syms_glibc);
    add_layer_symbols(lx_syms_ssl);
    for (int i = 1; i < nmods; i++) add_module_symbols(&mods[i]);

    for (int i = 0; i < nmods; i++) bind_module(&mods[i]);
    if (unresolved_count) LOG("%d imports have no implementation (they abort if called)\n", unresolved_count);
    return 0;
}

void elf_run_inits(void) {
    /* dependencies first: libgcc_s, then libstdc++. The game's own _init runs from
     * __libc_start_main, like on Linux. */
    for (int i = nmods - 1; i >= 1; i--) {
        const GuestImage *g = mods[i].img;
        if (g->init) ((void (*)(int, char **, char **))g->init)(0, NULL, lx_environ);
        if (g->init_array)
            for (uint32_t k = 0; k < g->init_arraysz / 4; k++) {
                uint32_t fn = ((uint32_t *)g->init_array)[k];
                if (fn && fn != 0xFFFFFFFF) ((void (*)(void))fn)();
            }
    }
}

/* the game's _start, which builds nothing itself: rt_start gives it a Linux entry stack
 * (argc, argv, envp, auxv) and it calls our __libc_start_main */
void elf_start(int argc, char **argv) {
    rt_start(argc, argv, lx_environ, exe_entry);
}

/* ------------------------------------------------------------------------ */
/* libdl                                                                     */
/* ------------------------------------------------------------------------ */
struct lx_dl_phdr_info { uint32_t dlpi_addr; const char *dlpi_name; const Phdr *dlpi_phdr; uint16_t dlpi_phnum; };

static int __cdecl lx_dl_iterate_phdr(int (*cb)(struct lx_dl_phdr_info *, size_t, void *), void *data) {
    int r = 0;
    for (int i = 0; i < nmods && !r; i++) {
        struct lx_dl_phdr_info info = { mods[i].bias, mods[i].is_exe ? "" : mods[i].name,
                                        mods[i].img->phdrs, (uint16_t)mods[i].img->nphdrs };
        r = cb(&info, sizeof info, data);
    }
    return r;
}

/* glibc 2.35+: the unwinder in libgcc_s finds a PC's .eh_frame_hdr with this instead of
 * dl_iterate_phdr. i386 layout: flags (u64), map start, map end, link map, eh_frame, eh_dbase
 * (the GOT, for DW_EH_PE_datarel), padding, 7 reserved u64. */
static int lx_link_map_dummy[8];
static int __cdecl lx_dl_find_object(void *pc, uint32_t *res) {
    uint32_t a = (uint32_t)pc;
    for (int i = 0; i < nmods; i++) {
        Module *m = &mods[i];
        if (a < m->lo || a >= m->hi) continue;
        memset(res, 0, 96);
        res[2] = m->lo; res[3] = m->hi;
        res[4] = (uint32_t)lx_link_map_dummy;
        res[5] = m->img->eh_frame_hdr;
        res[6] = m->img->pltgot;
        return 0;
    }
    return -1;
}

int elf_addr_info(void *addr, const char **modname, const char **symname, void **symaddr, void **modbase) {
    uint32_t a = (uint32_t)addr;
    for (int i = 0; i < nmods; i++) {
        Module *m = &mods[i];
        if (a < m->lo || a >= m->hi) continue;
        const char *best = NULL; uint32_t bestv = 0;
        for (int k = 0; k < m->img->nsyms; k++) {
            const ImgSym *s = &m->img->syms[k];
            if (s->type != 2 /* FUNC */) continue;
            if (s->addr <= a && s->addr > bestv) { bestv = s->addr; best = s->name; }
        }
        if (modname) *modname = m->name;
        if (symname) *symname = best;
        if (symaddr) *symaddr = (void *)bestv;
        if (modbase) *modbase = (void *)m->lo;
        return 1;
    }
    return 0;
}

typedef struct { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; } LxDlInfo;
static int __cdecl lx_dladdr(void *addr, LxDlInfo *info) {
    const char *mn, *sn; void *sa, *mb;
    if (!elf_addr_info(addr, &mn, &sn, &sa, &mb)) return 0;
    info->dli_fname = mn; info->dli_fbase = mb; info->dli_sname = sn; info->dli_saddr = sa;
    return 1;
}

static const char *dl_err;
static int dl_handle_dummy;
static void *__cdecl lx_dlopen(const char *file, int mode) {
    (void)mode;
    VLOG("dlopen(%s)\n", file ? file : "NULL");
    if (!file) return &dl_handle_dummy;
    if (!strncmp(file, "libGL", 5) || strstr(file, "libGL.so") || strstr(file, "libglut")) return &dl_handle_dummy;
    for (int i = 0; i < nmods; i++) if (strstr(file, mods[i].name)) return &mods[i];
    dl_err = "shared object not found (Windows port)";
    LOG("dlopen(%s) refused\n", file);
    return NULL;
}
static void *__cdecl lx_dlsym(void *h, const char *name) {
    (void)h;
    void *p = lx_lookup(name);
    if (!p && name[0] == 'g' && name[1] == 'l') p = gl_get_proc(name);
    VLOG("dlsym(%s) = %p\n", name, p);
    if (!p) dl_err = "symbol not found";
    return p;
}
static int __cdecl lx_dlclose(void *h) { (void)h; return 0; }
static char *__cdecl lx_dlerror(void) { const char *e = dl_err; dl_err = NULL; return (char *)e; }

const LxSym lx_syms_dl[] = {
    LXSYM("dl_iterate_phdr", lx_dl_iterate_phdr),
    LXSYM("_dl_find_object", lx_dl_find_object),
    LXSYM("dladdr", lx_dladdr),
    LXSYM("dlopen", lx_dlopen),
    LXSYM("dlsym", lx_dlsym),
    LXSYM("dlclose", lx_dlclose),
    LXSYM("dlerror", lx_dlerror),
    { 0, 0 }
};
