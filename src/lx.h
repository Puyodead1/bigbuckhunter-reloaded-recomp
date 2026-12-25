/* lx.h - shared declarations for the native Windows port of Big Buck Hunter Reloaded.
 *
 * bbhr.exe is the game statically recompiled to C (recomp/), together with the libraries it
 * links against (libstdc++, libgcc_s). OpenSSL is native (ssl.c). The original files are mapped
 * as data only, at the addresses the code was recompiled for. Their imports resolve to the
 * lx_* functions here, which implement the glibc / pthread / SDL 1.2 / GL / GLX / X11 ABI the
 * game was built against on top of Win32, WGL and waveOut.
 */
#ifndef LX_H
#define LX_H

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LX_TITLE "Big Buck Hunter Reloaded"

/* ---- logging ---------------------------------------------------------- */
extern int lx_verbose;                   /* BBHR_VERBOSE: 1 = paths/ioctls, 2 = more */
void lx_log(const char *fmt, ...) __attribute__((format(gnu_printf, 1, 2)));
#define LOG(...)  lx_log(__VA_ARGS__)
#define VLOG(...) do { if (lx_verbose) lx_log(__VA_ARGS__); } while (0)

/* ---- exported symbol tables ------------------------------------------- */
typedef struct { const char *name; void *addr; } LxSym;
#define LXSYM(n, f) { n, (void *)(f) }
extern const LxSym lx_syms_libc[], lx_syms_io[], lx_syms_wchar[], lx_syms_locale[],
                   lx_syms_pthread[], lx_syms_net[], lx_syms_gl[], lx_syms_sdl[],
                   lx_syms_x11[], lx_syms_dl[], lx_syms_glibc[], lx_syms_ssl[];

/* ---- loader (elf.c) ---------------------------------------------------- */
void *lx_lookup(const char *name);       /* global symbol scope */
int   elf_load_all(void);
void  elf_run_inits(void);
void  elf_start(int argc, char **argv) __attribute__((noreturn));
int   elf_addr_info(void *addr, const char **mod, const char **sym, void **symaddr, void **modbase);

/* ---- Linux errno values used by the layer ------------------------------ */
#define LX_EPERM 1
#define LX_ENOENT 2
#define LX_ESRCH 3
#define LX_EINTR 4
#define LX_EIO 5
#define LX_EBADF 9
#define LX_ECHILD 10
#define LX_EAGAIN 11
#define LX_ENOMEM 12
#define LX_EACCES 13
#define LX_EBUSY 16
#define LX_EEXIST 17
#define LX_ENOTDIR 20
#define LX_EISDIR 21
#define LX_EINVAL 22
#define LX_ENOTTY 25
#define LX_ENOSPC 28
#define LX_ESPIPE 29
#define LX_EPIPE 32
#define LX_ERANGE 34
#define LX_EDEADLK 35
#define LX_ENOSYS 38
#define LX_ENOTEMPTY 39
#define LX_ENOTSOCK 88
#define LX_EOPNOTSUPP 95
#define LX_EAFNOSUPPORT 97
#define LX_EADDRINUSE 98
#define LX_EADDRNOTAVAIL 99
#define LX_ENETUNREACH 101
#define LX_ECONNABORTED 103
#define LX_ECONNRESET 104
#define LX_ENOBUFS 105
#define LX_EISCONN 106
#define LX_ENOTCONN 107
#define LX_ETIMEDOUT 110
#define LX_ECONNREFUSED 111
#define LX_EHOSTUNREACH 113
#define LX_EALREADY 114
#define LX_EINPROGRESS 115
int *lx_errno_location(void);
#define LX_ERRNO (*lx_errno_location())
int lx_errno_from_win32(DWORD e);
int lx_errno_from_crt(int e);

/* ---- paths (io.c) ------------------------------------------------------ */
#define LX_PATH_READ  0
#define LX_PATH_WRITE 1          /* modify: copy-up from the read-only original */
#define LX_PATH_CREATE 2         /* create/truncate: no copy-up */
/* translate a Linux path to a Windows path (UTF-8, backslashes). Returns 0 on success. */
int lx_path(const char *lpath, char *out, size_t outsz, int mode);
#define LX_GAME_ROOT "/pm"                 /* the cabinet's game partition = the exe's folder */
#define LX_GAME_ROOT_LEN 3
extern char lx_cwd[512];
extern char lx_game_dir[MAX_PATH], lx_root_dir[MAX_PATH], lx_user_dir[MAX_PATH],
            lx_overlay_dir[MAX_PATH], lx_base_dir[MAX_PATH];

/* ---- file descriptors (io.c) ------------------------------------------- */
/* fds below LX_SPECIAL_FD_BASE are msvcrt CRT fds; LX_SPECIAL_FD_BASE..1023 are
 * emulated devices and sockets (kept below 1024 so the game's fd_set bitmaps work). */
#define LX_SPECIAL_FD_BASE 600
#define LX_FD_MAX          1024
typedef struct LxFd LxFd;
struct LxFd {
    int kind;                            /* LXFD_* */
    int flags;                           /* Linux O_ flags (O_NONBLOCK) */
    LONG *refs;                          /* shared by dup()ed fds, NULL if unique */
    SOCKET sock;
    void *dev;                           /* device state */
    int (*read)(LxFd *, void *, int);
    int (*write)(LxFd *, const void *, int);
    int (*ioctl)(LxFd *, unsigned long, void *);
    int (*poll)(LxFd *, int events);     /* returns revents now (POLLIN/POLLOUT) */
    void (*close)(LxFd *);
};
enum { LXFD_FREE, LXFD_DEV, LXFD_SOCK, LXFD_PIPE, LXFD_NULL };
LxFd *lx_fd_get(int fd);                 /* special fd or NULL */
int   lx_fd_alloc(LxFd **out);           /* returns fd number */
void  lx_fd_free(int fd);

#define LX_O_ACCMODE  03
#define LX_O_RDONLY   00
#define LX_O_WRONLY   01
#define LX_O_RDWR     02
#define LX_O_CREAT    0100
#define LX_O_EXCL     0200
#define LX_O_NOCTTY   0400
#define LX_O_TRUNC    01000
#define LX_O_APPEND   02000
#define LX_O_NONBLOCK 04000
#define LX_POLLIN  0x001
#define LX_POLLPRI 0x002
#define LX_POLLOUT 0x004
#define LX_POLLERR 0x008
#define LX_POLLHUP 0x010
#define LX_POLLNVAL 0x020

/* ---- devices (dev.c) ---------------------------------------------------- */
int  dev_open(const char *lpath, int flags);   /* -2 = not a device we emulate */
int  dev_exists(const char *lpath);
void dev_key_event(int key, int down);         /* keyboard -> JAMMA board */
void dev_frame(void);                          /* once per frame, main thread */
extern void (*lx_key_hook)(int key, int down);

/* ---- time helpers (libc.c) ---------------------------------------------- */
int64_t lx_now_ns(void);                       /* monotonic (CLOCK_MONOTONIC) */
int64_t lx_realtime_ns(void);                  /* unix epoch */
void lx_sleep_ns(int64_t ns);

/* ---- threads (pthread.c) ------------------------------------------------ */
void lx_thread_init_main(void);
void lx_fpu_init(void);

/* ---- GL (gl.c) and the SDL 1.2 window (sdl.c) --------------------------- */
void *gl_get_proc(const char *name);           /* cdecl-callable GL entry point */
void gl_present_hook_init(int fb_w, int fb_h);
void sdl_pump(void);                           /* window messages -> SDL events */
int  lx_env_int(const char *name, int def);    /* BBHR_<name> */
void prof_start(void);                           /* profile.c: BBHR_PROFILE=1 */
void prof_dump(void);

/* ---- misc --------------------------------------------------------------- */
void lx_exit(int code) __attribute__((noreturn));
int lx_mem_summary(char *out, int n);   /* address space and heap use, one line */
void lx_watch_arm(void);                /* BBHR_WATCH debugging aid */
void lx_vfile_set(const char *lpath, const char *text);   /* a synthetic read-only file (/proc...) */
char *lx_strdup(const char *s);
extern char **lx_environ;
uint32_t *lx_wcs_from_utf8(const char *s);     /* malloc'd UTF-32 string */

#endif
