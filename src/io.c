/* io.c - files, paths, descriptors, stdio, directories, stat, termios, poll/select.
 *
 * Linux paths map onto the game folder:
 *   /pm/...      -> <exe dir>\...        (the cabinet's game folder, read and written in place;
 *                                         the process cwd is /pm)
 *   /dev/null    -> NUL
 *   /...         -> <exe dir>\linuxroot\... (optional stand-ins for OS files), with anything
 *                   the game writes there going to <exe dir>\overlay\... */
#define __USE_MINGW_ANSI_STDIO 1
#include "lx.h"
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <direct.h>
#include <sys/stat.h>

char lx_game_dir[MAX_PATH], lx_root_dir[MAX_PATH], lx_user_dir[MAX_PATH], lx_overlay_dir[MAX_PATH],
     lx_base_dir[MAX_PATH];
char lx_cwd[512] = LX_GAME_ROOT;           /* the guest's current directory */

/* ------------------------------------------------------------------------ */
/* paths                                                                     */
/* ------------------------------------------------------------------------ */
static void to_wide(const char *s, wchar_t *w, int n) { MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n); }

static DWORD attrs_of(const char *p) {
    wchar_t w[MAX_PATH]; to_wide(p, w, MAX_PATH);
    return GetFileAttributesW(w);
}
static void make_parents(const char *p) {
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof tmp, "%s", p);
    for (char *s = tmp + 3; *s; s++) if (*s == '\\') {
        *s = 0;
        wchar_t w[MAX_PATH]; to_wide(tmp, w, MAX_PATH);
        CreateDirectoryW(w, NULL);
        *s = '\\';
    }
}

/* normalize a Linux path: absolute, no "." / ".." / "//" components */
static void normalize(const char *in, char *out, size_t n) {
    char buf[1024];
    if (in[0] == '/') snprintf(buf, sizeof buf, "%s", in);
    else snprintf(buf, sizeof buf, "%s/%s", lx_cwd, in);
    char *parts[128]; int np = 0;
    char *save = NULL;
    for (char *t = strtok_s(buf, "/", &save); t && np < 128; t = strtok_s(NULL, "/", &save)) {
        if (!strcmp(t, ".")) continue;
        if (!strcmp(t, "..")) { if (np) np--; continue; }
        parts[np++] = t;
    }
    size_t o = 0;
    out[0] = 0;
    for (int i = 0; i < np && o + 2 < n; i++) o += snprintf(out + o, n - o, "/%s", parts[i]);
    if (!np) snprintf(out, n, "/");
}

int lx_path(const char *lpath, char *out, size_t outsz, int mode) {
    if (!lpath || !*lpath) { errno = LX_ENOENT; return -1; }
    char np[1024];
    normalize(lpath, np, sizeof np);
    if (!strcmp(np, "/dev/null")) { snprintf(out, outsz, "NUL"); return 0; }

    const char *rest;
    char base[MAX_PATH * 2], over[MAX_PATH * 2];
    /* /pm is the game folder itself (where the exe sits, like `game` on the cabinet), read and
     * written in place: the game keeps its own state in /pm/g6/bbh2019/pmuser */
    if (!strncmp(np, LX_GAME_ROOT, LX_GAME_ROOT_LEN) && (np[LX_GAME_ROOT_LEN] == 0 || np[LX_GAME_ROOT_LEN] == '/')) {
        snprintf(out, outsz, "%s%s", lx_game_dir, np + LX_GAME_ROOT_LEN);
        for (char *s = out; *s; s++) if (*s == '/') *s = '\\';
        if (mode != LX_PATH_READ) make_parents(out);
        VLOG("path %s -> %s\n", lpath, out);
        return 0;
    }
    if (0) {
    } else {
        rest = np;
        snprintf(base, sizeof base, "%s%s", lx_root_dir, strcmp(rest, "/") ? rest : "");
        snprintf(over, sizeof over, "%s%s", lx_overlay_dir, strcmp(rest, "/") ? rest : "");
    }
    for (char *s = base; *s; s++) if (*s == '/') *s = '\\';
    for (char *s = over; *s; s++) if (*s == '/') *s = '\\';

    DWORD oa = attrs_of(over);
    if (mode == LX_PATH_READ) {
        snprintf(out, outsz, "%s", oa != INVALID_FILE_ATTRIBUTES ? over : base);
    } else {
        make_parents(over);
        DWORD ba = attrs_of(base);
        if (mode == LX_PATH_WRITE && oa == INVALID_FILE_ATTRIBUTES && ba != INVALID_FILE_ATTRIBUTES &&
            !(ba & FILE_ATTRIBUTE_DIRECTORY)) {
            wchar_t wb[MAX_PATH], wo[MAX_PATH];
            to_wide(base, wb, MAX_PATH); to_wide(over, wo, MAX_PATH);
            CopyFileW(wb, wo, TRUE);      /* copy-up before modifying */
            SetFileAttributesW(wo, FILE_ATTRIBUTE_NORMAL);
        }
        snprintf(out, outsz, "%s", over);
    }
    VLOG("path %s -> %s\n", lpath, out);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* synthetic files (/proc, /sys): kept in memory; opening one gives the read  */
/* end of a pipe that holds its text, a real CRT descriptor for read/fgets    */
/* ------------------------------------------------------------------------ */
static struct { char path[64]; char *text; } vfiles[24];
static int nvfiles;
void lx_vfile_set(const char *lpath, const char *text) {
    for (int i = 0; i < nvfiles; i++) if (!strcmp(vfiles[i].path, lpath)) { free(vfiles[i].text); vfiles[i].text = _strdup(text); return; }
    if (nvfiles >= 24) return;
    snprintf(vfiles[nvfiles].path, sizeof vfiles[nvfiles].path, "%s", lpath);
    vfiles[nvfiles++].text = _strdup(text);
}
static const char *vfile_find(const char *lpath) {
    if (!lpath || !nvfiles) return NULL;
    char np[1024];
    normalize(lpath, np, sizeof np);
    for (int i = 0; i < nvfiles; i++) if (!strcmp(vfiles[i].path, np)) return vfiles[i].text;
    return NULL;
}
static int vfile_open(const char *text) {
    HANDLE rd, wr;
    DWORD n = (DWORD)strlen(text), done = 0;
    if (!CreatePipe(&rd, &wr, NULL, n + 4096)) { errno = LX_ENOENT; return -1; }
    WriteFile(wr, text, n, &done, NULL);
    CloseHandle(wr);
    int fd = _open_osfhandle((intptr_t)rd, _O_RDONLY | _O_BINARY);
    if (fd < 0) { CloseHandle(rd); errno = LX_ENOENT; }
    return fd;
}

/* ------------------------------------------------------------------------ */
/* special descriptors                                                       */
/* ------------------------------------------------------------------------ */
static LxFd *fdtab[LX_FD_MAX - LX_SPECIAL_FD_BASE];
static CRITICAL_SECTION fd_cs;
static int fd_cs_ready;
static void fd_lock(void) { if (!fd_cs_ready) { InitializeCriticalSection(&fd_cs); fd_cs_ready = 1; } EnterCriticalSection(&fd_cs); }

LxFd *lx_fd_get(int fd) {
    if (fd < LX_SPECIAL_FD_BASE || fd >= LX_FD_MAX) return NULL;
    return fdtab[fd - LX_SPECIAL_FD_BASE];
}
int lx_fd_alloc(LxFd **out) {
    fd_lock();
    for (int i = 0; i < LX_FD_MAX - LX_SPECIAL_FD_BASE; i++) if (!fdtab[i]) {
        fdtab[i] = calloc(1, sizeof(LxFd));
        *out = fdtab[i];
        LeaveCriticalSection(&fd_cs);
        return i + LX_SPECIAL_FD_BASE;
    }
    LeaveCriticalSection(&fd_cs);
    errno = 24; /* EMFILE */
    return -1;
}
void lx_fd_free(int fd) {
    fd_lock();
    LxFd *f = lx_fd_get(fd);
    if (f) { fdtab[fd - LX_SPECIAL_FD_BASE] = NULL; free(f); }
    LeaveCriticalSection(&fd_cs);
}

/* in-process pipes (pollable, unlike CRT pipes) */
typedef struct { CRITICAL_SECTION cs; CONDITION_VARIABLE cv; char buf[65536]; int r, n, readers, writers; } Pipe;
static int pipe_read(LxFd *f, void *b, int len) {
    Pipe *p = f->dev; int got = 0;
    EnterCriticalSection(&p->cs);
    while (!p->n && p->writers) {
        if (f->flags & LX_O_NONBLOCK) { LeaveCriticalSection(&p->cs); errno = LX_EAGAIN; return -1; }
        SleepConditionVariableCS(&p->cv, &p->cs, INFINITE);
    }
    while (got < len && p->n) { ((char *)b)[got++] = p->buf[p->r]; p->r = (p->r + 1) % (int)sizeof p->buf; p->n--; }
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->cs);
    return got;
}
static int pipe_write(LxFd *f, const void *b, int len) {
    Pipe *p = f->dev; int put = 0;
    EnterCriticalSection(&p->cs);
    if (!p->readers) { LeaveCriticalSection(&p->cs); errno = LX_EPIPE; return -1; }
    while (put < len) {
        while (p->n == (int)sizeof p->buf) {
            if (f->flags & LX_O_NONBLOCK) { LeaveCriticalSection(&p->cs); if (put) return put; errno = LX_EAGAIN; return -1; }
            SleepConditionVariableCS(&p->cv, &p->cs, INFINITE);
        }
        p->buf[(p->r + p->n) % (int)sizeof p->buf] = ((const char *)b)[put++];
        p->n++;
    }
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->cs);
    return put;
}
static int pipe_poll_r(LxFd *f, int ev) { Pipe *p = f->dev; return (ev & LX_POLLIN) && (p->n || !p->writers) ? LX_POLLIN : 0; }
static int pipe_poll_w(LxFd *f, int ev) { Pipe *p = f->dev; return (ev & LX_POLLOUT) && p->n < (int)sizeof p->buf ? LX_POLLOUT : 0; }
static void pipe_close_r(LxFd *f) { Pipe *p = f->dev; EnterCriticalSection(&p->cs); p->readers--; WakeAllConditionVariable(&p->cv); LeaveCriticalSection(&p->cs); }
static void pipe_close_w(LxFd *f) { Pipe *p = f->dev; EnterCriticalSection(&p->cs); p->writers--; WakeAllConditionVariable(&p->cv); LeaveCriticalSection(&p->cs); }

static int __cdecl lx_pipe(int fds[2]) {
    Pipe *p = calloc(1, sizeof *p);
    InitializeCriticalSection(&p->cs);
    InitializeConditionVariable(&p->cv);
    p->readers = p->writers = 1;
    LxFd *r, *w;
    fds[0] = lx_fd_alloc(&r);
    fds[1] = lx_fd_alloc(&w);
    r->kind = w->kind = LXFD_PIPE;
    r->dev = w->dev = p;
    r->read = pipe_read; r->poll = pipe_poll_r; r->close = pipe_close_r;
    w->write = pipe_write; w->poll = pipe_poll_w; w->close = pipe_close_w;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* descriptor calls                                                          */
/* ------------------------------------------------------------------------ */
static int crt_flags(int lf) {
    int f = _O_BINARY | _O_NOINHERIT;
    switch (lf & LX_O_ACCMODE) { case LX_O_WRONLY: f |= _O_WRONLY; break; case LX_O_RDWR: f |= _O_RDWR; break; default: f |= _O_RDONLY; }
    if (lf & LX_O_CREAT) f |= _O_CREAT;
    if (lf & LX_O_TRUNC) f |= _O_TRUNC;
    if (lf & LX_O_EXCL) f |= _O_EXCL;
    if (lf & LX_O_APPEND) f |= _O_APPEND;
    return f;
}
static int __cdecl lx_open(const char *path, int flags, ...) {
    int r = dev_open(path, flags);
    if (r != -2) return r;
    char wp[MAX_PATH * 2];
    int write = (flags & LX_O_ACCMODE) != LX_O_RDONLY || (flags & LX_O_CREAT);
    const char *vt = write ? NULL : vfile_find(path);
    if (vt) return vfile_open(vt);
    int pm = !write ? LX_PATH_READ : (flags & LX_O_TRUNC) ? LX_PATH_CREATE : LX_PATH_WRITE;
    if (lx_path(path, wp, sizeof wp, pm)) return -1;
    wchar_t w[MAX_PATH]; to_wide(wp, w, MAX_PATH);
    DWORD a = GetFileAttributesW(w);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) {
        /* Linux lets you open() a directory; give back a harmless descriptor */
        if (write) { errno = LX_EISDIR; return -1; }
        return _wopen(L"NUL", _O_RDONLY | _O_BINARY);
    }
    r = _wopen(w, crt_flags(flags), _S_IREAD | _S_IWRITE);
    if (r < 0) { errno = lx_errno_from_crt(errno); VLOG("open(%s) failed: %d\n", path, errno); }
    return r;
}
static int __cdecl lx_close(int fd) {
    LxFd *f = lx_fd_get(fd);
    if (f) {
        if (!f->refs || InterlockedDecrement(f->refs) == 0) { if (f->close) f->close(f); }
        lx_fd_free(fd);
        return 0;
    }
    return _close(fd);
}
static int __cdecl lx_read(int fd, void *b, unsigned n) {
    LxFd *f = lx_fd_get(fd);
    if (f) { if (!f->read) { errno = LX_EBADF; return -1; } return f->read(f, b, (int)n); }
    int r = _read(fd, b, n);
    if (r < 0) errno = lx_errno_from_crt(errno);
    return r;
}
static int __cdecl lx_write(int fd, const void *b, unsigned n) {
    LxFd *f = lx_fd_get(fd);
    if (f) { if (!f->write) { errno = LX_EBADF; return -1; } return f->write(f, b, (int)n); }
    int r = _write(fd, b, n);
    if (r < 0) errno = lx_errno_from_crt(errno);
    return r;
}
static long __cdecl lx_lseek(int fd, long off, int wh) {
    if (lx_fd_get(fd)) { errno = LX_ESPIPE; return -1; }
    return _lseek(fd, off, wh);
}
static int __cdecl lx_fsync(int fd) { return lx_fd_get(fd) ? 0 : _commit(fd); }
static int __cdecl lx_dup(int fd) {
    LxFd *f = lx_fd_get(fd);
    if (!f) return _dup(fd);
    LxFd *n;
    int nfd = lx_fd_alloc(&n);
    if (nfd < 0) return -1;
    if (!f->refs) { f->refs = malloc(sizeof(LONG)); *f->refs = 1; }
    InterlockedIncrement(f->refs);
    *n = *f;
    return nfd;
}
static int __cdecl lx_isatty(int fd) { return lx_fd_get(fd) ? 0 : _isatty(fd); }
static int __cdecl lx_fcntl(int fd, int cmd, ...) {
    va_list ap; va_start(ap, cmd); long arg = va_arg(ap, long); va_end(ap);
    LxFd *f = lx_fd_get(fd);
    switch (cmd) {
    case 1: return 1;                                     /* F_GETFD: FD_CLOEXEC */
    case 2: return 0;                                     /* F_SETFD */
    case 3: return f ? f->flags | LX_O_RDWR : LX_O_RDWR;  /* F_GETFL */
    case 4:                                               /* F_SETFL */
        if (f) {
            f->flags = (f->flags & ~LX_O_NONBLOCK) | (arg & LX_O_NONBLOCK);
            if (f->kind == LXFD_SOCK) { u_long nb = (arg & LX_O_NONBLOCK) != 0; ioctlsocket(f->sock, FIONBIO, &nb); }
        }
        return 0;
    }
    VLOG("fcntl(%d, %d) unsupported\n", fd, cmd);
    return 0;
}
static int __cdecl lx_ioctl(int fd, unsigned long req, ...) {
    va_list ap; va_start(ap, req); void *arg = va_arg(ap, void *); va_end(ap);
    LxFd *f = lx_fd_get(fd);
    if (f && f->ioctl) return f->ioctl(f, req, arg);
    if (f && f->kind == LXFD_SOCK) {
        if (req == 0x541B) { u_long n = 0; ioctlsocket(f->sock, FIONREAD, &n); *(int *)arg = (int)n; return 0; }
        if (req == 0x5421) { u_long nb = *(int *)arg != 0; ioctlsocket(f->sock, FIONBIO, &nb); return 0; }
        errno = 19; /* ENODEV: no network interfaces to configure */
        return -1;
    }
    VLOG("ioctl(%d, %#lx) unsupported\n", fd, req);
    errno = LX_ENOTTY;
    return -1;
}

/* termios: only the emulated serial board is a tty, and it ignores line settings */
static int __cdecl lx_tcgetattr(int fd, void *t) { memset(t, 0, 60); return lx_fd_get(fd) ? 0 : (errno = LX_ENOTTY, -1); }
static int __cdecl lx_tcsetattr(int fd, int a, const void *t) { (void)a; (void)t; return lx_fd_get(fd) ? 0 : (errno = LX_ENOTTY, -1); }
static int __cdecl lx_tcflush(int fd, int q) { (void)q; return lx_fd_get(fd) ? 0 : (errno = LX_ENOTTY, -1); }
static int __cdecl lx_cfsetspeed(void *t, unsigned s) { (void)t; (void)s; return 0; }

/* ------------------------------------------------------------------------ */
/* poll / select across devices, pipes, sockets and files                    */
/* ------------------------------------------------------------------------ */
struct lx_pollfd { int fd; short events, revents; };

static int fd_ready(int fd, int ev) {
    LxFd *f = lx_fd_get(fd);
    if (!f) return (fd >= 0 && _get_osfhandle(fd) != -1) ? (ev & (LX_POLLIN | LX_POLLOUT)) : LX_POLLNVAL;
    if (f->kind == LXFD_SOCK) {
        fd_set r, w, e; FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&e);
        if (ev & LX_POLLIN) FD_SET(f->sock, &r);
        if (ev & LX_POLLOUT) FD_SET(f->sock, &w);
        FD_SET(f->sock, &e);
        struct timeval tv = { 0, 0 };
        if (select(0, &r, &w, &e, &tv) <= 0) return 0;
        return (FD_ISSET(f->sock, &r) ? LX_POLLIN : 0) | (FD_ISSET(f->sock, &w) ? LX_POLLOUT : 0) |
               (FD_ISSET(f->sock, &e) ? LX_POLLERR : 0);
    }
    if (f->poll) return f->poll(f, ev);
    return ev & (LX_POLLIN | LX_POLLOUT);
}

static int __cdecl lx_poll(struct lx_pollfd *p, unsigned n, int timeout_ms) {
    int64_t end = timeout_ms < 0 ? INT64_MAX : lx_now_ns() + (int64_t)timeout_ms * 1000000;
    for (;;) {
        int cnt = 0;
        for (unsigned i = 0; i < n; i++) {
            p[i].revents = p[i].fd < 0 ? 0 : (short)fd_ready(p[i].fd, p[i].events | LX_POLLERR | LX_POLLHUP);
            p[i].revents &= (short)(p[i].events | LX_POLLERR | LX_POLLHUP | LX_POLLNVAL);
            if (p[i].revents) cnt++;
        }
        if (cnt || timeout_ms == 0) return cnt;
        int64_t now = lx_now_ns();
        if (now >= end) return 0;
        int64_t left = end - now;
        lx_sleep_ns(left < 1000000 ? left : 1000000);
    }
}

struct lx_timeval { int32_t tv_sec, tv_usec; };
#define LXFD_ISSET(fd, s) ((s)[(fd) / 32] & (1u << ((fd) % 32)))
static int __cdecl lx_select(int nfds, uint32_t *rs, uint32_t *ws, uint32_t *es, struct lx_timeval *tv) {
    int64_t start = lx_now_ns();
    int64_t lim = tv ? (int64_t)tv->tv_sec * 1000000000LL + (int64_t)tv->tv_usec * 1000 : INT64_MAX;
    uint32_t r0[32], w0[32];
    if (rs) memcpy(r0, rs, sizeof r0);
    if (ws) memcpy(w0, ws, sizeof w0);
    if (nfds > LX_FD_MAX) nfds = LX_FD_MAX;
    for (;;) {
        int cnt = 0;
        uint32_t r1[32] = { 0 }, w1[32] = { 0 };
        for (int fd = 0; fd < nfds; fd++) {
            int ev = (rs && LXFD_ISSET(fd, r0) ? LX_POLLIN : 0) | (ws && LXFD_ISSET(fd, w0) ? LX_POLLOUT : 0);
            if (!ev) continue;
            int re = fd_ready(fd, ev);
            if (re & LX_POLLNVAL) { errno = LX_EBADF; return -1; }
            if ((re & (LX_POLLIN | LX_POLLERR | LX_POLLHUP)) && (ev & LX_POLLIN)) { r1[fd / 32] |= 1u << fd % 32; cnt++; }
            if ((re & LX_POLLOUT) && (ev & LX_POLLOUT)) { w1[fd / 32] |= 1u << fd % 32; cnt++; }
        }
        int64_t el = lx_now_ns() - start;
        if (cnt || el >= lim) {
            if (rs) memcpy(rs, r1, sizeof r1);
            if (ws) memcpy(ws, w1, sizeof w1);
            if (es) memset(es, 0, 128);
            if (tv) { int64_t left = lim - el; if (left < 0) left = 0; tv->tv_sec = (int32_t)(left / 1000000000LL); tv->tv_usec = (int32_t)(left / 1000 % 1000000); }
            return cnt;
        }
        int64_t left = lim - el;
        lx_sleep_ns(left < 1000000 ? left : 1000000);
    }
}

/* ------------------------------------------------------------------------ */
/* stat                                                                      */
/* ------------------------------------------------------------------------ */
struct lx_stat {                    /* glibc i386 struct stat (88 bytes) */
    uint64_t st_dev; uint16_t pad1; uint16_t pad1b; uint32_t st_ino; uint32_t st_mode, st_nlink, st_uid, st_gid;
    uint64_t st_rdev; uint16_t pad2; uint16_t pad2b; int32_t st_size, st_blksize, st_blocks;
    int32_t st_atime_, st_atime_ns, st_mtime_, st_mtime_ns, st_ctime_, st_ctime_ns; uint32_t unused4, unused5;
};
struct lx_stat64 {                  /* glibc i386 struct stat64 (96 bytes) */
    uint64_t st_dev; uint32_t pad1; uint32_t st_ino32; uint32_t st_mode, st_nlink, st_uid, st_gid;
    uint64_t st_rdev; uint32_t pad2; int64_t st_size; int32_t st_blksize; int64_t st_blocks;
    int32_t st_atime_, st_atime_ns, st_mtime_, st_mtime_ns, st_ctime_, st_ctime_ns; uint64_t st_ino;
} __attribute__((packed));
typedef struct { uint32_t mode; int64_t size; int32_t mtime, atime, ctime; uint32_t ino; } StatInfo;

static int32_t ft_unix(FILETIME f) {
    int64_t t = ((int64_t)f.dwHighDateTime << 32) | f.dwLowDateTime;
    return (int32_t)((t - 116444736000000000LL) / 10000000);
}
static int stat_path(const char *lpath, StatInfo *si) {
    if (lpath && (dev_exists(lpath) || !strcmp(lpath, "/dev/null"))) {
        memset(si, 0, sizeof *si); si->mode = 0020666; return 0;
    }
    const char *vt = vfile_find(lpath);
    if (vt) { memset(si, 0, sizeof *si); si->mode = 0100444; si->size = (int64_t)strlen(vt); si->ino = 7; return 0; }
    char wp[MAX_PATH * 2];
    if (lx_path(lpath, wp, sizeof wp, LX_PATH_READ)) return -1;
    wchar_t w[MAX_PATH]; to_wide(wp, w, MAX_PATH);
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &d)) { errno = lx_errno_from_win32(GetLastError()); return -1; }
    si->mode = (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0040755 : 0100644;
    if (!(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        const char *e = strrchr(lpath, '.');
        if (!e || strchr(e, '/')) si->mode |= 0111;      /* extensionless files may be programs */
    }
    si->size = ((int64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    si->mtime = ft_unix(d.ftLastWriteTime); si->atime = ft_unix(d.ftLastAccessTime); si->ctime = ft_unix(d.ftCreationTime);
    uint32_t h = 2166136261u; for (const char *s = wp; *s; s++) h = (h ^ (unsigned char)*s) * 16777619u;
    si->ino = h | 1;
    return 0;
}
static int stat_fd(int fd, StatInfo *si) {
    memset(si, 0, sizeof *si);
    LxFd *f = lx_fd_get(fd);
    if (f) { si->mode = f->kind == LXFD_SOCK ? 0140777 : f->kind == LXFD_PIPE ? 0010600 : 0020666; return 0; }
    struct _stat64 s;
    if (_fstat64(fd, &s)) { errno = LX_EBADF; return -1; }
    si->mode = (s.st_mode & _S_IFDIR) ? 0040755 : (s.st_mode & _S_IFCHR) ? 0020666 : 0100644;
    si->size = s.st_size; si->mtime = (int32_t)s.st_mtime; si->atime = (int32_t)s.st_atime; si->ctime = (int32_t)s.st_ctime;
    si->ino = (uint32_t)fd + 1000;
    return 0;
}
static void fill_stat(struct lx_stat *o, const StatInfo *si) {
    memset(o, 0, sizeof *o);
    o->st_dev = 0x801; o->st_ino = si->ino; o->st_mode = si->mode; o->st_nlink = 1;
    o->st_size = si->size > 0x7FFFFFFF ? 0x7FFFFFFF : (int32_t)si->size;
    o->st_blksize = 4096; o->st_blocks = (int32_t)((si->size + 511) / 512);
    o->st_atime_ = si->atime; o->st_mtime_ = si->mtime; o->st_ctime_ = si->ctime;
}
static void fill_stat64(struct lx_stat64 *o, const StatInfo *si) {
    memset(o, 0, sizeof *o);
    o->st_dev = 0x801; o->st_ino32 = si->ino; o->st_ino = si->ino; o->st_mode = si->mode; o->st_nlink = 1;
    o->st_size = si->size; o->st_blksize = 4096; o->st_blocks = (si->size + 511) / 512;
    o->st_atime_ = si->atime; o->st_mtime_ = si->mtime; o->st_ctime_ = si->ctime;
}
static int __cdecl lx___xstat(int v, const char *p, struct lx_stat *o) {
    (void)v; StatInfo si; if (stat_path(p, &si)) return -1; fill_stat(o, &si); return 0;
}
static int __cdecl lx___xstat64(int v, const char *p, struct lx_stat64 *o) {
    (void)v; StatInfo si; if (stat_path(p, &si)) return -1; fill_stat64(o, &si); return 0;
}
static int __cdecl lx___fxstat(int v, int fd, struct lx_stat *o) {
    (void)v; StatInfo si; if (stat_fd(fd, &si)) return -1; fill_stat(o, &si); return 0;
}
static int __cdecl lx___fxstat64(int v, int fd, struct lx_stat64 *o) {
    (void)v; StatInfo si; if (stat_fd(fd, &si)) return -1; fill_stat64(o, &si); return 0;
}
/* glibc 2.33+ exports these directly instead of the __xstat family */
static int __cdecl lx_stat(const char *p, struct lx_stat *o) { return lx___xstat(3, p, o); }
static int __cdecl lx_stat64(const char *p, struct lx_stat64 *o) { return lx___xstat64(3, p, o); }
static int __cdecl lx_fstat(int fd, struct lx_stat *o) { return lx___fxstat(3, fd, o); }
static int __cdecl lx_fstat64(int fd, struct lx_stat64 *o) { return lx___fxstat64(3, fd, o); }

/* ------------------------------------------------------------------------ */
/* directories                                                               */
/* ------------------------------------------------------------------------ */
struct lx_dirent { uint32_t d_ino; int32_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; };
typedef struct { char **names; uint8_t *types; int n, pos; struct lx_dirent ent; } LxDir;

static void dir_collect(LxDir *d, const char *winpath) {
    char pat[MAX_PATH * 2];
    snprintf(pat, sizeof pat, "%s\\*", winpath);
    wchar_t w[MAX_PATH]; to_wide(pat, w, MAX_PATH);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char nm[260];
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, sizeof nm, NULL, NULL);
        int dup = 0;
        for (int i = 0; i < d->n && !dup; i++) dup = !_stricmp(d->names[i], nm);
        if (dup) continue;
        d->names = realloc(d->names, (d->n + 1) * sizeof *d->names);
        d->types = realloc(d->types, d->n + 1);
        d->names[d->n] = lx_strdup(nm);
        d->types[d->n] = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 4 : 8;
        d->n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
static void *__cdecl lx_opendir(const char *path) {
    char rd[MAX_PATH * 2], ov[MAX_PATH * 2];
    if (lx_path(path, rd, sizeof rd, LX_PATH_READ)) return NULL;
    DWORD a = attrs_of(rd);
    if (a == INVALID_FILE_ATTRIBUTES) { errno = LX_ENOENT; return NULL; }
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) { errno = LX_ENOTDIR; return NULL; }
    LxDir *d = calloc(1, sizeof *d);
    dir_collect(d, rd);
    /* merge an optional read-only OS root under the overlay */
    {
        char np[1024]; normalize(path, np, sizeof np);
        if (strncmp(np, LX_GAME_ROOT, LX_GAME_ROOT_LEN) || (np[LX_GAME_ROOT_LEN] && np[LX_GAME_ROOT_LEN] != '/')) {
            snprintf(ov, sizeof ov, "%s%s", lx_root_dir, np);
            for (char *s = ov; *s; s++) if (*s == '/') *s = '\\';
            if (_stricmp(ov, rd) && attrs_of(ov) != INVALID_FILE_ATTRIBUTES) dir_collect(d, ov);
        }
    }
    return d;
}
static struct lx_dirent *__cdecl lx_readdir(void *dp) {
    LxDir *d = dp;
    if (!d || d->pos >= d->n) return NULL;
    memset(&d->ent, 0, sizeof d->ent);
    d->ent.d_ino = (uint32_t)d->pos + 100;
    d->ent.d_off = d->pos + 1;
    d->ent.d_reclen = sizeof d->ent;
    d->ent.d_type = d->types[d->pos];
    snprintf(d->ent.d_name, sizeof d->ent.d_name, "%s", d->names[d->pos]);
    d->pos++;
    return &d->ent;
}
static int __cdecl lx_closedir(void *dp) {
    LxDir *d = dp;
    if (!d) return -1;
    for (int i = 0; i < d->n; i++) free(d->names[i]);
    free(d->names); free(d->types); free(d);
    return 0;
}

static int __cdecl lx_mkdir(const char *path, unsigned mode) {
    (void)mode;
    char wp[MAX_PATH * 2];
    if (lx_path(path, wp, sizeof wp, LX_PATH_CREATE)) return -1;
    wchar_t w[MAX_PATH]; to_wide(wp, w, MAX_PATH);
    char rd[MAX_PATH * 2];
    if (!lx_path(path, rd, sizeof rd, LX_PATH_READ) && attrs_of(rd) != INVALID_FILE_ATTRIBUTES && _stricmp(rd, wp)) {
        errno = LX_EEXIST; return -1;           /* exists in the read-only original */
    }
    if (!CreateDirectoryW(w, NULL)) { errno = lx_errno_from_win32(GetLastError()); return -1; }
    return 0;
}
static int remove_common(const char *path, int dir) {
    char rd[MAX_PATH * 2], wp[MAX_PATH * 2];
    if (lx_path(path, rd, sizeof rd, LX_PATH_READ)) return -1;
    DWORD a = attrs_of(rd);
    if (a == INVALID_FILE_ATTRIBUTES) { errno = LX_ENOENT; return -1; }
    lx_path(path, wp, sizeof wp, LX_PATH_CREATE);
    if (_stricmp(rd, wp)) {
        LOG("remove(%s): file is in the read-only original image; ignored\n", path);
        return 0;
    }
    wchar_t w[MAX_PATH]; to_wide(rd, w, MAX_PATH);
    if (dir && !(a & FILE_ATTRIBUTE_DIRECTORY)) { errno = LX_ENOTDIR; return -1; }
    BOOL ok = (a & FILE_ATTRIBUTE_DIRECTORY) ? RemoveDirectoryW(w) : DeleteFileW(w);
    if (!ok) { errno = lx_errno_from_win32(GetLastError()); return -1; }
    return 0;
}
static int __cdecl lx_unlink(const char *p) { return remove_common(p, 0); }
static int __cdecl lx_rmdir(const char *p) { return remove_common(p, 1); }
static int __cdecl lx_remove(const char *p) { return remove_common(p, 0); }
static int __cdecl lx_rename(const char *a, const char *b) {
    char wa[MAX_PATH * 2], wb[MAX_PATH * 2];
    if (lx_path(a, wa, sizeof wa, LX_PATH_WRITE) || lx_path(b, wb, sizeof wb, LX_PATH_CREATE)) return -1;
    wchar_t xa[MAX_PATH], xb[MAX_PATH]; to_wide(wa, xa, MAX_PATH); to_wide(wb, xb, MAX_PATH);
    if (!MoveFileExW(xa, xb, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) { errno = lx_errno_from_win32(GetLastError()); return -1; }
    return 0;
}
static int __cdecl lx_symlink(const char *a, const char *b) { LOG("symlink(%s, %s) ignored\n", a, b); return 0; }
static char *__cdecl lx_getcwd(char *buf, size_t n) {
    if (!buf) { buf = malloc(n ? n : 16); if (!n) n = 16; }
    if (n <= strlen(lx_cwd)) { errno = LX_ERANGE; return NULL; }
    strcpy(buf, lx_cwd);
    return buf;
}

/* ------------------------------------------------------------------------ */
/* stdio                                                                     */
/* ------------------------------------------------------------------------ */
static FILE *__cdecl lx_fopen(const char *path, const char *mode) {
    char m[16]; int j = 0, plus = strchr(mode, '+') != NULL;
    for (const char *s = mode; *s && j < 12; s++) if (*s == 'r' || *s == 'w' || *s == 'a' || *s == '+') m[j++] = *s;
    m[j++] = 'b'; m[j] = 0;
    int pm = mode[0] == 'r' ? (plus ? LX_PATH_WRITE : LX_PATH_READ) : mode[0] == 'w' ? LX_PATH_CREATE : LX_PATH_WRITE;
    if (path && dev_exists(path)) { LOG("fopen(%s): device streams unsupported\n", path); errno = LX_EINVAL; return NULL; }
    const char *vt = pm == LX_PATH_READ ? vfile_find(path) : NULL;
    if (vt) { int fd = vfile_open(vt); return fd < 0 ? NULL : _fdopen(fd, "rb"); }
    char wp[MAX_PATH * 2];
    if (lx_path(path, wp, sizeof wp, pm)) return NULL;
    wchar_t w[MAX_PATH], wm[16];
    to_wide(wp, w, MAX_PATH); to_wide(m, wm, 16);
    FILE *f = _wfopen(w, wm);
    if (!f) { errno = lx_errno_from_crt(errno); VLOG("fopen(%s, %s) failed: %d\n", path, mode, errno); }
    return f;
}
static FILE *__cdecl lx_fdopen(int fd, const char *mode) {
    if (lx_fd_get(fd)) { LOG("fdopen(%d) on an emulated descriptor is unsupported\n", fd); errno = LX_EINVAL; return NULL; }
    char m[16]; int j = 0;
    for (const char *s = mode; *s && j < 12; s++) if (*s == 'r' || *s == 'w' || *s == 'a' || *s == '+') m[j++] = *s;
    m[j++] = 'b'; m[j] = 0;
    return _fdopen(fd, m);
}
static int __cdecl lx_fileno(FILE *f) { return _fileno(f); }
static int __cdecl lx_getc(FILE *f) { return fgetc(f); }
static int __cdecl lx_setvbuf(FILE *f, char *b, int mode, size_t sz) {
    int m = mode == 2 ? _IONBF : mode == 1 ? _IOLBF : _IOFBF;
    if (m != _IONBF && (sz < 2 || sz > INT_MAX)) sz = BUFSIZ;
    return setvbuf(f, b, m, sz);
}
static int __cdecl lx_fgetpos(FILE *f, int32_t *pos) { long p = ftell(f); if (p < 0) return -1; pos[0] = p; pos[1] = pos[2] = 0; return 0; }
static int __cdecl lx_fsetpos(FILE *f, const int32_t *pos) { return fseek(f, pos[0], SEEK_SET); }
static int __cdecl lx_putchar(int c) { return fputc(c, stdout); }
static int __cdecl lx_puts(const char *s) { return puts(s); }

const LxSym lx_syms_io[] = {
    LXSYM("open", lx_open), LXSYM("open64", lx_open), LXSYM("close", lx_close), LXSYM("read", lx_read),
    LXSYM("write", lx_write), LXSYM("lseek", lx_lseek), LXSYM("fsync", lx_fsync), LXSYM("dup", lx_dup),
    LXSYM("pipe", lx_pipe), LXSYM("isatty", lx_isatty), LXSYM("fcntl", lx_fcntl), LXSYM("ioctl", lx_ioctl),
    LXSYM("tcgetattr", lx_tcgetattr), LXSYM("tcsetattr", lx_tcsetattr), LXSYM("tcflush", lx_tcflush),
    LXSYM("cfsetispeed", lx_cfsetspeed), LXSYM("cfsetospeed", lx_cfsetspeed),
    LXSYM("poll", lx_poll), LXSYM("select", lx_select),
    LXSYM("__xstat", lx___xstat), LXSYM("__xstat64", lx___xstat64), LXSYM("__lxstat", lx___xstat),
    LXSYM("__lxstat64", lx___xstat64), LXSYM("__fxstat64", lx___fxstat64),
    LXSYM("stat", lx_stat), LXSYM("stat64", lx_stat64), LXSYM("lstat", lx_stat), LXSYM("lstat64", lx_stat64),
    LXSYM("fstat", lx_fstat), LXSYM("fstat64", lx_fstat64),
    LXSYM("__fxstat", lx___fxstat),
    LXSYM("opendir", lx_opendir), LXSYM("readdir", lx_readdir), LXSYM("closedir", lx_closedir),
    LXSYM("mkdir", lx_mkdir), LXSYM("rmdir", lx_rmdir), LXSYM("unlink", lx_unlink), LXSYM("remove", lx_remove),
    LXSYM("rename", lx_rename), LXSYM("symlink", lx_symlink), LXSYM("getcwd", lx_getcwd),
    LXSYM("fopen", lx_fopen), LXSYM("fopen64", lx_fopen), LXSYM("fdopen", lx_fdopen), LXSYM("fclose", fclose),
    LXSYM("fread", fread), LXSYM("fwrite", fwrite), LXSYM("fgets", fgets), LXSYM("fgetc", fgetc),
    LXSYM("getc", lx_getc), LXSYM("ungetc", ungetc), LXSYM("fputc", fputc), LXSYM("fputs", fputs),
    LXSYM("puts", lx_puts), LXSYM("putchar", lx_putchar), LXSYM("fseek", fseek), LXSYM("ftell", ftell),
    LXSYM("rewind", rewind), LXSYM("fgetpos", lx_fgetpos), LXSYM("fsetpos", lx_fsetpos),
    LXSYM("feof", feof), LXSYM("ferror", ferror), LXSYM("clearerr", clearerr), LXSYM("fflush", fflush),
    LXSYM("fileno", lx_fileno), LXSYM("setvbuf", lx_setvbuf),
    { 0, 0 }
};
