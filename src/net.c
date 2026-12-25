/* net.c - BSD sockets with Linux constants and struct layouts on top of winsock.
 * Socket descriptors are special fds (LXFD_SOCK) so read/write/close/poll/select
 * and the game's fd_set bitmaps keep working. */
#include "lx.h"

#define L_AF_INET6 10
#define L_SOL_SOCKET 1

static int set_wsa_errno(int is_connect) {
    int e = WSAGetLastError();
    if (is_connect && e == WSAEWOULDBLOCK) errno = LX_EINPROGRESS;
    else errno = lx_errno_from_win32((DWORD)e);
    return -1;
}

/* sockaddr: identical layouts except the AF_INET6 family number */
typedef struct { char b[128]; } SaBuf;
static const struct sockaddr *sa_in(const void *sa, int len, SaBuf *buf) {
    if (!sa || len < 2) return sa;
    if (len > (int)sizeof buf->b) len = sizeof buf->b;
    memcpy(buf->b, sa, len);
    unsigned short *fam = (unsigned short *)buf->b;
    if (*fam == L_AF_INET6) *fam = AF_INET6;
    return (const struct sockaddr *)buf->b;
}
static void sa_out(void *sa) {
    if (!sa) return;
    unsigned short *fam = sa;
    if (*fam == AF_INET6) *fam = L_AF_INET6;
}
static int fam_in(int f) { return f == L_AF_INET6 ? AF_INET6 : f; }
static int fam_out(int f) { return f == AF_INET6 ? L_AF_INET6 : f; }

/* ---- socket fds ----------------------------------------------------------- */
static SOCKET sock_of(int fd, LxFd **pf) {
    LxFd *f = lx_fd_get(fd);
    if (!f || f->kind != LXFD_SOCK) { errno = f ? LX_ENOTSOCK : LX_EBADF; return INVALID_SOCKET; }
    if (pf) *pf = f;
    return f->sock;
}
/* emulate MSG_DONTWAIT on a blocking socket with a zero-timeout readiness check */
static int would_block(LxFd *f, int write, int flags) {
    if (!(flags & 0x40) || (f->flags & LX_O_NONBLOCK)) return 0;
    fd_set s; FD_ZERO(&s); FD_SET(f->sock, &s);
    struct timeval tv = {0, 0};
    int r = select(0, write ? NULL : &s, write ? &s : NULL, NULL, &tv);
    return r == 0;
}
static int msg_flags(int lf) { return (lf & 1) | (lf & 2) | ((lf & 0x100) ? MSG_WAITALL : 0); }

static int sock_read(LxFd *f, void *b, int n) {
    int r = recv(f->sock, b, n, 0);
    return r == SOCKET_ERROR ? set_wsa_errno(0) : r;
}
static int sock_write(LxFd *f, const void *b, int n) {
    int r = send(f->sock, b, n, 0);
    return r == SOCKET_ERROR ? set_wsa_errno(0) : r;
}
static void sock_close(LxFd *f) { closesocket(f->sock); }

static int __cdecl lx_socket(int dom, int type, int proto) {
    int wtype = type & 0xF;                    /* strip SOCK_NONBLOCK/CLOEXEC */
    SOCKET s = socket(fam_in(dom), wtype, proto);
    if (s == INVALID_SOCKET) return set_wsa_errno(0);
    LxFd *f;
    int fd = lx_fd_alloc(&f);
    if (fd < 0) { closesocket(s); errno = LX_ENOBUFS; return -1; }
    f->kind = LXFD_SOCK; f->sock = s;
    f->read = sock_read; f->write = sock_write; f->close = sock_close;
    if (type & 04000) { u_long nb = 1; ioctlsocket(s, FIONBIO, &nb); f->flags |= LX_O_NONBLOCK; }
    VLOG("socket(%d,%d,%d) = %d\n", dom, type, proto, fd);
    return fd;
}
static int __cdecl lx_bind(int fd, const void *sa, int len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    SaBuf b;
    if (bind(s, sa_in(sa, len, &b), len) == SOCKET_ERROR) return set_wsa_errno(0);
    return 0;
}
static int __cdecl lx_connect(int fd, const void *sa, int len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    SaBuf b;
    if (connect(s, sa_in(sa, len, &b), len) == SOCKET_ERROR) return set_wsa_errno(1);
    return 0;
}
static int __cdecl lx_listen(int fd, int n) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    return listen(s, n) == SOCKET_ERROR ? set_wsa_errno(0) : 0;
}
static int __cdecl lx_accept(int fd, void *sa, int *len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    SOCKET c = accept(s, sa, len);
    if (c == INVALID_SOCKET) return set_wsa_errno(0);
    sa_out(sa);
    LxFd *f;
    int nfd = lx_fd_alloc(&f);
    if (nfd < 0) { closesocket(c); errno = LX_ENOBUFS; return -1; }
    f->kind = LXFD_SOCK; f->sock = c;
    f->read = sock_read; f->write = sock_write; f->close = sock_close;
    return nfd;
}
static int __cdecl lx_send(int fd, const void *b, size_t n, int fl) {
    LxFd *f; SOCKET s = sock_of(fd, &f); if (s == INVALID_SOCKET) return -1;
    if (would_block(f, 1, fl)) { errno = LX_EAGAIN; return -1; }
    int r = send(s, b, (int)n, msg_flags(fl) & ~MSG_WAITALL);
    return r == SOCKET_ERROR ? set_wsa_errno(0) : r;
}
static int __cdecl lx_recv(int fd, void *b, size_t n, int fl) {
    LxFd *f; SOCKET s = sock_of(fd, &f); if (s == INVALID_SOCKET) return -1;
    if (would_block(f, 0, fl)) { errno = LX_EAGAIN; return -1; }
    int r = recv(s, b, (int)n, msg_flags(fl));
    return r == SOCKET_ERROR ? set_wsa_errno(0) : r;
}
static int __cdecl lx_sendto(int fd, const void *b, size_t n, int fl, const void *sa, int len) {
    LxFd *f; SOCKET s = sock_of(fd, &f); if (s == INVALID_SOCKET) return -1;
    if (would_block(f, 1, fl)) { errno = LX_EAGAIN; return -1; }
    SaBuf sb;
    int r = sendto(s, b, (int)n, msg_flags(fl) & ~MSG_WAITALL, sa ? sa_in(sa, len, &sb) : NULL, sa ? len : 0);
    return r == SOCKET_ERROR ? set_wsa_errno(0) : r;
}
static int __cdecl lx_recvfrom(int fd, void *b, size_t n, int fl, void *sa, int *len) {
    LxFd *f; SOCKET s = sock_of(fd, &f); if (s == INVALID_SOCKET) return -1;
    if (would_block(f, 0, fl)) { errno = LX_EAGAIN; return -1; }
    int r = recvfrom(s, b, (int)n, msg_flags(fl), sa, len);
    if (r == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEMSGSIZE) return (int)n;     /* Linux truncates silently */
        if (WSAGetLastError() == WSAECONNRESET) { errno = LX_EAGAIN; return -1; } /* ICMP port unreachable on UDP */
        return set_wsa_errno(0);
    }
    sa_out(sa);
    return r;
}
static int __cdecl lx_shutdown(int fd, int how) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    return shutdown(s, how) == SOCKET_ERROR ? set_wsa_errno(0) : 0;
}
static int __cdecl lx_getsockname(int fd, void *sa, int *len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    if (getsockname(s, sa, len) == SOCKET_ERROR) return set_wsa_errno(0);
    sa_out(sa);
    return 0;
}

/* option translation: returns 0 and fills level/name, or -1 to silently accept */
static int opt_in(int lvl, int name, int *wl, int *wn) {
    if (lvl == L_SOL_SOCKET) {
        *wl = SOL_SOCKET;
        switch (name) {
        case 1: *wn = SO_DEBUG; return 0;      case 2: *wn = SO_REUSEADDR; return 0;
        case 3: *wn = SO_TYPE; return 0;       case 4: *wn = SO_ERROR; return 0;
        case 5: *wn = SO_DONTROUTE; return 0;  case 6: *wn = SO_BROADCAST; return 0;
        case 7: *wn = SO_SNDBUF; return 0;     case 8: *wn = SO_RCVBUF; return 0;
        case 9: *wn = SO_KEEPALIVE; return 0;  case 10: *wn = SO_OOBINLINE; return 0;
        case 13: *wn = SO_LINGER; return 0;    case 20: *wn = SO_RCVTIMEO; return 0;
        case 21: *wn = SO_SNDTIMEO; return 0;
        default: return -1;                    /* SO_BINDTODEVICE, SO_PRIORITY, ... */
        }
    }
    if (lvl == IPPROTO_IP) {
        *wl = IPPROTO_IP;
        switch (name) {
        case 1: *wn = IP_TOS; return 0;           case 2: *wn = IP_TTL; return 0;
        case 32: *wn = IP_MULTICAST_IF; return 0; case 33: *wn = IP_MULTICAST_TTL; return 0;
        case 34: *wn = IP_MULTICAST_LOOP; return 0;
        case 35: *wn = IP_ADD_MEMBERSHIP; return 0; case 36: *wn = IP_DROP_MEMBERSHIP; return 0;
        default: return -1;
        }
    }
    *wl = lvl; *wn = name;                     /* IPPROTO_TCP: TCP_NODELAY matches */
    return 0;
}
static int __cdecl lx_setsockopt(int fd, int lvl, int name, const void *val, int len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    int wl, wn;
    if (opt_in(lvl, name, &wl, &wn) < 0) { VLOG("setsockopt(%d,%d) ignored\n", lvl, name); return 0; }
    char tmp[16]; const char *v = val; int vl = len;
    if (wl == SOL_SOCKET && (wn == SO_RCVTIMEO || wn == SO_SNDTIMEO) && len >= 8) {
        const int32_t *tv = val;
        DWORD ms = (DWORD)(tv[0] * 1000 + tv[1] / 1000);
        memcpy(tmp, &ms, 4); v = tmp; vl = 4;
    } else if (wl == SOL_SOCKET && wn == SO_LINGER && len >= 8) {
        const int32_t *l = val;
        struct linger wlg = { (u_short)l[0], (u_short)l[1] };
        memcpy(tmp, &wlg, sizeof wlg); v = tmp; vl = sizeof wlg;
    } else if (wl == IPPROTO_IP && (wn == IP_MULTICAST_TTL || wn == IP_MULTICAST_LOOP) && len == 1) {
        DWORD d = *(const unsigned char *)val; memcpy(tmp, &d, 4); v = tmp; vl = 4;
    }
    if (setsockopt(s, wl, wn, v, vl) == SOCKET_ERROR) {
        VLOG("setsockopt(%d,%d) failed %d (ignored)\n", lvl, name, WSAGetLastError());
        return 0;
    }
    return 0;
}
static int __cdecl lx_getsockopt(int fd, int lvl, int name, void *val, int *len) {
    SOCKET s = sock_of(fd, NULL); if (s == INVALID_SOCKET) return -1;
    int wl, wn;
    if (opt_in(lvl, name, &wl, &wn) < 0) { if (*len >= 4) { *(int *)val = 0; *len = 4; } return 0; }
    if (wl == SOL_SOCKET && (wn == SO_RCVTIMEO || wn == SO_SNDTIMEO)) {
        DWORD ms = 0; int l = 4;
        if (getsockopt(s, wl, wn, (char *)&ms, &l) == SOCKET_ERROR) return set_wsa_errno(0);
        int32_t *tv = val; tv[0] = ms / 1000; tv[1] = (ms % 1000) * 1000; *len = 8;
        return 0;
    }
    if (getsockopt(s, wl, wn, val, len) == SOCKET_ERROR) return set_wsa_errno(0);
    if (wl == SOL_SOCKET && wn == SO_ERROR && *(int *)val) *(int *)val = lx_errno_from_win32((DWORD)*(int *)val);
    return 0;
}

/* ---- resolver ------------------------------------------------------------- */
struct lx_addrinfo {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    unsigned ai_addrlen;
    struct sockaddr *ai_addr;
    char *ai_canonname;
    struct lx_addrinfo *ai_next;
};
static int __cdecl lx_getaddrinfo(const char *node, const char *svc, const struct lx_addrinfo *hints, struct lx_addrinfo **res) {
    struct addrinfo wh, *wr = NULL;
    memset(&wh, 0, sizeof wh);
    if (hints) {
        int f = hints->ai_flags;
        wh.ai_flags = (f & 7) | ((f & 0x400) ? AI_NUMERICSERV : 0);
        wh.ai_family = fam_in(hints->ai_family);
        wh.ai_socktype = hints->ai_socktype;
        wh.ai_protocol = hints->ai_protocol;
    }
    int r = getaddrinfo(node, svc, hints ? &wh : NULL, &wr);
    if (r) {
        VLOG("getaddrinfo(%s,%s) failed %d\n", node ? node : "-", svc ? svc : "-", r);
        switch (r) {
        case EAI_AGAIN: return -3;  case EAI_FAIL: return -4;  case EAI_FAMILY: return -6;
        case EAI_SOCKTYPE: return -7; case EAI_SERVICE: return -8; case EAI_MEMORY: return -10;
        default: return -2;         /* EAI_NONAME */
        }
    }
    struct lx_addrinfo *head = NULL, **tail = &head;
    for (struct addrinfo *p = wr; p; p = p->ai_next) {
        struct lx_addrinfo *a = calloc(1, sizeof *a + p->ai_addrlen);
        a->ai_flags = hints ? hints->ai_flags : 0;
        a->ai_family = fam_out(p->ai_family);
        a->ai_socktype = p->ai_socktype;
        a->ai_protocol = p->ai_protocol;
        a->ai_addrlen = (unsigned)p->ai_addrlen;
        a->ai_addr = (struct sockaddr *)(a + 1);
        memcpy(a->ai_addr, p->ai_addr, p->ai_addrlen);
        sa_out(a->ai_addr);
        if (p->ai_canonname) a->ai_canonname = lx_strdup(p->ai_canonname);
        *tail = a; tail = &a->ai_next;
    }
    freeaddrinfo(wr);
    *res = head;
    return 0;
}
static void __cdecl lx_freeaddrinfo(struct lx_addrinfo *a) {
    while (a) { struct lx_addrinfo *n = a->ai_next; free(a->ai_canonname); free(a); a = n; }
}

struct lx_hostent { char *h_name; char **h_aliases; int h_addrtype, h_length; char **h_addr_list; };
static __thread struct { struct lx_hostent h; char name[256]; char *aliases[1]; char *addrs[17]; char data[16 * 16]; } hbuf;
static struct lx_hostent *conv_hostent(struct hostent *w) {
    if (!w) return NULL;
    memset(&hbuf, 0, sizeof hbuf);
    strncpy(hbuf.name, w->h_name ? w->h_name : "", sizeof hbuf.name - 1);
    hbuf.h.h_name = hbuf.name;
    hbuf.h.h_aliases = hbuf.aliases;
    hbuf.h.h_addrtype = fam_out(w->h_addrtype);
    hbuf.h.h_length = w->h_length;
    int n = 0;
    for (; w->h_addr_list[n] && n < 16 && w->h_length <= 16; n++) {
        memcpy(hbuf.data + n * 16, w->h_addr_list[n], w->h_length);
        hbuf.addrs[n] = hbuf.data + n * 16;
    }
    hbuf.addrs[n] = NULL;
    hbuf.h.h_addr_list = hbuf.addrs;
    return &hbuf.h;
}
static struct lx_hostent *__cdecl lx_gethostbyname(const char *name) {
    struct lx_hostent *h = conv_hostent(gethostbyname(name));
    VLOG("gethostbyname(%s) -> %s\n", name, h ? "ok" : "fail");
    return h;
}
static struct lx_hostent *__cdecl lx_gethostbyname2(const char *name, int af) {
    if (af != AF_INET) return NULL;
    return lx_gethostbyname(name);
}
struct lx_servent { char *s_name; char **s_aliases; int s_port; char *s_proto; };
static __thread struct { struct lx_servent s; char name[64], proto[16]; char *aliases[1]; } sbuf;
static struct lx_servent *__cdecl lx_getservbyname(const char *name, const char *proto) {
    struct servent *w = getservbyname(name, proto);
    if (!w) return NULL;
    memset(&sbuf, 0, sizeof sbuf);
    strncpy(sbuf.name, w->s_name, sizeof sbuf.name - 1);
    strncpy(sbuf.proto, w->s_proto ? w->s_proto : "", sizeof sbuf.proto - 1);
    sbuf.s.s_name = sbuf.name; sbuf.s.s_aliases = sbuf.aliases;
    sbuf.s.s_port = (unsigned short)w->s_port; sbuf.s.s_proto = sbuf.proto;
    return &sbuf.s;
}
static void *__cdecl lx_getnetbyname(const char *n) { (void)n; return NULL; }
static int __cdecl lx_gethostname(char *b, size_t n) {
    const char *h = "bbhr";
    if (strlen(h) + 1 > n) { errno = LX_EINVAL; return -1; }
    strcpy(b, h);
    return 0;
}

static uint32_t __cdecl lx_inet_addr(const char *s) { return inet_addr(s); }
static int __cdecl lx_inet_aton(const char *s, uint32_t *out) {
    if (!s) return 0;
    if (!strcmp(s, "255.255.255.255")) { *out = 0xFFFFFFFF; return 1; }
    uint32_t a = inet_addr(s);
    if (a == INADDR_NONE) return 0;
    *out = a;
    return 1;
}
static char *__cdecl lx_inet_ntoa(uint32_t a) {
    static __thread char b[16];
    unsigned char *p = (unsigned char *)&a;
    snprintf(b, sizeof b, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return b;
}
static const char *__cdecl lx_inet_ntop(int af, const void *src, char *dst, unsigned n) {
    if (af == AF_INET) {
        const unsigned char *p = src;
        char b[16];
        snprintf(b, sizeof b, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
        if (strlen(b) + 1 > n) { errno = LX_ENOSPC; return NULL; }
        strcpy(dst, b);
        return dst;
    }
    if (af == L_AF_INET6) {
        const char *r = inet_ntop(AF_INET6, (void *)src, dst, n);
        if (!r) errno = LX_ENOSPC;
        return r;
    }
    errno = LX_EAFNOSUPPORT;
    return NULL;
}
static uint32_t __cdecl lx_htonl(uint32_t v) { return __builtin_bswap32(v); }
static uint16_t __cdecl lx_htons(uint16_t v) { return __builtin_bswap16(v); }

const LxSym lx_syms_net[] = {
    LXSYM("socket", lx_socket), LXSYM("bind", lx_bind), LXSYM("connect", lx_connect),
    LXSYM("listen", lx_listen), LXSYM("accept", lx_accept), LXSYM("send", lx_send),
    LXSYM("recv", lx_recv), LXSYM("sendto", lx_sendto), LXSYM("recvfrom", lx_recvfrom),
    LXSYM("shutdown", lx_shutdown), LXSYM("getsockname", lx_getsockname),
    LXSYM("setsockopt", lx_setsockopt), LXSYM("getsockopt", lx_getsockopt),
    LXSYM("getaddrinfo", lx_getaddrinfo), LXSYM("freeaddrinfo", lx_freeaddrinfo),
    LXSYM("gethostbyname", lx_gethostbyname), LXSYM("gethostbyname2", lx_gethostbyname2),
    LXSYM("getservbyname", lx_getservbyname), LXSYM("getnetbyname", lx_getnetbyname),
    LXSYM("gethostname", lx_gethostname),
    LXSYM("inet_addr", lx_inet_addr), LXSYM("inet_aton", lx_inet_aton), LXSYM("inet_ntoa", lx_inet_ntoa),
    LXSYM("inet_ntop", lx_inet_ntop),
    LXSYM("htonl", lx_htonl), LXSYM("ntohl", lx_htonl), LXSYM("htons", lx_htons), LXSYM("ntohs", lx_htons),
    { 0, 0 }
};
