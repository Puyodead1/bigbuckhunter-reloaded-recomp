/* sdl.c - the SDL 1.2 subset the game uses, on Win32: a WGL window, keyboard/mouse events,
 * waveOut audio with the game's callback, WAV loading and format conversion, file RWops,
 * and the one X11 call. Struct layouts are SDL 1.2's on i386 Linux.
 *
 * Environment (all optional):
 *   BBHR_WINDOWED=1     window instead of borderless fullscreen
 *   BBHR_WINDOW=WxH     window client size (the game still renders at its own resolution)
 *   BBHR_MUTE=1         no sound output (the audio callback still runs in real time)
 *   BBHR_VSYNC=n        swap interval
 *   BBHR_EXCLUSIVE=1    let the driver take full screen exclusively (screenshot tools then lag)
 *   BBHR_FPS=n          frame cap (default 60, the cabinet's rate; 0 = none)
 */
#include "lx.h"
#include <mmsystem.h>
#include <GL/gl.h>

typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef int16_t s16; typedef int32_t s32;

int lx_env_int(const char *name, int def) {
    char k[64];
    snprintf(k, sizeof k, "BBHR_%s", name);
    const char *e = getenv(k);
    return e && *e ? atoi(e) : def;
}

/* ------------------------------------------------------------------ errors, time */
static char sdl_err[512];
static void __cdecl SDL_SetError(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vsnprintf(sdl_err, sizeof sdl_err, fmt, ap); va_end(ap);
    VLOG("SDL_SetError: %s\n", sdl_err);
}
static char *__cdecl SDL_GetError(void) { return sdl_err; }
static void __cdecl SDL_Error(int code) {
    static const char *m[] = { "Out of memory", "Error reading from datastream", "Error writing to datastream",
                               "Error seeking in datastream", "Unknown SDL error" };
    snprintf(sdl_err, sizeof sdl_err, "%s", m[code >= 0 && code < 5 ? code : 4]);
}
static LARGE_INTEGER t0, qf;
static u32 __cdecl SDL_GetTicks(void) {
    LARGE_INTEGER n; QueryPerformanceCounter(&n);
    return (u32)((n.QuadPart - t0.QuadPart) * 1000 / qf.QuadPart);
}
static void __cdecl SDL_Delay(u32 ms) { lx_sleep_ns((int64_t)ms * 1000000); }

#define SDL_INIT_TIMER 0x01
#define SDL_INIT_AUDIO 0x10
#define SDL_INIT_VIDEO 0x20
static u32 inited;
static int __cdecl SDL_Init(u32 flags) {
    if (!qf.QuadPart) { QueryPerformanceFrequency(&qf); QueryPerformanceCounter(&t0); }
    inited |= flags;
    LOG("SDL_Init(%#x)\n", flags);
    return 0;
}
static u32 __cdecl SDL_WasInit(u32 flags) { return inited & (flags ? flags : 0xFFFFFFFFu); }

/* ------------------------------------------------------------------ events */
enum { EV_ACTIVE = 1, EV_KEYDOWN = 2, EV_KEYUP = 3, EV_MOTION = 4, EV_BUTTONDOWN = 5, EV_BUTTONUP = 6, EV_QUIT = 12 };
typedef struct { u8 b[20]; } SDL_Event;            /* SDL 1.2's union is 20 bytes on i386 */
#define QN 512
static SDL_Event q[QN];
static int qh, qt;
static CRITICAL_SECTION qcs;
static int qcs_init;

static void push_ev(const SDL_Event *e) {
    if (!qcs_init) { InitializeCriticalSection(&qcs); qcs_init = 1; }
    EnterCriticalSection(&qcs);
    if (((qt + 1) % QN) != qh) { q[qt] = *e; qt = (qt + 1) % QN; }
    LeaveCriticalSection(&qcs);
}

static int vk_to_sdlk(WPARAM vk, LPARAM lp) {
    int ext = (lp >> 24) & 1;
    if (vk >= 'A' && vk <= 'Z') return (int)vk + 32;
    if (vk >= '0' && vk <= '9') return (int)vk;
    if (vk >= VK_F1 && vk <= VK_F15) return 282 + (int)(vk - VK_F1);
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return 256 + (int)(vk - VK_NUMPAD0);
    switch (vk) {
    case VK_BACK: return 8;   case VK_TAB: return 9;     case VK_RETURN: return ext ? 271 : 13;
    case VK_PAUSE: return 19; case VK_ESCAPE: return 27; case VK_SPACE: return 32;
    case VK_OEM_7: return 39; case VK_OEM_COMMA: return 44; case VK_OEM_MINUS: return 45;
    case VK_OEM_PERIOD: return 46; case VK_OEM_2: return 47; case VK_OEM_1: return 59;
    case VK_OEM_PLUS: return 61; case VK_OEM_4: return 91; case VK_OEM_5: return 92;
    case VK_OEM_6: return 93; case VK_OEM_3: return 96; case VK_DELETE: return 127;
    case VK_DECIMAL: return 266; case VK_DIVIDE: return 267; case VK_MULTIPLY: return 268;
    case VK_SUBTRACT: return 269; case VK_ADD: return 270;
    case VK_UP: return 273; case VK_DOWN: return 274; case VK_RIGHT: return 275; case VK_LEFT: return 276;
    case VK_INSERT: return 277; case VK_HOME: return 278; case VK_END: return 279;
    case VK_PRIOR: return 280; case VK_NEXT: return 281;
    case VK_SHIFT: return (((lp >> 16) & 0xFF) == 0x36) ? 303 : 304;
    case VK_CONTROL: return ext ? 305 : 306;
    case VK_MENU: return ext ? 307 : 308;
    }
    return 0;
}

/* Keys the game has been told are down. The real SDL releases them all when the window loses
 * focus; without that, Alt-Tab leaves Alt held (its release goes to the other window), and with
 * Alt held the game hands the mouse to its debug camera, so clicks do nothing. */
static struct { int k; u8 vk, sc; } held[32];
static int nheld;
static int mod_state(void);
static void key_up_ev(int k, u8 sc) {
    SDL_Event e; memset(&e, 0, sizeof e);
    e.b[0] = EV_KEYUP; e.b[4] = sc;
    *(s32 *)(e.b + 8) = k; *(s32 *)(e.b + 12) = mod_state();
    *(u16 *)(e.b + 16) = (k < 128) ? (u16)k : 0;
    push_ev(&e);
}
static void held_set(int k, WPARAM vk, u8 sc, int down) {
    for (int i = 0; i < nheld; i++)
        if (held[i].k == k) { if (!down) held[i] = held[--nheld]; return; }
    if (down && nheld < 32) { held[nheld].k = k; held[nheld].vk = (u8)vk; held[nheld].sc = sc; nheld++; }
}
/* release keys the game thinks are down: all of them (focus lost), or only those not physically down */
static void release_keys(int all) {
    for (int i = 0; i < nheld; ) {
        if (all || GetAsyncKeyState(held[i].vk) >= 0) { key_up_ev(held[i].k, held[i].sc); held[i] = held[--nheld]; }
        else i++;
    }
}

static int mod_state(void) {
    int m = 0;
    if (GetKeyState(VK_LSHIFT) < 0) m |= 0x0001;
    if (GetKeyState(VK_RSHIFT) < 0) m |= 0x0002;
    if (GetKeyState(VK_LCONTROL) < 0) m |= 0x0040;
    if (GetKeyState(VK_RCONTROL) < 0) m |= 0x0080;
    if (GetKeyState(VK_LMENU) < 0) m |= 0x0100;
    if (GetKeyState(VK_RMENU) < 0) m |= 0x0200;
    return m;
}

/* ------------------------------------------------------------------ video */
typedef struct { void *palette; u8 bpp, Bpp, Rloss, Gloss, Bloss, Aloss, Rshift, Gshift, Bshift, Ashift;
                 u8 pad[2]; u32 Rmask, Gmask, Bmask, Amask, colorkey; u8 alpha; u8 pad2[3]; } SDL_PixelFormat;
typedef struct { u32 flags; SDL_PixelFormat *format; s32 w, h; u16 pitch; u16 pad; void *pixels; s32 offset;
                 void *hwdata; s16 cx, cy; u16 cw, ch; u32 unused1, locked; void *map; u32 format_version;
                 s32 refcount; } SDL_Surface;
typedef struct { u32 bits, video_mem; SDL_PixelFormat *vfmt; s32 current_w, current_h; } SDL_VideoInfo;
#define SDL_FULLSCREEN 0x80000000u
#define SDL_OPENGL 0x00000002u

static SDL_PixelFormat fmt32 = { NULL, 32, 4, 0, 0, 0, 0, 16, 8, 0, 24, {0}, 0xFF0000, 0xFF00, 0xFF, 0xFF000000u, 0, 255, {0} };
static SDL_Surface screen;
static SDL_VideoInfo vinfo;
static HWND hwnd;
static HDC hdc;
static HGLRC hglrc;
static int gl_attr[32] = { [0] = 3, [1] = 3, [2] = 2, [3] = 0, [4] = 32, [5] = 1, [6] = 16, [7] = 0 };
static int mode_w, mode_h, win_w, win_h, scaled;
static int cursor_shown = 1;
void gl_present(int win_w, int win_h);
void gl_present_dx(int win_w, int win_h);
void gl_select_game_read(void);
int gl_fbo_active(void);
int dxp_init(HWND hwnd, int w, int h, int sync);
int dxp_active(void);
static int use_dx;

static int __cdecl SDL_GL_SetAttribute(int attr, int value) {
    if (attr >= 0 && attr < 32) gl_attr[attr] = value;
    VLOG("SDL_GL_SetAttribute(%d, %d)\n", attr, value);
    return 0;
}


static LRESULT CALLBACK wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    SDL_Event e;
    memset(&e, 0, sizeof e);
    { static int logmsg = -1; if (logmsg < 0) logmsg = lx_env_int("LOGMSG", 0);
      if (logmsg && msg != WM_MOUSEMOVE && msg != WM_SETCURSOR && msg != WM_NCHITTEST) LOG("msg %04x wp %x thread %lu\n", msg, (unsigned)wp, GetCurrentThreadId()); }
    switch (msg) {
    case WM_CLOSE:
        e.b[0] = EV_QUIT; push_ev(&e);
        LOG("window closed\n");
        lx_exit(0);
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) { SetCursor(cursor_shown ? LoadCursor(NULL, IDC_CROSS) : NULL); return TRUE; }
        break;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) release_keys(1);
        e.b[0] = EV_ACTIVE; e.b[1] = LOWORD(wp) != WA_INACTIVE; e.b[2] = 6; push_ev(&e);
        return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN: case WM_KEYUP: case WM_SYSKEYUP: {
        int down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        if (down && (lp & 0x40000000)) return 0;          /* auto-repeat: SDL_EnableKeyRepeat(0) */
        if (wp == VK_F4 && GetKeyState(VK_MENU) < 0) break;
        int k = vk_to_sdlk(wp, lp);
        if (!k) return 0;
        e.b[0] = down ? EV_KEYDOWN : EV_KEYUP;
        e.b[2] = (u8)down;
        e.b[4] = (u8)((lp >> 16) & 0xFF);                   /* scancode */
        *(s32 *)(e.b + 8) = k;
        *(s32 *)(e.b + 12) = mod_state();
        *(u16 *)(e.b + 16) = (k < 128) ? (u16)k : 0;
        held_set(k, wp, e.b[4], down);
        push_ev(&e);
        if (lx_key_hook) lx_key_hook(k, down);
        return 0;
    }
    case WM_MOUSEMOVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_RBUTTONDOWN: case WM_RBUTTONUP:
    case WM_MBUTTONDOWN: case WM_MBUTTONUP: {
        static int lx_, ly_;
        int x = (s16)LOWORD(lp), y = (s16)HIWORD(lp);
        if (scaled && win_w > 0 && win_h > 0) {
            /* the game's image is letterboxed into the window (gl_present) */
            float wa = (float)win_w / win_h, ca = (float)mode_w / mode_h;
            float vw = win_w, vh = win_h, ox = 0, oy = 0;
            if (wa > ca) { vw = win_h * ca; ox = (win_w - vw) / 2; } else { vh = win_w / ca; oy = (win_h - vh) / 2; }
            x = (int)((x - ox) * mode_w / vw); y = (int)((y - oy) * mode_h / vh);
        }
        if (x < 0) x = 0; if (y < 0) y = 0; if (x >= mode_w) x = mode_w - 1; if (y >= mode_h) y = mode_h - 1;
        if (msg == WM_MOUSEMOVE) {
            e.b[0] = EV_MOTION;
            e.b[2] = (u8)((wp & MK_LBUTTON ? 1 : 0) | (wp & MK_MBUTTON ? 2 : 0) | (wp & MK_RBUTTON ? 4 : 0));
            *(u16 *)(e.b + 4) = (u16)x; *(u16 *)(e.b + 6) = (u16)y;
            *(s16 *)(e.b + 8) = (s16)(x - lx_); *(s16 *)(e.b + 10) = (s16)(y - ly_);
        } else {
            int down = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN;
            e.b[0] = down ? EV_BUTTONDOWN : EV_BUTTONUP;
            e.b[2] = (msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP) ? 1 : (msg == WM_MBUTTONDOWN || msg == WM_MBUTTONUP) ? 2 : 3;
            e.b[3] = (u8)down;
            *(u16 *)(e.b + 4) = (u16)x; *(u16 *)(e.b + 6) = (u16)y;
            if (down) { release_keys(0); SetCapture(h); } else ReleaseCapture();
        }
        lx_ = x; ly_ = y;
        push_ev(&e);
        return 0;
    }
    }
    return DefWindowProcA(h, msg, wp, lp);
}

void sdl_pump(void) {
    MSG m;
    { static DWORD last; DWORD me = GetCurrentThreadId(); if (me != last && lx_env_int("LOGMSG", 0)) { LOG("pump on thread %lu (window thread %lu)\n", me, hwnd ? GetWindowThreadProcessId(hwnd, NULL) : 0); last = me; } }
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageA(&m); }
}

static int __cdecl SDL_PollEvent(SDL_Event *ev) {
    sdl_pump();
    if (!qcs_init) return 0;
    EnterCriticalSection(&qcs);
    int have = qh != qt;
    if (have) { if (ev) { *ev = q[qh]; qh = (qh + 1) % QN; } }
    LeaveCriticalSection(&qcs);
    if (have && ev && lx_env_int("LOGINPUT", 0) && (ev->b[0] != EV_MOTION || lx_env_int("LOGINPUT", 0) > 1)) {
        LOG("event %d key %d button %d |", ev->b[0], *(s32 *)(ev->b + 8), ev->b[2]);
        for (int i = 0; i < 20; i++) LOG(" %02x", ev->b[i]);
        LOG("\n");
    }
    return have;
}

static const SDL_VideoInfo *__cdecl SDL_GetVideoInfo(void) {
    vinfo.bits = 1 | 2;                           /* hw_available, wm_available */
    vinfo.video_mem = 256 * 1024;
    vinfo.vfmt = &fmt32;
    if (!vinfo.current_w) { vinfo.current_w = GetSystemMetrics(SM_CXSCREEN); vinfo.current_h = GetSystemMetrics(SM_CYSCREEN); }
    return &vinfo;
}

static SDL_Surface *__cdecl SDL_SetVideoMode(int w, int h, int bpp, u32 flags) {
    LOG("SDL_SetVideoMode(%d, %d, %d, %#x)\n", w, h, bpp, flags);
    mode_w = w; mode_h = h;
    int windowed = lx_env_int("WINDOWED", 0);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    const char *ws = getenv("BBHR_WINDOW");
    win_w = w; win_h = h;
    if (ws && sscanf(ws, "%dx%d", &win_w, &win_h) == 2) windowed = 1;
    else if (!windowed) { win_w = sw; win_h = sh; }
    else if (win_w > sw * 9 / 10 || win_h > sh * 9 / 10) {     /* keep a window on screen */
        float s = (float)sw * 0.85f / win_w, s2 = (float)sh * 0.85f / win_h;
        if (s2 < s) s = s2;
        win_w = (int)(win_w * s); win_h = (int)(win_h * s);
    }
    if (!hwnd) {
        WNDCLASSA wc = { 0 };
        wc.style = CS_OWNDC;
        wc.lpfnWndProc = wndproc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.hIcon = LoadIconA(wc.hInstance, MAKEINTRESOURCEA(1));
        wc.hCursor = LoadCursor(NULL, IDC_CROSS);
        wc.lpszClassName = "BBHRWindow";
        RegisterClassA(&wc);
        DWORD style = windowed ? (WS_OVERLAPPEDWINDOW & ~(WS_THICKFRAME | WS_MAXIMIZEBOX)) : WS_POPUP;
        RECT r = { 0, 0, win_w, win_h };
        AdjustWindowRect(&r, style, FALSE);
        int x = windowed ? CW_USEDEFAULT : 0, y = windowed ? CW_USEDEFAULT : 0;
        hwnd = CreateWindowExA(0, wc.lpszClassName, LX_TITLE, style | WS_VISIBLE, x, y, r.right - r.left,
                               r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
        if (!hwnd) { SDL_SetError("CreateWindow failed (%lu)", GetLastError()); return NULL; }
        /* The GL context lives on a hidden helper window; frames reach the visible one through a
         * Direct3D swap chain (dxpresent.c), which the desktop compositor and screenshot tools see.
         * GL drawing straight into a borderless window that covers the screen is scanned out past
         * the compositor, and Print Screen then shows a frame from startup. */
        WNDCLASSA hc = { 0 };
        hc.style = CS_OWNDC; hc.lpfnWndProc = DefWindowProcA; hc.hInstance = wc.hInstance;
        hc.lpszClassName = "BBHRGLHelper";
        RegisterClassA(&hc);
        HWND helper = CreateWindowExA(0, hc.lpszClassName, "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
        PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
                                      PFD_TYPE_RGBA, 32 };
        pfd.cAlphaBits = (BYTE)(gl_attr[3] > 0 ? 8 : 0);
        pfd.cDepthBits = (BYTE)(gl_attr[6] > 0 ? 24 : 0);
        pfd.cStencilBits = (BYTE)(gl_attr[7] > 0 ? 8 : 0);
        HDC wdc = GetDC(hwnd);
        hdc = helper ? GetDC(helper) : wdc;
        int pf = ChoosePixelFormat(hdc, &pfd);
        if (!pf || !SetPixelFormat(hdc, pf, &pfd)) { SDL_SetError("no OpenGL pixel format"); return NULL; }
        hglrc = wglCreateContext(hdc);
        if (!hglrc || !wglMakeCurrent(hdc, hglrc)) { SDL_SetError("cannot create an OpenGL context"); return NULL; }
        /* the game always draws into an offscreen framebuffer at its resolution */
        gl_present_hook_init(w, h);
        if (!lx_env_int("GLPRESENT", 0) && hdc != wdc && gl_fbo_active()) {
            DEVMODEA dm0 = { .dmSize = sizeof dm0 };
            int hz0 = EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm0) ? (int)dm0.dmDisplayFrequency : 60;
            int cap0 = lx_env_int("FPS", 60);
            int sync = lx_env_int("VSYNC", cap0 <= 0 || hz0 <= 1 || hz0 % cap0 == 0 || (hz0 + 1) % cap0 == 0 ? 1 : 0) != 0;
            use_dx = dxp_init(hwnd, win_w, win_h, sync);
        }
        if (!use_dx) {
            /* OpenGL presents on the window itself. A borderless window exactly the size of the
             * screen is then scanned out past the compositor; one pixel more keeps it composited. */
            if (SetPixelFormat(wdc, pf, &pfd) || GetPixelFormat(wdc) == pf) { hdc = wdc; wglMakeCurrent(hdc, hglrc); }
            if (!windowed && !lx_env_int("EXCLUSIVE", 0))
                SetWindowPos(hwnd, NULL, 0, 0, r.right - r.left, r.bottom - r.top + 1, SWP_NOMOVE | SWP_NOZORDER);
        }
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        sdl_pump();
    }
    scaled = win_w != w || win_h != h;
    const char *ver = (const char *)glGetString(GL_VERSION);
    if (!ver || atoi(ver) < 3) {
        /* the game's shaders need OpenGL 3; this is Windows' software GL 1.1 (no driver, or a
         * Remote Desktop session, which has no hardware GL by default) */
        char m[400];
        snprintf(m, sizeof m, "Big Buck Hunter Reloaded needs OpenGL 3 or newer, but this session only has "
                 "\"%s\" (OpenGL %s).\n\nUpdate the graphics driver, or run the game on the local "
                 "desktop rather than over Remote Desktop.", (const char *)glGetString(GL_RENDERER), ver ? ver : "?");
        LOG("%s\n", m);
        MessageBoxA(hwnd, m, "Big Buck Hunter Reloaded", MB_OK | MB_ICONERROR);
        lx_exit(1);
    }
    /* vsync only where the monitor refresh is a multiple of the 60 fps cap; otherwise (74 Hz,
     * 144 Hz...) waiting for both halves the rate, so the cap alone paces frames */
    DEVMODEA dm = { .dmSize = sizeof dm };
    int hz = EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm) ? (int)dm.dmDisplayFrequency : 60;
    int cap = lx_env_int("FPS", 60);
    int si = lx_env_int("VSYNC", cap <= 0 || hz <= 1 || hz % cap == 0 || (hz + 1) % cap == 0 ? 1 : 0);
    LOG("display %d Hz, frame cap %d, swap interval %d\n", hz, cap, si);
    BOOL (WINAPI *swapint)(int) = (BOOL (WINAPI *)(int))wglGetProcAddress("wglSwapIntervalEXT");
    if (swapint) swapint(si);
    memset(&screen, 0, sizeof screen);
    screen.flags = flags | SDL_OPENGL;
    screen.format = &fmt32;
    screen.w = w; screen.h = h;
    screen.pitch = (u16)(w * 4);
    screen.cw = (u16)w; screen.ch = (u16)h;
    screen.refcount = 1;
    vinfo.current_w = w; vinfo.current_h = h;
    LOG("window %dx%d%s, game resolution %dx%d\n", win_w, win_h, windowed ? "" : " (fullscreen)", w, h);
    return &screen;
}
static SDL_Surface *__cdecl SDL_GetVideoSurface(void) { return hwnd ? &screen : NULL; }
static void __cdecl SDL_FreeSurface(SDL_Surface *s) { if (s && s != &screen) free(s); }

/* back-buffer dumps for testing: BBHR_SHOT_EVERY=n frames into BBHR_SHOT_DIR (default shots\).
 * With BBHR_SHOT_DIR set, a file shot_now.txt in the game folder asks for one dump now, named
 * after its first line; the file is deleted once taken. */
static void dump_frame(const char *name) {
    const char *dir = getenv("BBHR_SHOT_DIR");
    char d[MAX_PATH], p[MAX_PATH];
    if (dir && (dir[0] == '\\' || dir[0] == '/' || (dir[0] && dir[1] == ':')))
        snprintf(d, sizeof d, "%s", dir);                       /* absolute */
    else
        snprintf(d, sizeof d, "%s\\%s", lx_base_dir, dir ? dir : "shots");
    CreateDirectoryA(d, NULL);
    snprintf(p, sizeof p, "%s\\%s.bmp", d, name);
    int w = mode_w, h = mode_h, stride = (w * 3 + 3) & ~3;
    unsigned char *px = malloc((size_t)stride * h);
    if (!px) return;
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    gl_select_game_read();
    glReadPixels(0, 0, w, h, 0x80E0 /* GL_BGR */, GL_UNSIGNED_BYTE, px);
    FILE *f = fopen(p, "wb");
    if (f) {
        unsigned char hd[54] = { 'B', 'M' };
        *(uint32_t *)(hd + 2) = 54 + stride * h; *(uint32_t *)(hd + 10) = 54; *(uint32_t *)(hd + 14) = 40;
        *(int32_t *)(hd + 18) = w; *(int32_t *)(hd + 22) = h; *(uint16_t *)(hd + 26) = 1; *(uint16_t *)(hd + 28) = 24;
        *(uint32_t *)(hd + 34) = stride * h;
        fwrite(hd, 1, 54, f); fwrite(px, 1, (size_t)stride * h, f); fclose(f);
    }
    free(px);
}

static void maybe_shot(void) {
    static int every = -1, ondemand, frame;
    if (every < 0) { every = lx_env_int("SHOT_EVERY", 0); ondemand = getenv("BBHR_SHOT_DIR") != NULL; }
    frame++;
    char name[64];
    if (every && frame % every == 0) { snprintf(name, sizeof name, "frame_%06d", frame); dump_frame(name); }
    if (ondemand && frame % 10 == 0) {
        char req[MAX_PATH];
        snprintf(req, sizeof req, "%s\\shot_now.txt", lx_base_dir);
        FILE *f = fopen(req, "r");
        if (!f) return;
        if (!fgets(name, sizeof name, f)) name[0] = 0;
        fclose(f);
        DeleteFileA(req);
        name[strcspn(name, "\r\n")] = 0;
        for (char *s = name; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_' && *s != '-') *s = '_';
        if (!name[0]) snprintf(name, sizeof name, "now_%06d", frame);
        dump_frame(name);
    }
}
/* frame rate in the log once a minute */
static void count_frame(void) {
    static LARGE_INTEGER f, t0;
    static int n;
    LARGE_INTEGER t;
    if (!f.QuadPart) { QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0); }
    n++;
    QueryPerformanceCounter(&t);
    double s = (double)(t.QuadPart - t0.QuadPart) / f.QuadPart;
    if (s >= 60) { char mem[160]; lx_mem_summary(mem, sizeof mem); LOG("%.1f fps, %s", n / s, mem); n = 0; t0 = t; }
}

/* The cabinet's monitor runs at 60 Hz and parts of the game (camera paths among them) assume
 * that: faster frames, e.g. vsync on a 74 Hz monitor, send the hunt camera off its path. */
static void pace_frame(void) {
    static int fps = -1;
    static int64_t next;
    if (fps < 0) fps = lx_env_int("FPS", 60);
    if (fps <= 0) return;
    int64_t per = 1000000000LL / fps, now = lx_now_ns();
    if (!next || now - next > per * 4) next = now;
    next += per;
    if (next > now) lx_sleep_ns(next - now);
}

static void __cdecl SDL_GL_SwapBuffers(void) {
    if (!hwnd) return;
    count_frame();
    pace_frame();
    { static int fr; if (++fr == 1200) lx_watch_arm(); }
    maybe_shot();
    if (use_dx && dxp_active()) gl_present_dx(win_w, win_h);
    else { gl_present(win_w, win_h); SwapBuffers(hdc); }
    sdl_pump();
}
static void __cdecl SDL_WM_SetCaption(const char *title, const char *icon) {
    (void)icon;
    LOG("caption: %s\n", title ? title : "");
}
static int __cdecl SDL_ShowCursor(int toggle) {
    int was = cursor_shown;
    if (toggle >= 0) cursor_shown = toggle || lx_env_int("CURSOR", 1);
    return was;
}
static int __cdecl SDL_EnableKeyRepeat(int delay, int interval) { (void)delay; (void)interval; return 0; }

/* SDL_SysWMinfo for X11: version, subsystem, display, window, lock, unlock, fswindow, wmwindow */
static int fake_display[64];
static int __cdecl SDL_GetWMInfo(u32 *info) {
    if (!info) return -1;
    info[1] = 0;                                   /* SDL_SYSWM_X11 */
    info[2] = (u32)fake_display;
    info[3] = info[6] = info[7] = (u32)hwnd;
    info[4] = info[5] = 0;
    return 1;
}
static int __cdecl XDefaultScreen(void *dpy) { (void)dpy; return 0; }

/* ------------------------------------------------------------------ RWops */
typedef struct RW RW;
struct RW {
    int (__cdecl *seek)(RW *, int, int);
    int (__cdecl *read)(RW *, void *, int, int);
    int (__cdecl *write)(RW *, const void *, int, int);
    int (__cdecl *close)(RW *);
    u32 type;
    int autoclose; FILE *fp;                       /* hidden.stdio */
};
static int __cdecl rw_seek(RW *c, int off, int wh) { if (fseek(c->fp, off, wh)) { SDL_Error(3); return -1; } return (int)ftell(c->fp); }
static int __cdecl rw_read(RW *c, void *p, int sz, int n) { return sz > 0 ? (int)fread(p, sz, n, c->fp) : 0; }
static int __cdecl rw_write(RW *c, const void *p, int sz, int n) { return sz > 0 ? (int)fwrite(p, sz, n, c->fp) : 0; }
static int __cdecl rw_close(RW *c) { if (c) { if (c->autoclose && c->fp) fclose(c->fp); free(c); } return 0; }
static RW *__cdecl SDL_RWFromFile(const char *file, const char *mode) {
    char w[MAX_PATH * 2];
    int pm = mode && mode[0] == 'r' ? (strchr(mode, '+') ? LX_PATH_WRITE : LX_PATH_READ) : LX_PATH_CREATE;
    if (!file || lx_path(file, w, sizeof w, pm)) { SDL_SetError("Couldn't open %s", file ? file : "(null)"); return NULL; }
    char m[8]; int j = 0;
    for (const char *s = mode ? mode : "rb"; *s && j < 5; s++) if (*s != 'b') m[j++] = *s;
    m[j++] = 'b'; m[j] = 0;
    FILE *f = fopen(w, m);
    if (!f) { SDL_SetError("Couldn't open %s", file); VLOG("SDL_RWFromFile(%s) failed\n", file); return NULL; }
    RW *c = calloc(1, sizeof *c);
    c->seek = rw_seek; c->read = rw_read; c->write = rw_write; c->close = rw_close;
    c->type = 2; c->autoclose = 1; c->fp = f;
    return c;
}
static void __cdecl SDL_FreeRW(RW *c) { free(c); }
static u16 __cdecl SDL_ReadBE16(RW *c) { u8 b[2] = { 0 }; c->read(c, b, 2, 1); return (u16)(b[0] << 8 | b[1]); }
static u32 __cdecl SDL_ReadBE32(RW *c) { u8 b[4] = { 0 }; c->read(c, b, 4, 1); return (u32)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]; }
static u32 __cdecl SDL_ReadLE32(RW *c) { u32 v = 0; c->read(c, &v, 4, 1); return v; }

/* ------------------------------------------------------------------ audio */
#define AUDIO_U8     0x0008
#define AUDIO_S8     0x8008
#define AUDIO_U16LSB 0x0010
#define AUDIO_S16LSB 0x8010
#define AUDIO_U16MSB 0x1010
#define AUDIO_S16MSB 0x9010
typedef struct { s32 freq; u16 format; u8 channels, silence; u16 samples, padding; u32 size;
                 u32 callback; u32 userdata; } SDL_AudioSpec;   /* callback: a guest function */

static SDL_AudioSpec aspec;
static HWAVEOUT wo;
static HANDLE athread, aevent;
static volatile int aopen, apaused = 1, aquit;
static CRITICAL_SECTION acs;
static int acs_init;
#define NBUF 4

/* BBHR_LOGAUDIO=1: the loudest 16-bit sample the game produced, logged every 10 s (tests audio
 * without listening; works muted too) */
static void audio_meter(const u8 *b, u32 n) {
    static int on = -1, peak;
    static int64_t t0;
    if (on < 0) { on = lx_env_int("LOGAUDIO", 0); t0 = lx_now_ns(); }
    if (!on || aspec.format != 0x8010) return;
    for (u32 i = 0; i + 1 < n; i += 2) { int v = abs(*(const s16 *)(b + i)); if (v > peak) peak = v; }
    if (lx_now_ns() - t0 >= 10000000000LL) { LOG("audio peak %d\n", peak); peak = 0; t0 = lx_now_ns(); }
}

static DWORD WINAPI audio_thread(void *arg) {
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    int mute = lx_env_int("MUTE", 0);
    WAVEHDR hdr[NBUF];
    u8 *buf[NBUF];
    for (int i = 0; i < NBUF; i++) {
        buf[i] = calloc(1, aspec.size);
        memset(&hdr[i], 0, sizeof hdr[i]);
        hdr[i].lpData = (char *)buf[i];
        hdr[i].dwBufferLength = aspec.size;
        if (wo) waveOutPrepareHeader(wo, &hdr[i], sizeof hdr[i]);
        hdr[i].dwFlags |= WHDR_DONE;                        /* after: preparing clears it, and a buffer
                                                             * never marked done is never queued */
    }
    void (__cdecl *cb)(u32, u8 *, int) = (void (__cdecl *)(u32, u8 *, int))(uintptr_t)aspec.callback;
    int64_t period = (int64_t)aspec.samples * 1000000000 / aspec.freq, next = lx_now_ns();
    while (!aquit) {
        if (!wo) {                                          /* muted: keep real-time pacing */
            next += period;
            int64_t d = next - lx_now_ns();
            if (d > 0) lx_sleep_ns(d); else if (d < -period * 4) next = lx_now_ns();
            if (!apaused) { EnterCriticalSection(&acs); memset(buf[0], aspec.silence, aspec.size); cb(aspec.userdata, buf[0], (int)aspec.size); LeaveCriticalSection(&acs); audio_meter(buf[0], aspec.size); }
            continue;
        }
        int any = 0;
        for (int i = 0; i < NBUF; i++) {
            if (!(hdr[i].dwFlags & WHDR_DONE)) continue;
            any = 1;
            memset(buf[i], aspec.silence, aspec.size);
            if (!apaused) { EnterCriticalSection(&acs); cb(aspec.userdata, buf[i], (int)aspec.size); LeaveCriticalSection(&acs); audio_meter(buf[i], aspec.size); }
            hdr[i].dwFlags &= ~WHDR_DONE;
            waveOutWrite(wo, &hdr[i], sizeof hdr[i]);
        }
        if (!any) WaitForSingleObject(aevent, 20);
    }
    (void)mute;
    return 0;
}

static int __cdecl SDL_OpenAudio(SDL_AudioSpec *want, SDL_AudioSpec *got) {
    if (aopen) { SDL_SetError("Audio device is already opened"); return -1; }
    if (!acs_init) { InitializeCriticalSection(&acs); acs_init = 1; }
    aspec = *want;
    if (aspec.format != AUDIO_S16LSB && aspec.format != AUDIO_U8) aspec.format = AUDIO_S16LSB;
    if (aspec.channels < 1 || aspec.channels > 2) aspec.channels = 2;
    if (!aspec.samples) aspec.samples = 1024;
    aspec.silence = aspec.format == AUDIO_U8 ? 0x80 : 0;
    aspec.size = (u32)aspec.samples * aspec.channels * (aspec.format == AUDIO_U8 ? 1 : 2);
    LOG("SDL_OpenAudio: %d Hz, format %#x, %d channels, %d samples\n", aspec.freq, aspec.format, aspec.channels, aspec.samples);
    if (!lx_env_int("MUTE", 0)) {
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, aspec.channels, (DWORD)aspec.freq, 0, 0, (WORD)(aspec.format == AUDIO_U8 ? 8 : 16), 0 };
        wf.nBlockAlign = (WORD)(wf.nChannels * wf.wBitsPerSample / 8);
        wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
        aevent = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (waveOutOpen(&wo, WAVE_MAPPER, &wf, (DWORD_PTR)aevent, 0, CALLBACK_EVENT) != MMSYSERR_NOERROR) {
            LOG("waveOutOpen failed; audio muted\n");
            wo = NULL;
        }
    } else LOG("audio muted (BBHR_MUTE)\n");
    if (got) *got = aspec;
    else if (want->format != aspec.format || want->channels != aspec.channels) {
        /* without 'obtained' SDL converts for the caller; the game always asks for what we give */
        LOG("SDL_OpenAudio: format %#x/%d not supported without conversion\n", want->format, want->channels);
    }
    aopen = 1; aquit = 0; apaused = 1;
    athread = CreateThread(NULL, 0, audio_thread, NULL, 0, NULL);
    return 0;
}
static void __cdecl SDL_PauseAudio(int p) { apaused = p; }
static void __cdecl SDL_LockAudio(void) { if (acs_init) EnterCriticalSection(&acs); }
static void __cdecl SDL_UnlockAudio(void) { if (acs_init) LeaveCriticalSection(&acs); }
static void __cdecl SDL_CloseAudio(void) {
    if (!aopen) return;
    aquit = 1;
    if (aevent) SetEvent(aevent);
    WaitForSingleObject(athread, 2000);
    CloseHandle(athread);
    if (wo) { waveOutReset(wo); waveOutClose(wo); wo = NULL; }
    aopen = 0;
}
static char *__cdecl SDL_AudioDriverName(char *buf, int n) {
    if (!aopen && !(inited & SDL_INIT_AUDIO)) return NULL;
    snprintf(buf, n, "%s", "waveout");
    return buf;
}

static void __cdecl SDL_MixAudio(u8 *dst, const u8 *src, u32 len, int vol) {
    if (vol <= 0) return;
    if (vol > 128) vol = 128;
    if (aspec.format == AUDIO_U8) {
        for (u32 i = 0; i < len; i++) {
            int v = (int)dst[i] - 128 + (((int)src[i] - 128) * vol) / 128;
            dst[i] = (u8)((v > 127 ? 127 : v < -128 ? -128 : v) + 128);
        }
        return;
    }
    s16 *d = (s16 *)dst; const s16 *s = (const s16 *)src;
    for (u32 i = 0; i < len / 2; i++) {
        int v = d[i] + (s[i] * vol) / 128;
        d[i] = (s16)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
    }
}

/* SDL_AudioCVT (84 bytes on i386). The conversion is done here in one step; the filter slots
 * keep the source and destination rates and channel counts. */
typedef struct { s32 needed; u16 src_format, dst_format; double rate_incr; u8 *buf; s32 len, len_cvt, len_mult;
                 double len_ratio; u32 filters[10]; s32 filter_index; } __attribute__((packed, aligned(4))) SDL_AudioCVT;

_Static_assert(sizeof(SDL_AudioCVT) == 84, "SDL_AudioCVT layout");
_Static_assert(sizeof(SDL_AudioSpec) == 24, "SDL_AudioSpec layout");
_Static_assert(sizeof(SDL_Surface) == 60, "SDL_Surface layout");
_Static_assert(sizeof(SDL_PixelFormat) == 40, "SDL_PixelFormat layout");

static int __cdecl SDL_BuildAudioCVT(SDL_AudioCVT *cvt, u16 sf, u8 sc, int sr, u16 df, u8 dc, int dr) {
    memset(cvt, 0, sizeof *cvt);
    cvt->src_format = sf; cvt->dst_format = df;
    cvt->filters[0] = sc; cvt->filters[1] = (u32)sr; cvt->filters[2] = dc; cvt->filters[3] = (u32)dr;
    int sbytes = (sf & 0xFF) / 8, dbytes = (df & 0xFF) / 8;
    if (!sc || !dc || !sr || !dr || !sbytes || !dbytes) { SDL_SetError("Invalid audio format"); return -1; }
    double ratio = (double)dbytes * dc * dr / ((double)sbytes * sc * sr);
    cvt->rate_incr = (double)dr / sr;
    cvt->len_ratio = ratio;
    cvt->len_mult = (int)ratio + 1;
    if (cvt->len_mult < 1) cvt->len_mult = 1;
    cvt->needed = !(sf == df && sc == dc && sr == dr);
    cvt->filter_index = cvt->needed;
    return cvt->needed;
}

static float sample_in(const u8 *p, u16 f) {
    switch (f) {
    case AUDIO_U8: return ((int)*p - 128) / 128.0f;
    case AUDIO_S8: return (int8_t)*p / 128.0f;
    case AUDIO_S16LSB: return (s16)(p[0] | p[1] << 8) / 32768.0f;
    case AUDIO_U16LSB: return ((int)(p[0] | p[1] << 8) - 32768) / 32768.0f;
    case AUDIO_S16MSB: return (s16)(p[1] | p[0] << 8) / 32768.0f;
    case AUDIO_U16MSB: return ((int)(p[1] | p[0] << 8) - 32768) / 32768.0f;
    }
    return 0;
}
static void sample_out(u8 *p, u16 f, float v) {
    if (v > 1) v = 1; if (v < -1) v = -1;
    int s = (int)(v * 32767.0f);
    switch (f) {
    case AUDIO_U8: *p = (u8)((s >> 8) + 128); break;
    case AUDIO_S8: *p = (u8)(int8_t)(s >> 8); break;
    case AUDIO_S16LSB: p[0] = (u8)s; p[1] = (u8)(s >> 8); break;
    case AUDIO_U16LSB: s += 32768; p[0] = (u8)s; p[1] = (u8)(s >> 8); break;
    case AUDIO_S16MSB: p[1] = (u8)s; p[0] = (u8)(s >> 8); break;
    case AUDIO_U16MSB: s += 32768; p[1] = (u8)s; p[0] = (u8)(s >> 8); break;
    }
}

static int __cdecl SDL_ConvertAudio(SDL_AudioCVT *cvt) {
    if (!cvt->buf) { SDL_SetError("No buffer allocated for conversion"); return -1; }
    if (!cvt->needed) { cvt->len_cvt = cvt->len; return 0; }
    u16 sf = cvt->src_format, df = cvt->dst_format;
    int sc = (int)cvt->filters[0], sr = (int)cvt->filters[1], dc = (int)cvt->filters[2], dr = (int)cvt->filters[3];
    int sb = (sf & 0xFF) / 8, db = (df & 0xFF) / 8;
    int nin = cvt->len / (sb * sc);
    long long nout = (long long)nin * dr / sr;
    if ((long long)nout * db * dc > (long long)cvt->len * cvt->len_mult) nout = (long long)cvt->len * cvt->len_mult / (db * dc);
    float *tmp = malloc(sizeof(float) * (size_t)(nin ? nin : 1) * 2);
    if (!tmp) { SDL_Error(0); return -1; }
    for (int i = 0; i < nin; i++) {
        const u8 *p = cvt->buf + (size_t)i * sb * sc;
        float l = sample_in(p, sf), r = sc > 1 ? sample_in(p + sb, sf) : l;
        tmp[2 * i] = l; tmp[2 * i + 1] = r;
    }
    for (long long o = 0; o < nout; o++) {
        double pos = (double)o * sr / dr;
        int i0 = (int)pos; double fr = pos - i0;
        int i1 = i0 + 1 < nin ? i0 + 1 : i0;
        if (i0 >= nin) i0 = i1 = nin - 1;
        float l = (float)(tmp[2 * i0] * (1 - fr) + tmp[2 * i1] * fr);
        float r = (float)(tmp[2 * i0 + 1] * (1 - fr) + tmp[2 * i1 + 1] * fr);
        u8 *q = cvt->buf + (size_t)o * db * dc;
        if (dc == 1) sample_out(q, df, (l + r) * 0.5f);
        else { sample_out(q, df, l); sample_out(q + db, df, r); }
    }
    free(tmp);
    cvt->len_cvt = (int)(nout * db * dc);
    return 0;
}

/* WAV: PCM 8/16-bit (and IEEE float, converted to 16-bit) */
static SDL_AudioSpec *__cdecl SDL_LoadWAV_RW(RW *src, int freesrc, SDL_AudioSpec *spec, u8 **abuf, u32 *alen) {
    SDL_AudioSpec *ret = NULL;
    u8 hdr[12];
    if (!src) { SDL_SetError("Couldn't open WAV"); return NULL; }
    if (src->read(src, hdr, 12, 1) != 1 || memcmp(hdr, "RIFF", 4) || memcmp(hdr + 8, "WAVE", 4)) {
        SDL_SetError("Unrecognized file type (not WAVE)"); goto done;
    }
    u16 tag = 0, ch = 0, bits = 0; u32 rate = 0; int have_fmt = 0;
    for (;;) {
        u8 c[8];
        if (src->read(src, c, 8, 1) != 1) { SDL_SetError("Complex WAVE files not supported"); goto done; }
        u32 n = *(u32 *)(c + 4);
        if (!memcmp(c, "fmt ", 4)) {
            u8 f[40] = { 0 };
            u32 k = n < sizeof f ? n : sizeof f;
            src->read(src, f, k, 1);
            if (n > k) src->seek(src, (int)(n - k), SEEK_CUR);
            if (n & 1) src->seek(src, 1, SEEK_CUR);
            tag = *(u16 *)f; ch = *(u16 *)(f + 2); rate = *(u32 *)(f + 4); bits = *(u16 *)(f + 14);
            if (tag == 0xFFFE && n >= 26) tag = *(u16 *)(f + 24);
            have_fmt = 1;
        } else if (!memcmp(c, "data", 4)) {
            if (!have_fmt) { SDL_SetError("WAVE data before format"); goto done; }
            u8 *d = malloc(n ? n : 1);
            if (!d) { SDL_Error(0); goto done; }
            u32 got = (u32)src->read(src, d, 1, (int)n);
            if (tag == 3 && bits == 32) {                    /* float -> s16 */
                for (u32 i = 0; i < got / 4; i++) { float v = ((float *)d)[i]; sample_out(d + i * 2, AUDIO_S16LSB, v); }
                got /= 2; bits = 16; tag = 1;
            }
            if (tag != 1 || (bits != 8 && bits != 16)) { free(d); SDL_SetError("Unknown WAVE data format: %#x", tag); goto done; }
            memset(spec, 0, sizeof *spec);
            spec->freq = (s32)rate; spec->channels = (u8)ch;
            spec->format = bits == 8 ? AUDIO_U8 : AUDIO_S16LSB;
            spec->samples = 4096;
            *abuf = d; *alen = got & ~(u32)(ch * bits / 8 - 1);
            ret = spec;
            break;
        } else {
            src->seek(src, (int)(n + (n & 1)), SEEK_CUR);
        }
    }
done:
    if (freesrc && src) src->close(src);
    return ret;
}
static void __cdecl SDL_FreeWAV(u8 *p) { free(p); }

/* ------------------------------------------------------------------ shared objects */
static void *__cdecl SDL_LoadObject(const char *name) {
    LOG("SDL_LoadObject(%s)\n", name ? name : "(null)");
    static int handle;
    return &handle;
}
static void *__cdecl SDL_LoadFunction(void *h, const char *name) {
    (void)h;
    void *p = lx_lookup(name);
    if (!p && name[0] == 'g' && name[1] == 'l') p = gl_get_proc(name);
    VLOG("SDL_LoadFunction(%s) = %p\n", name, p);
    if (!p) SDL_SetError("Failed loading %s", name);
    return p;
}
static void __cdecl SDL_UnloadObject(void *h) { (void)h; }
static void __cdecl SDL_Quit(void) { LOG("SDL_Quit\n"); SDL_CloseAudio(); inited = 0; }

const LxSym lx_syms_sdl[] = {
    LXSYM("SDL_AudioDriverName", SDL_AudioDriverName), LXSYM("SDL_BuildAudioCVT", SDL_BuildAudioCVT),
    LXSYM("SDL_CloseAudio", SDL_CloseAudio), LXSYM("SDL_ConvertAudio", SDL_ConvertAudio),
    LXSYM("SDL_Delay", SDL_Delay), LXSYM("SDL_EnableKeyRepeat", SDL_EnableKeyRepeat),
    LXSYM("SDL_Error", SDL_Error), LXSYM("SDL_FreeRW", SDL_FreeRW), LXSYM("SDL_FreeSurface", SDL_FreeSurface),
    LXSYM("SDL_FreeWAV", SDL_FreeWAV), LXSYM("SDL_GL_SetAttribute", SDL_GL_SetAttribute),
    LXSYM("SDL_GL_SwapBuffers", SDL_GL_SwapBuffers), LXSYM("SDL_GetError", SDL_GetError),
    LXSYM("SDL_GetTicks", SDL_GetTicks), LXSYM("SDL_GetVideoInfo", SDL_GetVideoInfo),
    LXSYM("SDL_GetVideoSurface", SDL_GetVideoSurface), LXSYM("SDL_GetWMInfo", SDL_GetWMInfo),
    LXSYM("SDL_Init", SDL_Init), LXSYM("SDL_LoadFunction", SDL_LoadFunction), LXSYM("SDL_LoadObject", SDL_LoadObject),
    LXSYM("SDL_LoadWAV_RW", SDL_LoadWAV_RW), LXSYM("SDL_LockAudio", SDL_LockAudio), LXSYM("SDL_MixAudio", SDL_MixAudio),
    LXSYM("SDL_OpenAudio", SDL_OpenAudio), LXSYM("SDL_PauseAudio", SDL_PauseAudio), LXSYM("SDL_PollEvent", SDL_PollEvent),
    LXSYM("SDL_Quit", SDL_Quit), LXSYM("SDL_RWFromFile", SDL_RWFromFile), LXSYM("SDL_ReadBE16", SDL_ReadBE16),
    LXSYM("SDL_ReadBE32", SDL_ReadBE32), LXSYM("SDL_ReadLE32", SDL_ReadLE32), LXSYM("SDL_SetError", SDL_SetError),
    LXSYM("SDL_SetVideoMode", SDL_SetVideoMode), LXSYM("SDL_ShowCursor", SDL_ShowCursor),
    LXSYM("SDL_UnloadObject", SDL_UnloadObject), LXSYM("SDL_UnlockAudio", SDL_UnlockAudio),
    LXSYM("SDL_WM_SetCaption", SDL_WM_SetCaption), LXSYM("SDL_WasInit", SDL_WasInit),
    { 0, 0 }
};
const LxSym lx_syms_x11[] = {
    LXSYM("XDefaultScreen", XDefaultScreen),
    { 0, 0 }
};
