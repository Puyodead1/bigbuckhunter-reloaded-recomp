/* gl.c - libGL / libGLU / GLX for the game on top of opengl32 + WGL.
 * Windows GL entry points are stdcall, the game calls cdecl: every GL 1.1 import gets a
 * C wrapper, and extension pointers handed out by glXGetProcAddressARB go through a
 * generic cdecl->stdcall thunk. When the window is not the game's resolution, the game's
 * default framebuffer is an offscreen FBO at its resolution; gl_present() draws it
 * letterboxed into the window. */
#include "lx.h"
#include <GL/gl.h>
#include <GL/glu.h>

#define GL_FRAMEBUFFER_EXT              0x8D40
#define GL_READ_FRAMEBUFFER_EXT         0x8CA8
#define GL_DRAW_FRAMEBUFFER_EXT         0x8CA9
#define GL_DRAW_FRAMEBUFFER_BINDING_EXT 0x8CA6
#define GL_READ_FRAMEBUFFER_BINDING_EXT 0x8CAA
#define GL_RENDERBUFFER_EXT             0x8D41
#define GL_COLOR_ATTACHMENT0_EXT        0x8CE0
#define GL_DEPTH_ATTACHMENT_EXT         0x8D00
#define GL_STENCIL_ATTACHMENT_EXT       0x8D20
#define GL_DEPTH24_STENCIL8_EXT         0x88F0
#define GL_FRAMEBUFFER_COMPLETE_EXT     0x8CD5
#define GL_CLAMP_TO_EDGE_               0x812F
#define GL_CURRENT_PROGRAM_             0x8B8D
#define GL_ACTIVE_TEXTURE_              0x84E0
#define GL_TEXTURE0_                    0x84C0

/* ---- extension pointers (stdcall) ------------------------------------------------ */
typedef void   (APIENTRY *PF_BINDFB)(GLenum, GLuint);
typedef void   (APIENTRY *PF_GENFB)(GLsizei, GLuint *);
typedef void   (APIENTRY *PF_FBTEX2D)(GLenum, GLenum, GLenum, GLuint, GLint);
typedef void   (APIENTRY *PF_GENRB)(GLsizei, GLuint *);
typedef void   (APIENTRY *PF_BINDRB)(GLenum, GLuint);
typedef void   (APIENTRY *PF_RBSTORAGE)(GLenum, GLenum, GLsizei, GLsizei);
typedef void   (APIENTRY *PF_FBRB)(GLenum, GLenum, GLenum, GLuint);
typedef GLenum (APIENTRY *PF_CHECKFB)(GLenum);
typedef void   (APIENTRY *PF_UINT)(GLuint);
typedef void   (APIENTRY *PF_ENUM)(GLenum);
typedef void   (APIENTRY *PF_CTI2D)(GLenum, GLint, GLenum, GLsizei, GLsizei, GLint, GLsizei, const void *);
typedef BOOL   (APIENTRY *PF_SWAPINT)(int);
static PF_BINDFB p_bindfb; static PF_GENFB p_genfb; static PF_FBTEX2D p_fbtex2d;
static PF_GENRB p_genrb; static PF_BINDRB p_bindrb; static PF_RBSTORAGE p_rbstorage;
static PF_FBRB p_fbrb; static PF_CHECKFB p_checkfb; static PF_UINT p_useprogram;
static PF_ENUM p_activetex, p_blendeq; static PF_CTI2D p_cti2d; static PF_SWAPINT p_swapint;

static HMODULE h_gl;
static void *wgl_proc(const char *name) {
    void *p = (void *)wglGetProcAddress(name);
    if (p == (void *)0 || p == (void *)1 || p == (void *)2 || p == (void *)3 || p == (void *)-1) p = NULL;
    if (!p) {
        if (!h_gl) h_gl = GetModuleHandleA("opengl32.dll");
        p = (void *)GetProcAddress(h_gl, name);
    }
    return p;
}
static void load_ext(void) {
    static int done;
    if (done) return;
    done = 1;
#define P(v, n) v = (typeof(v))wgl_proc(n)
    P(p_bindfb, "glBindFramebufferEXT");   P(p_genfb, "glGenFramebuffersEXT");
    P(p_fbtex2d, "glFramebufferTexture2DEXT"); P(p_genrb, "glGenRenderbuffersEXT");
    P(p_bindrb, "glBindRenderbufferEXT");  P(p_rbstorage, "glRenderbufferStorageEXT");
    P(p_fbrb, "glFramebufferRenderbufferEXT"); P(p_checkfb, "glCheckFramebufferStatusEXT");
    P(p_useprogram, "glUseProgram");       P(p_activetex, "glActiveTexture");
    P(p_blendeq, "glBlendEquation");       P(p_cti2d, "glCompressedTexImage2D");
    P(p_swapint, "wglSwapIntervalEXT");
#undef P
    if (!p_bindfb) {                        /* core names as a fallback */
        p_bindfb = wgl_proc("glBindFramebuffer"); p_genfb = wgl_proc("glGenFramebuffers");
        p_fbtex2d = wgl_proc("glFramebufferTexture2D"); p_genrb = wgl_proc("glGenRenderbuffers");
        p_bindrb = wgl_proc("glBindRenderbuffer"); p_rbstorage = wgl_proc("glRenderbufferStorage");
        p_fbrb = wgl_proc("glFramebufferRenderbuffer"); p_checkfb = wgl_proc("glCheckFramebufferStatus");
    }
    if (!p_activetex) p_activetex = wgl_proc("glActiveTextureARB");
    if (!p_blendeq) p_blendeq = wgl_proc("glBlendEquationEXT");
    if (!p_cti2d) p_cti2d = wgl_proc("glCompressedTexImage2DARB");
}

/* ---- offscreen framebuffer + rotated present -------------------------------------- */
int gl_rotate = 0;
char gl_snap_path[MAX_PATH];
static GLuint fbo, fbo_tex, fbo_rb;
static int fb_w = 1024, fb_h = 768;

void gl_present_hook_init(int w, int h) {
    fb_w = w; fb_h = h;
    load_ext();
    LOG("GL: %s | %s | %s\n", (const char *)glGetString(GL_VENDOR), (const char *)glGetString(GL_RENDERER),
        (const char *)glGetString(GL_VERSION));
    if (!p_bindfb || !p_genfb || !p_checkfb || !p_genrb) { LOG("no FBO support; rotation disabled\n"); return; }
    glGenTextures(1, &fbo_tex);
    glBindTexture(GL_TEXTURE_2D, fbo_tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE_);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE_);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, fb_w, fb_h, 0, GL_RGBA, GL_UNSIGNED_BYTE, 0);
    glBindTexture(GL_TEXTURE_2D, 0);
    p_genrb(1, &fbo_rb);
    p_bindrb(GL_RENDERBUFFER_EXT, fbo_rb);
    p_rbstorage(GL_RENDERBUFFER_EXT, GL_DEPTH24_STENCIL8_EXT, fb_w, fb_h);
    p_bindrb(GL_RENDERBUFFER_EXT, 0);
    p_genfb(1, &fbo);
    p_bindfb(GL_FRAMEBUFFER_EXT, fbo);
    p_fbtex2d(GL_FRAMEBUFFER_EXT, GL_COLOR_ATTACHMENT0_EXT, GL_TEXTURE_2D, fbo_tex, 0);
    p_fbrb(GL_FRAMEBUFFER_EXT, GL_DEPTH_ATTACHMENT_EXT, GL_RENDERBUFFER_EXT, fbo_rb);
    p_fbrb(GL_FRAMEBUFFER_EXT, GL_STENCIL_ATTACHMENT_EXT, GL_RENDERBUFFER_EXT, fbo_rb);
    GLenum st = p_checkfb(GL_FRAMEBUFFER_EXT);
    if (st != GL_FRAMEBUFFER_COMPLETE_EXT) {
        LOG("FBO incomplete (0x%x); rotation disabled\n", st);
        p_bindfb(GL_FRAMEBUFFER_EXT, 0);
        fbo = 0;
        return;
    }
    glDrawBuffer(GL_COLOR_ATTACHMENT0_EXT);
    glReadBuffer(GL_COLOR_ATTACHMENT0_EXT);
    LOG("offscreen framebuffer %dx%d ready (fbo %u), rotate %d\n", fb_w, fb_h, fbo, gl_rotate);
}
int gl_fbo_active(void) { return fbo != 0; }
/* make glReadPixels read the game's frame (its offscreen framebuffer, or the back buffer) */
void gl_select_game_read(void) {
    if (fbo) { p_bindfb(GL_READ_FRAMEBUFFER_EXT, fbo); glReadBuffer(GL_COLOR_ATTACHMENT0_EXT); }
    else glReadBuffer(GL_BACK);
}

static void __cdecl my_bindfb(GLenum target, GLuint id) {
    if (id == 0 && fbo) id = fbo;
    p_bindfb(target, id);
}
static int bound_is_ours(GLenum q) {
    GLint cur = 0;
    if (!fbo) return 0;
    glGetIntegerv(q, &cur);
    return (GLuint)cur == fbo;
}
static GLenum map_buf(GLenum m) {
    switch (m) {
    case GL_FRONT_LEFT: case GL_BACK_LEFT: case GL_FRONT: case GL_BACK: case GL_LEFT: case GL_FRONT_AND_BACK:
        return GL_COLOR_ATTACHMENT0_EXT;
    }
    return m;
}
static void __cdecl lx_glDrawBuffer(GLenum m) {
    if (bound_is_ours(GL_DRAW_FRAMEBUFFER_BINDING_EXT)) m = map_buf(m);
    glDrawBuffer(m);
}
static void __cdecl lx_glReadBuffer(GLenum m) {
    if (bound_is_ours(GL_READ_FRAMEBUFFER_BINDING_EXT)) m = map_buf(m);
    glReadBuffer(m);
}

/* draw the game's framebuffer letterboxed into target_fb (0 = the window's back buffer); flip
 * turns it upside down for a Direct3D texture, whose rows run top-down */
static void present_into(GLuint target_fb, GLenum drawbuf, int flip, int win_w, int win_h);
void gl_present(int win_w, int win_h) { present_into(0, GL_BACK, 0, win_w, win_h); }

/* through Direct3D (dxpresent.c): draw into the texture shared with D3D, then present it */
int dxp_lock(void); void dxp_present(void); GLuint dxp_gl_texture(void);
void gl_present_dx(int win_w, int win_h) {
    static GLuint dx_fbo;
    if (!fbo) return;
    if (!dxp_lock()) { static int n; if (n++ < 5) LOG("wglDXLockObjectsNV failed\n"); return; }
    if (!dx_fbo) {
        GLint prev = 0;
        glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING_EXT, &prev);
        p_genfb(1, &dx_fbo);
        p_bindfb(GL_FRAMEBUFFER_EXT, dx_fbo);
        p_fbtex2d(GL_FRAMEBUFFER_EXT, GL_COLOR_ATTACHMENT0_EXT, GL_TEXTURE_2D, dxp_gl_texture(), 0);
        GLenum st = p_checkfb(GL_FRAMEBUFFER_EXT);
        if (st != GL_FRAMEBUFFER_COMPLETE_EXT) LOG("Direct3D target framebuffer incomplete (0x%x)\n", st);
        p_bindfb(GL_FRAMEBUFFER_EXT, prev);
    }
    present_into(dx_fbo, GL_COLOR_ATTACHMENT0_EXT, 1, win_w, win_h);
    dxp_present();
}

static void present_into(GLuint target_fb, GLenum drawbuf, int flip, int win_w, int win_h) {
    if (!fbo) return;
    GLint prev_draw = 0, prev_read = 0, prev_prog = 0, prev_active = GL_TEXTURE0_;
    glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING_EXT, &prev_draw);
    glGetIntegerv(GL_READ_FRAMEBUFFER_BINDING_EXT, &prev_read);
    if (p_useprogram) glGetIntegerv(GL_CURRENT_PROGRAM_, &prev_prog);
    if (p_activetex) glGetIntegerv(GL_ACTIVE_TEXTURE_, &prev_active);

    p_bindfb(GL_FRAMEBUFFER_EXT, target_fb);
    glPushAttrib(0x000FFFFF);
    glPushClientAttrib(0xFFFFFFFF);
    if (p_useprogram) p_useprogram(0);
    if (p_activetex) p_activetex(GL_TEXTURE0_);
    glMatrixMode(GL_TEXTURE);    glPushMatrix(); glLoadIdentity();
    glMatrixMode(GL_PROJECTION); glPushMatrix(); glLoadIdentity();
    glMatrixMode(GL_MODELVIEW);  glPushMatrix(); glLoadIdentity();
    static const GLenum off[] = { 0x0B71, 0x0B90, 0x0BE2, 0x0BC0, 0x0B44, 0x0B50, 0x0B60,
        0x0C11, 0x0BF2, 0x8620, 0x8804, 0x0DE0, 0x806F, 0x8513, 0x84F5, 0x8DB9,
        0x0C60, 0x0C61, 0x0C62, 0x0C63 };
    for (unsigned i = 0; i < sizeof off / sizeof off[0]; i++) glDisable(off[i]);
    while (glGetError() != GL_NO_ERROR) {}    /* some caps may be unknown to the driver */
    glColorMask(1, 1, 1, 1);
    glDrawBuffer(drawbuf);
    glViewport(0, 0, win_w, win_h);
    glClearColor(0, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_TEXTURE_2D);
    glBindTexture(GL_TEXTURE_2D, fbo_tex);
    glTexEnvi(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, GL_REPLACE);
    glColor4f(1, 1, 1, 1);

    int r = ((gl_rotate % 360) + 360) % 360;
    float cw = (r == 90 || r == 270) ? fb_h : fb_w;
    float ch = (r == 90 || r == 270) ? fb_w : fb_h;
    float sx = 1, sy = 1;
    if (win_w > 0 && win_h > 0) {
        float wa = (float)win_w / win_h, ca = cw / ch;
        if (wa > ca) sx = ca / wa; else sy = wa / ca;
    }
    if (flip) sy = -sy;
    float t[4][2];                              /* texcoords for TL, TR, BR, BL */
    switch (r) {
    case 90:  { float v[4][2] = {{0,0},{0,1},{1,1},{1,0}}; memcpy(t, v, sizeof t); break; }
    case 180: { float v[4][2] = {{1,0},{0,0},{0,1},{1,1}}; memcpy(t, v, sizeof t); break; }
    case 270: { float v[4][2] = {{1,1},{1,0},{0,0},{0,1}}; memcpy(t, v, sizeof t); break; }
    default:  { float v[4][2] = {{0,1},{1,1},{1,0},{0,0}}; memcpy(t, v, sizeof t); break; }
    }
    glBegin(GL_QUADS);
    glTexCoord2f(t[0][0], t[0][1]); glVertex2f(-sx,  sy);
    glTexCoord2f(t[1][0], t[1][1]); glVertex2f( sx,  sy);
    glTexCoord2f(t[2][0], t[2][1]); glVertex2f( sx, -sy);
    glTexCoord2f(t[3][0], t[3][1]); glVertex2f(-sx, -sy);
    glEnd();

    if (gl_snap_path[0]) {                      /* F12: save exactly what goes on screen */
        int stride = win_w * 3;
        unsigned char *px = malloc((size_t)stride * win_h);
        glPixelStorei(GL_PACK_ALIGNMENT, 1);
        glReadBuffer(drawbuf);
        glReadPixels(0, 0, win_w, win_h, 0x80E0 /* GL_BGR */, GL_UNSIGNED_BYTE, px);
        FILE *f = fopen(gl_snap_path, "wb");
        if (f && px) {
            int pad = (4 - stride % 4) % 4;
            uint32_t img = (uint32_t)(stride + pad) * win_h;
            unsigned char h[54] = { 'B', 'M' };
            *(uint32_t *)(h + 2) = 54 + img; *(uint32_t *)(h + 10) = 54; *(uint32_t *)(h + 14) = 40;
            *(int32_t *)(h + 18) = win_w; *(int32_t *)(h + 22) = win_h;
            *(uint16_t *)(h + 26) = 1; *(uint16_t *)(h + 28) = 24; *(uint32_t *)(h + 34) = img;
            fwrite(h, 1, 54, f);
            static const unsigned char z[4];
            for (int y = 0; y < win_h; y++) { fwrite(px + (size_t)(flip ? win_h - 1 - y : y) * stride, 1, stride, f); fwrite(z, 1, pad, f); }
            LOG("snapshot %dx%d (rotate %d) -> %s\n", win_w, win_h, gl_rotate, gl_snap_path);
        }
        if (f) fclose(f);
        free(px);
        gl_snap_path[0] = 0;
    }

    glMatrixMode(GL_MODELVIEW);  glPopMatrix();
    glMatrixMode(GL_PROJECTION); glPopMatrix();
    glMatrixMode(GL_TEXTURE);    glPopMatrix();
    glPopClientAttrib();
    glPopAttrib();
    if (p_activetex) p_activetex(prev_active);
    if (p_useprogram) p_useprogram(prev_prog);
    p_bindfb(GL_DRAW_FRAMEBUFFER_EXT, prev_draw);
    p_bindfb(GL_READ_FRAMEBUFFER_EXT, prev_read);
}

/* ---- GL 1.1 / GLU cdecl wrappers ------------------------------------------------------ */
#define GL_VOID_FUNCS(X) \
    X(glAlphaFunc, (GLenum a, GLclampf b), (a, b)) \
    X(glBegin, (GLenum a), (a)) \
    X(glBindTexture, (GLenum a, GLuint b), (a, b)) \
    X(glBitmap, (GLsizei a, GLsizei b, GLfloat c, GLfloat d, GLfloat e, GLfloat f, const GLubyte *g), (a, b, c, d, e, f, g)) \
    X(glBlendFunc, (GLenum a, GLenum b), (a, b)) \
    X(glCallList, (GLuint a), (a)) \
    X(glClear, (GLbitfield a), (a)) \
    X(glClearColor, (GLclampf a, GLclampf b, GLclampf c, GLclampf d), (a, b, c, d)) \
    X(glClearDepth, (GLclampd a), (a)) \
    X(glClearStencil, (GLint a), (a)) \
    X(glColor3f, (GLfloat a, GLfloat b, GLfloat c), (a, b, c)) \
    X(glColor3fv, (const GLfloat *a), (a)) \
    X(glColor3ub, (GLubyte a, GLubyte b, GLubyte c), (a, b, c)) \
    X(glColor4f, (GLfloat a, GLfloat b, GLfloat c, GLfloat d), (a, b, c, d)) \
    X(glColor4fv, (const GLfloat *a), (a)) \
    X(glColor4ub, (GLubyte a, GLubyte b, GLubyte c, GLubyte d), (a, b, c, d)) \
    X(glColorMask, (GLboolean a, GLboolean b, GLboolean c, GLboolean d), (a, b, c, d)) \
    X(glColorMaterial, (GLenum a, GLenum b), (a, b)) \
    X(glColorPointer, (GLint a, GLenum b, GLsizei c, const void *d), (a, b, c, d)) \
    X(glCopyTexSubImage2D, (GLenum a, GLint b, GLint c, GLint d, GLint e, GLint f, GLsizei g, GLsizei h), (a, b, c, d, e, f, g, h)) \
    X(glCullFace, (GLenum a), (a)) \
    X(glFinish, (void), ()) \
    X(glTexImage1D, (GLenum a, GLint b, GLint c, GLsizei d, GLint e, GLenum f, GLenum g, const void *h), (a, b, c, d, e, f, g, h)) \
    X(glTexParameterf, (GLenum a, GLenum b, GLfloat c), (a, b, c)) \
    X(glTexParameteriv, (GLenum a, GLenum b, const GLint *c), (a, b, c)) \
    X(glDeleteLists, (GLuint a, GLsizei b), (a, b)) \
    X(glDeleteTextures, (GLsizei a, const GLuint *b), (a, b)) \
    X(glDepthFunc, (GLenum a), (a)) \
    X(glDepthMask, (GLboolean a), (a)) \
    X(glDepthRange, (GLclampd a, GLclampd b), (a, b)) \
    X(glDisable, (GLenum a), (a)) \
    X(glDisableClientState, (GLenum a), (a)) \
    X(glDrawArrays, (GLenum a, GLint b, GLsizei c), (a, b, c)) \
    X(glEnable, (GLenum a), (a)) \
    X(glEnableClientState, (GLenum a), (a)) \
    X(glEnd, (void), ()) \
    X(glEndList, (void), ()) \
    X(glFlush, (void), ()) \
    X(glFogf, (GLenum a, GLfloat b), (a, b)) \
    X(glFogfv, (GLenum a, const GLfloat *b), (a, b)) \
    X(glFogi, (GLenum a, GLint b), (a, b)) \
    X(glFrontFace, (GLenum a), (a)) \
    X(glGenTextures, (GLsizei a, GLuint *b), (a, b)) \
    X(glGetDoublev, (GLenum a, GLdouble *b), (a, b)) \
    X(glGetFloatv, (GLenum a, GLfloat *b), (a, b)) \
    X(glGetIntegerv, (GLenum a, GLint *b), (a, b)) \
    X(glGetTexLevelParameteriv, (GLenum a, GLint b, GLenum c, GLint *d), (a, b, c, d)) \
    X(glGetTexParameterfv, (GLenum a, GLenum b, GLfloat *c), (a, b, c)) \
    X(glHint, (GLenum a, GLenum b), (a, b)) \
    X(glLightModelfv, (GLenum a, const GLfloat *b), (a, b)) \
    X(glLightModeli, (GLenum a, GLint b), (a, b)) \
    X(glLightf, (GLenum a, GLenum b, GLfloat c), (a, b, c)) \
    X(glLightfv, (GLenum a, GLenum b, const GLfloat *c), (a, b, c)) \
    X(glLineWidth, (GLfloat a), (a)) \
    X(glLoadIdentity, (void), ()) \
    X(glLoadMatrixf, (const GLfloat *a), (a)) \
    X(glMaterialf, (GLenum a, GLenum b, GLfloat c), (a, b, c)) \
    X(glMaterialfv, (GLenum a, GLenum b, const GLfloat *c), (a, b, c)) \
    X(glMateriali, (GLenum a, GLenum b, GLint c), (a, b, c)) \
    X(glMatrixMode, (GLenum a), (a)) \
    X(glMultMatrixd, (const GLdouble *a), (a)) \
    X(glMultMatrixf, (const GLfloat *a), (a)) \
    X(glNewList, (GLuint a, GLenum b), (a, b)) \
    X(glNormal3f, (GLfloat a, GLfloat b, GLfloat c), (a, b, c)) \
    X(glNormalPointer, (GLenum a, GLsizei b, const void *c), (a, b, c)) \
    X(glOrtho, (GLdouble a, GLdouble b, GLdouble c, GLdouble d, GLdouble e, GLdouble f), (a, b, c, d, e, f)) \
    X(glPixelMapfv, (GLenum a, GLsizei b, const GLfloat *c), (a, b, c)) \
    X(glPixelStorei, (GLenum a, GLint b), (a, b)) \
    X(glPointSize, (GLfloat a), (a)) \
    X(glPolygonMode, (GLenum a, GLenum b), (a, b)) \
    X(glPolygonOffset, (GLfloat a, GLfloat b), (a, b)) \
    X(glPopAttrib, (void), ()) \
    X(glPopMatrix, (void), ()) \
    X(glPushAttrib, (GLbitfield a), (a)) \
    X(glPushMatrix, (void), ()) \
    X(glRasterPos2i, (GLint a, GLint b), (a, b)) \
    X(glReadPixels, (GLint a, GLint b, GLsizei c, GLsizei d, GLenum e, GLenum f, void *g), (a, b, c, d, e, f, g)) \
    X(glRotatef, (GLfloat a, GLfloat b, GLfloat c, GLfloat d), (a, b, c, d)) \
    X(glScalef, (GLfloat a, GLfloat b, GLfloat c), (a, b, c)) \
    X(glScissor, (GLint a, GLint b, GLsizei c, GLsizei d), (a, b, c, d)) \
    X(glShadeModel, (GLenum a), (a)) \
    X(glStencilMask, (GLuint a), (a)) \
    X(glTexCoord2f, (GLfloat a, GLfloat b), (a, b)) \
    X(glTexCoordPointer, (GLint a, GLenum b, GLsizei c, const void *d), (a, b, c, d)) \
    X(glTexEnvi, (GLenum a, GLenum b, GLint c), (a, b, c)) \
    X(glTexImage2D, (GLenum a, GLint b, GLint c, GLsizei d, GLsizei e, GLint f, GLenum g, GLenum h, const void *i), (a, b, c, d, e, f, g, h, i)) \
    X(glTexParameterfv, (GLenum a, GLenum b, const GLfloat *c), (a, b, c)) \
    X(glTexParameteri, (GLenum a, GLenum b, GLint c), (a, b, c)) \
    X(glTexSubImage2D, (GLenum a, GLint b, GLint c, GLint d, GLsizei e, GLsizei f, GLenum g, GLenum h, const void *i), (a, b, c, d, e, f, g, h, i)) \
    X(glTranslated, (GLdouble a, GLdouble b, GLdouble c), (a, b, c)) \
    X(glTranslatef, (GLfloat a, GLfloat b, GLfloat c), (a, b, c)) \
    X(glVertex2f, (GLfloat a, GLfloat b), (a, b)) \
    X(glVertex2i, (GLint a, GLint b), (a, b)) \
    X(glVertex3f, (GLfloat a, GLfloat b, GLfloat c), (a, b, c)) \
    X(glVertex3fv, (const GLfloat *a), (a)) \
    X(glVertexPointer, (GLint a, GLenum b, GLsizei c, const void *d), (a, b, c, d)) \
    X(glViewport, (GLint a, GLint b, GLsizei c, GLsizei d), (a, b, c, d)) \
    X(gluLookAt, (GLdouble a, GLdouble b, GLdouble c, GLdouble d, GLdouble e, GLdouble f, GLdouble g, GLdouble h, GLdouble i), (a, b, c, d, e, f, g, h, i))

#define GL_RET_FUNCS(X) \
    X(GLboolean, glAreTexturesResident, (GLsizei a, const GLuint *b, GLboolean *c), (a, b, c)) \
    X(GLuint, glGenLists, (GLsizei a), (a)) \
    X(GLenum, glGetError, (void), ()) \
    X(GLboolean, glIsTexture, (GLuint a), (a)) \
    X(const GLubyte *, glGetString, (GLenum a), (a)) \
    X(GLint, gluBuild2DMipmaps, (GLenum a, GLint b, GLint c, GLint d, GLenum e, GLenum f, const void *g), (a, b, c, d, e, f, g)) \
    X(const GLubyte *, gluErrorString, (GLenum a), (a)) \
    X(GLint, gluProject, (GLdouble a, GLdouble b, GLdouble c, const GLdouble *d, const GLdouble *e, const GLint *f, GLdouble *g, GLdouble *h, GLdouble *i), (a, b, c, d, e, f, g, h, i)) \
    X(GLint, gluUnProject, (GLdouble a, GLdouble b, GLdouble c, const GLdouble *d, const GLdouble *e, const GLint *f, GLdouble *g, GLdouble *h, GLdouble *i), (a, b, c, d, e, f, g, h, i))

#define DEF_V(n, P, A) static void __cdecl lx_##n P { n A; }
#define DEF_R(t, n, P, A) static t __cdecl lx_##n P { return n A; }
GL_VOID_FUNCS(DEF_V)
GL_RET_FUNCS(DEF_R)

/* extension functions the game imports directly */
static void __cdecl lx_glActiveTexture(GLenum t) { if (!p_activetex) load_ext(); if (p_activetex) p_activetex(t); }
static void __cdecl lx_glBlendEquation(GLenum m) { if (!p_blendeq) load_ext(); if (p_blendeq) p_blendeq(m); }
static void __cdecl lx_glCompressedTexImage2D(GLenum a, GLint b, GLenum c, GLsizei d, GLsizei e, GLint f, GLsizei g, const void *h) {
    if (!p_cti2d) load_ext();
    if (p_cti2d) p_cti2d(a, b, c, d, e, f, g, h);
}

/* ---- GLX ----------------------------------------------------------------------------- */
static int __cdecl lx_glXSwapIntervalSGI(int n) {
    if (!p_swapint) load_ext();
    /* the game asks for 0 (no vsync) unless its SET_VSYNC option is on; on a PC that only tears
     * and spins the GPU, so sync to the display unless BBHR_VSYNC says otherwise. The default is
     * adaptive (-1, WGL_EXT_swap_control_tear): a late frame is shown at once instead of waiting
     * a whole refresh, which on plain vsync halves the frame rate whenever a frame runs long. */
    n = lx_env_int("VSYNC", n ? n : -1);
    static int last = -12345;
    if (n == last) return 0;           /* the game sets it every frame */
    last = n;
    if (p_swapint && !p_swapint(n) && n < 0) { n = -n; p_swapint(n); }   /* no adaptive: plain */
    LOG("swap interval %d\n", n);
    return 0;
}
static int __cdecl lx_glXGetVideoSyncSGI(unsigned *c) { (void)c; return 5; /* GLX_BAD_CONTEXT */ }
static int __cdecl lx_glXWaitVideoSyncSGI(int d, int r, unsigned *c) { (void)d; (void)r; (void)c; return 5; }
static int __cdecl lx_glXQueryVersion(void *dpy, int *maj, int *min) {
    (void)dpy;
    if (maj) *maj = 1;
    if (min) *min = 4;
    return 1;
}
static const char *__cdecl lx_glXGetClientString(void *dpy, int name) {
    (void)dpy;
    switch (name) {
    case 1: return "bbhr-win";
    case 2: return "1.4";
    case 3: return "GLX_ARB_get_proc_address GLX_SGI_swap_control";
    }
    return NULL;
}
static const char *__cdecl lx_glXQueryExtensionsString(void *dpy, int screen) {
    (void)dpy; (void)screen;
    return "GLX_ARB_get_proc_address GLX_SGI_swap_control GLX_ARB_multisample";
}

/* generic cdecl -> stdcall thunk: copies 16 argument dwords, calls, restores esp */
static unsigned char *thunk_mem;
static int thunk_used;
static struct { char *name; void *thunk; } thunk_cache[512];
static int thunk_n;
static CRITICAL_SECTION thunk_cs;
static int thunk_cs_init;

static void *make_thunk(void *target) {
    if (!thunk_mem) {
        thunk_mem = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        thunk_used = 0;
    }
    if (thunk_used + 48 > 65536) return NULL;
    unsigned char *t = thunk_mem + thunk_used;
    static const unsigned char tmpl[] = {
        0x55, 0x89, 0xE5, 0x56, 0x57, 0x83, 0xEC, 0x40, 0x8D, 0x75, 0x08, 0x89, 0xE7,
        0xB9, 0x10, 0x00, 0x00, 0x00, 0xF3, 0xA5, 0xB8, 0, 0, 0, 0, 0xFF, 0xD0,
        0x8D, 0x65, 0xF8, 0x5F, 0x5E, 0x5D, 0xC3 };
    memcpy(t, tmpl, sizeof tmpl);
    memcpy(t + 21, &target, 4);
    thunk_used += 48;
    FlushInstructionCache(GetCurrentProcess(), t, sizeof tmpl);
    return t;
}

/* the game reads a shader's or program's info log only when it failed: pass it on to bbhr.log */
typedef void (APIENTRY *InfoLogFn)(GLuint, GLsizei, GLsizei *, char *);
static InfoLogFn p_shlog, p_prlog;
static void log_info(const char *what, GLuint o, GLsizei n, GLsizei *len, char *s) {
    static int count;
    if (s && n > 0 && count < 40) { count++; LOG("GL %s %u: %.*s\n", what, o, (int)(len && *len < n ? *len : n), s); }
}
static void __cdecl lx_glGetShaderInfoLog(GLuint o, GLsizei n, GLsizei *len, char *s) {
    if (p_shlog) p_shlog(o, n, len, s);
    log_info("shader", o, n, len, s);
}
static void __cdecl lx_glGetProgramInfoLog(GLuint o, GLsizei n, GLsizei *len, char *s) {
    if (p_prlog) p_prlog(o, n, len, s);
    log_info("program", o, n, len, s);
}

static void *override(const char *n) {
    if (!strcmp(n, "glGetShaderInfoLog")) { p_shlog = (InfoLogFn)wgl_proc(n); return (void *)lx_glGetShaderInfoLog; }
    if (!strcmp(n, "glGetProgramInfoLog")) { p_prlog = (InfoLogFn)wgl_proc(n); return (void *)lx_glGetProgramInfoLog; }
    if (!strcmp(n, "glXGetVideoSyncSGI")) return (void *)lx_glXGetVideoSyncSGI;
    if (!strcmp(n, "glXWaitVideoSyncSGI")) return (void *)lx_glXWaitVideoSyncSGI;
    if (!strcmp(n, "glXSwapIntervalSGI") || !strcmp(n, "glXSwapIntervalMESA")) return (void *)lx_glXSwapIntervalSGI;
    if (!strcmp(n, "glBindFramebufferEXT") || !strcmp(n, "glBindFramebuffer")) {
        load_ext();
        return p_bindfb ? (void *)my_bindfb : NULL;
    }
    return NULL;
}

void *gl_get_proc(const char *name) {
    if (!name) return NULL;
    void *p = override(name);
    if (p) return p;
    if (!thunk_cs_init) { InitializeCriticalSection(&thunk_cs); thunk_cs_init = 1; }
    EnterCriticalSection(&thunk_cs);
    for (int i = 0; i < thunk_n; i++)
        if (!strcmp(thunk_cache[i].name, name)) { p = thunk_cache[i].thunk; LeaveCriticalSection(&thunk_cs); return p; }
    /* our own cdecl wrappers (GL 1.1 names) */
    for (const LxSym *s = lx_syms_gl; s->name; s++)
        if (!strcmp(s->name, name)) { p = s->addr; break; }
    if (!p) {
        void *target = wgl_proc(name);
        if (target) p = make_thunk(target);
    }
    if (p && thunk_n < 512) { thunk_cache[thunk_n].name = lx_strdup(name); thunk_cache[thunk_n].thunk = p; thunk_n++; }
    LeaveCriticalSection(&thunk_cs);
    VLOG("glXGetProcAddress(%s) = %p\n", name, p);
    return p;
}
static void *__cdecl lx_glXGetProcAddressARB(const unsigned char *name) { return gl_get_proc((const char *)name); }

#define TAB_V(n, P, A) LXSYM(#n, lx_##n),
#define TAB_R(t, n, P, A) LXSYM(#n, lx_##n),
const LxSym lx_syms_gl[] = {
    GL_VOID_FUNCS(TAB_V)
    GL_RET_FUNCS(TAB_R)
    LXSYM("glDrawBuffer", lx_glDrawBuffer), LXSYM("glReadBuffer", lx_glReadBuffer),
    LXSYM("glActiveTexture", lx_glActiveTexture), LXSYM("glBlendEquation", lx_glBlendEquation),
    LXSYM("glCompressedTexImage2D", lx_glCompressedTexImage2D),
    LXSYM("glXGetProcAddressARB", lx_glXGetProcAddressARB), LXSYM("glXGetProcAddress", lx_glXGetProcAddressARB),
    LXSYM("glXQueryVersion", lx_glXQueryVersion), LXSYM("glXGetClientString", lx_glXGetClientString),
    LXSYM("glXSwapIntervalSGI", lx_glXSwapIntervalSGI),
    LXSYM("glXQueryExtensionsString", lx_glXQueryExtensionsString),
    { 0, 0 }
};
