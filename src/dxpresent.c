/* dxpresent.c - put the game's frames on screen through a DXGI flip-model swap chain.
 *
 * A borderless OpenGL window covering the screen is scanned out by the GL driver directly,
 * past the desktop compositor: Print Screen, the Snipping Tool, recorders and overlays then see
 * a frame from before GL took over. Here the GL context lives on a hidden helper window and
 * renders into its offscreen framebuffer (gl.c) as before; each frame is drawn into a Direct3D 11
 * texture shared with GL (WGL_NV_DX_interop2), copied into the swap chain and presented, which
 * the compositor and capture tools see like any other D3D game. Without the interop extension
 * the caller falls back to presenting with GL on the window itself. */
#define COBJMACROS
#define INITGUID
#include "lx.h"
#include <d3d11.h>
#include <dxgi1_2.h>
#include <GL/gl.h>

#define WGL_ACCESS_WRITE_DISCARD_NV 0x0002
typedef HANDLE (WINAPI *PF_DXOPEN)(void *);
typedef HANDLE (WINAPI *PF_DXREG)(HANDLE, void *, GLuint, GLenum, GLenum);
typedef BOOL   (WINAPI *PF_DXLOCK)(HANDLE, GLint, HANDLE *);
typedef HRESULT (WINAPI *PF_D3D11CREATE)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                         const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **,
                                         D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static IDXGISwapChain1 *sc;
static ID3D11Texture2D *shared_tex;
static HANDLE gl_dev, gl_obj;
static GLuint gl_tex;
static PF_DXLOCK p_lock, p_unlock;
static int dx_w, dx_h, dx_sync;

/* returns 1 once the swap chain is ready; the GL context must be current */
int dxp_init(HWND hwnd, int w, int h, int sync) {
    const char *fail = NULL;
    HRESULT hr = 0;
    PF_DXOPEN p_open = (PF_DXOPEN)wglGetProcAddress("wglDXOpenDeviceNV");
    PF_DXREG p_reg = (PF_DXREG)wglGetProcAddress("wglDXRegisterObjectNV");
    p_lock = (PF_DXLOCK)wglGetProcAddress("wglDXLockObjectsNV");
    p_unlock = (PF_DXLOCK)wglGetProcAddress("wglDXUnlockObjectsNV");
    if (!p_open || !p_reg || !p_lock || !p_unlock) { fail = "no WGL_NV_DX_interop"; goto out; }

    HMODULE d3d = LoadLibraryA("d3d11.dll");
    PF_D3D11CREATE create = d3d ? (PF_D3D11CREATE)GetProcAddress(d3d, "D3D11CreateDevice") : NULL;
    if (!create) { fail = "no d3d11.dll"; goto out; }
    static const D3D_FEATURE_LEVEL fl[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0 };
    hr = create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, fl, 3,
                D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (FAILED(hr)) { fail = "D3D11CreateDevice"; goto out; }

    IDXGIDevice1 *xdev = NULL; IDXGIAdapter *ad = NULL; IDXGIFactory2 *fac = NULL;
    hr = ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice1, (void **)&xdev);
    if (SUCCEEDED(hr)) { IDXGIDevice1_SetMaximumFrameLatency(xdev, 1); hr = IDXGIDevice1_GetAdapter(xdev, &ad); }
    if (SUCCEEDED(hr)) hr = IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&fac);
    if (SUCCEEDED(hr)) {
        DXGI_SWAP_CHAIN_DESC1 d = { 0 };
        d.Width = (UINT)w; d.Height = (UINT)h;
        d.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        d.SampleDesc.Count = 1;
        d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        d.BufferCount = 2;
        d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        d.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
        hr = IDXGIFactory2_CreateSwapChainForHwnd(fac, (IUnknown *)dev, hwnd, &d, NULL, NULL, &sc);
        if (SUCCEEDED(hr)) IDXGIFactory2_MakeWindowAssociation(fac, hwnd, DXGI_MWA_NO_ALT_ENTER | DXGI_MWA_NO_WINDOW_CHANGES);
    }
    if (fac) IDXGIFactory2_Release(fac);
    if (ad) IDXGIAdapter_Release(ad);
    if (xdev) IDXGIDevice1_Release(xdev);
    if (FAILED(hr)) { fail = "swap chain"; goto out; }

    D3D11_TEXTURE2D_DESC td = { 0 };
    td.Width = (UINT)w; td.Height = (UINT)h; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM; td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT; td.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    hr = ID3D11Device_CreateTexture2D(dev, &td, NULL, &shared_tex);
    if (FAILED(hr)) { fail = "shared texture"; goto out; }

    gl_dev = p_open(dev);
    if (!gl_dev) { fail = "wglDXOpenDeviceNV"; goto out; }
    glGenTextures(1, &gl_tex);
    gl_obj = p_reg(gl_dev, shared_tex, gl_tex, GL_TEXTURE_2D, WGL_ACCESS_WRITE_DISCARD_NV);
    if (!gl_obj) { fail = "wglDXRegisterObjectNV"; goto out; }
    dx_w = w; dx_h = h; dx_sync = sync;
out:
    if (fail) {
        LOG("Direct3D present unavailable (%s, hr %08lx); presenting with OpenGL\n", fail, (unsigned long)hr);
        if (sc) { IDXGISwapChain1_Release(sc); sc = NULL; }
        return 0;
    }
    LOG("presenting through a DXGI flip swap chain %dx%d (sync %d)\n", w, h, sync);
    return 1;
}

int dxp_active(void) { return gl_obj != NULL && sc != NULL; }
GLuint dxp_gl_texture(void) { return gl_tex; }
void dxp_set_sync(int s) { dx_sync = s > 0 ? 1 : 0; }

int dxp_lock(void) { return p_lock(gl_dev, 1, &gl_obj); }

/* after GL has drawn the frame into dxp_gl_texture(): hand it to D3D and present */
void dxp_present(void) {
    glFlush();
    p_unlock(gl_dev, 1, &gl_obj);
    ID3D11Texture2D *bb = NULL;
    if (SUCCEEDED(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb))) {
        ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)bb, (ID3D11Resource *)shared_tex);
        ID3D11Texture2D_Release(bb);
    }
    HRESULT hr = IDXGISwapChain1_Present(sc, (UINT)dx_sync, 0);
    if (FAILED(hr)) { static int n; if (n++ < 5) LOG("Present failed (%08lx)\n", (unsigned long)hr); }
}
