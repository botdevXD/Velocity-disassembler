#include "gui/Window.h"
#include "gui/Logo.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <windows.h>
#include <algorithm>
#include <commdlg.h>
#include <d3d11.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <utility>
#include <windowsx.h>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace velocity_dism::gui::window {

static HWND                    g_hwnd = nullptr;
static HINSTANCE               g_inst = nullptr;
static ID3D11Device*           g_device = nullptr;
static ID3D11DeviceContext*    g_ctx = nullptr;
static IDXGISwapChain*         g_swap = nullptr;
static ID3D11RenderTargetView* g_rtv = nullptr;
static UINT                    g_newW = 0, g_newH = 0;
static float                   g_dpi = 1.0f;
static bool                    g_close = false, g_maxDown = false, g_inFrame = false;
static std::wstring            g_dropped;
static TitleBar                g_bar;
static std::function<void()>   g_frame;
static constexpr UINT_PTR      kTimer = 1;

void* handle()    { return g_hwnd; }
float scale()     { return g_dpi; }
bool  maximized() { return IsZoomed(g_hwnd) != 0; }
void  minimize()  { ShowWindow(g_hwnd, SW_MINIMIZE); }
void  toggleMaximized() { ShowWindow(g_hwnd, maximized() ? SW_RESTORE : SW_MAXIMIZE); }
bool  closeAsked() { const bool c = g_close; g_close = false; return c; }
std::filesystem::path dropped() { return std::exchange(g_dropped, {}); }
void  setTitle(const std::string& title) { SetWindowTextA(g_hwnd, title.c_str()); }
void  quit() { PostQuitMessage(0); }
void  wake() { PostMessageW(g_hwnd, WM_NULL, 0, 0); }
void  setTitleBar(TitleBar bar) { g_bar = std::move(bar); }

static void createTarget() {
    ID3D11Texture2D* back = nullptr;
    g_swap->GetBuffer(0, IID_PPV_ARGS(&back));
    if (back) { g_device->CreateRenderTargetView(back, nullptr, &g_rtv); back->Release(); }
}

static void dropTarget() { if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; } }

static bool createDevice() {
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = g_hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    D3D_FEATURE_LEVEL got;
    const D3D_FEATURE_LEVEL levels[2] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT hr = DXGI_ERROR_UNSUPPORTED;
    for (D3D_DRIVER_TYPE type : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP}) {
        hr = D3D11CreateDeviceAndSwapChain(nullptr, type, nullptr, 0, levels, 2, D3D11_SDK_VERSION, &sd, &g_swap, &g_device, &got, &g_ctx);
        if (hr != DXGI_ERROR_UNSUPPORTED) break;
    }
    if (FAILED(hr)) return false;
    createTarget();
    return true;
}

static void drawFrame() {
    if (g_inFrame) return;
    g_inFrame = true;
    if (g_newW && g_newH) {
        dropTarget();
        g_swap->ResizeBuffers(0, g_newW, g_newH, DXGI_FORMAT_UNKNOWN, 0);
        g_newW = g_newH = 0;
        createTarget();
    }
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();
    g_frame();
    ImGui::Render();
    const float clear[4] = {0x0D / 255.0f, 0x0E / 255.0f, 0x11 / 255.0f, 1.0f};
    g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
    g_ctx->ClearRenderTargetView(g_rtv, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    g_swap->Present(1, 0);
    g_inFrame = false;
}

void run(const std::function<void()>& frame) {
    g_frame = frame;
    ULONGLONG last = GetTickCount64();
    for (;;) {
        if (GetTickCount64() - last > 500) MsgWaitForMultipleObjectsEx(0, nullptr, 100, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            last = GetTickCount64();
            if (msg.message == WM_QUIT) return;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        drawFrame();
        if (IsIconic(g_hwnd)) Sleep(30);
    }
}

static bool inside(const ImVec4& r, POINT p) { return p.x >= r.x && p.x < r.z && p.y >= r.y && p.y < r.w; }

static LRESULT hitTest(LPARAM l) {
    POINT p{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
    ScreenToClient(g_hwnd, &p);
    RECT c;
    GetClientRect(g_hwnd, &c);
    const int edge = (int)(6 * g_dpi);
    if (!maximized() && p.y < edge) return p.x < edge * 2 ? HTTOPLEFT : p.x >= c.right - edge * 2 ? HTTOPRIGHT : HTTOP;
    if (p.y >= g_bar.height) return HTCLIENT;
    if (inside(g_bar.maximize, p)) return HTMAXBUTTON;
    for (const ImVec4& r : g_bar.items) if (inside(r, p)) return HTCLIENT;
    return HTCAPTION;
}

static LRESULT CALLBACK proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(h, msg, w, l)) return 1;
    switch (msg) {
    case WM_NCCALCSIZE:
        if (w) {
            RECT& r = reinterpret_cast<NCCALCSIZE_PARAMS*>(l)->rgrc[0];
            const LONG top = r.top;
            const LRESULT res = DefWindowProcW(h, msg, w, l);
            if (res) return res;
            const UINT dpi = GetDpiForWindow(h);
            r.top = top + (IsZoomed(h) ? GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi) : 0);
            return 0;
        }
        break;
    case WM_NCHITTEST: {
        const LRESULT res = DefWindowProcW(h, msg, w, l);
        return res == HTCLIENT ? hitTest(l) : res;
    }
    case WM_NCLBUTTONDOWN:
    case WM_NCLBUTTONDBLCLK:
        if (w == HTMAXBUTTON) { g_maxDown = true; return 0; }
        break;
    case WM_NCLBUTTONUP:
        if (w == HTMAXBUTTON && g_maxDown) { g_maxDown = false; toggleMaximized(); return 0; }
        g_maxDown = false;
        break;
    case WM_GETMINMAXINFO: {
        auto* m = reinterpret_cast<MINMAXINFO*>(l);
        m->ptMinTrackSize = {(LONG)(860 * g_dpi), (LONG)(480 * g_dpi)};
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_SIZE:
        if (w != SIZE_MINIMIZED) { g_newW = LOWORD(l); g_newH = HIWORD(l); }
        return 0;
    case WM_ENTERSIZEMOVE: SetTimer(h, kTimer, 10, nullptr); return 0;
    case WM_EXITSIZEMOVE:  KillTimer(h, kTimer); return 0;
    case WM_TIMER:
        if (w == kTimer && g_frame) { drawFrame(); return 0; }
        break;
    case WM_DPICHANGED: {
        g_dpi = HIWORD(w) / 96.0f;
        const RECT* r = reinterpret_cast<const RECT*>(l);
        SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((w & 0xFFF0) == SC_KEYMENU) return 0;
        break;
    case WM_DROPFILES: {
        const HDROP drop = reinterpret_cast<HDROP>(w);
        std::wstring path(DragQueryFileW(drop, 0, nullptr, 0) + 1, L'\0');
        path.resize(DragQueryFileW(drop, 0, path.data(), (UINT)path.size()));
        DragFinish(drop);
        g_dropped = std::move(path);
        SetForegroundWindow(h);
        return 0;
    }
    case WM_CLOSE:
        g_close = true;
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

bool create(const char* title) {
    const HINSTANCE inst = g_inst = GetModuleHandleW(nullptr);
    ImGui_ImplWin32_EnableDpiAwareness();
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"VelocityWindow";
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hIconSm = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    RegisterClassExW(&wc);

    const HMONITOR mon = MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    g_dpi = ImGui_ImplWin32_GetDpiScaleForMonitor(mon);
    MONITORINFO mi = {sizeof(mi)};
    GetMonitorInfoW(mon, &mi);
    const int maxW = mi.rcWork.right - mi.rcWork.left, maxH = mi.rcWork.bottom - mi.rcWork.top;
    const int w = std::min((int)(1440 * g_dpi), maxW), h = std::min((int)(1020 * g_dpi), maxH);
    g_hwnd = CreateWindowW(wc.lpszClassName, std::filesystem::path(title).c_str(), WS_OVERLAPPEDWINDOW, mi.rcWork.left + (maxW - w) / 2, mi.rcWork.top + (maxH - h) / 2, w, h,
                           nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) return false;
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20, &dark, sizeof(dark));
    const MARGINS shadow = {0, 0, 1, 0};
    DwmExtendFrameIntoClientArea(g_hwnd, &shadow);
    SetWindowPos(g_hwnd, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    if (!createDevice()) { destroy(); return false; }
    constexpr UINT kCopyGlobalData = 0x0049;
    for (UINT msg : {(UINT)WM_DROPFILES, (UINT)WM_COPYDATA, kCopyGlobalData}) ChangeWindowMessageFilterEx(g_hwnd, msg, MSGFLT_ALLOW, nullptr);
    DragAcceptFiles(g_hwnd, TRUE);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_device, g_ctx);
    ShowWindow(g_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(g_hwnd);
    return true;
}

static struct { int size = 0; ID3D11ShaderResourceView* view = nullptr; } g_logo;

void destroy() {
    if (ImGui::GetCurrentContext()) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
    }
    if (g_logo.view) { g_logo.view->Release(); g_logo.view = nullptr; }
    dropTarget();
    if (g_swap)   { g_swap->Release();   g_swap = nullptr; }
    if (g_ctx)    { g_ctx->Release();    g_ctx = nullptr; }
    if (g_device) { g_device->Release(); g_device = nullptr; }
    if (g_hwnd)   { DestroyWindow(g_hwnd); g_hwnd = nullptr; }
    UnregisterClassW(L"VelocityWindow", g_inst);
}

ImTextureRef logo(int size) {
    if (g_logo.size == size) return ImTextureRef((ImTextureID)(intptr_t)g_logo.view);
    if (g_logo.view) { g_logo.view->Release(); g_logo.view = nullptr; }
    g_logo.size = size;
    constexpr int kFull = kLogoSize;
    std::vector<unsigned char> in(kFull * kFull * 4);
    if (HICON icon = (HICON)LoadImageW(g_inst, MAKEINTRESOURCEW(1), IMAGE_ICON, kFull, kFull, 0)) {
        ICONINFO ii = {};
        if (GetIconInfo(icon, &ii)) {
            BITMAPINFO bi = {};
            bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
            bi.bmiHeader.biWidth = kFull;
            bi.bmiHeader.biHeight = -kFull;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            HDC dc = GetDC(nullptr);
            GetDIBits(dc, ii.hbmColor, 0, kFull, in.data(), &bi, DIB_RGB_COLORS);
            ReleaseDC(nullptr, dc);
            DeleteObject(ii.hbmColor);
            DeleteObject(ii.hbmMask);
        }
        DestroyIcon(icon);
    }
    for (size_t i = 0; i < in.size(); i += 4) std::swap(in[i], in[i + 2]);
    const std::vector<unsigned char> out = shrinkLogo(in, size);
    if (out.empty()) return ImTextureRef((ImTextureID)0);
    D3D11_TEXTURE2D_DESC td = {};
    td.Width = td.Height = (UINT)size;
    td.MipLevels = td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_IMMUTABLE;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    const D3D11_SUBRESOURCE_DATA data = {out.data(), (UINT)size * 4, 0};
    ID3D11Texture2D* tex = nullptr;
    if (SUCCEEDED(g_device->CreateTexture2D(&td, &data, &tex))) {
        g_device->CreateShaderResourceView(tex, nullptr, &g_logo.view);
        tex->Release();
    }
    return ImTextureRef((ImTextureID)(intptr_t)g_logo.view);
}

static std::filesystem::path ask(const Ask& a, bool save) {
    std::wstring filters;
    for (const Filter& f : a.filters) for (const char* s : {f.name, f.patterns}) filters += std::filesystem::path(s).wstring() + L'\0';
    filters += L'\0';
    const std::wstring title = std::filesystem::path(a.title).wstring(), ending = std::filesystem::path(a.ending ? a.ending : "").wstring();
    std::wstring path = save ? a.at.wstring() : L"";
    path.resize(32768);
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = filters.c_str();
    ofn.lpstrFile = path.data();
    ofn.nMaxFile = (DWORD)path.size();
    ofn.lpstrInitialDir = save || a.at.empty() ? nullptr : a.at.c_str();
    ofn.lpstrDefExt = a.ending ? ending.c_str() : nullptr;
    ofn.lpstrTitle = title.c_str();
    ofn.Flags = OFN_NOCHANGEDIR | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST);
    return (save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn)) ? path.c_str() : L"";
}
std::filesystem::path askOpen(const Ask& a) { return ask(a, false); }
std::filesystem::path askSave(const Ask& a) { return ask(a, true); }

void openFolder(const std::filesystem::path& folder) { ShellExecuteW(g_hwnd, L"open", folder.c_str(), nullptr, nullptr, SW_SHOWNORMAL); }

}
