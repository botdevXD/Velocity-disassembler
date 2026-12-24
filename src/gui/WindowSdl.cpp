#include "gui/Window.h"
#include "gui/App.h"
#include "gui/Logo.h"
#include "imgui_impl_sdl3.h"
#include "imgui_impl_sdlrenderer3.h"
#include <SDL3/SDL.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <utility>

namespace velocity_dism::gui::window {

static constexpr unsigned char kIcon[] = {
#embed "../../assets/Velocity.ico"
};

static SDL_Window*           g_window = nullptr;
static SDL_Renderer*         g_renderer = nullptr;
static float                 g_scale = 1.0f;
static bool                  g_close = false, g_quit = false, g_maxDown = false;
static std::filesystem::path g_dropped;
static TitleBar              g_bar;

void* handle()    { return g_window; }
float scale()     { return g_scale; }
bool  maximized() { return (SDL_GetWindowFlags(g_window) & SDL_WINDOW_MAXIMIZED) != 0; }
void  minimize()  { SDL_MinimizeWindow(g_window); }
void  toggleMaximized() { if (maximized()) SDL_RestoreWindow(g_window); else SDL_MaximizeWindow(g_window); }
bool  closeAsked() { return std::exchange(g_close, false); }
void  setTitle(const std::string& title) { SDL_SetWindowTitle(g_window, title.c_str()); }
std::filesystem::path dropped() { return std::exchange(g_dropped, {}); }
void  setTitleBar(TitleBar bar) { g_bar = std::move(bar); }
void  quit() { g_quit = true; }

void wake() {
    SDL_Event e{};
    e.type = SDL_EVENT_USER;
    SDL_PushEvent(&e);
}

static float scaleOf(SDL_Window* w) {
    const float shown = SDL_GetWindowDisplayScale(w), dense = SDL_GetWindowPixelDensity(w);
    return shown > 0 && dense > 0 ? std::clamp(shown / dense, 0.5f, 8.0f) : 1.0f;
}

static bool inside(const ImVec4& r, const SDL_Point& p) { return p.x >= r.x && p.x < r.z && p.y >= r.y && p.y < r.w; }

static SDL_HitTestResult SDLCALL hitTest(SDL_Window* w, const SDL_Point* at, void*) {
    int width = 0, height = 0;
    SDL_GetWindowSize(w, &width, &height);
    const SDL_Point p = *at;
    if (!maximized()) {
        const int edge = (int)(6 * g_scale), corner = edge * 2;
        const bool left = p.x < edge, right = p.x >= width - edge, top = p.y < edge, bottom = p.y >= height - edge;
        const bool nearLeft = p.x < corner, nearRight = p.x >= width - corner, nearTop = p.y < corner, nearBottom = p.y >= height - corner;
        if ((top && nearLeft) || (left && nearTop)) return SDL_HITTEST_RESIZE_TOPLEFT;
        if ((top && nearRight) || (right && nearTop)) return SDL_HITTEST_RESIZE_TOPRIGHT;
        if ((bottom && nearLeft) || (left && nearBottom)) return SDL_HITTEST_RESIZE_BOTTOMLEFT;
        if ((bottom && nearRight) || (right && nearBottom)) return SDL_HITTEST_RESIZE_BOTTOMRIGHT;
        if (top) return SDL_HITTEST_RESIZE_TOP;
        if (bottom) return SDL_HITTEST_RESIZE_BOTTOM;
        if (left) return SDL_HITTEST_RESIZE_LEFT;
        if (right) return SDL_HITTEST_RESIZE_RIGHT;
    }
    if ((float)p.y >= g_bar.height || inside(g_bar.maximize, p)) return SDL_HITTEST_NORMAL;
    for (const ImVec4& r : g_bar.items) if (inside(r, p)) return SDL_HITTEST_NORMAL;
    return SDL_HITTEST_DRAGGABLE;
}

static SDL_Surface* loadIcon() {
    unsigned count = kIcon[4] | kIcon[5] << 8, best = 0, size = 0, at = 0;
    for (unsigned i = 0; i < count; ++i) {
        const unsigned char* e = kIcon + 6 + i * 16;
        const unsigned width = e[0] ? e[0] : 256;
        if (width <= best) continue;
        best = width;
        std::memcpy(&size, e + 8, 4);
        std::memcpy(&at, e + 12, 4);
    }
    SDL_Surface* const raw = SDL_LoadPNG_IO(SDL_IOFromConstMem(kIcon + at, size), true);
    if (!raw) return nullptr;
    SDL_Surface* const all = SDL_ConvertSurface(raw, SDL_PIXELFORMAT_RGBA32);
    SDL_DestroySurface(raw);
    return all;
}

static void drawFrame(const std::function<void()>& frame) {
    ImGui_ImplSDLRenderer3_NewFrame();
    ImGui_ImplSDL3_NewFrame();
    ImGui::NewFrame();
    const ImVec2 mouse = ImGui::GetIO().MousePos;
    const bool over = inside(g_bar.maximize, {(int)mouse.x, (int)mouse.y});
    if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) g_maxDown = over;
    if (ImGui::IsMouseReleased(ImGuiMouseButton_Left) && std::exchange(g_maxDown, false) && over && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup)) toggleMaximized();
    frame();
    ImGui::Render();
    const ImGuiIO& io = ImGui::GetIO();
    SDL_SetRenderScale(g_renderer, io.DisplayFramebufferScale.x, io.DisplayFramebufferScale.y);
    SDL_SetRenderDrawColor(g_renderer, 0x0D, 0x0E, 0x11, 0xFF);
    SDL_RenderClear(g_renderer);
    ImGui_ImplSDLRenderer3_RenderDrawData(ImGui::GetDrawData(), g_renderer);
    SDL_RenderPresent(g_renderer);
}

static void handleEvent(const SDL_Event& e) {
    ImGui_ImplSDL3_ProcessEvent(&e);
    switch (e.type) {
        case SDL_EVENT_QUIT:
        case SDL_EVENT_WINDOW_CLOSE_REQUESTED: g_close = true; break;
        case SDL_EVENT_WINDOW_DISPLAY_SCALE_CHANGED:
        case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED: g_scale = scaleOf(g_window); break;
        case SDL_EVENT_DROP_FILE:
            if (e.drop.data) g_dropped = e.drop.data;
            SDL_RaiseWindow(g_window);
            break;
    }
}

void run(const std::function<void()>& frame) {
    Uint64 last = SDL_GetTicks();
    while (!g_quit) {
        SDL_Event e;
        if (SDL_GetTicks() - last > 500 && SDL_WaitEventTimeout(&e, 100)) { last = SDL_GetTicks(); handleEvent(e); }
        while (SDL_PollEvent(&e)) { last = SDL_GetTicks(); handleEvent(e); }
        drawFrame(frame);
        if (SDL_GetWindowFlags(g_window) & (SDL_WINDOW_MINIMIZED | SDL_WINDOW_OCCLUDED)) SDL_Delay(30);
    }
}

bool create(const char* title) {
    SDL_SetAppMetadata(title, nullptr, "velocity-dism");
    if (!SDL_Init(SDL_INIT_VIDEO)) { SDL_Log("SDL does not start: %s", SDL_GetError()); return false; }
    g_window = SDL_CreateWindow(title, 1440, 1020, SDL_WINDOW_HIDDEN | SDL_WINDOW_RESIZABLE | SDL_WINDOW_BORDERLESS | SDL_WINDOW_HIGH_PIXEL_DENSITY);
    if (!g_window) { SDL_Log("The window cannot be made: %s", SDL_GetError()); destroy(); return false; }
    g_scale = scaleOf(g_window);
    SDL_Rect room{0, 0, 1440, 1020};
    SDL_GetDisplayUsableBounds(SDL_GetDisplayForWindow(g_window), &room);
    SDL_SetWindowSize(g_window, std::min((int)(1440 * g_scale), room.w), std::min((int)(1020 * g_scale), room.h));
    SDL_SetWindowMinimumSize(g_window, std::min((int)(860 * g_scale), room.w), std::min((int)(480 * g_scale), room.h));
    SDL_SetWindowPosition(g_window, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED);
    SDL_SetWindowHitTest(g_window, hitTest, nullptr);
    if (SDL_Surface* icon = loadIcon()) { SDL_SetWindowIcon(g_window, icon); SDL_DestroySurface(icon); }
    g_renderer = SDL_CreateRenderer(g_window, nullptr);
    if (!g_renderer) { SDL_Log("Nothing can draw here: %s", SDL_GetError()); destroy(); return false; }
    SDL_SetRenderVSync(g_renderer, 1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui_ImplSDL3_InitForSDLRenderer(g_window, g_renderer);
    ImGui_ImplSDLRenderer3_Init(g_renderer);
    SDL_ShowWindow(g_window);
    return true;
}

static struct { int size = 0; SDL_Texture* texture = nullptr; } g_logo;

void destroy() {
    if (ImGui::GetCurrentContext()) {
        ImGui_ImplSDLRenderer3_Shutdown();
        ImGui_ImplSDL3_Shutdown();
        ImGui::DestroyContext();
    }
    if (g_logo.texture) SDL_DestroyTexture(std::exchange(g_logo.texture, nullptr));
    if (g_renderer) SDL_DestroyRenderer(std::exchange(g_renderer, nullptr));
    if (g_window) SDL_DestroyWindow(std::exchange(g_window, nullptr));
    SDL_Quit();
}

ImTextureRef logo(int size) {
    const float dense = ImGui::GetIO().DisplayFramebufferScale.x;
    size = std::max(1, (int)((float)size * (dense > 0 ? dense : 1)));
    if (g_logo.size != size) {
        if (g_logo.texture) SDL_DestroyTexture(std::exchange(g_logo.texture, nullptr));
        g_logo.size = size;
        if (SDL_Surface* icon = loadIcon()) {
            if (icon->w == kLogoSize && icon->h == kLogoSize) {
                std::vector<unsigned char> rgba((size_t)kLogoSize * kLogoSize * 4);
                for (int y = 0; y < kLogoSize; ++y) std::memcpy(rgba.data() + (size_t)y * kLogoSize * 4, static_cast<const char*>(icon->pixels) + y * icon->pitch, (size_t)kLogoSize * 4);
                if (std::vector<unsigned char> small = shrinkLogo(rgba, size); !small.empty())
                    if (SDL_Surface* s = SDL_CreateSurfaceFrom(size, size, SDL_PIXELFORMAT_RGBA32, small.data(), size * 4)) {
                        g_logo.texture = SDL_CreateTextureFromSurface(g_renderer, s);
                        SDL_DestroySurface(s);
                    }
            }
            SDL_DestroySurface(icon);
        }
    }
    return ImTextureRef((ImTextureID)(intptr_t)g_logo.texture);
}

namespace {
struct Answer {
    std::mutex            lock;
    std::atomic<bool>     done{false};
    std::filesystem::path path;
    std::string           why;
};
}

static void SDLCALL answered(void* user, const char* const* files, int) {
    const std::unique_ptr<std::shared_ptr<Answer>> to(static_cast<std::shared_ptr<Answer>*>(user));
    Answer& a = **to;
    const std::lock_guard hold(a.lock);
    if (!files) a.why = SDL_GetError();
    else if (*files) a.path = *files;
    a.done = true;
}

static std::shared_ptr<Answer> askWith(const char* driver, const Ask& a, SDL_FileDialogType type, const std::vector<SDL_DialogFileFilter>& filters) {
    SDL_SetHint(SDL_HINT_FILE_DIALOG_DRIVER, driver);
    const std::string at = a.at.string();
    const SDL_PropertiesID with = SDL_CreateProperties();
    if (!filters.empty()) SDL_SetPointerProperty(with, SDL_PROP_FILE_DIALOG_FILTERS_POINTER, const_cast<SDL_DialogFileFilter*>(filters.data()));
    SDL_SetNumberProperty(with, SDL_PROP_FILE_DIALOG_NFILTERS_NUMBER, (Sint64)filters.size());
    SDL_SetPointerProperty(with, SDL_PROP_FILE_DIALOG_WINDOW_POINTER, g_window);
    SDL_SetStringProperty(with, SDL_PROP_FILE_DIALOG_TITLE_STRING, a.title);
    if (!at.empty()) SDL_SetStringProperty(with, SDL_PROP_FILE_DIALOG_LOCATION_STRING, at.c_str());
    const auto answer = std::make_shared<Answer>();
    SDL_ShowFileDialogWithProperties(type, answered, new std::shared_ptr<Answer>(answer), with);
    while (!answer->done) { SDL_PumpEvents(); SDL_Delay(10); }
    SDL_DestroyProperties(with);
    const std::lock_guard hold(answer->lock);
    return answer;
}

static std::filesystem::path ask(const Ask& a, SDL_FileDialogType type) {
    std::vector<std::string> patterns;
    for (const Filter& f : a.filters) {
        std::string p = f.patterns;
        if (p == "*.*") p = "*";
        for (size_t at; (at = p.find("*.")) != std::string::npos;) p.erase(at, 2);
        patterns.push_back(p);
    }
    std::vector<SDL_DialogFileFilter> filters;
    for (size_t i = 0; i < patterns.size(); ++i) filters.push_back({a.filters[i].name, patterns[i].c_str()});
    static bool portal = true;
    std::shared_ptr<Answer> answer;
    if (portal) { answer = askWith("portal", a, type, filters); portal = answer->why.empty(); }
    if (!portal) answer = askWith("zenity", a, type, {});
    if (!answer->why.empty()) g.status = "The file dialog does not open. Install zenity or an xdg-desktop-portal, or drop the file on the window";
    std::filesystem::path path = answer->path;
    if (type == SDL_FILEDIALOG_SAVEFILE && !path.empty() && a.ending && !path.has_extension()) path += std::string(".") + a.ending;
    return path;
}
std::filesystem::path askOpen(const Ask& a) { return ask(a, SDL_FILEDIALOG_OPENFILE); }
std::filesystem::path askSave(const Ask& a) { return ask(a, SDL_FILEDIALOG_SAVEFILE); }

void openFolder(const std::filesystem::path& folder) {
    if (!SDL_OpenURL(("file://" + folder.string()).c_str())) g.status = "The folder does not open by itself, it is " + folder.string();
}

}
