#include "gui/Theme.h"
#include "imgui_internal.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include "gui/Module.h"
#endif

namespace velocity_dism::gui {

Fonts fonts;
static float g_scale = 1.0f;
static ImGuiID g_activeList = 0;

float px(float v) { return v * g_scale; }

static std::string findFont(const std::vector<std::string>& wanted) {
    namespace fs = std::filesystem;
    std::vector<fs::path> dirs;
    std::error_code ec;
#ifdef _WIN32
    char buf[MAX_PATH * 2] = {0};
    if (GetModuleFileNameA(nullptr, buf, sizeof buf)) dirs.push_back(fs::path(buf).parent_path() / "fonts");
    if (GetEnvironmentVariableA("LOCALAPPDATA", buf, sizeof buf)) dirs.push_back(fs::path(buf) / "Microsoft/Windows/Fonts");
    if (GetWindowsDirectoryA(buf, sizeof buf)) dirs.push_back(fs::path(buf) / "Fonts");
#else
    dirs.push_back(module::program().parent_path() / "fonts");
    std::vector<fs::path> roots = {"/usr/local/share/fonts", "/usr/share/fonts"};
    if (const char* home = std::getenv("HOME")) roots.insert(roots.begin(), {fs::path(home) / ".local/share/fonts", fs::path(home) / ".fonts"});
    for (const fs::path& root : roots) {
        dirs.push_back(root);
        for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) if (it->is_directory(ec)) dirs.push_back(it->path());
    }
#endif
    for (const std::string& w : wanted)
        for (const fs::path& d : dirs)
            if (fs::exists(d / w, ec)) return (d / w).string();
    return {};
}

static void useDesignSize(const std::string& path, ImFontConfig& cfg) {
    std::ifstream f(path, std::ios::binary);
    auto word = [&](size_t at) {
        unsigned char b[2] = {0, 0};
        f.clear();
        f.seekg((std::streamoff)at);
        f.read((char*)b, 2);
        return (int)(short)(b[0] << 8 | b[1]);
    };
    auto table = [&](const char* tag) -> size_t {
        for (int i = 0, n = word(4); i < n && i < 256; ++i) {
            char t[4] = {0};
            f.clear();
            f.seekg(12 + 16 * i);
            f.read(t, 4);
            if (!std::memcmp(t, tag, 4)) return (size_t)(unsigned short)word(12 + 16 * i + 8) << 16 | (unsigned short)word(12 + 16 * i + 10);
        }
        return 0;
    };
    const size_t head = table("head"), hhea = table("hhea"), os2 = table("OS/2");
    if (!head || !hhea) return;
    const float em = (float)word(head + 18), up = (float)word(hhea + 4), line = up - (float)word(hhea + 6);
    if (em < 16 || line < em * 0.5f || line > em * 3) return;
    const float cap = os2 && word(os2) >= 2 ? (float)word(os2 + 88) : em * 0.72f;
    cfg.ExtraSizeScale = line / em;
    cfg.GlyphOffset.y = 13.0f * (0.5f - up / line + cap / em / 2);
}

void setupTheme(float dpiScale) {
    ImFontAtlas* atlas = ImGui::GetIO().Fonts;
    auto load = [&](const std::vector<std::string>& names) -> ImFont* {
        const std::string path = findFont(names);
        if (path.empty()) return nullptr;
        ImFontConfig cfg;
        useDesignSize(path, cfg);
        return atlas->AddFontFromFileTTF(path.c_str(), 13.0f, &cfg);
    };
    fonts.ui   = load({"DMSans-Medium.ttf", "DMSans_18pt-Medium.ttf", "DMSans_24pt-Medium.ttf", "DMSans-Regular.ttf", "segoeui.ttf", "NotoSans-Regular.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf"});
    fonts.bold = load({"DMSans-Bold.ttf", "DMSans_18pt-Bold.ttf", "DMSans_24pt-Bold.ttf", "seguisb.ttf", "segoeuib.ttf", "NotoSans-SemiBold.ttf", "NotoSans-Bold.ttf", "DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf"});
    fonts.mono = load({"JetBrainsMono-Regular.ttf", "CascadiaMono.ttf", "consola.ttf", "NotoSansMono-Regular.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf"});
    if (!fonts.mono) fonts.mono = atlas->AddFontDefault();
    if (!fonts.ui)   fonts.ui   = fonts.mono;
    if (!fonts.bold) fonts.bold = fonts.ui;
    ImGui::GetIO().FontDefault = fonts.ui;
    setScale(dpiScale);
}

void setScale(float dpiScale) {
    g_scale = dpiScale;
    ImGuiStyle& style = ImGui::GetStyle();
    style = ImGuiStyle();
    ImVec4* c = style.Colors;
    auto set = [&](ImGuiCol i, ImU32 v) { c[i] = ImGui::ColorConvertU32ToFloat4(v); };
    const ImU32 none = 0;
    set(ImGuiCol_Text, col::kText2);                 set(ImGuiCol_TextDisabled, col::kDim);
    set(ImGuiCol_WindowBg, col::kPanel);             set(ImGuiCol_ChildBg, none);
    set(ImGuiCol_PopupBg, col::kRaised);             set(ImGuiCol_Border, col::kBorder);
    set(ImGuiCol_BorderShadow, none);
    set(ImGuiCol_FrameBg, col::kBack);               set(ImGuiCol_FrameBgHovered, col::kBack);
    set(ImGuiCol_FrameBgActive, col::kBack);
    set(ImGuiCol_TitleBg, col::kPanel);              set(ImGuiCol_TitleBgActive, col::kPanel);
    set(ImGuiCol_TitleBgCollapsed, col::kPanel);     set(ImGuiCol_MenuBarBg, col::kPanel);
    set(ImGuiCol_ScrollbarBg, none);                 set(ImGuiCol_ScrollbarGrab, col::rgb(0x3B3743));
    set(ImGuiCol_ScrollbarGrabHovered, col::rgb(0x524C5E)); set(ImGuiCol_ScrollbarGrabActive, col::kAccent);
    set(ImGuiCol_CheckMark, col::kLilac);
    set(ImGuiCol_Button, col::kHeader);              set(ImGuiCol_ButtonHovered, col::rgb(0x35333D));
    set(ImGuiCol_ButtonActive, col::kSelect);
    set(ImGuiCol_Header, col::kHeader);              set(ImGuiCol_HeaderHovered, col::rgb(0x292A2D, 200));
    set(ImGuiCol_HeaderActive, col::kSelect);
    set(ImGuiCol_Separator, col::kBorder);           set(ImGuiCol_SeparatorHovered, col::kAccent);
    set(ImGuiCol_SeparatorActive, col::kAccent);
    set(ImGuiCol_ResizeGrip, none);                  set(ImGuiCol_ResizeGripHovered, col::kBorder2);
    set(ImGuiCol_ResizeGripActive, col::kAccent);
    set(ImGuiCol_Tab, col::kPanel);                  set(ImGuiCol_TabHovered, col::kHeader);
    set(ImGuiCol_TabSelected, col::kPanel);          set(ImGuiCol_TabSelectedOverline, col::kAccent);
    set(ImGuiCol_TabDimmed, col::kPanel);            set(ImGuiCol_TabDimmedSelected, col::kPanel);
    set(ImGuiCol_DockingPreview, col::rgb(0x8B5CF6, 110)); set(ImGuiCol_DockingEmptyBg, col::kBack);
    set(ImGuiCol_TableHeaderBg, col::kRaised);       set(ImGuiCol_TableBorderStrong, col::kBorder);
    set(ImGuiCol_TableBorderLight, col::kBorder);    set(ImGuiCol_TableRowBg, none);
    set(ImGuiCol_TableRowBgAlt, none);
    set(ImGuiCol_TextSelectedBg, col::rgb(0x8B5CF6, 110));
    set(ImGuiCol_InputTextCursor, col::kText);
    set(ImGuiCol_NavCursor, col::kAccent);
    set(ImGuiCol_ModalWindowDimBg, col::rgb(0x08080A, 150));

    style.FontSizeBase      = 13.0f;
    style.FontScaleDpi      = dpiScale;
    style.WindowRounding    = 6;
    style.ChildRounding     = 4;
    style.FrameRounding     = 4;
    style.PopupRounding     = 6;
    style.GrabRounding      = 4;
    style.ScrollbarRounding = 6;
    style.WindowBorderSize  = 1;
    style.ChildBorderSize   = 1;
    style.FrameBorderSize   = 1;
    style.PopupBorderSize   = 1;
    style.WindowPadding     = ImVec2(8, 8);
    style.FramePadding      = ImVec2(8, 4);
    style.CellPadding       = ImVec2(8, 3);
    style.ItemSpacing       = ImVec2(8, 5);
    style.ScrollbarSize     = 11;
    style.DockingSeparatorSize = 1;
    style.WindowMenuButtonPosition = ImGuiDir_None;
    style.ScaleAllSizes(dpiScale);
    style.DockingSeparatorSize = std::max(1.0f, dpiScale);
}

float textWidth(ImFont* font, float size, const std::string& s) { return font->CalcTextSizeA(px(size), FLT_MAX, 0, s.c_str(), s.c_str() + s.size()).x; }

void textAt(ImDrawList* dl, ImFont* font, float size, ImVec2 pos, ImU32 color, const std::string& s) {
    dl->AddText(font, px(size), ImVec2(std::floor(pos.x), std::floor(pos.y)), color, s.c_str(), s.c_str() + s.size());
}

std::string fit(ImFont* font, float size, const std::string& s, float width) {
    if (textWidth(font, size, s) <= width) return s;
    size_t lo = 0, hi = s.size();
    while (lo < hi) {
        const size_t mid = (lo + hi + 1) / 2;
        if (textWidth(font, size, s.substr(0, mid) + "...") <= width) lo = mid; else hi = mid - 1;
    }
    return s.substr(0, lo) + "...";
}

void drawIcon(ImDrawList* dl, Icon icon, ImVec2 c, float size, ImU32 color) {
    const float r = px(size) / 2, t = std::max(1.0f, px(1.3f));
    c = ImVec2(std::floor(c.x) + 0.5f, std::floor(c.y) + 0.5f);
    auto line = [&](float x0, float y0, float x1, float y1) { dl->AddLine(ImVec2(c.x + x0 * r, c.y + y0 * r), ImVec2(c.x + x1 * r, c.y + y1 * r), color, t); };
    auto rect = [&](float x0, float y0, float x1, float y1, float round) { dl->AddRect(ImVec2(c.x + x0 * r, c.y + y0 * r), ImVec2(c.x + x1 * r, c.y + y1 * r), color, round, 0, t); };
    auto box  = [&](float x0, float y0, float x1, float y1) { dl->AddRectFilled(ImVec2(c.x + x0 * r, c.y + y0 * r), ImVec2(c.x + x1 * r, c.y + y1 * r), color, px(1)); };
    switch (icon) {
        case Icon::Search:
            dl->AddCircle(ImVec2(c.x - 0.2f * r, c.y - 0.2f * r), 0.55f * r, color, 0, t);
            line(0.22f, 0.22f, 0.85f, 0.85f);
            break;
        case Icon::ZoomIn: case Icon::ZoomOut:
            drawIcon(dl, Icon::Search, c, size, color);
            line(-0.48f, -0.2f, 0.08f, -0.2f);
            if (icon == Icon::ZoomIn) line(-0.2f, -0.48f, -0.2f, 0.08f);
            break;
        case Icon::Terminal:
            rect(-1, -0.75f, 1, 0.75f, px(1.5f));
            line(-0.6f, -0.3f, -0.25f, 0.0f); line(-0.25f, 0.0f, -0.6f, 0.3f); line(0.05f, 0.35f, 0.55f, 0.35f);
            break;
        case Icon::Refresh:
            dl->PathArcTo(c, 0.75f * r, -0.35f, -0.35f + 5.1f);
            dl->PathStroke(color, 0, t);
            dl->AddTriangleFilled(ImVec2(c.x + 0.95f * r, c.y - 0.85f * r), ImVec2(c.x + 0.95f * r, c.y - 0.05f * r), ImVec2(c.x + 0.2f * r, c.y - 0.1f * r), color);
            break;
        case Icon::Graph:
            rect(-1, -0.85f, -0.35f, -0.2f, 0); box(0.35f, -0.85f, 1, -0.2f); box(0.35f, 0.25f, 1, 0.9f);
            line(-0.35f, -0.52f, 0.35f, -0.52f); line(0, -0.52f, 0, 0.58f); line(0, 0.58f, 0.35f, 0.58f);
            break;
        case Icon::Linear: line(-0.85f, -0.6f, 0.85f, -0.6f); line(-0.85f, 0, 0.85f, 0); line(-0.85f, 0.6f, 0.4f, 0.6f); break;
        case Icon::Code:
            line(-0.35f, -0.65f, -0.95f, 0); line(-0.95f, 0, -0.35f, 0.65f);
            line(0.35f, -0.65f, 0.95f, 0);   line(0.95f, 0, 0.35f, 0.65f);
            break;
        case Icon::Fit:
            for (float x : {-1.0f, 1.0f}) for (float y : {-0.8f, 0.8f}) { line(x, y, x * 0.5f, y); line(x, y, x, y * 0.4f); }
            rect(-0.4f, -0.25f, 0.4f, 0.25f, 0);
            break;
        case Icon::ChevronDown:  line(-0.6f, -0.3f, 0, 0.35f); line(0, 0.35f, 0.6f, -0.3f); break;
        case Icon::ChevronRight: line(-0.3f, -0.6f, 0.35f, 0); line(0.35f, 0, -0.3f, 0.6f); break;
        case Icon::Function:
            dl->PathLineTo(ImVec2(c.x + 0.05f * r, c.y - 0.85f * r));
            dl->PathLineTo(ImVec2(c.x - 0.25f * r, c.y - 0.8f * r));
            dl->PathLineTo(ImVec2(c.x - 0.6f * r, c.y + 0.8f * r));
            dl->PathLineTo(ImVec2(c.x - 0.95f * r, c.y + 0.85f * r));
            dl->PathStroke(color, 0, t);
            line(-0.85f, -0.15f, 0.05f, -0.15f); line(0.1f, 0.0f, 0.85f, 0.8f); line(0.85f, 0.0f, 0.0f, 0.8f);
            break;
        case Icon::Minimize: line(-0.8f, 0, 0.8f, 0); break;
        case Icon::Maximize: rect(-0.8f, -0.8f, 0.8f, 0.8f, 0); break;
        case Icon::Restore:  rect(-0.8f, -0.4f, 0.4f, 0.8f, 0); line(-0.4f, -0.8f, 0.8f, -0.8f); line(0.8f, -0.8f, 0.8f, 0.4f); break;
        case Icon::Close:    line(-0.7f, -0.7f, 0.7f, 0.7f); line(0.7f, -0.7f, -0.7f, 0.7f); break;
        case Icon::Back:     line(-0.85f, 0, 0.85f, 0); line(-0.85f, 0, -0.2f, -0.65f); line(-0.85f, 0, -0.2f, 0.65f); break;
        case Icon::Forward:  line(-0.85f, 0, 0.85f, 0); line(0.85f, 0, 0.2f, -0.65f); line(0.85f, 0, 0.2f, 0.65f); break;
        case Icon::Play:     dl->AddTriangleFilled(ImVec2(c.x - 0.6f * r, c.y - 0.85f * r), ImVec2(c.x + 0.85f * r, c.y), ImVec2(c.x - 0.6f * r, c.y + 0.85f * r), color); break;
        case Icon::Pause:    box(-0.65f, -0.8f, -0.15f, 0.8f); box(0.15f, -0.8f, 0.65f, 0.8f); break;
        case Icon::Stop:     box(-0.7f, -0.7f, 0.7f, 0.7f); break;
        case Icon::Into:     line(0, -0.95f, 0, 0.3f); line(0, 0.3f, -0.45f, -0.15f); line(0, 0.3f, 0.45f, -0.15f); dl->AddCircleFilled(ImVec2(c.x, c.y + 0.78f * r), 0.22f * r, color); break;
        case Icon::Out:      line(0, 0.3f, 0, -0.95f); line(0, -0.95f, -0.45f, -0.5f); line(0, -0.95f, 0.45f, -0.5f); dl->AddCircleFilled(ImVec2(c.x, c.y + 0.78f * r), 0.22f * r, color); break;
        case Icon::Over:
            dl->PathArcTo(ImVec2(c.x - 0.05f * r, c.y + 0.15f * r), 0.75f * r, -3.0f, -0.25f);
            dl->PathStroke(color, 0, t);
            line(0.72f, 0.0f, 0.95f, -0.55f); line(0.72f, 0.0f, 0.2f, -0.2f);
            dl->AddCircleFilled(ImVec2(c.x - 0.05f * r, c.y + 0.78f * r), 0.22f * r, color);
            break;
    }
}

bool iconButton(const char* id, Icon icon, ImVec2 size, bool enabled, const char* tip) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::BeginDisabled(!enabled);
    const bool hit = ImGui::InvisibleButton(id, size);
    const bool over = ImGui::IsItemHovered();
    ImGui::EndDisabled();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (over) dl->AddRectFilled(p, ImVec2(p.x + size.x, p.y + size.y), ImGui::IsItemActive() ? col::kSelect : col::kHeader, px(4));
    drawIcon(dl, icon, ImVec2(p.x + size.x / 2, p.y + size.y / 2), 11, !enabled ? col::kFaint : over ? col::kText : col::kText2);
    if (over && tip) ImGui::SetTooltip("%s", tip);
    return hit;
}

void tabStrip(const char* id, const char* const* labels, int count, int& current) {
    ImGui::PushID(id);
    const float w = ImGui::GetContentRegionAvail().x, h = px(27);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    for (int i = 0; i < count; ++i) {
        const float x0 = p.x + std::floor(w * i / count), x1 = p.x + std::floor(w * (i + 1) / count);
        ImGui::SetCursorScreenPos(ImVec2(x0, p.y));
        if (ImGui::InvisibleButton(labels[i], ImVec2(x1 - x0, h))) current = i;
        const bool on = i == current, over = ImGui::IsItemHovered();
        ImFont* font = on ? fonts.bold : fonts.ui;
        const std::string s = fit(font, 13, labels[i], x1 - x0 - px(4));
        if (!on) dl->AddRectFilled(ImVec2(x0, p.y), ImVec2(x1, p.y + h), col::kRaised);
        textAt(dl, font, 13, ImVec2((x0 + x1 - textWidth(font, 13, s)) / 2, p.y + (h - px(13)) / 2), on || over ? col::kText : col::kText2, s);
        dl->AddRectFilled(ImVec2(x0, p.y + h - (on ? px(2) : px(1))), ImVec2(x1, p.y + h), on ? col::kAccent : col::kBorder);
    }
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
    ImGui::Dummy(ImVec2(w, 0));
    ImGui::PopID();
}

bool pushButton(const char* label, bool primary, float width) {
    if (primary) {
        ImGui::PushStyleColor(ImGuiCol_Button, col::kLilac);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, col::rgb(0xDFD0FF));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, col::rgb(0xB9A0F5));
        ImGui::PushStyleColor(ImGuiCol_Text, col::kOnLilac);
        ImGui::PushStyleColor(ImGuiCol_Border, col::kLilac);
    }
    const bool hit = ImGui::Button(label, ImVec2(px(width), px(25)));
    if (primary) ImGui::PopStyleColor(5);
    return hit;
}

bool searchBox(const char* id, const char* hint, char* buf, size_t size, bool focus) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(24), std::floor((px(25) - ImGui::GetFontSize()) / 2)));
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (focus) ImGui::SetKeyboardFocusHere();
    const bool changed = ImGui::InputTextWithHint(id, hint, buf, size);
    ImGui::PopStyleVar();
    drawIcon(ImGui::GetWindowDrawList(), Icon::Search, ImVec2(p.x + px(14), p.y + px(12.5f)), 10, col::kText2);
    return changed;
}

void listShow(ListState& st, ImS64 row, ImS64 page) {
    if (row < st.top || row >= st.top + page) st.top = std::max<ImS64>(0, row - page / 3);
}

ListHit list(const char* id, ListState& st, ImS64 count, float rowH, ImVec2 size, const RowPainter& draw) {
    ListHit hit;
    ImGuiIO& io = ImGui::GetIO();
    ImGuiWindow* win = ImGui::GetCurrentWindow();
    ImGui::PushID(id);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  h = std::max(size.y, rowH), bar = ImGui::GetStyle().ScrollbarSize;
    const ImS64  page = std::max<ImS64>(1, (ImS64)(h / rowH + 0.01f));
    const bool   scrolls = count > page;
    const float  w = std::max(size.x - (scrolls ? bar : 0), px(10));
    const ImGuiID self = win->GetID("rows");
    if (st.grab) { g_activeList = self; st.grab = false; }
    if (g_activeList == self && ImGui::IsWindowFocused() && !io.WantTextInput && !io.KeyCtrl && count) {
        ImS64 move = 0;
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) move = 1;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow))   move = -1;
        if (ImGui::IsKeyPressed(ImGuiKey_PageDown))  move = page;
        if (ImGui::IsKeyPressed(ImGuiKey_PageUp))    move = -page;
        if (ImGui::IsKeyPressed(ImGuiKey_End))       move = count;
        if (ImGui::IsKeyPressed(ImGuiKey_Home))      move = -count;
        if (move) {
            st.cursor = std::clamp<ImS64>(st.cursor + move, 0, count - 1);
            if (st.cursor < st.top) st.top = st.cursor;
            if (st.cursor >= st.top + page) st.top = st.cursor - page + 1;
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) && st.cursor >= 0 && st.cursor < count) hit.opened = st.cursor;
    }
    if (scrolls)
        ImGui::ScrollbarEx(ImRect(ImVec2(p.x + w, p.y), ImVec2(p.x + w + bar, p.y + h)), win->GetID("bar"), ImGuiAxis_Y, &st.top, page, count);
    ImGui::PushItemFlag(ImGuiItemFlags_NoNav, true);
    ImGui::InvisibleButton("rows", ImVec2(w, h), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    ImGui::PopItemFlag();
    const bool over = ImGui::IsItemHovered();
    if (over && io.MouseWheel != 0) st.top -= (ImS64)(io.MouseWheel * (io.KeyCtrl ? (float)page : 3.0f));
    st.top = std::clamp<ImS64>(st.top, 0, std::max<ImS64>(0, count - page));
    if (over) {
        const ImS64 r = st.top + (ImS64)((io.MousePos.y - p.y) / rowH);
        if (r >= 0 && r < count) hit.hovered = r;
        if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) { g_activeList = self; if (hit.hovered >= 0) hit.clicked = st.cursor = r; }
        if (ImGui::IsMouseClicked(ImGuiMouseButton_Right)) st.menu = hit.hovered;
    }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p, ImVec2(p.x + w, p.y + h), true);
    for (ImS64 i = 0; i <= page && st.top + i < count; ++i) {
        const float y = std::floor(p.y + i * rowH);
        if (y >= p.y + h) break;
        const ImVec2 a(p.x, y), b(p.x + w, std::floor(y + rowH));
        if (g_activeList == self && st.top + i == st.cursor) dl->AddRectFilled(a, b, col::rgb(0x292A2D, 160), px(3));
        draw(st.top + i, a, b, hit.hovered == st.top + i);
    }
    dl->PopClipRect();
    ImGui::PopID();
    return hit;
}

void sectionTitle(const std::string& title, const std::string& note, ImU32 noteColor) {
    std::string up = title;
    for (char& c : up) c = (char)std::toupper((unsigned char)c);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float w = ImGui::GetContentRegionAvail().x, nw = note.empty() ? 0 : textWidth(fonts.mono, 12, note);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    textAt(dl, fonts.ui, 12.5f, ImVec2(p.x, p.y + px(2)), col::kText2, fit(fonts.ui, 12.5f, up, w - nw - px(10)));
    if (!note.empty()) textAt(dl, fonts.mono, 12, ImVec2(p.x + w - nw, p.y + px(2)), noteColor, note);
    ImGui::Dummy(ImVec2(w, px(19)));
}

static bool startsWith(const std::string& s, const char* p) { return s.compare(0, std::strlen(p), p) == 0; }

static bool isData(const std::string& w) {
    for (const char* p : {"off_", "qword_", "dword_", "word_", "byte_", "xmmword_", "unk_", "str_", "stru_", "algn_"})
        if (startsWith(w, p)) return true;
    return false;
}

static const std::unordered_set<std::string>& registers() {
    static const std::unordered_set<std::string> all = [] {
        std::unordered_set<std::string> s;
        for (const char* r : {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
                              "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl",
                              "rip", "eip", "cs", "ds", "es", "fs", "gs", "ss",
                              "byte", "word", "dword", "qword", "xmmword", "ymmword", "zmmword", "fword", "tbyte", "ptr", "offset", "short"}) s.insert(r);
        for (int i = 8; i < 16; ++i) for (const char* t : {"", "d", "w", "b"}) s.insert("r" + std::to_string(i) + t);
        for (int i = 0; i < 32; ++i) for (const char* t : {"xmm", "ymm", "zmm"}) s.insert(t + std::to_string(i));
        for (int i = 0; i < 8; ++i) for (const char* t : {"st", "mm", "k", "cr", "dr"}) s.insert(t + std::to_string(i));
        return s;
    }();
    return all;
}

static ImU32 cWord(const std::string& w, const NameKind& kind) {
    static const std::unordered_map<std::string, ImU32> fixed = [] {
        std::unordered_map<std::string, ImU32> m;
        for (const char* k : {"if", "else", "while", "do", "for", "goto", "return", "break", "continue", "switch", "case", "default", "__asm", "nullptr"}) m[k] = col::kKeyword;
        for (const char* k : {"void", "char", "int", "unsigned", "signed", "short", "__int8", "__int16", "__int32", "__int64", "__int128", "float", "double",
                              "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD", "const", "volatile", "bool", "__fastcall", "__cdecl", "__stdcall", "__thiscall",
                              "__usercall", "__noreturn", "__m128", "__m128d", "__m128i"}) m[k] = col::kCyan;
        return m;
    }();
    if (auto it = fixed.find(w); it != fixed.end()) return it->second;
    if (startsWith(w, "sub_")) return col::kLilac;
    if (startsWith(w, "LABEL_") || startsWith(w, "loc_")) return col::kGreen;
    if (isData(w)) return col::kOrange;
    if (std::isdigit((unsigned char)w[0])) return col::kOrange;
    const Name k = kind ? kind(w) : Name::None;
    return k == Name::Function ? col::kLilac : k == Name::Data ? col::kOrange : col::kText;
}

static size_t quotedEnd(const std::string& s, size_t i) {
    size_t e = i + 1;
    while (e < s.size() && s[e] != s[i]) e += s[e] == '\\' ? 2 : 1;
    return std::min(e + 1, s.size());
}

static void put(const Pen& pen, ImVec2 at, const std::string& s, size_t a, size_t b, ImU32 color) {
    if (b > a) pen.dl->AddText(pen.font, pen.size, ImVec2(at.x + a * pen.cw, at.y), color, s.c_str() + a, s.c_str() + b);
}

static void putRest(const Pen& pen, ImVec2 at, const Line& line, size_t from) {
    const size_t note = line.note >= 0 ? std::clamp((size_t)line.note, from, line.s.size()) : line.s.size();
    put(pen, at, line.s, from, note, col::kDim);
    put(pen, at, line.s, note, line.s.size(), col::kComment);
}

bool commentTyped() {
    const ImGuiIO& io = ImGui::GetIO();
    if (io.KeyCtrl || io.KeyAlt || io.WantTextInput) return false;
    for (const ImWchar c : io.InputQueueCharacters) if (c == ';' || c == '/') return true;
    return false;
}

static ImU32 linkColor(const Name k) { return k == Name::Data ? col::kOrange : col::kLilac; }

static size_t wordEnd(const Line& line, size_t i) {
    int from = 0, to = 0;
    line.wordAt((int)i, &from, &to);
    return std::max((size_t)to, i + 1);
}

void drawAsm(const Pen& pen, ImVec2 at, const Line& line, size_t from, const NameKind& kind, bool links) {
    const std::string& s = line.s;
    ImU32 jump = 0;
    bool  first = true, code = false;
    for (size_t i = from; i < s.size();) {
        const char ch = s[i];
        if (ch == ' ') { ++i; continue; }
        if (ch == ';') { putRest(pen, at, line, i); return; }
        size_t e = i;
        ImU32  c = col::kText2;
        if (const Link* l = line.linkAt((int)i)) {
            e = (size_t)l->to;
            c = linkColor(kind ? kind(markName(l->rva, {})) : Name::None);
            if (links && c == col::kLilac) {
                const float y = at.y + pen.size + pen.size * 0.08f;
                pen.dl->AddLine(ImVec2(at.x + i * pen.cw, y), ImVec2(at.x + e * pen.cw, y), col::rgb(0xD0BCFF, 150), 1.0f);
            }
            first = false;
        } else if (ch == '"' || ch == '\'') { e = quotedEnd(s, i); c = col::kGreen; }
        else if (isWord(ch)) {
            e = wordEnd(line, i);
            const std::string w = s.substr(i, e - i);
            if (first) {
                const bool jcc = w[0] == 'j' && w != "jmp";
                c = jcc ? col::kGreen : w == "jmp" ? col::kCyan : col::kText;
                jump = jcc ? col::kGreen : w == "jmp" ? col::kCyan : 0;
                code = jump || w == "call";
            } else if (registers().count(w)) c = col::kCyan;
            else if (startsWith(w, "loc_")) c = jump ? jump : col::kCyan;
            else if (isData(w) || std::isdigit((unsigned char)w[0])) c = col::kOrange;
            else {
                const Name k = startsWith(w, "sub_") ? Name::Function : kind ? kind(w) : Name::None;
                c = k == Name::Data ? col::kOrange : k == Name::Function || code ? col::kLilac : col::kText;
                if (links && c == col::kLilac) {
                    const float y = at.y + pen.size + pen.size * 0.08f;
                    pen.dl->AddLine(ImVec2(at.x + i * pen.cw, y), ImVec2(at.x + e * pen.cw, y), col::rgb(0xD0BCFF, 150), 1.0f);
                }
            }
            first = false;
        } else {
            while (e < s.size() && !isWord(s[e]) && !std::strchr(" \"';", s[e]) && !line.linkAt((int)e)) ++e;
            if (e == i) ++e;
        }
        put(pen, at, s, i, e, c);
        i = e;
    }
}

void drawC(const Pen& pen, ImVec2 at, const Line& line, const NameKind& kind) {
    const std::string& s = line.s;
    for (size_t i = 0; i < s.size();) {
        const char ch = s[i];
        if (ch == ' ') { ++i; continue; }
        if (ch == '/' && i + 1 < s.size() && s[i + 1] == '/') { putRest(pen, at, line, i); return; }
        size_t e = i;
        ImU32  c = col::kText2;
        if (const Link* l = line.linkAt((int)i)) { e = (size_t)l->to; c = isQuoted(s.substr(i, 2)) ? col::kGreen : linkColor(kind ? kind(markName(l->rva, {})) : Name::None); }
        else if (ch == '"' || ch == '\'') { e = quotedEnd(s, i); c = col::kGreen; }
        else if (isWord(ch)) {
            e = wordEnd(line, i);
            c = cWord(s.substr(i, e - i), kind);
        } else {
            while (e < s.size() && !isWord(s[e]) && !std::strchr(" \"'/", s[e]) && !line.linkAt((int)e)) ++e;
            if (e == i) ++e;
        }
        put(pen, at, s, i, e, c);
        i = e;
    }
}

void drawListing(const Pen& pen, ImVec2 at, const Line& line, const NameKind& kind, bool address) {
    const std::string& s = line.s;
    size_t from = 0;
    if (!s.empty() && s[0] != ';') {
        const size_t colon = s.find(':');
        const size_t sp = colon == std::string::npos ? std::string::npos : s.find(' ', colon);
        if (sp != std::string::npos) {
            if (address) put(pen, at, s, 0, sp, col::kDim);
            from = sp;
            if (s.compare(sp, 5, "     ") != 0) {
                const Link* l = line.linkAt((int)sp + 1);
                size_t e = l ? (size_t)l->to : s.find(' ', sp + 1);
                if (e == std::string::npos) e = s.size();
                if (e < s.size() && s[e] == ':') ++e;
                put(pen, at, s, sp + 1, e, s[e - 1] == ':' ? col::kCyan : col::kOrange);
                from = e;
            }
        }
    }
    drawAsm(pen, at, line, from, kind);
}

std::string shortWord(const std::string& word) {
    const std::string s = unmarked(word);
    return s.size() > 72 ? s.substr(0, 69) + "..." : s;
}

LitWords lit;

ImU32 litColor(int i) {
    static constexpr unsigned k[8] = {0x3B82F6, 0x22C55E, 0xEC4899, 0xEAB308, 0x14B8A6, 0xEF4444, 0xA855F7, 0x94A3B8};
    return col::rgb(k[i & 7], 110);
}

void drawLit(ImDrawList* dl, const Line& line, const std::string& mark, ImVec2 at, float cw, float height) {
    const std::string& s = line.s;
    const auto paint = [&](const std::string& w, ImU32 color) {
        if (w.empty()) return;
        if (isMarked(w)) {
            for (const Link& l : line.links)
                if (l.rva == markedAt(w)) dl->AddRectFilled(ImVec2(at.x + l.from * cw, at.y), ImVec2(at.x + l.to * cw, at.y + height), color);
            return;
        }
        for (size_t k = s.find(w); k != std::string::npos; k = s.find(w, k + 1))
            if (wholeWord(s, k, k + w.size()) && !line.linkAt((int)k))
                dl->AddRectFilled(ImVec2(at.x + k * cw, at.y), ImVec2(at.x + (k + w.size()) * cw, at.y + height), color);
    };
    for (int i = 0; i < 8; ++i) paint(lit.words[i], litColor(i));
    if (lit.find(mark) < 0) paint(mark, col::rgb(0xFFB869, 45));
}

}
