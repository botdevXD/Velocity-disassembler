#include "core/Failure.h"
#include "gui/App.h"
#include "gui/Plugins.h"
#include "gui/Debug.h"
#include "gui/Window.h"
#include "imgui_internal.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <optional>
#include <utility>

namespace velocity_dism::gui {

static std::string hex(u64 v, const char* prefix = "0x") {
    char b[32];
    std::snprintf(b, sizeof b, "%s%llX", prefix, (unsigned long long)v);
    return b;
}

std::string counted(size_t n) {
    std::string s = std::to_string(n);
    for (int i = (int)s.size() - 3; i > 0; i -= 3) s.insert((size_t)i, ",");
    return s;
}

static std::string fileName(const std::string& path) { return path.substr(path.find_last_of("\\/") + 1); }

static std::string sectionName(const Section& s) {
    if (!s.name.empty()) return s.name;
    char b[16];
    std::snprintf(b, sizeof b, "seg%03zu", (size_t)(&s - g.image->sections().data()));
    return b;
}

static std::string rights(const Section& s) {
    return std::string(s.readable ? "R" : "-") + (s.writable ? "W" : "-") + (s.executable ? "X" : "-");
}

static window::TitleBar g_bar;

static void titleItem(ImVec2 a, ImVec2 b) { g_bar.items.push_back(ImVec4(a.x, a.y, b.x, b.y)); }

static bool beginMenu(const char* label) {
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(6), 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(std::floor(px(12)), px(5)));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(6), px(6)));
    const bool open = ImGui::BeginMenu(label);
    ImGui::PopStyleVar(3);
    if (open) ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(7)));
    return open;
}

static void endMenu() {
    ImGui::PopStyleVar();
    ImGui::EndMenu();
}

static void lockMenu(const std::string& word, bool ready) {
    if (!ImGui::BeginMenu("Lock highlight", ready)) return;
    const bool on = lit.find(word) >= 0;
    if (ImGui::MenuItem(((on ? "Unlock " : "Lock ") + (word.empty() ? "the highlighted word" : fit(ImGui::GetFont(), ImGui::GetFontSize(), word, px(260)))).c_str(), "Ctrl+Alt+0", false, !word.empty())) lockHighlight(-1);
    ImGui::Separator();
    bool any = false;
    for (int i = 0; i < 8; ++i) {
        const std::string& w = lit.words[i];
        any |= !w.empty();
        char key[16];
        std::snprintf(key, sizeof key, "Ctrl+Alt+%d", i + 1);
        ImGui::PushID(i);
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const bool   hit = ImGui::MenuItem(("     " + (w.empty() ? "Not used" : fit(ImGui::GetFont(), ImGui::GetFontSize(), w, px(260)))).c_str(), key, false, !w.empty() || !word.empty());
        const float  y = std::floor(p.y + (ImGui::GetFontSize() - px(10)) / 2);
        ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + px(10), y + px(10)), litColor(i) | IM_COL32_A_MASK, px(2));
        ImGui::PopID();
        if (hit) lockHighlight(i);
    }
    ImGui::Separator();
    if (ImGui::MenuItem("Unlock all", nullptr, false, any)) lit = {};
    ImGui::EndMenu();
}

static void drawMenus() {
    const bool ready = g.program && g.listing;
    if (beginMenu("File")) {
        const bool windows = ready && g.image->format() == Format::PE;
        if (ImGui::MenuItem("Open...", "Ctrl+O")) askOpen();
        if (ImGui::MenuItem("Load PDB file...", nullptr, false, windows)) askLoadPdb();
        ImGui::Separator();
        if (ImGui::MenuItem("Save database", "Ctrl+S", false, ready)) saveDatabase(false);
        if (ImGui::MenuItem("Save database as...", "Ctrl+Shift+S", false, ready)) saveDatabase(true);
        if (ImGui::MenuItem("Close", "Ctrl+W", false, ready)) leave(App::Next::Close);
        ImGui::Separator();
        if (ImGui::MenuItem("Export pseudocode...", nullptr, false, ready)) exportC();
        if (ImGui::MenuItem("Export disassembly...", nullptr, false, ready)) exportAsm();
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) leave(App::Next::Exit);
        endMenu();
    }
    if (beginMenu("View")) {
        const int mode = g.panes[g.pane];
        if (ImGui::MenuItem("Graph", "Space", mode == kGraph)) showMode(kGraph);
        if (ImGui::MenuItem("Linear", "Space", mode == kLinear)) showMode(kLinear);
        if (ImGui::MenuItem("Decompiler", "F5", mode == kDecompiler)) showMode(kDecompiler);
        ImGui::Separator();
        if (ImGui::MenuItem("Add a view to the side", nullptr, false, g.panes.size() < 3)) addPane();
        ImGui::MenuItem("Show tabs to move panels", nullptr, &g.showTabs);
        if (ImGui::MenuItem("Show object unwinding", nullptr, viewSettings.unwinds)) changeView(viewSettings.unwinds, !viewSettings.unwinds);
        if (ImGui::MenuItem("Simplify obfuscated code", nullptr, viewSettings.untangle)) changeView(viewSettings.untangle, !viewSettings.untangle);
        if (ImGui::MenuItem("Reset layout")) g.resetLayout = true;
        ImGui::Separator();
        if (ImGui::MenuItem("Symbols", nullptr, g.explorerTab == kSymbols)) g.explorerTab = kSymbols;
        if (ImGui::MenuItem("Strings", "Shift+F12", g.explorerTab == kStrings)) g.explorerTab = kStrings;
        if (ImGui::MenuItem("Names", "Shift+F4", g.explorerTab == kNames)) g.explorerTab = kNames;
        if (ImGui::MenuItem("Segments", nullptr, g.explorerTab == kSegments)) g.explorerTab = kSegments;
        ImGui::Separator();
        if (ImGui::MenuItem("Xrefs", nullptr, g.inspectorTab == 0)) g.inspectorTab = 0;
        if (ImGui::MenuItem("Hex", nullptr, g.inspectorTab == 1)) g.inspectorTab = 1;
        if (ImGui::MenuItem("Structs", nullptr, g.inspectorTab == 2)) g.inspectorTab = 2;
        endMenu();
    }
    if (beginMenu("Search")) {
        using Kind = analysis::Query::Kind;
        if (ImGui::MenuItem("Next code", "Alt+C", false, ready)) findNext(Kind::Code);
        if (ImGui::MenuItem("Next data", "Ctrl+D", false, ready)) findNext(Kind::Data);
        if (ImGui::MenuItem("Next explored", "Ctrl+Shift+U", false, ready)) findNext(Kind::Explored);
        if (ImGui::MenuItem("Next unexplored", "Ctrl+U", false, ready)) findNext(Kind::Unexplored);
        if (ImGui::MenuItem("Next code outside functions", nullptr, false, ready)) findNext(Kind::NoFunction);
        ImGui::Separator();
        if (ImGui::MenuItem("Text...", "Alt+T", false, ready)) g.openText = true;
        if (ImGui::MenuItem("Next text", "Ctrl+T", false, ready)) findNext(Kind::Text);
        if (ImGui::MenuItem("Immediate value...", "Alt+I", false, ready)) g.openValue = true;
        if (ImGui::MenuItem("Next immediate value", "Ctrl+I", false, ready)) findNext(Kind::Value);
        if (ImGui::MenuItem("Sequence of bytes...", "Alt+B", false, ready)) g.openBytes = true;
        if (ImGui::MenuItem("Next sequence of bytes", "Ctrl+B", false, ready)) findNext(Kind::Bytes);
        ImGui::Separator();
        if (ImGui::MenuItem(g.searchUp ? "Search direction: up" : "Search direction: down")) g.searchUp = !g.searchUp;
        ImGui::Separator();
        const std::string word = ready ? highlighted() : "";
        const bool reg = analysis::registerNamed(word) != ZYDIS_REGISTER_NONE && g.panes[g.pane] != kDecompiler;
        if (ImGui::MenuItem("Previous highlighted word", "Alt+Up", false, !word.empty())) findHighlight(true);
        if (ImGui::MenuItem("Next highlighted word", "Alt+Down", false, !word.empty())) findHighlight(false);
        if (ImGui::MenuItem("Where the register is set", "Alt+Shift+Up", false, reg)) findRegister(true);
        if (ImGui::MenuItem("Where the register is used", "Alt+Shift+Down", false, reg)) findRegister(false);
        lockMenu(word, ready);
        endMenu();
    }
    if (beginMenu("Analysis")) {
        if (ImGui::MenuItem("Go to...", "G", false, ready)) g.openGoto = true;
        if (ImGui::MenuItem("Back", "Esc", false, canStep(-1))) step(-1);
        if (ImGui::MenuItem("Forward", "Ctrl+Enter", false, canStep(1))) step(1);
        ImGui::Separator();
        if (ImGui::MenuItem("Rename...", "N", false, ready)) renameFromView("", g.panes[g.pane]);
        if (ImGui::MenuItem("References to the function", "Ctrl+X", false, ready)) xrefsHere();
        ImGui::Separator();
        if (ImGui::MenuItem("Rebase program...", nullptr, false, ready)) g.openRebase = true;
        if (ImGui::MenuItem("Reanalyze", nullptr, false, ready)) reanalyze();
        ImGui::Separator();
        if (ImGui::MenuItem("Threads...")) g.openThreads = true;
        if (ImGui::MenuItem("MCP server...")) g.openMcp = true;
        endMenu();
    }
    if (debuggerWorks() && beginMenu("Debugger")) {
        drawDebugMenu();
        endMenu();
    }
    if (beginMenu("Plugins")) {
        drawPluginMenu();
        endMenu();
    }
    if (beginMenu("Help")) {
        if (ImGui::MenuItem("Keys and about")) g.openAbout = true;
        endMenu();
    }
}

struct Match { std::string name; VA va; };
static std::vector<Match> matches(const std::string& text) {
    constexpr size_t kMost = 12;
    std::vector<Match> first, rest;
    const std::optional<VA> direct = parseTarget(text);
    auto look = [&](const std::string& name, VA va) {
        if (name.empty() || first.size() >= kMost || va == direct) return;
        const char* at = ImStristr(name.c_str(), name.c_str() + name.size(), text.c_str(), text.c_str() + text.size());
        if (!at) return;
        auto& to = at == name.c_str() ? first : rest;
        const auto same = [&](const Match& m) { return m.va == va; };
        if (std::any_of(first.begin(), first.end(), same) || std::any_of(rest.begin(), rest.end(), same)) return;
        if (to.size() < kMost) to.push_back({name, va});
    };
    if (direct) first.push_back({g.program->functionContaining(*direct) ? g.program->where(*direct) : g.program->refName(*direct), *direct});
    for (const auto& [rva, name] : g.program->names()) look(name, g.image->rvaToVA(rva));
    constexpr size_t kChunk = 8192;
    const auto scan = [&](size_t n, auto&& name, auto&& where) {
        std::vector<std::vector<u32>> found(n / kChunk + 1);
        std::atomic<bool> enough{false};
        g.pool->parallelFor(0, found.size(), [&](size_t c) {
            size_t starts = 0;
            for (size_t i = c * kChunk; i < std::min(n, (c + 1) * kChunk) && !enough.load(std::memory_order_relaxed); ++i) {
                const char* s = name(i);
                const char* at = *s ? ImStristr(s, s + std::strlen(s), text.c_str(), text.c_str() + text.size()) : nullptr;
                if (at && (at == s || found[c].size() - starts < kMost)) { found[c].push_back((u32)i); starts += at == s; }
                if (starts > kMost) { enough.store(c == 0); break; }
            }
        });
        for (const auto& f : found) for (const u32 i : f) look(name(i), where(i));
    };
    scan(g.sortedFns.size(), [](size_t i) { return g.sortedFns[i]->name.c_str(); }, [](size_t i) { return g.sortedFns[i]->entry; });
    scan(g.image->imports().size(), [](size_t i) { return g.image->imports()[i].name.c_str(); }, [](size_t i) { return g.image->imports()[i].iatVA; });
    if (first.size() < kMost)
        scan(g.image->symbolCount(), [](size_t i) { return g.image->symbol(i).name; }, [](size_t i) { return g.image->rvaToVA(g.image->symbol(i).rva); });
    for (auto* part : {&first, &rest}) for (Match& m : *part) if (g.image->symbolForVA(m.va) && !g.program->hasName(m.va) && m.va != direct) m.name = g.program->fullName(m.va);
    for (auto& m : rest) if (first.size() < kMost) first.push_back(std::move(m));
    return first;
}

static void drawGoto(ImVec2 at, float width) {
    static char               buf[256] = "";
    static std::vector<Match> found;
    static int                pick = 0;
    if (g.openGoto) {
        g.openGoto = false;
        buf[0] = 0;
        found.clear();
        ImGui::OpenPopup("goto");
    }
    ImGui::SetNextWindowPos(ImVec2(at.x, at.y - px(5)));
    ImGui::SetNextWindowSize(ImVec2(width, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(4), px(4)));
    const bool open = ImGui::BeginPopup("goto", ImGuiWindowFlags_NoMove);
    ImGui::PopStyleVar();
    if (!open) return;
    if (!g.program) {
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    std::optional<FontScope> font(std::in_place, fonts.mono, 12.0f);
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    const bool enter = ImGui::InputTextWithHint("##to", "Address, RVA or name", buf, sizeof buf, ImGuiInputTextFlags_EnterReturnsTrue);
    if (ImGui::IsItemEdited()) { found = buf[0] ? matches(buf) : std::vector<Match>(); pick = 0; }
    if (!found.empty()) {
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) pick = std::min(pick + 1, (int)found.size() - 1);
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow))   pick = std::max(pick - 1, 0);
    }
    std::optional<VA> go;
    if (enter && buf[0]) {
        if (pick < (int)found.size()) go = found[pick].va;
        else if (!(go = parseTarget(buf))) g.status = std::string("Nothing at \"") + buf + "\"";
    }
    ListState st;
    if (!found.empty()) {
        const float row = std::floor(px(22));
        const ListHit hit = list("found", st, (ImS64)found.size(), row, ImVec2(ImGui::GetContentRegionAvail().x, row * found.size()),
            [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
                ImDrawList* dl = ImGui::GetWindowDrawList();
                if (i == pick || over) dl->AddRectFilled(a, b, i == pick ? col::kSelect : col::kHeader, px(3));
                const std::string addr = hex(found[i].va);
                const float aw = textWidth(fonts.mono, 12, addr), y = a.y + (row - px(12)) / 2;
                textAt(dl, fonts.mono, 12, ImVec2(a.x + px(8), y), col::kText, fit(fonts.mono, 12, found[i].name, b.x - a.x - aw - px(28)));
                textAt(dl, fonts.mono, 12, ImVec2(b.x - aw - px(8), y), col::kDim, addr);
            });
        if (hit.clicked >= 0) go = found[hit.clicked].va;
    }
    if (go) jumpTo(*go);
    if (enter || go) { ImGui::CloseCurrentPopup(); g.focusPane = (int)g.pane; }
    font.reset();
    ImGui::EndPopup();
}

void drawTitleBar() {
    const float h = std::floor(px(35));
    g_bar = {};
    g_bar.height = h;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(6), (h - ImGui::GetFontSize()) / 2));
    ImGui::BeginViewportSideBar("##title", ImGui::GetMainViewport(), ImGuiDir_Up, h,
                                ImGuiWindowFlags_MenuBar | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoNavInputs);
    const bool bar = ImGui::BeginMenuBar();
    ImGui::PopStyleVar(5);
    if (bar) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 p = ImGui::GetWindowPos();
        const float  w = ImGui::GetWindowWidth(), mid = p.y + h / 2, ty = std::floor(mid - px(13) / 2), my = std::floor(mid - px(12) / 2);
        dl->AddRectFilled(ImVec2(p.x, p.y + h - 1), ImVec2(p.x + w, p.y + h), col::kBorder);

        const float  mark = std::floor(px(28));
        const ImVec2 at(std::floor(p.x + px(11)), std::floor(mid - mark / 2));
        dl->AddImage(window::logo((int)mark), at, ImVec2(at.x + mark, at.y + mark));
        float x = std::floor(at.x + mark + px(7));
        textAt(dl, fonts.bold, 14, ImVec2(x, mid - px(7)), col::kText, kAppName);
        x += textWidth(fonts.bold, 14, kAppName) + px(9);
        ImGui::SetCursorScreenPos(ImVec2(std::floor(x), p.y));
        drawMenus();
        titleItem(ImVec2(x, p.y), ImVec2(ImGui::GetCursorScreenPos().x, p.y + h));
        x = ImGui::GetCursorScreenPos().x + px(10);

        const float bw = std::floor(px(40)), right = p.x + w - bw * 3;
        auto button = [&](int i, const char* id, Icon icon) {
            const ImVec2 a(right + bw * i, p.y), b(a.x + bw, p.y + h - 1);
            ImGui::SetCursorScreenPos(a);
            const bool hit = ImGui::InvisibleButton(id, ImVec2(bw, h - 1));
            const bool over = ImGui::IsItemHovered();
            if (over) dl->AddRectFilled(a, b, icon == Icon::Close ? col::rgb(0xC42B1C) : col::kHeader);
            drawIcon(dl, icon, ImVec2((a.x + b.x) / 2, mid), 10, over ? col::kText : col::kText2);
            if (i == 1) g_bar.maximize = ImVec4(a.x, a.y, b.x, b.y); else titleItem(a, b);
            return hit;
        };
        if (button(0, "min", Icon::Minimize)) window::minimize();
        if (button(1, "max", window::maximized() ? Icon::Restore : Icon::Maximize)) window::toggleMaximized();
        if (button(2, "close", Icon::Close)) leave(App::Next::Exit);
        dl->AddRectFilled(ImVec2(right - 1, p.y), ImVec2(right, p.y + h), col::kBorder);

        const bool  ready = g.program && g.listing && !g.analyzing.load();
        const float rw = std::floor(px(92)), rh = std::floor(px(19));
        const ImVec2 ra(right - px(9) - rw, std::floor(mid - rh / 2)), rb(ra.x + rw, ra.y + rh);
        ImGui::SetCursorScreenPos(ra);
        ImGui::BeginDisabled(!ready);
        const bool again = ImGui::InvisibleButton("again", ImVec2(rw, rh));
        const bool over = ImGui::IsItemHovered();
        ImGui::EndDisabled();
        titleItem(ra, rb);
        dl->AddRectFilled(ra, rb, !ready ? col::kHeader : over ? col::rgb(0xDFD0FF) : col::kLilac, px(3));
        const ImU32 on = ready ? col::kOnLilac : col::kFaint;
        drawIcon(dl, Icon::Refresh, ImVec2(ra.x + px(14), mid), 10, on);
        textAt(dl, fonts.ui, 13, ImVec2(ra.x + px(25), ty), on, "Reanalyze");
        if (over) ImGui::SetTooltip("Analyze the file again. Your names and changes stay.");
        if (again) reanalyze();

        const float end = ra.x;
        if (g.image) {
            dl->AddRectFilled(ImVec2(std::floor(x), mid - px(8)), ImVec2(std::floor(x) + 1, mid + px(8)), col::kBorder2);
            x += px(12);
            const std::string name = fit(fonts.mono, 12, fileName(g.sourcePath), std::max(px(60), (end - x) * 0.3f));
            textAt(dl, fonts.mono, 12, ImVec2(x, my), col::kText, name);
            x += textWidth(fonts.mono, 12, name) + px(5);
            const std::string kind = g.image->kind();
            const float kw = textWidth(fonts.mono, 12, kind) + px(8);
            if (end - x > px(420)) {
                dl->AddRectFilled(ImVec2(x, mid - px(10.5f)), ImVec2(x + kw, mid + px(10.5f)), col::kHeader, px(2));
                dl->AddRect(ImVec2(x, mid - px(10.5f)), ImVec2(x + kw, mid + px(10.5f)), col::kBorder, px(2));
                textAt(dl, fonts.mono, 12, ImVec2(x + px(4), my), col::kText2, kind);
                x += kw;
            }
        }
        const float gw = std::floor(std::clamp(end - x - px(40), px(120), px(442))), gh = std::floor(px(21));
        const ImVec2 ga(std::floor((x + end - gw) / 2), std::floor(mid - gh / 2)), gb(ga.x + gw, ga.y + gh);
        ImGui::SetCursorScreenPos(ga);
        if (ImGui::InvisibleButton("go", ImVec2(gw, gh)) && ready) g.openGoto = true;
        dl->AddRectFilled(ga, gb, col::kBack, px(3));
        dl->AddRect(ga, gb, ImGui::IsItemHovered() && ready ? col::kAccent : col::kBorder2, px(3));
        titleItem(ga, gb);
        drawIcon(dl, Icon::Terminal, ImVec2(ga.x + px(16), mid), 11, col::kText2);
        std::string where = "Address, RVA or name";
        if (const auto at = cursor()) {
            const analysis::Function* fn = g.program->functionContaining(*at);
            where = hex(fn ? fn->entry : *at) + "  " + (fn ? fn->name : g.program->refName(*at));
        }
        textAt(dl, fonts.mono, 12, ImVec2(ga.x + px(29), my), g.program ? col::kText : col::kDim, fit(fonts.mono, 12, where, gw - px(62)));
        const ImVec2 ka(gb.x - px(24), mid - px(7.5f)), kb(gb.x - px(8), mid + px(7.5f));
        dl->AddRectFilled(ka, kb, col::kHeader, px(2));
        textAt(dl, fonts.mono, 11, ImVec2((ka.x + kb.x - textWidth(fonts.mono, 11, "G")) / 2, mid - px(5.5f)), col::kText2, "G");
        drawGoto(ga, gw);
        ImGui::EndMenuBar();
    }
    ImGui::End();
    if (ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup) && !ImGui::GetTopMostPopupModal())
        g_bar.items.push_back(ImVec4(-1e6f, -1e6f, 1e6f, 1e6f));
    window::setTitleBar(g_bar);
}

void drawStatusBar() {
    const float h = std::floor(px(24));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, col::kRaised);
    ImGui::BeginViewportSideBar("##status", ImGui::GetMainViewport(), ImGuiDir_Down, h,
                                ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoNavInputs);
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(4);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetWindowPos();
    const float  w = ImGui::GetWindowWidth(), y = std::floor(p.y + (h - px(12)) / 2);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + 1), col::kBorder);
    float x = p.x + px(12), r = p.x + w - px(12);
    auto left = [&](const std::string& s, ImU32 c) { textAt(dl, fonts.mono, 12, ImVec2(x, y), c, s); x += textWidth(fonts.mono, 12, s) + px(12); };
    auto right = [&](const std::string& s, ImU32 c) { r -= textWidth(fonts.mono, 12, s); textAt(dl, fonts.mono, 12, ImVec2(r, y), c, s); r -= px(12); };

    const bool  busy = g.analyzing.load();
    const ImU32 c = busy ? col::kOrange : col::kGreen;
    dl->AddCircleFilled(ImVec2(x + px(3), p.y + h / 2), px(3), c);
    x += px(10);
    left(busy ? "Analyzing" : "Analysis idle", c);
    if (g.image && g.listing) {
        left("ImageBase: " + hex(g.image->imageBase()), col::kText2);
        if (const auto at = cursor()) {
            if (const Section* s = g.image->sectionForVA(*at)) left("Section: " + sectionName(*s) + " (" + rights(*s) + ")", col::kText2);
            right(g.dirty ? "Database: not saved" : g.dbPath.empty() ? "Database: none" : "Database: saved", g.dirty ? col::kOrange : col::kText2);
            right("Cursor: " + hex(*at), col::kText);
        }
    }
    if (const std::string s = debugStatus(); !s.empty()) right(s, debugStopped() ? col::kOrange : col::kGreen);
    if (const int port = mcpPort()) right("MCP: " + std::to_string(port), col::kGreen);
    if (r - x > px(60)) textAt(dl, fonts.mono, 12, ImVec2(x + px(12), y), col::kDim, fit(fonts.mono, 12, g.status, r - x - px(24)));
    ImGui::End();
}

static constexpr ImGuiWindowFlags kPanelFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoNavInputs;

static bool beginPanel(const char* name, ImU32 back) {
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, back);
    const bool open = ImGui::Begin(name, nullptr, kPanelFlags);
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);
    return open;
}

static void endPanel() {
    if (ImGui::GetCurrentWindow()->DC.IsSetPos) ImGui::Dummy(ImVec2(0, 0));
    ImGui::End();
}

static void note(const char* text) {
    const ImVec2 p = ImGui::GetCursorScreenPos(), room = ImGui::GetContentRegionAvail();
    const std::string s = fit(fonts.ui, 13, text, room.x - px(16));
    textAt(ImGui::GetWindowDrawList(), fonts.ui, 13, ImVec2(p.x + (room.x - textWidth(fonts.ui, 13, s)) / 2, p.y + px(24)), col::kDim, s);
}

static void groupHead(const char* id, const std::string& title, const std::string& count, ImU32 color, bool& open) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  w = ImGui::GetContentRegionAvail().x, h = std::floor(px(27)), y = p.y + (h - px(12)) / 2;
    if (ImGui::InvisibleButton(id, ImVec2(w, h))) open = !open;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImU32 c = ImGui::IsItemHovered() ? col::kText : col::kText2;
    drawIcon(dl, open ? Icon::ChevronDown : Icon::ChevronRight, ImVec2(p.x + px(15), p.y + h / 2), 8, c);
    textAt(dl, fonts.ui, 12.5f, ImVec2(p.x + px(26), y), c, title);
    textAt(dl, fonts.mono, 12, ImVec2(p.x + w - px(9) - textWidth(fonts.mono, 12, count), y), color, count);
}

static void drawSymbols() {
    static ImGuiTextFilter  filter;
    static std::vector<u32> fns, imps, exps;
    static ListState        stFns, stImps, stExps;
    static bool             openFns = true, openImps = true, openExps = false;
    ImGui::SetCursorPos(ImVec2(px(8), ImGui::GetCursorPosY() + px(8)));
    ImGui::PushItemWidth(-px(8));
    ImGui::BeginChild("find", ImVec2(ImGui::GetContentRegionAvail().x - px(8), px(25)), 0, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoNavInputs);
    if (searchBox("##find", "Filter symbols...", filter.InputBuf, sizeof filter.InputBuf, g.focusFilter)) { filter.Build(); g.symbolsDirty = true; }
    g.focusFilter = false;
    ImGui::EndChild();
    ImGui::PopItemWidth();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float left = ImGui::GetWindowPos().x, width = ImGui::GetWindowWidth();
    const float line = std::floor(ImGui::GetCursorScreenPos().y + px(8));
    dl->AddRectFilled(ImVec2(left, line), ImVec2(left + width, line + 1), col::kBorder);
    ImGui::SetCursorScreenPos(ImVec2(left, line + 1));
    if (!g.program || !g.listing) return;

    const auto& allImps = g.image->imports();
    const auto& allExps = g.image->exports();
    if (g.symbolsDirty) {
        g.symbolsDirty = false;
        fns.clear();
        imps.clear();
        exps.clear();
        const auto keep = [](std::vector<u32>& out, size_t n, auto&& name) {
            constexpr size_t kChunk = 8192;
            std::vector<std::vector<u32>> found(n / kChunk + 1);
            g.pool->parallelFor(0, found.size(), [&](size_t c) {
                for (size_t i = c * kChunk; i < std::min(n, (c + 1) * kChunk); ++i) if (filter.PassFilter(name(i).c_str())) found[c].push_back((u32)i);
            });
            for (const auto& f : found) out.insert(out.end(), f.begin(), f.end());
        };
        keep(fns, g.sortedFns.size(), [](size_t i) -> const std::string& { return g.sortedFns[i]->name; });
        keep(imps, allImps.size(), [](size_t i) -> const std::string& { return g.importNames[i]; });
        keep(exps, allExps.size(), [](size_t i) -> const std::string& { return g.exportNames[i]; });
        g.scrollFuncList = true;
    }

    const float row = std::floor(px(26)), head = std::floor(px(27)), gap = std::floor(px(7));
    const float room = ImGui::GetContentRegionAvail().y - head * 3 - gap * 2 - px(4);
    auto need = [&](bool open, size_t n) { return open ? std::max<size_t>(n, 1) * row : 0.0f; };
    auto whole = [&](float h) { return std::max(row, std::floor(h / row) * row); };
    float hi = need(openImps, imps.size()), he = need(openExps, exps.size());
    const float most = openFns ? room / 3 : openImps && openExps ? room / 2 : room;
    if (openImps) hi = std::min(hi, whole(most));
    if (openExps) he = std::min(he, whole(most));
    const float hf = openFns ? std::min(need(true, fns.size()), whole(room - hi - he)) : 0;

    groupHead("functions", "FUNCTIONS", counted(fns.size()), col::kCyan, openFns);
    if (openFns) {
        if (g.scrollFuncList) {
            g.scrollFuncList = false;
            const auto it = std::lower_bound(fns.begin(), fns.end(), (u32)std::max(g.selectedFunc, 0));
            if (g.selectedFunc >= 0 && it != fns.end() && *it == (u32)g.selectedFunc) {
                stFns.cursor = it - fns.begin();
                listShow(stFns, stFns.cursor, std::max<ImS64>(1, (ImS64)(hf / row)));
            }
        }
        const ListHit hit = list("fns", stFns, (ImS64)fns.size(), row, ImVec2(ImGui::GetContentRegionAvail().x, hf), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
            const auto& fn = *g.sortedFns[fns[i]];
            const bool on = (int)fns[i] == g.selectedFunc;
            const ImVec2 ra(a.x + px(4), a.y), rb(b.x - px(4), b.y - 1);
            if (on || over) dl->AddRectFilled(ra, rb, col::kHeader, px(3));
            if (on) dl->AddRect(ra, rb, col::kAccent, px(3));
            const std::string at = hex(g.image->vaToRVA(fn.entry), "");
            const float aw = textWidth(fonts.mono, 12, at), y = a.y + (row - px(12)) / 2 - 1;
            drawIcon(dl, Icon::Function, ImVec2(a.x + px(19), a.y + row / 2 - 1), 10, on ? col::kLilac : g.program->hasName(fn.entry) ? col::kCyan : col::kText2);
            textAt(dl, fonts.mono, 12, ImVec2(a.x + px(29), y), on || over ? col::kText : col::kText2, fit(fonts.mono, 12, fn.name, b.x - a.x - aw - px(50)));
            textAt(dl, fonts.mono, 12, ImVec2(b.x - px(12) - aw, y), on ? col::kCyan : col::kDim, at);
        });
        if (ImGui::BeginPopupContextItem("##fn")) {
            if (stFns.menu >= 0 && stFns.menu < (ImS64)fns.size()) {
                const auto& fn = *g.sortedFns[fns[stFns.menu]];
                if (ImGui::MenuItem("Rename...", "N")) askRename(fn.entry, g.program->symbolName(fn.entry));
                if (ImGui::MenuItem("Xrefs to")) showXrefs(fn.entry);
                if (ImGui::MenuItem("Copy name")) ImGui::SetClipboardText(fn.name.c_str());
                if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(hex(fn.entry).c_str());
            }
            ImGui::EndPopup();
        } else if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
            const auto& fn = *g.sortedFns[fns[hit.hovered]];
            ImGui::SetTooltip("%s\n%s, %zu blocks, %zu instructions", fn.name.c_str(), hex(fn.entry).c_str(), fn.blocks.size(), fn.insns.size());
        }
        const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
        if (go >= 0 && jumpTo(g.sortedFns[fns[go]]->entry)) g.scrollFuncList = false;
        if (fns.empty()) textAt(dl, fonts.ui, 13, ImVec2(left + px(26), ImGui::GetItemRectMin().y + px(6)), col::kDim, "No match");
    }

    ImGui::Dummy(ImVec2(0, gap));
    const bool mac = g.image && g.image->isUnix();
    groupHead("imports", mac ? "IMPORTS" : "IMPORTS (IAT)", counted(imps.size()), col::kDim, openImps);
    if (openImps) {
        VA first = ~VA(0);
        for (const auto& i : allImps) first = std::min(first, i.iatVA);
        auto label = [&](const ImportedSymbol& s) -> const std::string& { return g.importNames[&s - allImps.data()]; };
        const ListHit hit = list("imps", stImps, (ImS64)imps.size(), row, ImVec2(ImGui::GetContentRegionAvail().x, hi), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
            const auto& s = allImps[imps[i]];
            char at[32];
            if (mac) std::snprintf(at, sizeof at, "%llX", (unsigned long long)g.image->vaToRVA(s.iatVA));
            else std::snprintf(at, sizeof at, "IAT+%02llX", (unsigned long long)(s.iatVA - first));
            const float aw = textWidth(fonts.mono, 12, at), y = a.y + (row - px(12)) / 2 - 1;
            if (over) dl->AddRectFilled(ImVec2(a.x + px(4), a.y), ImVec2(b.x - px(4), b.y - 1), col::kHeader, px(3));
            textAt(dl, fonts.mono, 12, ImVec2(a.x + px(12), y), col::kOrange, fit(fonts.mono, 12, label(s), b.x - a.x - aw - px(34)));
            textAt(dl, fonts.mono, 12, ImVec2(b.x - px(12) - aw, y), col::kDim, at);
        });
        if (ImGui::BeginPopupContextItem("##imp")) {
            if (stImps.menu >= 0 && stImps.menu < (ImS64)imps.size()) {
                const auto& s = allImps[imps[stImps.menu]];
                if (ImGui::MenuItem("Xrefs to")) showXrefs(s.iatVA);
                if (ImGui::MenuItem("Copy name")) ImGui::SetClipboardText((s.byOrdinal ? label(s) : s.name).c_str());
                if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(hex(s.iatVA).c_str());
            }
            ImGui::EndPopup();
        } else if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
            const auto& s = allImps[imps[hit.hovered]];
            ImGui::SetTooltip("%s\n%s", label(s).c_str(), hex(s.iatVA).c_str());
        }
        const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
        if (go >= 0) jumpTo(allImps[imps[go]].iatVA);
    }

    ImGui::Dummy(ImVec2(0, gap));
    groupHead("exports", "EXPORTS", counted(exps.size()), col::kDim, openExps);
    if (openExps) {
        const ListHit hit = list("exps", stExps, (ImS64)exps.size(), row, ImVec2(ImGui::GetContentRegionAvail().x, he), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
            const auto& s = allExps[exps[i]];
            const std::string at = s.isForwarder ? "forward" : hex(g.image->vaToRVA(s.va), "");
            const float aw = textWidth(fonts.mono, 12, at), y = a.y + (row - px(12)) / 2 - 1;
            if (over) dl->AddRectFilled(ImVec2(a.x + px(4), a.y), ImVec2(b.x - px(4), b.y - 1), col::kHeader, px(3));
            textAt(dl, fonts.mono, 12, ImVec2(a.x + px(12), y), col::kGreen, fit(fonts.mono, 12, g.exportNames[exps[i]], b.x - a.x - aw - px(34)));
            textAt(dl, fonts.mono, 12, ImVec2(b.x - px(12) - aw, y), col::kDim, at);
        });
        if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
            const auto& s = allExps[exps[hit.hovered]];
            ImGui::SetTooltip("%s\nordinal %u%s%s", s.name.empty() ? "(no name)" : g.exportNames[exps[hit.hovered]].c_str(), s.ordinal, s.isForwarder ? "\n" : "", s.forwarder.c_str());
        }
        const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
        if (go >= 0 && allExps[exps[go]].va) jumpTo(allExps[exps[go]].va);
    }
}

static void drawStrings() {
    static ListState st;
    ImGui::SetCursorPos(ImVec2(px(8), ImGui::GetCursorPosY() + px(8)));
    ImGui::BeginChild("find", ImVec2(ImGui::GetContentRegionAvail().x - px(8), px(25)), 0, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoNavInputs);
    if (searchBox("##find", "Search strings...", g.stringsFind, sizeof g.stringsFind, g.focusFilter)) { g.stringsDirty = true; st = {}; }
    g.focusFilter = false;
    ImGui::EndChild();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float left = ImGui::GetWindowPos().x, width = ImGui::GetWindowWidth();
    const float line = std::floor(ImGui::GetCursorScreenPos().y + px(8));
    dl->AddRectFilled(ImVec2(left, line), ImVec2(left + width, line + 1), col::kBorder);
    ImGui::SetCursorScreenPos(ImVec2(left, line + 1));
    if (!g.program || !g.listing) return;
    if (!g.stringsScanned) {
        try { g.strings = analysis::findStrings(*g.program, *g.pool); } catch (const std::bad_alloc& e) { g.status = "Strings: " + failureText(e); }
        g.stringsScanned = g.stringsDirty = true;
        st = {};
    }
    if (g.stringsDirty) {
        g.stringsShown = analysis::filterStrings(*g.image, g.strings, g.stringsFind);
        g.stringsDirty = false;
    }
    bool open = true;
    groupHead("strings", "STRINGS", g.stringsFind[0] ? counted(g.stringsShown.size()) + " of " + counted(g.strings.size()) : counted(g.strings.size()), col::kCyan, open);

    const float row = std::floor(px(24));
    auto text = [&](ImS64 i, size_t most) {
        const analysis::StringRef& s = g.strings[g.stringsShown[i]];
        return analysis::escapeC(analysis::stringText(*g.image, s, most)) + (s.len > most ? "..." : "");
    };
    const ListHit hit = list("rows", st, (ImS64)g.stringsShown.size(), row, ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const std::string at = hex(g.strings[g.stringsShown[i]].rva, "");
        const float aw = textWidth(fonts.mono, 12, at), y = a.y + (row - px(12)) / 2 - 1;
        if (over) dl->AddRectFilled(ImVec2(a.x + px(4), a.y), ImVec2(b.x - px(4), b.y - 1), col::kHeader, px(3));
        textAt(dl, fonts.mono, 12, ImVec2(a.x + px(12), y), col::kGreen, fit(fonts.mono, 12, text(i, 200), b.x - a.x - aw - px(34)));
        textAt(dl, fonts.mono, 12, ImVec2(b.x - px(12) - aw, y), col::kDim, at);
    });
    if (ImGui::BeginPopupContextItem("##str")) {
        if (st.menu >= 0 && st.menu < (ImS64)g.stringsShown.size()) {
            const analysis::StringRef& s = g.strings[g.stringsShown[st.menu]];
            if (ImGui::MenuItem("Copy string")) ImGui::SetClipboardText(analysis::stringText(*g.image, s).c_str());
            if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(hex(g.image->rvaToVA(s.rva)).c_str());
            if (ImGui::MenuItem("Xrefs to")) showXrefs(g.image->rvaToVA(s.rva));
        }
        ImGui::EndPopup();
    } else if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        const analysis::StringRef& s = g.strings[g.stringsShown[hit.hovered]];
        const Section* sec = g.image->sectionForVA(g.image->rvaToVA(s.rva));
        ImGui::BeginTooltip();
        ImGui::PushFont(fonts.mono, 12);
        ImGui::TextDisabled("%s:%s  %s  length %u", sec ? sectionName(*sec).c_str() : "HEADER", hex(g.image->rvaToVA(s.rva)).c_str(), s.wide ? "UTF-16" : "C", s.len);
        ImGui::PushTextWrapPos(px(560));
        ImGui::TextUnformatted(text(hit.hovered, 400).c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopFont();
        ImGui::EndTooltip();
    }
    const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
    if (go >= 0) jumpTo(g.image->rvaToVA(g.strings[g.stringsShown[go]].rva));
    if (g.stringsShown.empty()) textAt(dl, fonts.ui, 13, ImVec2(left + px(26), ImGui::GetItemRectMin().y + px(6)), col::kDim, "No match");
}

static void drawNames() {
    static ListState st;
    ImGui::SetCursorPos(ImVec2(px(8), ImGui::GetCursorPosY() + px(8)));
    ImGui::BeginChild("find", ImVec2(ImGui::GetContentRegionAvail().x - px(8), px(25)), 0, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoNavInputs);
    if (searchBox("##find", "Search names...", g.typeNamesFind, sizeof g.typeNamesFind, g.focusFilter)) { g.typeNamesDirty = true; st = {}; }
    g.focusFilter = false;
    ImGui::EndChild();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float left = ImGui::GetWindowPos().x, width = ImGui::GetWindowWidth();
    const float line = std::floor(ImGui::GetCursorScreenPos().y + px(8));
    dl->AddRectFilled(ImVec2(left, line), ImVec2(left + width, line + 1), col::kBorder);
    ImGui::SetCursorScreenPos(ImVec2(left, line + 1));
    if (!g.program || !g.listing) return;
    if (!g.typeNamesReady) {
        try { g.typeNames = analysis::typeNames(*g.program, *g.pool); } catch (const std::bad_alloc& e) { g.status = "Names: " + failureText(e); }
        g.typeNamesReady = g.typeNamesDirty = true;
    }
    if (g.typeNamesDirty) {
        g.typeNamesShown = analysis::filterTypeNames(*g.program, g.typeNames, g.typeNamesFind, *g.pool);
        g.typeNamesDirty = false;
    }
    bool open = true;
    const size_t count = g.typeNamesShown.size();
    groupHead("names", "RTTI", g.typeNamesFind[0] ? counted(count) + " of " + counted(g.typeNames.size()) : counted(count), col::kCyan, open);

    const bool  mac = g.image->isUnix();
    const float row = std::floor(px(40));
    const auto  now = cursor();
    const auto  at = [](ImS64 i) -> const analysis::TypeName& { return g.typeNames[g.typeNamesShown[i]]; };
    const auto  place = [&](ImS64 i) { return g.image->rvaToVA(at(i).rva); };
    const ListHit hit = list("rows", st, (ImS64)count, row, ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        using Kind = analysis::TypeName::Kind;
        const analysis::TypeName& t = at(i);
        const ImVec2 ra(a.x + px(4), a.y), rb(b.x - px(4), b.y - px(2));
        const bool on = now && *now == place(i);
        if (on || over) dl->AddRectFilled(ra, rb, col::kHeader, px(3));
        if (on) dl->AddRect(ra, rb, col::kAccent, px(3));
        const std::string rva = hex(t.rva, ""), title = g.program->hasName(place(i)) ? g.program->nameForVA(place(i)) : t.type;
        const float room = b.x - a.x - px(24), aw = textWidth(fonts.mono, 11, rva);
        const ImU32 color = t.kind == Kind::Table ? col::kCyan : t.kind == Kind::Type || t.kind == Kind::Text ? col::kGreen : t.kind == Kind::Thrown || t.kind == Kind::Catchable ? col::kOrange : col::kDim;
        textAt(dl, fonts.mono, 12, ImVec2(a.x + px(12), a.y + px(6)), col::kText, fit(fonts.mono, 12, title, room));
        textAt(dl, fonts.mono, 11, ImVec2(a.x + px(12), a.y + px(21)), color, fit(fonts.mono, 11, kindText(t.kind, mac) + (t.note.empty() ? "" : " " + t.note), room - aw - px(10)));
        textAt(dl, fonts.mono, 11, ImVec2(b.x - px(12) - aw, a.y + px(21)), col::kDim, rva);
    });
    if (ImGui::BeginPopupContextItem("##name")) {
        if (st.menu >= 0 && st.menu < (ImS64)count) {
            const VA va = place(st.menu);
            if (ImGui::MenuItem("Rename...")) askRename(va, g.program->symbolName(va));
            if (ImGui::MenuItem("Xrefs to")) showXrefs(va);
            if (ImGui::MenuItem("Copy name")) ImGui::SetClipboardText(g.program->nameForVA(va).c_str());
            if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(hex(va).c_str());
        }
        ImGui::EndPopup();
    } else if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        const Section* sec = g.image->sectionForVA(place(hit.hovered));
        ImGui::BeginTooltip();
        ImGui::PushFont(fonts.mono, 12);
        ImGui::TextDisabled("%s:%s  %s", sec ? sectionName(*sec).c_str() : "HEADER", hex(place(hit.hovered)).c_str(), kindText(at(hit.hovered).kind, mac));
        ImGui::PushTextWrapPos(px(560));
        ImGui::TextUnformatted(g.program->nameForVA(place(hit.hovered)).c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopFont();
        ImGui::EndTooltip();
    }
    const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
    if (go >= 0) jumpTo(place(go));
    if (!count) textAt(dl, fonts.ui, 13, ImVec2(left + px(26), ImGui::GetItemRectMin().y + px(6)), col::kDim, g.typeNames.empty() ? "No RTTI in this program" : "No match");
}

static void drawSegments() {
    if (!g.image || !g.listing) return;
    static ListState st;
    const auto& all = g.image->sections();
    bool open = true;
    groupHead("segments", "SEGMENTS", counted(all.size()), col::kCyan, open);
    const float row = std::floor(px(40));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const auto at = cursor();
    const Section* now = at ? g.image->sectionForVA(*at) : nullptr;
    const ListHit hit = list("rows", st, (ImS64)all.size(), row, ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const Section& s = all[i];
        const ImVec2 ra(a.x + px(4), a.y), rb(b.x - px(4), b.y - px(2));
        if (&s == now || over) dl->AddRectFilled(ra, rb, col::kHeader, px(3));
        if (&s == now) dl->AddRect(ra, rb, col::kAccent, px(3));
        const std::string r = rights(s), size = hex(std::max(s.virtualSize, s.rawSize), "") + "h bytes";
        const float y1 = a.y + px(6), y2 = a.y + px(21);
        textAt(dl, fonts.mono, 12, ImVec2(a.x + px(12), y1), col::kText, fit(fonts.mono, 12, sectionName(s), b.x - a.x - px(70)));
        textAt(dl, fonts.mono, 12, ImVec2(b.x - px(12) - textWidth(fonts.mono, 12, r), y1), s.executable ? col::kGreen : s.writable ? col::kOrange : col::kCyan, r);
        textAt(dl, fonts.mono, 11, ImVec2(a.x + px(12), y2), col::kDim, hex(g.image->rvaToVA(s.rva)));
        textAt(dl, fonts.mono, 11, ImVec2(b.x - px(12) - textWidth(fonts.mono, 11, size), y2), col::kDim, size);
    });
    const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened;
    if (go >= 0) jumpTo(g.image->rvaToVA(all[go].rva));
}

static void drawExplorer() {
    static const char* const kTabs[] = {"Symbols", "Strings", "Names", "Segments"};
    if (beginPanel("Explorer", col::kPanel)) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        tabStrip("tabs", kTabs, 4, g.explorerTab);
        ImGui::PushID(g.explorerTab);
        if (g.explorerTab == kSymbols) drawSymbols();
        else if (g.explorerTab == kStrings) drawStrings();
        else if (g.explorerTab == kNames) drawNames();
        else drawSegments();
        ImGui::PopID();
        ImGui::PopStyleVar();
    }
    endPanel();
}

static ImVec2 tableFrame(float height, float head, float second, const char* a, const char* b, bool divider) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  w = ImGui::GetContentRegionAvail().x;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), col::kBack, px(4));
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + head), col::kRaised, px(4), ImDrawFlags_RoundCornersTop);
    dl->AddRectFilled(ImVec2(p.x, p.y + head - 1), ImVec2(p.x + w, p.y + head), col::kBorder);
    if (divider) dl->AddRectFilled(ImVec2(p.x + second - px(8), p.y), ImVec2(p.x + second - px(8) + 1, p.y + height), col::kBorder);
    dl->AddRect(p, ImVec2(p.x + w, p.y + height), col::kBorder, px(4));
    textAt(dl, fonts.ui, 13, ImVec2(p.x + px(9), p.y + (head - px(13)) / 2), col::kText2, a);
    textAt(dl, fonts.ui, 13, ImVec2(p.x + second, p.y + (head - px(13)) / 2), col::kText2, b);
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + head));
    return p;
}

static float digitsWidth() {
    return textWidth(fonts.mono, 12, hex(g.image->rvaToVA(g.image->imageSize()), ""));
}

static std::string callerName(VA va, bool& code) {
    code = g.program->functionContaining(va) != nullptr;
    if (code) return g.program->where(va);
    const Section* s = g.image->sectionForVA(va);
    if (!s) return "HEADER";
    const auto& dir = g.image->directory(3);
    const RVA rva = g.image->vaToRVA(va);
    if (g.image->format() == Format::PE && g.image->is64() && rva >= dir.VirtualAddress && rva < (RVA)dir.VirtualAddress + dir.Size) return sectionName(*s) + " (RUNTIME_FUNCTION)";
    return sectionName(*s) + " (" + g.program->refName(va) + ")";
}

static std::optional<VA> drawXrefs() {
    static ListState st;
    if (g.xrefsOf != g.xrefVA) {
        g.xrefs   = g.program->xrefsTo(g.xrefVA);
        g.xrefsOf = g.xrefVA;
        st = {};
    }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const analysis::Function* fn = shownFunction();
    const float w = ImGui::GetContentRegionAvail().x;
    const float head = std::floor(px(23)), row = std::floor(px(24)), regRow = std::floor(px(21)), gap = std::floor(px(9));
    const size_t regs = fn ? g.details.args.size() + 1 : 0;
    const float  below = (fn ? gap + px(19) + head + regRow * std::min<size_t>(regs, 12) : 0) + gap + px(19) + px(68) + gap;
    const float  avail = ImGui::GetWindowPos().y + ImGui::GetWindowHeight() - ImGui::GetCursorScreenPos().y;
    const ImS64  fits = std::max<ImS64>(4, (ImS64)((avail - below - px(20) - head) / row));
    const ImS64  shown = std::clamp<ImS64>((ImS64)g.xrefs.size(), 1, fits);

    sectionTitle("Xrefs to " + g.program->refName(g.xrefVA), counted(g.xrefs.size()) + (g.xrefs.size() == 1 ? " ref" : " refs"), col::kCyan);
    const float  second = px(9) + digitsWidth() + px(24), third = w > px(520) ? w * 0.55f : 0;
    const ImVec2 box = tableFrame(head + row * shown, head, second, "Address", "Caller", !g.xrefs.empty());
    if (third) textAt(dl, fonts.ui, 13, ImVec2(box.x + third, box.y + (head - px(13)) / 2), col::kText2, "Text");
    const ListHit hit = list("xrefs", st, (ImS64)g.xrefs.size(), row, ImVec2(w, row * shown), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const analysis::Xref& x = g.xrefs[i];
        bool code = false;
        const std::string who = callerName(x.from, code);
        const float y = a.y + (row - px(12)) / 2;
        if (over) dl->AddRectFilled(ImVec2(a.x + 1, a.y), ImVec2(b.x - 1, b.y - 1), col::kHeader);
        if (i + 1 < (ImS64)g.xrefs.size()) dl->AddRectFilled(ImVec2(a.x, b.y - 1), ImVec2(b.x, b.y), col::kBorder);
        textAt(dl, fonts.mono, 12, ImVec2(a.x + px(9), y), col::kCyan, hex(x.from, ""));
        textAt(dl, fonts.mono, 12, ImVec2(a.x + second, y), code ? col::kText : col::kDim, fit(fonts.mono, 12, who, (third ? third : b.x - a.x) - second - px(8)));
        if (third) textAt(dl, fonts.mono, 12, ImVec2(a.x + third, y), col::kText2, fit(fonts.mono, 12, g.listing->textAt(x.from), b.x - a.x - third - px(8)));
    });
    if (ImGui::BeginPopupContextItem("##xref")) {
        if (st.menu >= 0 && st.menu < (ImS64)g.xrefs.size()) {
            const VA from = g.xrefs[st.menu].from;
            if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(hex(from).c_str());
            if (ImGui::MenuItem("Xrefs to this place")) showXrefs(from);
        }
        ImGui::EndPopup();
    } else if (hit.hovered >= 0 && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort)) {
        const analysis::Xref& x = g.xrefs[hit.hovered];
        const char* const kind = analysis::xrefLetter(x.kind);
        ImGui::BeginTooltip();
        ImGui::PushFont(fonts.mono, 12);
        ImGui::TextUnformatted(g.listing->textAt(x.from).c_str());
        ImGui::TextDisabled("%s, %s, %s", g.program->where(x.from).c_str(), x.from < x.to ? "up" : "down",
                            *kind == 'p' ? "call" : *kind == 'r' ? "read" : *kind == 'w' ? "write" : *kind == 'o' ? "offset" : "jump");
        ImGui::PopFont();
        ImGui::EndTooltip();
    }
    if (g.xrefs.empty()) textAt(dl, fonts.ui, 13, ImVec2(box.x + px(9), box.y + head + (row - px(13)) / 2), col::kDim, "Nothing refers to it");
    std::optional<VA> to;
    if (const ImS64 go = hit.clicked >= 0 ? hit.clicked : hit.opened; go >= 0) to = g.xrefs[go].from;

    if (fn) {
        ImGui::Dummy(ImVec2(0, gap));
        sectionTitle(g.image->is64() ? g.image->sysv() ? "System V x64 ABI state" : "Windows x64 ABI state" : "x86 calling convention", "");
        const size_t lines = regs;
        const auto   where = [&](size_t i) { return i == g.details.args.size() ? g.details.retWhere : g.details.args[i].where; };
        float col2 = px(63);
        for (size_t i = 0; i < lines; ++i)
            if (const std::string r = where(i); !r.empty() && r[0] == '[') col2 = std::max(col2, px(9) + textWidth(fonts.mono, 12, r.substr(1, r.size() - 2)) + px(12));
        const ImVec2 at = tableFrame(head + regRow * lines, head, col2, "Reg", "Inferred Binding", false);
        for (size_t i = 0; i < lines; ++i) {
            const bool ret = i == g.details.args.size();
            std::string reg = where(i);
            if (reg.empty()) reg = "-";
            if (reg[0] != '[') for (char& c : reg) c = (char)std::toupper((unsigned char)c);
            else reg = reg.substr(1, reg.size() - 2);
            const std::string what = ret ? (g.details.ret + " return") : g.details.args[i].type + " " + g.details.args[i].name + " (arg" + std::to_string(i + 1) + ")";
            const float y = at.y + head + regRow * i, ty = y + (regRow - px(12)) / 2;
            if (i + 1 < lines) dl->AddRectFilled(ImVec2(at.x, y + regRow - 1), ImVec2(at.x + w, y + regRow), col::kBorder);
            textAt(dl, fonts.mono, 12, ImVec2(at.x + px(9), ty), col::kCyan, reg);
            textAt(dl, fonts.mono, 12, ImVec2(at.x + col2, ty), ret ? col::kLilac : col::kText, fit(fonts.mono, 12, what, w - col2 - px(8)));
        }
        ImGui::Dummy(ImVec2(w, regRow * lines));
    }

    const auto at = cursor();
    if (!at) return to;
    const analysis::Function* in = g.program->functionContaining(*at);
    const Section* sec = g.image->sectionForVA(*at);
    const VA from = in && in->entry <= *at ? in->entry : *at;
    const VA start = from + (*at - from) / 8 * 8 >= from + 16 ? from + (*at - from) / 8 * 8 - 8 : from;
    size_t len = 1;
    if (in) for (const auto& i : in->insns) if (*at >= i.address && *at < i.address + i.length) { len = i.length; break; }
    ImGui::Dummy(ImVec2(0, gap));
    sectionTitle("Raw bytes (" + (sec ? sectionName(*sec) : std::string("header")) + ")", hex(from));
    const ImVec2 b0 = ImGui::GetCursorScreenPos();
    const float  bh = std::floor(px(68)), cw = textWidth(fonts.mono, 12, "0"), lh = std::floor(px(18));
    dl->AddRectFilled(b0, ImVec2(b0.x + w, b0.y + bh), col::kBack, px(4));
    dl->AddRect(b0, ImVec2(b0.x + w, b0.y + bh), col::kBorder, px(4));
    for (int r = 0; r < 3; ++r) {
        const float y = b0.y + px(7) + lh * r, x0 = b0.x + w - px(8) - cw * 23;
        const VA line = start + r * 8;
        if (!g.image->vaInImage(line)) break;
        const int lit0 = (int)std::clamp<i64>((i64)(*at - line), 0, 8), lit1 = (int)std::clamp<i64>((i64)(*at + len - line), 0, 8);
        if (*at + len > line && lit1 > lit0)
            dl->AddRectFilled(ImVec2(x0 + cw * (lit0 * 3 - 0.3f), y), ImVec2(x0 + cw * (lit1 * 3 - 0.7f), y + lh - px(3)), col::rgb(0x4A3A7A), px(2));
        textAt(dl, fonts.mono, 12, ImVec2(b0.x + px(9), y + px(1.5f)), col::kDim, hex(g.image->vaToRVA(line), ""));
        std::string s;
        for (int i = 0; i < 8; ++i) {
            const u8* p = g.image->ptrFromVA(line + i);
            char two[4] = "  ";
            if (p) std::snprintf(two, sizeof two, "%02X", *p);
            s += (i ? " " : "") + std::string(two);
        }
        textAt(dl, fonts.mono, 12, ImVec2(x0, y + px(1.5f)), col::kText, s);
    }
    ImGui::Dummy(ImVec2(w, bh));
    return to;
}

static void drawHex() {
    static const Image* of = nullptr;
    static int  per = 0;
    static VA   last = 0;
    static size_t digits = 8;
    FontScope f(fonts.mono, 11);
    const float cw = CodeView::charWidth(), room = ImGui::GetContentRegionAvail().x - CodeView::leftPad() - ImGui::GetStyle().ScrollbarSize;
    const int   want = room >= cw * (digits + 1 + 16 * 3 + 2 + 16) ? 16 : 8;
    const auto  at = cursor();
    const u64   size = g.image->imageSize();
    if (of != g.image.get() || per != want) {
        of = g.image.get();
        per = want;
        last = ~VA(0);
        digits = std::max<size_t>(4, hex(size, "").size());
        g.hexView.setContent((i64)((size + per - 1) / per), [](i64 r) {
            const u64 size = g.image->imageSize(), base = (u64)r * per;
            char b[8];
            std::string s = hex(base, ""), text;
            s.insert(0, digits - std::min(digits, s.size()), '0');
            for (int i = 0; i < per; ++i) {
                const bool in = base + i < size;
                const u8 c = in ? g.image->imageData()[base + i] : 0;
                std::snprintf(b, sizeof b, in ? " %02X" : "   ", c);
                s += b;
                if (in) text += c >= 0x20 && c < 0x7F ? (char)c : '.';
            }
            return s + "   " + text;
        });
        g.hexView.setGlow([](i64 r) -> std::pair<int, int> {
            const auto at = cursor();
            if (!at) return {0, 0};
            const i64 rva = (i64)g.image->vaToRVA(*at), base = r * per;
            i64 len = 1;
            if (rva + 16 < base || rva >= base + per) return {0, 0};
            if (const analysis::Function* fn = g.program->functionContaining(*at))
                for (const auto& i : fn->insns) if (*at >= i.address && *at < i.address + i.length) { len = i.length; break; }
            const i64 a = std::max<i64>(rva - base, 0), b = std::min<i64>(rva + len - base, per);
            if (b <= a) return {0, 0};
            return {(int)(digits + 1 + a * 3), (int)(digits + b * 3)};
        });
    }
    ImGui::Dummy(ImVec2(0, px(4)));
    if (at && *at != last) { g.hexView.show((i64)(g.image->vaToRVA(*at) / per)); last = *at; }
    const auto ev = g.hexView.draw("hex");
    if (!ev.message.empty()) g.status = ev.message;
    if (ev.action == CodeView::Action::Jump) {
        const int c = ev.index - (int)digits - 1;
        if (c >= 0) jumpTo(g.image->rvaToVA(std::min<u64>((u64)ev.row * per + std::min(c / 3, per - 1), size - 1)));
    }
}

static const char* fieldType(const decomp::Field& f) {
    if (f.fp) return f.size == 4 ? "float" : f.size == 8 ? "double" : "__m128";
    return f.size == 1 ? "_BYTE" : f.size == 2 ? "_WORD" : f.size == 4 ? "_DWORD" : f.size == 8 ? "_QWORD" : "_OWORD";
}

static std::string asStruct(const std::string& var, const std::vector<decomp::Field>& fields) {
    std::string s = "struct " + var + "_t\n{\n";
    i64 at = 0;
    char b[128];
    for (size_t i = 0; i < fields.size(); ++i) {
        const decomp::Field& f = fields[i];
        if (f.offset < 0 || f.offset < at) {
            std::snprintf(b, sizeof b, "  // %s at %s%llXh\n", fieldType(f), f.offset < 0 ? "-" : "", (unsigned long long)std::llabs(f.offset));
            s += b;
            continue;
        }
        const decomp::Field* wide = &f;
        for (size_t k = i + 1; k < fields.size() && fields[k].offset == f.offset; ++k) if (fields[k].size > wide->size) wide = &fields[k];
        if (f.offset > at) { std::snprintf(b, sizeof b, "  _BYTE gap%llX[%lld];\n", (unsigned long long)at, (long long)(f.offset - at)); s += b; }
        std::snprintf(b, sizeof b, "  %s field_%llX;\n", fieldType(*wide), (unsigned long long)f.offset);
        s += b;
        at = f.offset + wide->size;
    }
    return s + "};\n";
}

static void drawStructs() {
    const analysis::Function* fn = shownFunction();
    if (!fn || g.details.fields.empty()) { note(fn ? "This function reads no structures." : "Select a function."); return; }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const auto& all = g.details.fields;
    const float w = ImGui::GetContentRegionAvail().x, head = std::floor(px(23)), row = std::floor(px(21));
    for (size_t i = 0; i < all.size();) {
        size_t end = i;
        while (end < all.size() && all[end].var == all[i].var) ++end;
        const std::vector<decomp::Field> of(all.begin() + i, all.begin() + end);
        ImGui::PushID((int)i);
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const char* const kCopy = "Copy struct";
        const float cw = textWidth(fonts.ui, 12.5f, kCopy);
        textAt(dl, fonts.mono, 12, ImVec2(p.x, p.y + px(2)), col::kText, all[i].var);
        textAt(dl, fonts.ui, 12.5f, ImVec2(p.x + textWidth(fonts.mono, 12, all[i].var) + px(8), p.y + px(2)), col::kDim, "points to");
        ImGui::SetCursorScreenPos(ImVec2(p.x + w - cw, p.y));
        if (ImGui::InvisibleButton("copy", ImVec2(cw, px(17)))) { ImGui::SetClipboardText(asStruct(all[i].var, of).c_str()); g.status = "Copied struct " + all[i].var + "_t"; }
        textAt(dl, fonts.ui, 12.5f, ImVec2(p.x + w - cw, p.y + px(2)), ImGui::IsItemHovered() ? col::kText : col::kLilac, kCopy);
        ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + px(19)));
        const float  second = px(72), third = w - px(80);
        const ImVec2 at = tableFrame(head + row * of.size(), head, second, "Offset", "Type", false);
        textAt(dl, fonts.ui, 13, ImVec2(at.x + third, at.y + (head - px(13)) / 2), col::kText2, "Used");
        for (size_t k = 0; k < of.size(); ++k) {
            const decomp::Field& f = of[k];
            const float y = at.y + head + row * k, ty = y + (row - px(12)) / 2;
            if (k + 1 < of.size()) dl->AddRectFilled(ImVec2(at.x, y + row - 1), ImVec2(at.x + w, y + row), col::kBorder);
            textAt(dl, fonts.mono, 12, ImVec2(at.x + px(9), ty), col::kCyan, (f.offset < 0 ? "-" : "+") + hex((u64)std::llabs(f.offset), "") + "h");
            textAt(dl, fonts.mono, 12, ImVec2(at.x + second, ty), col::kText, fieldType(f));
            const std::string used = (f.reads ? "r" + std::to_string(f.reads) : "") + (f.reads && f.writes ? " " : "") + (f.writes ? "w" + std::to_string(f.writes) : "");
            textAt(dl, fonts.mono, 12, ImVec2(at.x + third, ty), col::kDim, used);
        }
        ImGui::Dummy(ImVec2(w, row * of.size() + px(10)));
        ImGui::PopID();
        i = end;
    }
}

static void drawInspector() {
    static const char* const kTabs[] = {"Xrefs", "Hex", "Structs"};
    if (beginPanel("Inspector", col::kPanel)) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        tabStrip("tabs", kTabs, 3, g.inspectorTab);
        if (g.program && g.listing) {
            if (g.inspectorTab == 1) drawHex();
            else {
                ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(8), px(7)));
                ImGui::BeginChild(g.inspectorTab ? "structs" : "xrefs", ImVec2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding, ImGuiWindowFlags_NoNavInputs);
                ImGui::PopStyleVar();
                std::optional<VA> to;
                if (g.inspectorTab == 0) to = drawXrefs(); else drawStructs();
                ImGui::EndChild();
                if (to) jumpFromXrefs(*to);
            }
        }
        ImGui::PopStyleVar();
    }
    endPanel();
}

static const char* const kPaneNames[] = {"View 1", "View 2", "View 3"};

static void drawStep(int dir) {
    const char* const name = dir < 0 ? "Back" : "Forward";
    const bool on = canStep(dir);
    ImGui::PushID(name);
    if (iconButton("go", dir < 0 ? Icon::Back : Icon::Forward, ImVec2(px(22), px(23)), on)) step(dir);
    if (canStep(dir) && ImGui::IsItemHovered()) ImGui::SetTooltip("%s to %s (%s)", name, placeName(dir).c_str(), dir < 0 ? "Esc" : "Ctrl+Enter");
    ImGui::SameLine(0, 0);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::BeginDisabled(!on);
    if (ImGui::InvisibleButton("list", ImVec2(px(12), px(23)))) ImGui::OpenPopup("places");
    const bool over = ImGui::IsItemHovered();
    ImGui::EndDisabled();
    drawIcon(ImGui::GetWindowDrawList(), Icon::ChevronDown, ImVec2(p.x + px(5), p.y + px(12)), 6, !on ? col::kFaint : over ? col::kText : col::kDim);
    if (ImGui::BeginPopup("places")) {
        int go = 0;
        for (int n = 1; n <= 30 && canStep(dir * n); ++n) {
            ImGui::PushID(n);
            if (ImGui::MenuItem(placeName(dir * n).c_str())) go = dir * n;
            ImGui::PopID();
        }
        ImGui::EndPopup();
        if (go) step(go);
    }
    ImGui::PopID();
}

static bool drawPaneHead(size_t pane) {
    static const char* const kNames[] = {"Graph", "Linear", "Decompiler"};
    static const Icon        kIcons[] = {Icon::Graph, Icon::Linear, Icon::Code};
    const float h = std::floor(px(40)), w = ImGui::GetContentRegionAvail().x;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  mid = std::floor(p.y + h / 2), bh = std::floor(px(23)), by = std::floor(mid - bh / 2);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), col::kPanel);
    dl->AddRectFilled(ImVec2(p.x, p.y + h - 1), ImVec2(p.x + w, p.y + h), col::kBorder);
    bool close = false;
    float right = p.x + w - px(11);

    if (pane) {
        ImGui::SetCursorScreenPos(ImVec2(right - px(20), by));
        close = iconButton("close", Icon::Close, ImVec2(px(20), bh), true, "Close this view");
        right -= px(26);
    }
    const bool wide = w > px(560);
    if (wide && pane == 0) {
        const float rw = std::floor(px(86));
        ImGui::SetCursorScreenPos(ImVec2(right - rw, by));
        ImGui::BeginDisabled(!g.listing);
        const bool hit = ImGui::InvisibleButton("rename", ImVec2(rw, bh)), over = ImGui::IsItemHovered();
        ImGui::EndDisabled();
        dl->AddRectFilled(ImVec2(right - rw, by), ImVec2(right, by + bh), over ? col::kHeader : col::kRaised, px(3));
        dl->AddRect(ImVec2(right - rw, by), ImVec2(right, by + bh), col::kBorder2, px(3));
        textAt(dl, fonts.ui, 13, ImVec2(right - rw + (rw - textWidth(fonts.ui, 13, "Rename (N)")) / 2, mid - px(6.5f)), g.listing ? col::kText : col::kFaint, "Rename (N)");
        if (hit) renameFromView("", g.panes[pane]);
        right -= rw + px(8);
    }
    float seg[3], total = px(4);
    for (int i = 0; i < 3; ++i) total += seg[i] = std::floor(wide ? textWidth(fonts.ui, 13, kNames[i]) + px(36) : px(28));
    float x = std::floor(right - total);
    dl->AddRectFilled(ImVec2(x, by), ImVec2(right, by + bh), col::kBack, px(4));
    dl->AddRect(ImVec2(x, by), ImVec2(right, by + bh), col::kBorder, px(4));
    const float segLeft = x;
    x += px(2);
    for (int i = 0; i < 3; ++i) {
        const ImVec2 a(x, by + px(2)), b(x + seg[i], by + bh - px(2));
        ImGui::SetCursorScreenPos(a);
        ImGui::PushID(i);
        const bool hit = ImGui::InvisibleButton("mode", ImVec2(b.x - a.x, b.y - a.y)), over = ImGui::IsItemHovered(), on = g.panes[pane] == i;
        ImGui::PopID();
        if (on) dl->AddRectFilled(a, b, col::kHeader, px(3));
        drawIcon(dl, kIcons[i], ImVec2(wide ? a.x + px(14) : (a.x + b.x) / 2, mid), 10, on ? col::kLilac : over ? col::kText : col::kText2);
        if (wide) textAt(dl, fonts.ui, 13, ImVec2(a.x + px(26), mid - px(6.5f)), on || over ? col::kText : col::kText2, kNames[i]);
        else if (over) ImGui::SetTooltip("%s", kNames[i]);
        if (hit && g.listing) setMode(pane, i);
        x += seg[i];
    }

    x = p.x + px(8);
    if (pane == 0) {
        ImGui::SetCursorScreenPos(ImVec2(x, by));
        drawStep(-1);
        ImGui::SameLine(0, 0);
        drawStep(1);
        x += px(74);
    } else x += px(5);
    if (g.listing) {
        const analysis::Function* fn = shownFunction();
        const auto at = cursor();
        if (g.panes[pane] == kLinear && at) fn = g.program->functionContaining(*at);
        const VA here = fn ? fn->entry : at ? *at : 0;
        const Section* s = g.image->sectionForVA(here);
        const std::string addr = (s ? sectionName(*s) : "HEADER") + ":" + hex(here);
        const std::string what = !fn ? g.program->refName(here) : fn == shownFunction() && !g.signature.empty() ? g.signature : fn->name;
        const float room = segLeft - px(10) - x, aw = textWidth(fonts.mono, 12, addr), y = mid - px(6);
        if (room > aw + px(80)) {
            textAt(dl, fonts.mono, 12, ImVec2(x, y), col::kDim, addr);
            x += aw + px(8);
            textAt(dl, fonts.mono, 12, ImVec2(x, y), col::kFaint, "/");
            x += px(15);
        }
        const std::string cut = fit(fonts.mono, 12, what, segLeft - px(10) - x);
        textAt(dl, fonts.mono, 12, ImVec2(x, y), col::kText, cut);
        if (cut != what && ImGui::IsMouseHoveringRect(ImVec2(x, by), ImVec2(segLeft - px(10), by + bh)) && ImGui::IsWindowHovered()) {
            ImGui::BeginTooltip();
            ImGui::PushFont(fonts.mono, 12);
            ImGui::TextUnformatted(what.c_str());
            ImGui::PopFont();
            ImGui::EndTooltip();
        }
    }
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
    return close;
}

static void renameEntry(const std::string& word) {
    if (auto va = g.program->resolveName(word))
        if (ImGui::MenuItem("Rename...", "N")) askRename(*va, g.program->symbolName(*va));
}

static void stringEntry(VA va) {
    if (!g.image->vaInImage(va) || g.program->isCodeByte(va)) return;
    if (ImGui::MenuItem(g.program->madeStringAt(va) ? "Undo the string" : "Turn into a string", "A")) g.toString = va;
}

static void nameEntry(const std::string& word) {
    renameEntry(word);
    if (const auto va = wordToVA(word)) stringEntry(*va);
}

static void linearEntries() {
    if (const auto va = cursor()) stringEntry(*va);
    drawDebugEntries();
    drawPluginEntries();
}

static void drawGraph() {
    const analysis::Function* fn = shownFunction();
    if (g.graphFor != (fn ? fn->entry : 0)) {
        g.graphFor = fn ? fn->entry : 0;
        g.graph.setFunction(g.program.get(), fn);
    }
    if (g.graphSpot) { g.graph.restore(*g.graphSpot); g.graphSpot.reset(); }
    if (g.graphReveal) { g.graph.reveal(g.graphReveal); g.graphReveal = 0; }
    g.graph.setWordMenu(nameEntry);
    g.graph.setMenu([] { drawDebugEntries(); drawPluginEntries(); });
    handleGraphEvent(g.graph.draw("graph", cursor().value_or(0)));
}

static void drawPane(size_t pane) {
    if (g.focusPane == (int)pane) { ImGui::SetNextWindowFocus(); g.focusPane = -1; }
    bool close = false;
    if (beginPanel(kPaneNames[pane], col::kBack)) {
        if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows)) { g.pane = pane; g.paneFocused = true; }
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        close = drawPaneHead(pane);
        ImGui::PopStyleVar();
        const int mode = g.panes[pane];
        if (!g.listing) {
            if (g.analyzing.load()) note("Analyzing...");
            else {
                note("Open a program or a database to start, or drop it here.");
                const float w = ImGui::GetContentRegionAvail().x;
                ImGui::SetCursorPos(ImVec2((w - px(110)) / 2, ImGui::GetCursorPosY() + px(54)));
                if (pushButton("Open...", true, 110)) askOpen();
            }
        } else if (mode == kGraph) drawGraph();
        else if (mode == kLinear) {
            FontScope f(fonts.mono, 13);
            g.disasmView.setWordMenu(renameEntry);
            g.disasmView.setMenu(linearEntries);
            handleCodeEvent(g.disasmView.draw("linear"), false);
        } else if (g.pseudocode.empty()) note("Select a function to decompile.");
        else {
            FontScope f(fonts.mono, 13);
            g.pseudoView.setWordMenu([](const std::string& w) {
                const auto* v = variableNamed(w);
                if (!v) return nameEntry(w);
                if (ImGui::MenuItem("Rename...", "N")) askRename(*v);
                const auto it = g.edits.find(g.image->vaToRVA(g.selectedFuncVA));
                const bool plain = it != g.edits.end() && (it->second.tweaks.plain.count(v->key) || it->second.tweaks.plain.count(v->own));
                if ((plain || v->pointer) && ImGui::MenuItem(plain ? "Restore pointer type" : "Reset pointer type")) g.retype = w;
            });
            g.pseudoView.setMenu([] { drawDebugEntries(); drawPluginEntries(); });
            handleCodeEvent(g.pseudoView.draw("pseudo"), true);
            if (!g.retype.empty() && g.listing) switchType(g.retype);
            g.retype.clear();
        }
    }
    endPanel();
    if (close) {
        g.panes.erase(g.panes.begin() + pane);
        g.pane = 0;
        g.focusPane = 0;
    }
}

static void drawResults() {
    if (!g.results) return;
    if (std::exchange(g.focusResults, false)) ImGui::SetNextWindowFocus();
    ImGui::SetNextWindowSize(ImVec2(px(760), px(260)), ImGuiCond_FirstUseEver);
    bool  close = false;
    ImS64 go = -1;
    if (beginPanel("Results", col::kPanel)) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const App::Results& r = *g.results;
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float  w = ImGui::GetContentRegionAvail().x, h = std::floor(px(29)), mid = std::floor(p.y + h / 2), bh = std::floor(px(21));
        const char* const kCopy = "Copy all";
        const float  cw = textWidth(fonts.ui, 12.5f, kCopy);
        dl->AddRectFilled(ImVec2(p.x, p.y + h - 1), ImVec2(p.x + w, p.y + h), col::kBorder);
        textAt(dl, fonts.ui, 13, ImVec2(p.x + px(9), mid - px(7)), col::kText2, fit(fonts.ui, 13, r.title, w - cw - px(56)));
        ImGui::SetCursorScreenPos(ImVec2(p.x + w - cw - px(34), mid - bh / 2));
        if (ImGui::InvisibleButton("copy", ImVec2(cw, bh))) copyResults(0, r.hits.size());
        textAt(dl, fonts.ui, 12.5f, ImVec2(p.x + w - cw - px(34), mid - px(6.5f)), ImGui::IsItemHovered() ? col::kText : col::kLilac, kCopy);
        ImGui::SetCursorScreenPos(ImVec2(p.x + w - px(25), mid - bh / 2));
        close = iconButton("close", Icon::Close, ImVec2(px(20), bh), true, "Close the results");

        ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
        const float row = std::floor(px(21)), addr = r.pseudo ? 0 : digitsWidth() + px(12), where = r.pseudo ? px(80) : std::min(px(220), w * 0.3f);
        const Pen   pen{dl, fonts.mono, px(12), textWidth(fonts.mono, 12, "0")};
        const NameKind kind = nameKind();
        const ImVec2 room = ImGui::GetContentRegionAvail();
        if (room.y >= row) {
            const ListHit hit = list("hits", g.resultsList, (ImS64)r.hits.size(), row, room, [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
                if (over) dl->AddRectFilled(a, b, col::kHeader);
                const float y = std::floor(a.y + (row - px(12)) / 2);
                float x = a.x + px(9);
                if (!r.pseudo) textAt(dl, fonts.mono, 12, ImVec2(x, y), col::kDim, hex(g.image->rvaToVA(r.hits[i].rva), ""));
                x += addr;
                textAt(dl, fonts.mono, 12, ImVec2(x, y), col::kText2, fit(fonts.mono, 12, resultWhere((size_t)i), where - px(12)));
                x += where;
                const std::string marked = resultText((size_t)i);
                const Line line(marked);
                const std::string& s = line.s;
                const size_t text = r.pseudo ? 0 : analysis::Listing::textFrom(s), skip = std::min(s.find_first_not_of(' ', text), s.size());
                const ImVec2 at(x - skip * pen.cw, y);
                const auto [from, to] = matchIn(r, marked);
                dl->PushClipRect(ImVec2(x - 1, a.y), b, true);
                if (to > from) dl->AddRectFilled(ImVec2(at.x + from * pen.cw, a.y + px(2)), ImVec2(at.x + to * pen.cw, b.y - px(2)), col::rgb(0x8B5CF6, 110), px(2));
                if (r.pseudo) drawC(pen, at, line, kind); else drawListing(pen, at, line, kind, false);
                dl->PopClipRect();
            });
            go = hit.clicked >= 0 ? hit.clicked : hit.opened;
            if (ImGui::BeginPopupContextItem("##menu")) {
                const ImS64 on = g.resultsList.menu;
                if (ImGui::MenuItem("Copy", nullptr, false, on >= 0 && on < (ImS64)r.hits.size())) copyResults((size_t)on, (size_t)on + 1);
                if (ImGui::MenuItem("Copy all")) copyResults(0, r.hits.size());
                ImGui::EndPopup();
            }
        }
        ImGui::PopStyleVar();
    }
    endPanel();
    if (go >= 0) openResult((size_t)go);
    if (close) { g.results.reset(); g.focusPane = (int)g.pane; }
}

static void drawDockSpace() {
    const ImGuiID id = ImHashStr("VelocityDockSpace");
    const ImGuiViewport* v = ImGui::GetMainViewport();
    if (g.resetLayout || !ImGui::DockBuilderGetNode(id)) {
        g.resetLayout = false;
        g.panes.resize(1);
        g.pane = 0;
        ImGui::DockBuilderRemoveNode(id);
        ImGui::DockBuilderAddNode(id, ImGuiDockNodeFlags_DockSpace);
        ImGui::DockBuilderSetNodeSize(id, v->WorkSize);
        ImGuiID left, right, middle;
        ImGui::DockBuilderSplitNode(id, ImGuiDir_Left, px(257) / v->WorkSize.x, &left, &middle);
        ImGui::DockBuilderSplitNode(middle, ImGuiDir_Right, px(317) / (v->WorkSize.x - px(257)), &right, &middle);
        ImGui::DockBuilderDockWindow("Explorer", left);
        ImGui::DockBuilderDockWindow("Inspector", right);
        ImGuiID below;
        ImGui::DockBuilderSplitNode(middle, ImGuiDir_Down, 0.27f, &below, &middle);
        ImGui::DockBuilderDockWindow("Results", below);
        ImGui::DockBuilderDockWindow("Output", below);
        ImGui::DockBuilderDockWindow("Debugger", below);
        ImGui::DockBuilderDockWindow("Registers", right);
        ImGui::DockBuilderDockWindow(kPaneNames[0], middle);
        ImGui::DockBuilderFinish(id);
    } else if (!ImGui::FindWindowByName("Results") && !ImGui::FindWindowSettingsByID(ImHashStr("Results"))) {
        const ImGuiWindowSettings* view = ImGui::FindWindowSettingsByID(ImHashStr(kPaneNames[0]));
        const ImGuiDockNode* node = view ? ImGui::DockBuilderGetNode(view->DockId) : nullptr;
        if (node && node->IsLeafNode()) {
            ImGuiID below, above;
            ImGui::DockBuilderSplitNode(view->DockId, ImGuiDir_Down, 0.27f, &below, &above);
            ImGui::DockBuilderDockWindow("Results", below);
            ImGui::DockBuilderDockWindow(kPaneNames[0], above);
            ImGui::DockBuilderFinish(id);
        }
    }
    if (g.splitPane) {
        g.splitPane = false;
        const ImGuiWindow* last = ImGui::FindWindowByName(kPaneNames[g.panes.size() - 2]);
        if (last && last->DockNode) {
            ImGuiID fresh, old;
            ImGui::DockBuilderSplitNode(last->DockNode->ID, ImGuiDir_Right, 1.0f / (4 - (float)g.panes.size()) * (g.panes.size() == 2 ? 1.0f : 0.5f), &fresh, &old);
            ImGui::DockBuilderDockWindow(kPaneNames[g.panes.size() - 1], fresh);
            ImGui::DockBuilderFinish(id);
        }
    }
    for (const char* name : {"Explorer", "Inspector", "Results", "Output", "Debugger", "Registers", kPaneNames[0], kPaneNames[1], kPaneNames[2]})
        if (ImGuiWindow* w = ImGui::FindWindowByName(name); w && w->DockNode) {
            const bool bare = w->DockNode->Windows.Size == 1 && !g.showTabs;
            const ImGuiDockNodeFlags f = w->DockNode->LocalFlags & ~ImGuiDockNodeFlags_NoTabBar;
            w->DockNode->SetLocalFlags(f | (bare ? ImGuiDockNodeFlags_NoTabBar : 0) | ImGuiDockNodeFlags_NoWindowMenuButton | ImGuiDockNodeFlags_NoCloseButton);
        }
    ImGui::DockSpaceOverViewport(id, v);
}

void drawPanels() {
    drawDockSpace();
    drawExplorer();
    drawInspector();
    g.paneFocused = false;
    for (size_t i = 0; i < g.panes.size(); ++i) drawPane(i);
    drawResults();
}

}
