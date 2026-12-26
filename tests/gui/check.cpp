#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <atomic>
#include <cstring>
#include <filesystem>
#include <map>
#include <mutex>
#include <random>
#include <thread>

static std::mt19937 g_rng(1);
static int roll(int a, int b) { return b <= a ? a : a + (int)(g_rng() % (unsigned)(b - a + 1)); }
static std::string g_dir;
static std::vector<std::string> g_files;
static std::string g_pick;

static std::vector<std::filesystem::path> g_plugins;
static int g_folders = 0;
static const std::thread::id g_mainThread = std::this_thread::get_id();
static std::string testFile(const std::string& name) { return (std::filesystem::path(g_dir) / name).string(); }

#ifdef _WIN32
static unsigned processId() { return GetCurrentProcessId(); }
#define WinMain VelocityMain
#else
using SOCKET = int;
static unsigned processId() { return (unsigned)getpid(); }
static void     Sleep(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
static int      closesocket(SOCKET s) { return close(s); }
#define main VelocityMain
#endif
#include "gui/App.cpp"
#include "gui/GuiMain.cpp"
#include "core/Json.h"
#include "plugins/sigs.h"
#undef WinMain
#undef main

static float g_scale = 1;
static bool  g_close = false, g_max = false;
static std::filesystem::path g_drop;
namespace velocity_dism::gui::window {
bool  create(const char*) { return true; }
void  run(const std::function<void()>&) {}
void  destroy() {}
void  quit() {}
void  wake() {}
void  setTitle(const std::string&) {}
void* handle() { return nullptr; }
float scale() { return g_scale; }
bool  closeAsked() { return std::exchange(g_close, false); }
std::filesystem::path dropped() { return std::exchange(g_drop, {}); }
bool  maximized() { return g_max; }
void  minimize() {}
void  toggleMaximized() { g_max = !g_max; }
void  setTitleBar(TitleBar) {}
ImTextureRef logo(int) { return ImTextureRef((ImTextureID)1); }
std::filesystem::path askOpen(const Ask& a) {
    if (!std::strcmp(a.title, "Load plugin")) return g_plugins.empty() || roll(0, 3) == 0 ? std::filesystem::path() : g_plugins[roll(0, (int)g_plugins.size() - 1)];
    if (!g_pick.empty()) return std::exchange(g_pick, {});
    return roll(0, 3) == 0 ? std::string() : g_files[roll(0, (int)g_files.size() - 1)];
}
std::filesystem::path askSave(const Ask&) { return roll(0, 2) == 0 ? std::string() : testFile("saved" + std::to_string(roll(0, 2))); }
void openFolder(const std::filesystem::path&) { ++g_folders; }
}

static std::map<std::string, int> g_errors;
static std::string g_doing;
static ImVec2 g_size(1424, 1012);
static long g_frames = 0;

static std::string state() {
    std::string s = g_doing + " | " + (g.analyzing.load() ? "analyzing" : g.program ? "loaded" : "empty") + ", left " + std::to_string(g.explorerTab) + ", right " + std::to_string(g.inspectorTab) + ", views";
    for (int m : g.panes) s += " " + std::to_string(m);
    return s + (g.showTabs ? ", tabs" : "") + ", " + std::to_string((int)g_size.x) + "x" + std::to_string((int)g_size.y);
}

static void complain(const char* msg) {
    if (++g_errors[msg] == 1) std::printf("  FAILED: %s\n          %s\n", msg, state().c_str());
}

static std::set<VA> g_shown;
static long g_loaded = 0, g_popups = 0;
static size_t g_places = 0, g_named = 0;

static std::atomic<int> g_port{0}, g_starts{0};

static void draw(int n = 1) {
    ImGuiIO& io = ImGui::GetIO();
    while (n--) {
        io.DisplaySize = g_size;
        io.DeltaTime = roll(4, 34) / 1000.0f;
        ImGui::NewFrame();
        frame();
        ImGui::Render();
        ++g_frames;
        if (ImGui::GetCurrentContext()->DebugDrawIdConflictsId) complain("two items with the same ID below the mouse");
        if (std::set<int>(g.panes.begin(), g.panes.end()).size() != g.panes.size()) complain("two views show the same thing");
        if (g.program) { ++g_loaded; g_shown.insert(g.selectedFuncVA); g_named = std::max(g_named, g.program->names().size()); }
        g_popups += ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup);
        g_places = std::max(g_places, g.places.size());
        if (const int port = mcpPort(); port != g_port) { g_port = port; ++g_starts; }
    }
}

static void load(const std::string& path) {
    g.dirty = false;
    openWith(path);
    while (g.analyzing.load()) { draw(); Sleep(1); }
    draw(2);
}

static void ready() { while (g.analyzing.load()) { draw(); Sleep(1); } draw(2); }

static void tour() {
    static const ImVec2 kSizes[] = {{1424, 1012}, {2560, 1392}, {860, 560}, {320, 200}};
    for (const ImVec2 size : kSizes)
        for (int tabs = 0; tabs < 2; ++tabs)
            for (int views = 1; views <= 3; ++views) {
                g_size = size;
                g.showTabs = tabs != 0;
                g.resetLayout = true;
                draw(2);
                while ((int)g.panes.size() < views) { addPane(); draw(2); }
                for (int left = 0; left < 4; ++left)
                    for (int right = 0; right < 3; ++right)
                        for (int mode = 0; mode < 3; ++mode) {
                            g.explorerTab = left;
                            g.inspectorTab = right;
                            setMode(0, mode);
                            draw(2);
                        }
            }
    g_size = kSizes[0];
    g.showTabs = false;
    g.resetLayout = true;
    draw(2);
}

static void key(ImGuiKey k, bool ctrl = false, bool shift = false, bool alt = false) {
    ImGuiIO& io = ImGui::GetIO();
    if (alt) io.AddKeyEvent(ImGuiMod_Alt, true);
    if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, true);
    if (shift) io.AddKeyEvent(ImGuiMod_Shift, true);
    io.AddKeyEvent(k, true);
    draw(roll(1, 3));
    io.AddKeyEvent(k, false);
    if (shift) io.AddKeyEvent(ImGuiMod_Shift, false);
    if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, false);
    if (alt) io.AddKeyEvent(ImGuiMod_Alt, false);
    draw(roll(1, 2));
}

static void click(ImVec2 p, int button, int times = 1) {
    ImGuiIO& io = ImGui::GetIO();
    io.AddMousePosEvent(p.x, p.y);
    if (roll(0, 1)) draw();
    while (times--) { io.AddMouseButtonEvent(button, true); draw(); io.AddMouseButtonEvent(button, false); draw(); }
}

static void type(const std::string& text) {
    for (char c : text) ImGui::GetIO().AddInputCharacter((unsigned char)c);
    draw(2);
}

static void expect(bool ok, const std::string& what) { if (!ok) complain(("search: " + what + " [" + g.status + "]").c_str()); }

static void settle() {
    draw(2);
    while (searchProgress() >= 0) { draw(); Sleep(1); }
    draw(2);
}

static void ask(ImGuiKey dialog, const std::string& text, bool all) {
    key(dialog, false, false, true);
    draw(2);
    expect(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "no dialog for Alt+" + std::string(ImGui::GetKeyName(dialog)));
    key(ImGuiKey_A, true);
    type(text);
    if (all) {
        ImGuiWindow* w = ImGui::GetTopMostPopupModal();
        const float y = w->Pos.y + w->Size.y - w->WindowPadding.y - px(12);
        click(ImVec2(w->Pos.x + w->WindowPadding.x + px(100 + 8 + 45), y), 0);
    } else key(ImGuiKey_Enter);
    settle();
    expect(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "the dialog is still open after " + text);
}

static void searches() {
    using Kind = analysis::Query::Kind;
    const auto caretText = [] { return listingRow(g.disasmView.caretRow()); };
    const auto before = [](const std::string& s, const char* w) { return s.find(w, analysis::Listing::textFrom(s)) != std::string::npos; };
    for (int mode : {kLinear, kGraph}) {
        g.panes.assign(1, mode);
        g.pane = 0;
        g.searchUp = false;
        jumpTo(g.sortedFns[3]->entry);
        g.focusPane = 0;
        draw(3);
        i64 row = g.disasmView.caretRow();
        ask(ImGuiKey_T, "call", false);
        expect(g.disasmView.caretRow() > row && before(caretText(), "call"), "text went to " + caretText());
        row = g.disasmView.caretRow();
        key(ImGuiKey_T, true); settle();
        expect(g.disasmView.caretRow() > row && before(caretText(), "call"), "next text went to " + caretText());
        const i64 third = g.disasmView.caretRow();
        g.searchUp = true;
        key(ImGuiKey_T, true); settle();
        expect(g.disasmView.caretRow() == row, "searching up is not the way back");
        g.searchUp = false;
        key(ImGuiKey_DownArrow, false, false, true); settle();
        expect(highlighted() == "call" && g.disasmView.caretRow() == third, "next highlighted word went to " + caretText());
        key(ImGuiKey_UpArrow, false, false, true); settle();
        expect(g.disasmView.caretRow() == row, "previous highlighted word went to " + caretText());
        step(-1);
        draw(2);
        expect(g.disasmView.caretRow() == third, "back does not lead to the match before");

        ask(ImGuiKey_T, "call", true);
        expect(g.results && g.results->hits.size() > 20, "too few results");
        if (g.results) {
            const auto hits = g.results->hits;
            for (size_t i : {size_t(0), size_t(5), hits.size() - 1}) {
                openResult(i);
                draw(2);
                expect(g.disasmView.caretRow() == hits[i].row, "result " + std::to_string(i) + " leads to " + caretText());
            }
            const ImGuiWindow* w = ImGui::FindWindowByName("Results");
            expect(w && w->DockNode && w->Active, "the results are not docked");
            g.resultsList.top = 0;
            draw(2);
            click(ImVec2(w->InnerRect.Min.x + px(300), w->InnerRect.Min.y + px(29 + 21 * 2 + 10)), 0);
            draw(2);
            expect(g.disasmView.caretRow() == hits[2].row, "a click on the third result leads to " + caretText());
            key(ImGuiKey_DownArrow);
            key(ImGuiKey_Enter);
            draw(2);
            expect(g.disasmView.caretRow() == hits[3].row, "Enter on the fourth result leads to " + caretText());
            copyResults(0, hits.size());
        }

        ask(ImGuiKey_I, "10", false);
        expect(before(caretText(), "10"), "value went to " + caretText());
        row = g.disasmView.caretRow();
        key(ImGuiKey_I, true); settle();
        expect(g.disasmView.caretRow() != row, "next value stays");
        ask(ImGuiKey_I, "8", true);
        expect(g.results && g.results->query.kind == Kind::Value && g.results->hits.size() > 5, "too few values");

        const u32 rva = (u32)g.image->vaToRVA(g.sortedFns[5]->insns[0].address);
        std::string bytes;
        for (int i = 0; i < 9; ++i) { char b[8]; std::snprintf(b, sizeof b, i == 1 ? "?? " : "%02X ", g.image->imageData()[rva + i]); bytes += b; }
        jumpTo(g.sortedFns[4]->entry);
        ask(ImGuiKey_B, bytes, false);
        expect(before(g.status, " at "), "bytes " + bytes);
        ask(ImGuiKey_B, bytes, true);
        expect(g.results && g.results->hits[0].rva <= rva && g.results->hits.back().rva >= rva, "bytes are not in the list");

        for (Kind k : {Kind::Code, Kind::Data, Kind::Unexplored, Kind::Explored, Kind::NoFunction}) {
            jumpTo(g.image->rvaToVA(g.image->sections()[0].rva));
            const i64 from = g.disasmView.caretRow();
            findNext(k);
            settle();
            const auto i = g.listing->info(g.disasmView.caretRow());
            const bool right = k == Kind::Code ? i.insn != nullptr : k == Kind::Data ? i.item && i.explored : k == Kind::Unexplored ? i.item && !i.explored : k == Kind::Explored ? i.insn || i.explored : i.stray;
            const bool none = k == Kind::NoFunction && g.image->isUnix() && before(g.status, "No more");
            expect(none || (g.disasmView.caretRow() > from && right), "next of kind " + std::to_string((int)k) + " went to " + caretText());
        }
    }

    g.panes.assign(1, kLinear);
    size_t sets = 0, uses = 0;
    for (const auto* fn : g.sortedFns)
        for (const auto& in : fn->insns) {
            if (sets + uses > 60) break;
            const std::string s = listingRow(g.listing->itemRow(in.address));
            const std::string reg = g.image->is64() ? "rcx" : "ecx";
            if (g.program->functionContaining(in.address) != fn || !before(s, reg.c_str())) continue;
            jumpToRow(g.listing->itemRow(in.address), 0, 0);
            g.disasmView.setMark(reg);
            const bool def = (sets + uses) % 2 == 0;
            const auto t = analysis::traceRegister(*g.program, *fn, in.address, analysis::registerNamed(reg), def);
            findRegister(def);
            draw();
            (def ? sets : uses)++;
            expect(*cursor() == (t.at.empty() ? in.address : t.at[0]) && g.status.compare(0, reg.size(), reg) == 0 || t.at.empty(), "register went to " + caretText());
        }
    expect(sets > 5 && uses > 5, "no registers to follow");

    for (const auto* fn : g.sortedFns) {
        if (fn->blocks.size() < 6 || decomp::Decompiler(*g.program).decompile(*fn).find("if (") == std::string::npos) continue;
        jumpTo(fn->entry);
        g.panes.assign(1, kDecompiler);
        g.focusPane = 0;
        draw(3);
        ask(ImGuiKey_T, "if (", false);
        const i64 line = g.pseudoView.caretRow();
        expect(pseudocodeRow(line).find("if (") != std::string::npos && cursor() == addressOfPseudo(line), "text in the pseudocode went to line " + std::to_string(line));
        ask(ImGuiKey_T, "if (", true);
        expect(g.results && g.results->pseudo, "no results from the pseudocode");
        jumpTo(g.sortedFns[0]->entry);
        draw(2);
        openResult(0);
        draw(2);
        expect(g.selectedFuncVA == fn->entry && pseudocodeRow(g.pseudoView.caretRow()).find("if (") != std::string::npos, "a result does not lead back into the pseudocode");
        break;
    }

    g.panes.assign(1, kLinear);
    g.disasmView.setMark("mov");
    draw(2);
    key(ImGuiKey_0, true, false, true);
    expect(lit.find("mov") == 0, "the word is not locked");
    key(ImGuiKey_3, true, false, true);
    expect(lit.find("mov") == 2, "the word did not move to the third colour");
    key(ImGuiKey_0, true, false, true);
    expect(lit.find("mov") < 0, "the word is still locked");
    const auto press = [](float x) {
        const ImGuiWindow* w = ImGui::GetTopMostPopupModal();
        if (w) click(ImVec2(w->Pos.x + w->WindowPadding.x + px(x), w->Pos.y + w->Size.y - w->WindowPadding.y - px(12)), 0);
    };
    key(ImGuiKey_T, false, false, true);
    draw(4);
    for (int i = 0; i < 3; ++i) key(ImGuiKey_Tab);
    key(ImGuiKey_Space);
    key(ImGuiKey_Escape);
    draw(2);
    const i64 was = g.disasmView.caretRow();
    for (const char* bad : {"[", "(a"}) {
        key(ImGuiKey_T, false, false, true);
        draw(4);
        key(ImGuiKey_A, true);
        type(bad);
        press(40);
        settle();
        expect(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup) && g.disasmView.caretRow() == was, std::string("a bad expression is taken: ") + bad);
        key(ImGuiKey_Escape);
        draw(2);
        expect(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup) && g.panes[0] == kLinear, "Esc does not just close the dialog");
    }
    ask(ImGuiKey_T, "^ *mov +[er]?.x, *[er]?.x$", false);
    expect(before(caretText(), "mov") && g.disasmView.caretRow() != was, "the expression went to " + caretText());
    key(ImGuiKey_T, false, false, true);
    draw(4);
    for (int i = 0; i < 3; ++i) key(ImGuiKey_Tab);
    key(ImGuiKey_Space);
    key(ImGuiKey_Escape);
    draw(2);
    const std::string never = "nowhere" + std::to_string(g.image->imageSize());
    ask(ImGuiKey_T, never, false);
    expect(before(g.status, "not found"), "nothing found is not reported");
    ask(ImGuiKey_T, never, true);
    expect(before(g.status, "not found"), "nothing found is not reported for all");
    const size_t n = g.results ? g.results->hits.size() : 0;
    rebase(g.image->imageBase() + 0x10000);
    for (size_t i = 0; i < std::min<size_t>(n, 20); ++i) { openResult(i); draw(); }
    g.results.reset();
    g.panes.assign(1, kGraph);
    draw(2);
}

static void longSearches() {
    analysis::Query q;
    q.kind = analysis::Query::Kind::Text;
    q.text = "(a|b|c)+[0-9]+ there is no such text";
    q.regex = true;
    g.panes.assign(1, kLinear);
    draw(2);
    for (int i = 0; i < 2; ++i) {
        if (i) findAll(q); else findNext(q, false);
        if (searchProgress() < 0) { std::printf("  the file is too small for a long search\n"); return; }
        draw(2);
        expect(ImGui::IsPopupOpen("Searching", ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel), "no progress to see");
        const i64 row = g.disasmView.caretRow();
        key(ImGuiKey_T, true);
        key(ImGuiKey_Escape);
        settle();
        expect(g.status == "Search cancelled" && g.disasmView.caretRow() == row, "Esc does not cancel");
        expect(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "the progress stays open");
    }
    findAll(q);
    draw(2);
    settle();
    expect(g.status.find("was not found") != std::string::npos, "a long search does not end by itself");
    findAll(q);
    draw(2);
    g.dirty = false;
    proceed(App::Next::Close, "");
    draw(3);
    expect(!g.program && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "closing the file does not end the search");
}

static void work() {
    if (!g.program || g.sortedFns.empty()) return;
    const int what = roll(0, 13);
    key(ImGuiKey_Escape);
    if (what > 9) {
        static const char* const kText[] = {"mov", "rcx", "sub_", "10", "1F4", "48 8B", "\"a\"", "[", "", "-8", "ret", "e", "FF ?5", "nothing"};
        const ImGuiKey dialogs[] = {ImGuiKey_T, ImGuiKey_I, ImGuiKey_B};
        key(dialogs[roll(0, 2)], false, false, true);
        type(kText[roll(0, IM_ARRAYSIZE(kText) - 1)]);
        if (const ImGuiWindow* w = ImGui::GetTopMostPopupModal())
            for (int k = roll(0, 3); k--;) click(ImVec2(w->Pos.x + roll(10, (int)w->Size.x), w->Pos.y + roll(50, (int)w->Size.y)), 0);
        if (roll(0, 1)) key(ImGuiKey_Enter);
        if (roll(0, 3) == 0) key(ImGuiKey_Escape);
        if (g.results && !g.results->hits.empty() && roll(0, 1)) { openResult((size_t)roll(0, (int)g.results->hits.size() - 1)); draw(2); }
        return;
    }
    if (what < 5) {
        key(ImGuiKey_G, true);
        if (g.sortedFns.empty()) { type("main"); return; }
        const auto* fn = g.sortedFns[roll(0, (int)g.sortedFns.size() - 1)];
        char at[32];
        std::snprintf(at, sizeof at, "%llX", (unsigned long long)(roll(0, 1) ? fn->entry : g.image->vaToRVA(fn->entry)));
        type(roll(0, 1) ? fn->name : at);
        key(ImGuiKey_Enter);
    } else if (what < 6) {
        key(ImGuiKey_N);
        type("Name" + std::to_string(roll(0, 60)));
        key(ImGuiKey_Enter);
    } else {
        g.inspectorTab = 0;
        draw();
        click(ImVec2(g_size.x - px(200), px(35 + 28 + 60 + 24 * (float)roll(0, 5))), 0);
    }
}

static bool press(float x) {
    const auto& open = ImGui::GetCurrentContext()->OpenPopupStack;
    if (open.empty() || !open.back().Window) return false;
    const ImGuiWindow* w = open.back().Window;
    click(ImVec2(w->Pos.x + x, w->Pos.y + w->Size.y - 14 - 12), 0);
    draw(2);
    return true;
}

static void pdbs(const std::string& program, const std::string& other) {
    const std::string pdb = pdb::findFor(program), db = testFile("withpdb.veldb");
    if (pdb.empty()) return;
    const auto need = [](bool ok, const char* what) { if (!ok) complain((std::string("pdb: ") + what + " [" + g.status + "]").c_str()); };
    const auto known = [] { return g.program && g.program->debug() ? g.program->debug()->functions().size() : 0; };
    g_size = ImVec2(1424, 1012);
    g.dirty = false;
    openFile(program, false);
    draw(3);
    need(!g.analyzing.load() && ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "nobody was asked");
    need(press(60), "no dialog");
    ready();
    const size_t all = known();
    need(all > 0, "Load PDB did not load it");
    need(!g.dirty, "opening with a PDB is no change");
    g.dbPath = db;
    need(saveDatabase(false), "not saved");
    openFile(db, false);
    ready();
    need(known() == all, "the database lost it");
    need(saveDatabase(false), "not saved again");
    openFile(db, false);
    ready();
    need(known() == all, "the database lost it the second time");

    openFile(program, false);
    draw(3);
    press(180);
    ready();
    need(g.program && !known(), "Without it loaded it");
    g_pick = pdb;
    askLoadPdb();
    ready();
    need(known() == all && g.dirty, "File > Load PDB did not load it");
    reanalyze();
    ready();
    need(known() == all, "Reanalyze lost it");
    g_pick = testFile("broken.dll");
    askLoadPdb();
    draw(3);
    press(60);
    ready();
    need(known() == all && g.status.find("PDB not loaded") == 0, "a broken PDB");

    g.dirty = false;
    g_pick = other;
    click(ImVec2(156, 18), 0);
    draw(2);
    need(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "no File menu");
    click(ImVec2(160, 48), 0);
    draw(3);
    need(g_pick.empty(), "File > Open did not ask for a file");
    ready();

    load(other);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    g_pick = pdb;
    askLoadPdb();
    draw(3);
    need(!g.analyzing.load() && !known(), "a PDB of another program was taken");
    press(200);
    draw(2);
    need(!g.analyzing.load() && !known() && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "Cancel did something");
    g_pick = pdb;
    askLoadPdb();
    draw(3);
    press(60);
    ready();
    need(known() > 0, "Load anyway");
    tour();
    std::error_code ignored;
    std::filesystem::remove(db, ignored);
}

static void drops(const std::string& program, const std::string& other) {
    namespace fs = std::filesystem;
    const auto need = [](bool ok, const char* what) { if (!ok) complain((std::string("drop: ") + what + " [" + g.status + "]").c_str()); };
    const auto asked = [] { return ImGui::GetTopMostPopupModal() != nullptr; };
    const auto drop = [&](const fs::path& p) {
        g_drop = p;
        draw(3);
        if (asked() && g.pdbPath == pdb::findFor(pathText(p)) && !g.pdbPath.empty() && !g.dirty) press(180);
        ready();
    };
    const auto said = [](const char* text) { return g.status.find(text) != std::string::npos; };
    g_size = ImVec2(1424, 1012);
    clearAll();
    drop(fs::path(g_dir));
    need(!g.program && said("folder"), "a folder");
    drop(fs::path(g_dir) / "nothing.PDB");
    need(!g.program && said("Open the program first"), "a PDB without a program");
    drop(fs::path(g_dir) / "gone.dll");
    need(!g.program && said("Load failed"), "a file that is not there");
    drop(fs::path(L"C:\\Windows\\System32\\none.dll"));
    need(!g.program && said("Refusing"), "a system file");
    drop(program);
    need(g.program && g.imagePath == program, "a program");
    const size_t functions = g.sortedFns.size();
    const std::string db = testFile("dropped.veldb");
    std::string err;
    need(saveDatabaseTo(db, err), "not saved right after loading");
    FileBytes stored, file = readFile(program, err);
    need(analysis::unpackFile(g.packed, stored, *g.pool, err) && std::equal(stored.begin(), stored.end(), file.begin(), file.end()), "the database holds another file");
    drop(other);
    need(g.program && g.imagePath == other, "another program");
    drop(db);
    need(g.program && g.imagePath == db && g.sourcePath == program && g.sortedFns.size() == functions, "a database");
    g.dirty = true;
    g_drop = fs::path(other);
    draw(3);
    need(!g.analyzing.load() && asked() && g.imagePath == db, "changes were not asked about");
    g_drop = fs::path(other);
    draw(3);
    need(!g.analyzing.load() && asked() && said("Close the dialog"), "a file on a question");
    key(ImGuiKey_Escape);
    draw(2);
    g.dirty = false;
    openWith(program);
    g_drop = fs::path(other);
    draw();
    need(g.imagePath == program, "a file while analyzing");
    ready();
    g.openGoto = true;
    draw(3);
    need(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "the search box doesn't open");
    clearAll();
    type("main");
    draw(3);
    need(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "the search box is open without a program");
    openWith(program);
    ready();
    const fs::path odd = fs::path(g_dir) / L"\u540d\u524d \u00fc.dll";
    std::error_code ignored;
    fs::copy_file(program, odd, fs::copy_options::overwrite_existing, ignored);
    drop(odd);
    std::printf("  a name outside the code page: %s\n", g.status.c_str());
    need((g.program && g.sortedFns.size() == functions) || said("Load failed"), "a name outside the code page");
    clearAll();
    fs::remove(odd, ignored);
    fs::remove(db, ignored);
}

static void following(const std::string& path) {
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("following: " + what).c_str()); };
    g_size = ImVec2(1424, 1012);
    while (g.panes.size() < 2) { addPane(); draw(); }
    setMode(0, kDecompiler);
    setMode(1, kLinear);
    draw(2);
    size_t refs = 0, exact = 0, named = 0, right = 0;
    for (const analysis::Function* callee : g.sortedFns) {
        for (const analysis::Xref& x : g.program->xrefsTo(callee->entry)) {
            const analysis::Function* from = g.program->functionContaining(x.from);
            if (x.kind != analysis::XrefKind::Call || !from || from->insns.size() > 2000 || refs >= 1500) continue;
            ++refs;
            jumpFromXrefs(x.from);
            draw();
            const auto info = g.listing->info(g.disasmView.caretRow());
            exact += info.insn && info.insn->address == x.from;
            const std::string name = g.program->nameForVA(callee->entry);
            if (g.pseudocode.find(name + "(") == std::string::npos) continue;
            ++named;
            right += pseudocodeRow(g.pseudoView.caretRow()).find(name) != std::string::npos;
        }
        if (refs >= 1500) break;
    }
    need(refs > 20 && exact == refs, "only " + std::to_string(exact) + " of " + std::to_string(refs) + " references end on their instruction");
    need(right * 100 >= named * 97, "only " + std::to_string(right) + " of " + std::to_string(named) + " references end on the line with the call");
    std::printf("  %zu references, %zu exact in the listing, %zu of %zu on the line with the call\n", refs, exact, right, named);

    size_t moved = 0, tried = 0;
    for (size_t f = 0; f < g.sortedFns.size() && tried < 400; f += 1 + g.sortedFns.size() / 60) {
        const analysis::Function* fn = g.sortedFns[f];
        jumpTo(fn->entry);
        g.focusPane = 0;
        draw(2);
        for (i64 r = 1; r < pseudocodeRows() && r < 40; r += 5) {
            const VA want = addressOfPseudo(r);
            if (!want) continue;
            ++tried;
            g.pane = 0;
            g.pseudoView.moveTo(r);
            syncViews();
            const auto at = cursor();
            moved += at && *at == want;
        }
        g.pane = 1;
        for (size_t k = 1; k < fn->insns.size() && k < 60; k += 9) {
            const VA va = fn->insns[k].address;
            if (g.program->functionContaining(va) != fn) continue;
            g.disasmView.moveTo(g.listing->rowForVA(fn->entry));
            syncViews();
            g.disasmView.moveTo(g.listing->itemRow(va));
            syncViews();
            const i64 row = pseudocodeRowOf(va);
            need(cursor() == va, "the linear view moved by itself");
            need(row < 0 || g.pseudoView.caretRow() == row, "the pseudocode does not follow the linear view");
        }
        const i64 dis = g.disasmView.caretRow(), pseudo = g.pseudoView.caretRow();
        draw(4);
        need(g.disasmView.caretRow() == dis && g.pseudoView.caretRow() == pseudo, "the views chase each other");
    }
    need(tried > 10 && moved == tried, "the linear view followed " + std::to_string(moved) + " of " + std::to_string(tried) + " times");
    need(g.pseudoView.gutter() > 0 && g.disasmView.gutter() == 0, "line numbers");
    clearAll();
    draw(2);
}

static void quotes(const std::string& path) {
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("strings: " + what).c_str()); };
    g_size = ImVec2(2560, 1392);
    g.resetLayout = true;
    while (g.panes.size() > 1) g.panes.pop_back();
    g.pane = 0;
    draw(3);
    const auto rest = [] { for (const double t = ImGui::GetTime(); ImGui::GetTime() - t < 0.4;) draw(); };
    const auto look = [](const char* words) { key(ImGuiKey_F4, false, true); draw(2); key(ImGuiKey_A, true); type(words); };
    const auto filter = [](const std::string& words) { if (ImGui::GetIO().WantTextInput) key(ImGuiKey_Enter); key(ImGuiKey_F12, false, true); draw(2); key(ImGuiKey_A, true); key(ImGuiKey_Backspace); type(words); draw(2); };
    size_t pasted = 0;
    filter("");
    for (size_t i = 0; i < g.strings.size() && pasted < 6; ++i) {
        const std::string plain = analysis::stringText(*g.image, g.strings[i]), text = analysis::escapeC(plain);
        if (text == plain || text.size() > 200) continue;
        filter(text);
        need(g.stringsFind == text && std::binary_search(g.stringsShown.begin(), g.stringsShown.end(), (u32)i), "the panel does not find " + text);
        ++pasted;
    }
    filter("");
    need(!g.strings.empty() && g.stringsShown.size() == g.strings.size(), "the filter is not empty again: \"" + std::string(g.stringsFind) + "\" shows " + std::to_string(g.stringsShown.size()) + " of " + std::to_string(g.strings.size()));
    if (ImGui::GetIO().WantTextInput) key(ImGuiKey_Enter);
    std::printf("  %zu strings with quotes or backslashes typed into the filter\n", pasted);
    float top = 0, edge = 0, charWide = 0, rowTall = 0;
    size_t clicked = 0, right = 0, shown = 0, lines = 0;
    for (size_t f = 0; f < g.sortedFns.size() && clicked < 150; ++f) {
        const analysis::Function* fn = g.sortedFns[f];
        if (fn->insns.size() > 1500 || !g.program->isFunctionStart(fn->entry)) continue;
        showMode(kDecompiler);
        jumpTo(fn->entry);
        const i64 rows = pseudocodeRows();
        if (rows >= 1000) continue;
        for (i64 row = 0, here = 0; row < rows && here < 6; ++row) {
            const Line line(pseudoLine(row));
            const Link* link = nullptr;
            for (const Link& l : line.links) if (isQuoted(line.s.substr(l.from, 2)) && l.from < 120) { link = &l; break; }
            const size_t bare = line.s.find('"');
            if (bare != std::string::npos && line.s.compare(0, 2, "//") != 0) { ++lines; need(line.linkAt((int)bare) != nullptr || line.s.find("cpy(") != std::string::npos, "one without its address: " + line.s); }
            if (!link) continue;
            ++here;
            g.focusPane = 0;
            g.pseudoView.scrollTo(row);
            draw(2);
            if (!top) {
                const ImGuiWindow* pane = ImGui::FindWindowByName("View 1");
                { FontScope font(fonts.mono, 13); charWide = CodeView::charWidth(); rowTall = CodeView::rowHeight(); }
                const float x = pane->Pos.x + 400;
                float y = pane->Pos.y + 40;
                const auto rowAt = [&](float at) { click(ImVec2(x, at), 0); return g.pseudoView.caretRow(); };
                g.pseudoView.scrollTo(0);
                draw(2);
                y = pane->Pos.y + 120;
                const i64 first = rowAt(y);
                while (rowAt(y) == first && y < pane->Pos.y + 200) y += 1;
                top = y - (first + 1) * rowTall;
                edge = pane->Pos.x + g.pseudoView.gutter() + CodeView::leftPad();
                g.pseudoView.scrollTo(row);
                draw(2);
            }
            const i64 from = g.pseudoView.spot().top;
            const VA want = g.image->rvaToVA(link->rva);
            const ImVec2 at(edge + ((link->from + std::min(link->to, 130)) / 2 + 0.5f) * charWide, top + (row - from + 0.5f) * rowTall);
            g.xrefVA = 0;
            g.inspectorTab = 1;
            ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
            rest();
            click(at, 0);
            need(g.pseudoView.mark() == markName(link->rva, line.s.substr(link->from, link->to - link->from)), "another word than the string is marked: " + g.pseudoView.mark());
            key(ImGuiKey_X);
            ++clicked;
            right += g.xrefVA == want && g.inspectorTab == 0;
            draw(2);
            for (const analysis::Xref& x : g.xrefs) if (g.program->functionContaining(x.from) == fn) { ++shown; break; }
            if (clicked % 10) continue;
            const auto back = g.selectedFuncVA;
            rest();
            click(at, 0, 2);
            draw(2);
            need(cursor() == want && g.panes[0] == kLinear, "a double click does not go to it");
            step(-1);
            draw(2);
            need(g.selectedFuncVA == back && g.panes[0] == kDecompiler, "back does not return to the pseudocode");
        }
    }
    need(right == clicked, "X showed the references of " + std::to_string(right) + " of " + std::to_string(clicked));
    need(shown * 100 >= clicked * 90, "only " + std::to_string(shown) + " of " + std::to_string(clicked) + " list the function they are in");
    std::printf("  %zu lines with a string, %zu clicked, %zu with their references, %zu of them from the function on screen\n", lines, clicked, right, shown);

    showMode(kGraph);
    g.explorerTab = kSymbols;
    key(ImGuiKey_F4, false, true);
    draw(2);
    need(g.explorerTab == kNames, "Shift+F4 does not open the names");
    const size_t all = g.typeNames.size();
    std::set<u32> known;
    for (const auto& [rva, name] : g.program->rtti().names) known.insert(rva);
    std::set<u32> listed;
    for (const auto& t : g.typeNames) listed.insert(t.rva);
    need(listed == known && g.typeNamesShown.size() == all, "not every name of the RTTI is there");
    size_t went = 0, rowsHit = 0;
    if (all) {
        const ImGuiWindow* list = ImGui::FindWindowByName("Explorer");
        for (int scroll = 0; scroll < 6; ++scroll) {
            for (float y = list->Pos.y + 130; y < list->Pos.y + list->Size.y - 20; y += 97) {
                g.panes[0] = scroll % 3;
                g.xrefVA = 0;
                click(ImVec2(list->Pos.x + 60, y), 0);
                draw(2);
                const auto at = cursor();
                if (!g.xrefVA) continue;
                ++rowsHit;
                went += at && *at == g.xrefVA && g.panes[0] == kLinear && listed.count((u32)g.image->vaToRVA(*at)) && !g.program->isCodeByte(*at);
            }
            ImGui::GetIO().AddMousePosEvent(list->Pos.x + 60, list->Pos.y + 300);
            for (int k = 0; k < 8; ++k) { ImGui::GetIO().AddMouseWheelEvent(0, -4); draw(); }
        }
        need(rowsHit > 10 && went == rowsHit, "a click went to its place " + std::to_string(went) + " of " + std::to_string(rowsHit) + " times");
        look(g.image->isUnix() ? "vtable" : "vftable");
        size_t tables = 0;
        for (const auto& t : g.typeNames) tables += t.kind == analysis::TypeName::Table;
        need(g.typeNamesShown.size() >= tables && tables == g.program->rtti().tables, "the filter finds " + std::to_string(g.typeNamesShown.size()) + " of " + std::to_string(tables) + " tables");
        const u32 first = g.typeNames[g.typeNamesShown[0]].rva;
        need(g.program->rename(g.image->rvaToVA(first), "My::Table").empty(), "no new name for a table");
        renamed();
        look("my::table");
        need(g.typeNamesShown.size() == 1 && g.typeNames[g.typeNamesShown[0]].rva == first, "the new name is not found");
        rebase(0x20000000);
        draw(2);
        const ImGuiWindow* again = ImGui::FindWindowByName("Explorer");
        for (float y = again->Pos.y + 90; y < again->Pos.y + 140; y += 10) { click(ImVec2(again->Pos.x + 60, y), 0); draw(2); }
        need(cursor() == g.image->rvaToVA(first), "after a rebase it goes somewhere else");
        look("nothing has this name");
        need(g.typeNamesShown.empty(), "the filter keeps names that do not fit");
        look("");
        key(ImGuiKey_Backspace);
        need(g.typeNamesShown.size() == all, "an empty filter hides names");
    }
    std::printf("  %zu names from RTTI, %zu clicked, %zu went there\n", all, rowsHit, went);
    clearAll();
    draw(2);
}

static std::string lib(const std::string& stem) { return stem + module::kEnding; }

static std::filesystem::path exeFolder() {
    return module::program().parent_path();
}

static void place(const std::string& from, const std::string& name) {
    std::error_code ec;
    const std::filesystem::path to = pluginFolder() / name;
    std::filesystem::copy_file(exeFolder() / from, to, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) complain(("plugins: cannot copy " + from + " to " + name + ": " + ec.message()).c_str());
}

static const PluginRow* rowOf(const std::vector<PluginRow>& all, const std::string& file) {
    for (const PluginRow& r : all) if (r.file == file) return &r;
    return nullptr;
}

static bool isLoaded(const std::string& file) {
#ifdef _WIN32
    return GetModuleHandleW((pluginFolder() / file).c_str()) != nullptr;
#else
    void* const m = dlopen((pluginFolder() / file).c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (m) dlclose(m);
    return m != nullptr;
#endif
}

template <class T>
static T exported(const std::string& file, const char* name) {
#ifdef _WIN32
    const HMODULE m = GetModuleHandleW((pluginFolder() / file).c_str());
    return m ? reinterpret_cast<T>(GetProcAddress(m, name)) : nullptr;
#else
    void* const m = dlopen((pluginFolder() / file).c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!m) return nullptr;
    dlclose(m);
    return reinterpret_cast<T>(dlsym(m, name));
#endif
}

static void apiAgainstProgram(const VdApi* vd, VdPlugin* self, bool window) {
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("plugin calls: " + what).c_str()); };
    std::mt19937 rng(window ? 5 : (unsigned)std::hash<std::thread::id>()(std::this_thread::get_id()));
    const auto any = [&](size_t n) { return n ? (size_t)(rng() % n) : 0; };
    VdProgram p;
    need(vd->program(&p) && p.base == g.image->imageBase() && p.size == g.image->imageSize() && p.functions == g.program->functionCount() && p.bits == (g.image->is64() ? 64u : 32u) && g.sourcePath == p.path, "program");
    for (uint64_t i = 0; i < p.sections; ++i) {
        VdSection x;
        const Section& own = g.image->sections()[(size_t)i];
        need(vd->section(i, &x) && own.name == x.name && x.start == g.image->rvaToVA(own.rva) && !(x.flags & VD_EXECUTABLE) == !own.executable, "section " + own.name);
    }
    VdSection none;
    VdFunction f;
    need(!vd->section(p.sections, &none) && !vd->function(p.functions, &f) && !vd->function(~0ull, &f), "one behind the last");
    for (int i = 0; i < 300; ++i) {
        const size_t at = any((size_t)p.functions);
        const analysis::Function& own = g.program->functions().at(at);
        need(vd->function(at, &f) && f.start == own.entry && f.end == own.end && own.name == f.name && f.blocks == own.blocks.size() && f.instructions == own.insns.size(), "function " + own.name);
        const auto& in = own.insns[any(own.insns.size())];
        VdInstruction x;
        need(vd->instruction(in.address, &x) && x.length == in.length && !std::memcmp(x.bytes, in.bytes, in.length), "instruction");
        need(!in.hasTarget || (x.target == in.target && x.target_kind == VD_TARGET_CODE), "where an instruction goes");
        need((x.flow == VD_FLOW_CALL) == in.isCall() && (x.flow == VD_FLOW_BRANCH) == in.isCondJump(), "the kind of an instruction");
        need((uint32_t)x.displacement_at + x.displacement_size <= x.length && (uint32_t)x.immediate_at + x.immediate_size <= x.length, "the numbers in an instruction");
        VdFunction g2;
        const analysis::Function* round = g.program->functionContaining(in.address);
        need(vd->function_at(in.address, &g2) && round && g2.start == round->entry, "function_at");
        const char* text = vd->disassembly(in.address);
        need(text && text[0] && std::string(text).find('\x01') == std::string::npos && std::string(text).find(ZydisMnemonicGetString(in.mnemonic)) < 8, std::string("disassembly ") + (text ? text : "nothing"));
        const auto refs = g.program->xrefsTo(own.entry);
        std::vector<VdReference> got(refs.size() + 2);
        need(vd->references(own.entry, got.data(), got.size()) == refs.size() && vd->references(own.entry, nullptr, 0) == refs.size(), "the number of references");
        for (size_t k = 0; k < refs.size(); ++k) need(got[k].from == refs[k].from, "a reference");
        uint64_t back = 0;
        const char* name = vd->name(own.entry);
        need(name && name[0] && (own.thunk || !vd->address_of(name, &back) || back == own.entry || std::string(name).find("::") != std::string::npos), std::string("address_of ") + (name ? name : "nothing"));
    }
    std::vector<uint8_t> bytes(5000);
    for (int i = 0; i < 100; ++i) {
        const u64 at = any((size_t)p.size);
        const size_t n = any(bytes.size()), want = std::min<size_t>(n, (size_t)(p.size - at));
        need(vd->read(p.base + at, bytes.data(), n) == want && !std::memcmp(bytes.data(), g.image->imageData() + at, want), "read");
    }
    need(!vd->read(p.base + p.size, bytes.data(), 1) && !vd->read(p.base - 1, bytes.data(), 1) && !vd->read(p.base, nullptr, 5), "read outside");
    for (int i = 0; i < 60; ++i) {
        const size_t n = 1 + any(9), at = any((size_t)p.size - n);
        std::vector<uint8_t> want(g.image->imageData() + at, g.image->imageData() + at + n), mask(n, 0xFF);
        for (uint8_t& m : mask) if (any(4) == 0) m = any(2) ? 0 : (uint8_t)(any(2) ? 0xF0 : 0x0F);
        const u64 from = any(3) ? 0 : p.base + any((size_t)p.size), to = from ? from + any((size_t)p.size) : 0;
        std::vector<uint64_t> slow, fast(1 + any(200));
        const u64 a = from ? from - p.base : 0, b = from ? std::min<u64>(to - p.base, p.size) : p.size;
        for (u64 k = a; k + n <= b && slow.size() < fast.size(); ++k) {
            size_t j = 0;
            while (j < n && !((g.image->imageData()[k + j] ^ want[j]) & mask[j])) ++j;
            if (j == n) slow.push_back(p.base + k);
        }
        fast.resize(vd->find(want.data(), mask.data(), n, from, to, fast.data(), fast.size()));
        need(fast == slow, "find got " + std::to_string(fast.size()) + " and not " + std::to_string(slow.size()));
    }
    const auto strings = analysis::findStrings(*g.program, *g.pool);
    std::vector<uint64_t> all(strings.size());
    need(vd->strings(all.data(), all.size()) == strings.size(), "strings");
    for (int i = 0; i < 40 && !all.empty(); ++i) {
        const size_t k = any(all.size());
        const auto own = g.program->stringAt(all[k]);
        const char* text = vd->string(all[k]);
        need(all[k] == g.image->rvaToVA(strings[k].rva) && !own == !text && (!own || own->text == text), "string");
    }
    for (int i = 0; i < 6; ++i) {
        const analysis::Function& own = g.program->functions().at(any((size_t)p.functions));
        const char* text = own.insns.size() < 3000 ? vd->pseudocode(own.entry) : "x";
        need(text && (text[0] == 'x' || decomp::Decompiler(*g.program).decompile(own, tweaksOf(g.image->vaToRVA(own.entry))) == text), "pseudocode");
    }
    for (uint64_t i = 0; i < std::min<uint64_t>(p.imports, 50); ++i) { VdImport x; need(vd->import_entry(i, &x) && x.address == g.image->imports()[(size_t)i].iatVA && g.image->imports()[(size_t)i].name == x.name, "import"); }
    for (uint64_t i = 0; i < std::min<uint64_t>(p.exports, 50); ++i) { VdExport x; need(vd->export_entry(i, &x) && x.address == g.image->exports()[(size_t)i].va, "export"); }
    uint64_t v = 0;
    need(!vd->program(nullptr) && !vd->instruction(p.base, nullptr) && !vd->address_of(nullptr, &v) && !vd->address_of("no such name", &v) && !vd->find(nullptr, nullptr, 4, 0, 0, nullptr, 1) && !vd->string(0) && !vd->name(p.base + p.size), "nothing given");
    vd->print(nullptr, "x");
    vd->print(self, nullptr);
    if (!window) {
        need(!vd->cursor(&v) && !vd->jump(p.base) && !vd->rename(p.base, "x") && !vd->highlighted() && !vd->ui_button("x") && std::string(vd->last_error()).find("window") != std::string::npos, "the window's calls work on another thread");
        return;
    }
    const analysis::Function& own = g.program->functions().at(any((size_t)p.functions));
    const VA at = own.entry;
    need(vd->jump(at) && vd->cursor(&v) && v == at, "jump and cursor");
    need(!vd->jump(p.base + p.size + 5) && vd->last_error()[0], "a jump to nowhere");
    need(vd->rename(at, "Probe::name") && g.program->nameForVA(at) == "Probe::name" && vd->address_of("Probe::name", &v) && v == at, "rename");
    need(!vd->rename(at, "not a name") && vd->last_error()[0], "a bad name");
    need(vd->rename(at, "") && g.program->nameForVA(at) != "Probe::name", "the old name again");
    need(!vd->comment(at) && vd->set_comment(at, "from a plugin") && std::string(vd->comment(at)) == "from a plugin" && std::string(vd->pseudocode(at)).find("// from a plugin") != std::string::npos, "a comment");
    need(vd->set_comment(at, nullptr) && !vd->comment(at) && !vd->set_comment(p.base + p.size, "x") && !vd->comment(p.base + p.size), "no comment");
    need(!vd->ui_button("x") && !vd->ui_checkbox("x", nullptr), "drawing outside of a window");
    need(!vd->setting(self, "a") && vd->set_setting(self, "a", "b|c\\d\ne") && std::string(vd->setting(self, "a")) == "b|c\\d\ne", "a setting");
    size_t n = 0;
    const std::string ini = ImGui::SaveIniSettingsToMemory(&n);
    need(ini.find("[Velocity][Plugins]") != std::string::npos && ini.find("Set=" + lib("probe") + "|a|b\\pc\\\\d\\ne\n") != std::string::npos, "a setting in the file");
    vd->set_setting(self, "a", "lost");
    ImGui::LoadIniSettingsFromMemory(ini.c_str(), ini.size());
    need(std::string(vd->setting(self, "a")) == "b|c\\d\ne", "a setting read from the file");
    need(vd->set_setting(self, "a", nullptr) && !vd->setting(self, "a"), "a setting taken away");
}

static void pluginChecks(const std::string& path) {
    namespace fs = std::filesystem;
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("plugins: " + what + " [" + g.status + "]").c_str()); };
    const fs::path folder = pluginFolder();
    std::error_code ec;
    const char* const kBad[] = {"crash_info", "crash_load", "throw_load", "refuses", "newer", "nothing", "deep"};
    for (const char* b : kBad) place(lib("test_plugins/probe"), lib(b));
    for (const char* b : {"crash_unload", "crash_event"}) place(lib("test_plugins/probe"), lib(b));
    place(lib("test_plugins/probe"), lib("other_size"));
    if (FILE* f = std::fopen((folder / lib("other_size")).string().c_str(), "r+b")) {
#ifdef _WIN32
        u32 at = 0;
        std::fseek(f, 60, SEEK_SET);
        std::fread(&at, 4, 1, f);
        const u16 machine = sizeof(void*) == 8 ? 0x14C : 0x8664;
        std::fseek(f, (long)at + 4, SEEK_SET);
        std::fwrite(&machine, 2, 1, f);
#else
        std::fseek(f, 4, SEEK_SET);
        std::fputc(1, f);
#endif
        std::fclose(f);
    }
#ifdef _WIN32
    fs::copy_file(path, folder / "library.dll", fs::copy_options::overwrite_existing, ec);
#else
    fs::copy_file(module::program(), folder / "library.so", fs::copy_options::overwrite_existing, ec);
#endif
    if (FILE* f = std::fopen((folder / lib("text")).string().c_str(), "wb")) { std::fputs("this is no library at all", f); std::fclose(f); }
    if (FILE* f = std::fopen((folder / "readme.txt").string().c_str(), "wb")) { std::fputs("hello", f); std::fclose(f); }
    reloadPlugins();
    draw(3);
    auto all = pluginRows();
    for (size_t i = 0; i < all.size(); ++i) if (!all[i].on) switchPlugin(i, true);
    draw(2);
    all = pluginRows();
    for (const char* b : kBad) {
        const PluginRow* r = rowOf(all, lib(b));
        need(r && !r->running && !r->problem.empty(), std::string(b) + " is running or has no reason");
        if (r) std::printf("  %-16s %s\n", b, r->problem.c_str());
    }
    for (const std::string& f : {lib("other_size"), lib("text")}) {
        const PluginRow* r = rowOf(all, f);
        need(r && !r->running, f + " is running");
        if (r) std::printf("  %-16s %s\n", f.c_str(), r->problem.c_str());
    }
    need(!rowOf(all, lib("library")) && !rowOf(all, "readme.txt"), "files that are no plugins are listed");
    for (const std::string& f : {lib("probe"), lib("sig_maker"), lib("crash_unload"), lib("crash_event")}) need(rowOf(all, f) && rowOf(all, f)->running, f + " is not running");
    const PluginRow* probe = rowOf(all, lib("probe"));
    need(probe && probe->commands == 5 && probe->notes.size() == 3 && probe->version == "1.2", "the probe's commands or notes");
    if (probe) for (const std::string& n : probe->notes) std::printf("  shortcut         %s\n", n.c_str());

    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    draw(3);
    all = pluginRows();
    need(rowOf(all, lib("crash_event")) && !rowOf(all, lib("crash_event"))->running, "a plugin that crashed at an event is still on");
    const auto events = exported<int (VD_CALL*)(int)>(lib("probe"), "probe_events");
    const auto runs = exported<int (VD_CALL*)()>(lib("probe"), "probe_runs");
    const auto draws = exported<int (VD_CALL*)()>(lib("probe"), "probe_draws");
    const auto api = exported<const VdApi* (VD_CALL*)()>(lib("probe"), "probe_api");
    const auto own = exported<VdPlugin* (VD_CALL*)()>(lib("probe"), "probe_self");
    if (!events || !runs || !draws || !api || !own) { need(false, "the probe is not there"); return; }
    const VdApi* vd = api();
    need(events(VD_EVENT_OPENED) == 1 && events(VD_EVENT_CLOSED) == 0, "opened " + std::to_string(events(VD_EVENT_OPENED)) + " times");

    g_size = ImVec2(1424, 1012);
    if (g.panes.empty()) g.panes.push_back(kLinear);
    apiAgainstProgram(vd, own(), true);
    draw(2);
    need(events(VD_EVENT_RENAMED) >= 1 && events(VD_EVENT_COMMENTED) >= 1, "no event for a new name or comment");
    {
        std::vector<std::thread> threads;
        for (int i = 0; i < 4; ++i) threads.emplace_back([&] { apiAgainstProgram(vd, own(), false); });
        for (auto& t : threads) t.join();
    }
    static std::atomic<int> called{0};
    called = 0;
    std::thread([&] { for (int i = 0; i < 50; ++i) vd->run_on_window(own(), [](void*) { called += std::this_thread::get_id() == g_mainThread; }, nullptr); }).join();
    draw(2);
    need(called == 50, "run_on_window ran " + std::to_string(called) + " times");

    {
        std::atomic<bool> stop{false};
        std::atomic<long> calls{0};
        std::vector<std::thread> threads;
        for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] {
            std::mt19937 rng((unsigned)i);
            while (!stop) {
                VdProgram p;
                VdFunction f;
                VdInstruction in;
                if (vd->program(&p) && p.functions && vd->function(rng() % p.functions, &f)) {
                    vd->instruction(f.start, &in);
                    vd->disassembly(f.start);
                    vd->name(f.start);
                    vd->references(f.start, nullptr, 0);
                    if (rng() % 20 == 0) vd->pseudocode(f.start);
                    if (rng() % 10 == 0) vd->find(in.bytes, nullptr, in.length, 0, 0, nullptr, 50);
                }
                if (rng() % 50 == 0) vd->print(own(), "from a thread");
                if (rng() % 50 == 0) vd->run_on_window(own(), [](void*) {}, nullptr);
                ++calls;
            }
        });
        for (int i = 0; i < 12; ++i) {
            draw(3);
            if (g.program) { vd->rename(g.program->functions().at((size_t)roll(0, (int)g.program->functionCount() - 1)).entry, ("Name" + std::to_string(i)).c_str()); rebase(0x10000000ull * (unsigned)(1 + i % 4)); }
            draw(2);
            if (i == 4) { reanalyze(); ready(); }
            if (i == 8) { clearAll(); draw(2); load(path); if (!g.program) { draw(3); press(180); ready(); } }
        }
        stop = true;
        for (auto& t : threads) t.join();
        need(calls > 100, "the threads did nothing");
        std::printf("  %ld rounds from 4 threads while names, the base and the program changed\n", calls.load());
    }
    draw(3);
    need(events(VD_EVENT_CLOSED) >= 1 && events(VD_EVENT_REBASED) >= 5, "closed " + std::to_string(events(VD_EVENT_CLOSED)) + ", rebased " + std::to_string(events(VD_EVENT_REBASED)));

    const int before = runs();
    key(ImGuiKey_F9, true, true);
    draw(3);
    need(runs() == before + 1 && g.status == "probe" && ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "its shortcut, status and message");
    key(ImGuiKey_Escape);
    draw(2);
    need(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "the message stays open");
    const auto choose = [&](const char* title) {
        const auto now = exported<const VdApi* (VD_CALL*)()>(lib("probe"), "probe_api");
        const auto who = exported<VdPlugin* (VD_CALL*)()>(lib("probe"), "probe_self");
        if (!now || !who) { need(false, "the probe is not there"); return; }
        now()->run_on_window(who(), nullptr, nullptr);
        now()->run_on_window(who(), exported<VdCallback>(lib("probe"), "probe_run"), (void*)title);
        draw(3);
    };
    choose("window");
    const int drawn = draws();
    draw(20);
    need(draws() >= drawn + 20 && rowOf(pluginRows(), lib("probe"))->running, "its window is not drawn");
    for (int i = 0; i < 300; ++i) { click(ImVec2((float)roll(500, 920), (float)roll(260, 760)), 0); if (i % 40 == 0) type("ab%s"); }
    need(rowOf(pluginRows(), lib("probe"))->running, "it stopped while it was clicked");

    jumpTo(g.sortedFns[g.sortedFns.size() / 2]->entry);
    ImGui::ClearActiveID();
    draw(2);
    key(ImGuiKey_S, true, false, true);
    draw(40);
    need(ImGui::FindWindowByName(("###" + lib("sig_maker") + "/Sig Maker").c_str()) != nullptr, "Ctrl+Alt+S does not open the sig maker");
    key(ImGuiKey_F, true, false, true);
    draw(10);
    need(ImGui::FindWindowByName(("###" + lib("sig_maker") + "/Find a signature").c_str()) != nullptr, "Ctrl+Alt+F does not open the search");
    std::vector<uint64_t> at;
    for (int i = 0; i < 250; ++i) {
        const auto& f = *g.sortedFns[(size_t)roll(0, (int)g.sortedFns.size() - 1)];
        at.push_back(i % 2 ? f.entry : f.insns[(size_t)roll(0, (int)f.insns.size() - 1)].address);
    }
    const SignatureCheck sigs = checkSignatures(vd, at, g.image->imageData(), g.image->imageSize(), g.image->imageBase());
    need(sigs.wrong.empty() && sigs.made > 100, "signatures: " + sigs.wrong + ", made " + std::to_string(sigs.made));
    std::printf("  %zu signatures checked, %zu bytes on average, longest %zu, %zu places without one\n", sigs.made, sigs.made ? sigs.total / sigs.made : 0, sigs.longest, sigs.none);
    const std::string patterns = checkPatterns();
    need(patterns.empty(), patterns);

    choose("bad window");
    draw(3);
    all = pluginRows();
    need(!rowOf(all, lib("probe"))->running && rowOf(all, lib("probe"))->problem.find("Bad") != std::string::npos, "a window that crashed is still there");
    std::printf("  %s\n", rowOf(all, lib("probe"))->problem.c_str());
    need(rowOf(all, lib("sig_maker"))->running, "the crash took another plugin along");
    for (const char* how : {"crash", "throw"}) {
        reloadPlugins();
        draw(3);
        need(rowOf(pluginRows(), lib("probe"))->running, "it does not start again");
        choose(how);
        need(!rowOf(pluginRows(), lib("probe"))->running, std::string(how) + " did not turn it off");
        std::printf("  %s\n", rowOf(pluginRows(), lib("probe"))->problem.c_str());
    }
    all = pluginRows();
    for (size_t i = 0; i < all.size(); ++i) if (all[i].file == lib("sig_maker")) { switchPlugin(i, false); draw(2); need(!pluginRows()[i].running && !isLoaded(lib("sig_maker")), "off is not off"); reloadPlugins(); draw(2); need(!pluginRows()[i].running, "reload turned it on"); switchPlugin(i, true); draw(2); need(pluginRows()[i].running, "on is not on"); }
    all = pluginRows();
    for (size_t i = 0; i < all.size(); ++i) if (all[i].file.rfind("crash_", 0) == 0) switchPlugin(i, false);
    draw(2);
    for (const char* b : kBad) fs::remove(folder / lib(b), ec);
    for (const std::string& b : {lib("crash_unload"), lib("crash_event"), lib("other_size"), lib("text"), lib("library")}) need(fs::remove(folder / b, ec), b + " is still in use");
    reloadPlugins();
    draw(2);
    need(pluginRows().size() == 2, "plugins that are gone are still listed: " + std::to_string(pluginRows().size()));
    clearAll();
    draw(2);
}

static void comments(const std::string& path) {
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("comments: " + what + " [" + g.status + "]").c_str()); };
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    g_size = ImVec2(1424, 1012);
    g.resetLayout = true;
    draw(2);
    showMode(kDecompiler);
    const auto whole = [] { std::vector<std::string> v; for (i64 r = 0; r < pseudocodeRows(); ++r) v.push_back(unmarked(pseudocodeRow(r))); return v; };
    const auto answer = [&](const std::string& text) {
        if (!g.openComment) return false;
        g.openComment = false;
        const App::Comment c = g.comment;
        if (c.key.empty()) setComment(c.va, text); else setNote(c.fn, c.key, text);
        return true;
    };
    size_t lines = 0, refused = 0, addresses = 0, keys = 0, functions = 0;
    for (size_t f = 0; f < g.sortedFns.size() && functions < 120; f += 1 + g.sortedFns.size() / 130) {
        const analysis::Function* fn = g.sortedFns[f];
        if (fn->insns.size() > 1200) continue;
        jumpTo(fn->entry);
        showMode(kDecompiler);
        ++functions;
        const std::vector<std::string> before = whole();
        for (i64 r = 0; r < (i64)before.size(); r += 1 + (i64)before.size() / 40) {
            commentPseudocode(r);
            if (!g.openComment) { ++refused; const std::string& s = before[(size_t)r]; need(s == "{" || s.empty() || s.rfind("//", 0) == 0 || (s == "}" && before.size() < 4), "no comment for \"" + s + "\""); continue; }
            ++lines;
            const bool own = g.comment.key.empty();
            const VA va = g.comment.va;
            (own ? addresses : keys)++;
            need(g.comment.text.empty(), "there is a comment already");
            answer("note " + std::to_string(r) + " \"x\" // ; \\");
            const std::vector<std::string> now = whole();
            bool same = now.size() == before.size();
            for (size_t k = 0; same && k < now.size(); ++k) same = now[k] == before[k] + ((i64)k == r ? " // note " + std::to_string(r) + " \"x\" // ; \\" : "");
            need(same, "another line than " + std::to_string(r) + " of " + fn->name + " changed: " + before[(size_t)r]);
            if (own) {
                const i64 row = g.listing->itemRow(va);
                bool there = false;
                for (i64 k = std::max<i64>(0, row - 1); k < row + 4; ++k) there |= g.listing->row(k).find("; note " + std::to_string(r) + " ") != std::string::npos && g.listing->addressOf(k) == va;
                need(there, "it is not in the listing at " + g.program->where(va));
                const std::string out = decomp::Decompiler(*g.program).decompile(*fn, tweaksOf(g.image->vaToRVA(fn->entry)));
                need(out.find(before[(size_t)r] + " // note ") != std::string::npos, "it is not in the exported pseudocode");
            }
            commentPseudocode(r);
            need(g.openComment && g.comment.text == "note " + std::to_string(r) + " \"x\" // ; \\", "it cannot be edited");
            answer("");
            need(whole() == before && g.program->comments().empty(), "it is not gone");
        }
    }
    const int few = g.program->functions().size() < 100 ? 4 : 1;
    need(lines > 800 / few && keys > 50 / few && addresses > 400 / few, "only " + std::to_string(lines) + " lines were tried");
    std::printf("  %zu lines of %zu functions: %zu by address, %zu by their place, %zu refused\n", lines, functions, addresses, keys, refused);

    const analysis::Function* fn = nullptr;
    for (const auto* f : g.sortedFns) if (f->insns.size() > 60 && f->insns.size() < 400 && (!fn || f->insns.size() > fn->insns.size())) fn = f;
    if (!fn) return;
    const RVA at = g.image->vaToRVA(fn->entry);
    const auto show = [&] { jumpTo(g.image->rvaToVA(at)); showMode(kDecompiler); draw(2); };
    show();
    std::vector<i64> rows;
    for (i64 r = 0; r < pseudocodeRows(); r += 3) { commentPseudocode(r); if (answer("line " + std::to_string(r))) rows.push_back(r); }
    const auto check = [&](const char* when) {
        size_t right = 0;
        for (const i64 r : rows) right += unmarked(pseudocodeRow(r)).find("// line " + std::to_string(r)) != std::string::npos;
        need(right == rows.size(), std::string(when) + ": " + std::to_string(right) + " of " + std::to_string(rows.size()) + " comments are at their line");
    };
    check("set");
    if (!g.details.vars.empty()) { const auto v = g.details.vars.back(); renameVariable(g.selectedFuncVA, v.key, "with_a_name"); check("after a new name for a variable"); renameVariable(g.selectedFuncVA, v.key, ""); }
    rebase(0x30000000);
    show();
    check("after a rebase");
    reanalyze();
    ready();
    show();
    check("after analyzing again");
    const std::string db = testFile("comments.veldb");
    std::string err;
    need(g.dirty && saveDatabaseTo(db, err) && !g.dirty, "saving " + err);
    const auto all = g.program->comments();
    load(db);
    show();
    check("after opening the database");
    need(g.program->comments() == all && !all.empty(), "the database has other comments");
    {
        analysis::Database d;
        analysis::PackedFile a, b;
        need(analysis::loadDatabase(db, d, a, b, err) && d.comments == all && d.functions[at].notes.size() + d.comments.size() == rows.size(), "the database by itself " + err);
    }

    showMode(kGraph);
    draw(3);
    showMode(kDecompiler);
    draw(3);
    const ImGuiWindow* pane = ImGui::FindWindowByName("View 1");
    click(ImVec2(pane->Pos.x + 500, pane->Pos.y + 300), 0);
    draw(2);
    const i64 row = g.pseudoView.caretRow();
    for (const char* typed : {";", "/"}) {
        commentPseudocode(row);
        const bool can = g.openComment;
        answer("");
        ImGui::GetIO().AddInputCharacter((unsigned)typed[0]);
        draw(3);
        need(can == ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), std::string(typed) + " does not open the dialog");
        if (!can) break;
        type("typed ; / here");
        key(ImGuiKey_Enter);
        draw(3);
        need(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup) && unmarked(pseudocodeRow(row)).find("// typed ; / here") != std::string::npos, std::string("typing after ") + typed + " gave " + unmarked(pseudocodeRow(row)));
        need(g.pseudoView.caretRow() == row, "the cursor moved");
    }
    for (int mode : {kLinear, kGraph}) {
        showMode(mode);
        jumpTo(g.program->function(g.selectedFuncVA)->insns[5].address, true, true);
        g.focusPane = 0;
        draw(3);
        const VA va = *cursor();
        setComment(va, "");
        ImGui::GetIO().AddInputCharacter(';');
        draw(3);
        need(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "; does not work in view " + std::to_string(mode));
        type("in a view");
        key(ImGuiKey_Enter);
        draw(3);
        need(g.program->comment(va) && *g.program->comment(va) == "in a view" && g.listing->row(g.listing->itemRow(va)).find("; in a view") != std::string::npos, "the comment of view " + std::to_string(mode));
        ImGui::GetIO().AddInputCharacter(';');
        draw(3);
        key(ImGuiKey_A, true);
        key(ImGuiKey_Delete);
        key(ImGuiKey_Enter);
        draw(3);
        need(!g.program->comment(va), "an empty comment stays");
    }
    setComment(g.selectedFuncVA, "a\nb\tc\x01\x05  d   ");
    need(g.program->comment(g.selectedFuncVA) && *g.program->comment(g.selectedFuncVA) == "a b c d", "characters that cannot be shown");
    setComment(g.selectedFuncVA, std::string(9000, 'x'));
    need(g.program->comment(g.selectedFuncVA)->size() == 4000, "a very long one");
    draw(3);
    if (g.image->sections().size() > 1) {
        const VA data = g.image->rvaToVA(g.image->sections()[1].rva);
        setComment(data, "in data");
        need(g.listing->row(g.listing->rowForVA(data)).find("; in data") != std::string::npos || g.listing->row(g.listing->rowForVA(data) + 1).find("; in data") != std::string::npos || g.listing->itemRow(data) < 0 || g.listing->row(g.listing->itemRow(data)).find("; in data") != std::string::npos, "a comment at data");
    }
    clearAll();
    draw(2);
}

static void numbers(const std::string& path) {
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("numbers: " + what + " [" + g.status + "]").c_str()); };
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    g_size = ImVec2(1424, 1012);
    showMode(kLinear);
    const VA was = g.image->imageBase();
    size_t words = 0, places = 0;
    for (const VA base : {was, VA(0), VA(0x1000), VA(0xFFFFFFFF00000000ull)}) {
        if (g.image->imageBase() != base) rebase(base);
        const u64 size = g.image->imageSize();
        const auto in = [&](VA va, size_t n) { return g.image->vaInImage(va, n); };
        need(in(base, 1) && in(base, (size_t)size) && in(base + size - 1, 1) && !in(base + size, 1) && !in(base + size - 1, 2) && !in(base, (size_t)size + 1) && !in(base - 1, 1) && !in(~VA(0), 1) && !in(~VA(0), 8) && !in(~VA(0) - 6, 16) && !in(base + 1, ~size_t(0)), "what is in the program");
        for (const char* w : {"0x6974617265704F676E696C616E676953", "0xFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "0xFFFFFFFFFFFFFFFE", "99999999999999999999999999", "0x8000000000000000", "sub_FFFFFFFFFFFFFFFF", "loc_6974617265704F676E696C616E676953", "qword_FFFFFFFFFFFFFFF8", "-1", "0xFFFFFFFF"})
            for (const auto action : {CodeView::Action::Xrefs, CodeView::Action::Jump, CodeView::Action::Rename})
                for (const bool pseudo : {false, true}) {
                    const VA before = g.xrefVA;
                    CodeView::Event ev;
                    ev.action = action;
                    ev.word = w;
                    handleCodeEvent(ev, pseudo);
                    draw();
                    if (g.openRename) g.openRename = false;
                    need(!wordToVA(w) && !parseTarget(w) && g.xrefVA == before, std::string(w) + " is taken for an address");
                }
        const i64 rows = g.listing->rowCount();
        for (i64 i = 0; i < 6000; ++i) {
            const Line line(listingRow((i64)((u64)i * 7919 * 13 % (u64)rows)));
            for (int c = 0; c < (int)line.s.size();) {
                int a = c, b = c;
                const std::string w = line.wordAt(c, &a, &b);
                c = std::max(b, c + 1);
                if (w.empty()) continue;
                ++words;
                const auto va = wordToVA(w);
                if (!va) continue;
                ++places;
                need(g.image->vaInImage(*va) || g.image->isExtern(*va), w + " leads out of the program");
                if (i % 40 == 0) { showXrefs(*va); jumpTo(*va); draw(); }
            }
        }
    }
    rebase(was);
    size_t texts = 0, offsets = 0;
    for (i64 r = 0; r < g.listing->rowCount(); ++r) {
        const auto info = g.listing->info(r);
        if (info.insn || !info.item) continue;
        const std::string row = g.listing->row(r);
        const size_t at = row.find(" offset str_");
        if (at == std::string::npos) continue;
        ++offsets;
        const VA to = std::strtoull(row.c_str() + at + 12, nullptr, 16);
        const auto s = g.program->stringAt(to);
        const std::string start = s ? std::string("    ; ") + (s->wide ? "L" : "") + "\"" + analysis::escapeC(s->text.substr(0, 60)) : "?";
        texts += row.find(start) != std::string::npos;
    }
    need(texts == offsets, "only " + std::to_string(texts) + " of " + std::to_string(offsets) + " offsets of strings show their text");
    std::printf("  %zu offsets of strings in data show their text\n", texts);
    const auto count = [&](u64 v) {
        analysis::Query q;
        q.kind = analysis::Query::Kind::Value;
        q.value = v;
        analysis::Search::Progress p;
        return analysis::Search(*g.program, *g.listing, *g.pool).all(q, 100000, p).size();
    };
    const size_t ones = count(~0ull);
    rebase(0);
    need(count(~0ull) == ones, "-1 is found " + std::to_string(count(~0ull)) + " times at 0 and " + std::to_string(ones) + " times before");
    std::printf("  %zu words at 4 bases, %zu of them addresses\n", words, places);
    clearAll();
    draw(2);
}

static void madeStrings(const std::string& path) {
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("made strings: " + what + " [" + g.status + "]").c_str()); };
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    g_size = ImVec2(1424, 1012);
    showMode(kLinear);
    draw(2);
    const auto rows = [](const analysis::Listing& l) { std::vector<std::string> v; for (i64 r = 0; r < l.rowCount(); ++r) v.push_back(l.row(r)); return v; };
    const std::vector<std::string> before = rows(*g.listing);
    size_t strings = 0, offsets = 0, labelled = 0;
    for (i64 r = 0; r < (i64)before.size(); ++r) {
        const auto info = g.listing->info(r);
        if (!info.item) continue;
        const std::string& s = before[(size_t)r];
        const size_t from = analysis::Listing::textFrom(s);
        if (s.find(" db \"") != std::string::npos || s.find(" text \"") != std::string::npos) { ++strings; need(s[from] != ' ', "a string without a label: " + s); }
    }
    for (const std::string& s : before) {
        const size_t at = s.find(" offset ");
        if (at == std::string::npos || s.empty() || s[0] == ';' || (s.find(" dq offset ") == std::string::npos && s.find(" dd offset ") == std::string::npos)) continue;
        const std::string to = s.substr(at + 8, s.find("    ;", at) - at - 8);
        const auto va = g.program->resolveName(to);
        if (!va || g.program->isCodeByte(*va) || !g.image->vaInImage(*va)) continue;
        const i64 r = g.listing->itemRow(*va);
        if (r < 0 || g.listing->addressOf(r) != va) continue;
        ++offsets;
        const std::string& at2 = before[(size_t)r];
        const bool there = at2.compare(analysis::Listing::textFrom(at2), to.size(), to) == 0;
        labelled += there;
        if (!there && offsets - labelled < 4) std::printf("  no label: %s | %s\n", s.c_str(), g.listing->row(r).c_str());
    }
    need(offsets == labelled, "only " + std::to_string(labelled) + " of " + std::to_string(offsets) + " things in tables have their label");

    std::vector<VA> texts, others;
    for (i64 r = 0; r < (i64)before.size(); ++r) {
        const auto info = g.listing->info(r);
        if (!info.item || !info.number) continue;
        const VA va = g.image->rvaToVA(info.rva);
        u32 n = 0;
        while (n < info.size && g.image->imageData()[info.rva + n] >= 0x20 && g.image->imageData()[info.rva + n] < 0x7F) ++n;
        (n >= 1 && info.size > 1 ? texts : others).push_back(va);
    }
    std::shuffle(texts.begin(), texts.end(), g_rng);
    std::shuffle(others.begin(), others.end(), g_rng);
    size_t made = 0, refused = 0, inside = 0;
    std::vector<VA> now;
    for (int i = 0; i < 40; ++i) {
        VA va = i % 4 == 3 && !others.empty() ? others[(size_t)i % others.size()] : texts.empty() ? others[(size_t)i % others.size()] : texts[(size_t)i % texts.size()];
        if (i % 5 == 4) va += (u64)roll(0, 6);
        if (i % 9 == 8 && !now.empty()) { va = now[(size_t)roll(0, (int)now.size() - 1)] + 1; ++inside; }
        if (!g.image->vaInImage(va) || g.program->isCodeByte(va)) continue;
        const bool was = g.program->madeStringAt(va) != nullptr;
        const size_t count = g.program->madeStrings().size();
        toggleString(va);
        const auto* s = g.program->madeStringAt(va);
        if (was) need(!s && g.program->madeStrings().size() == count - 1, "a string does not go away");
        else if (s) { ++made; now.push_back(va); need(g.image->rvaToVA(s->first) == va, "it starts somewhere else"); }
        else ++refused;
        const analysis::Listing whole(*g.program, g.pool.get());
        need(rows(*g.listing) == rows(whole), "the listing is another one than after building it all, at " + g.program->where(va));
        if (s && !was) {
            const std::string row = g.listing->row(g.listing->itemRow(va)), text = analysis::escapeC(g.program->stringAt(va)->text);
            need((row.find("str_") != std::string::npos || g.image->symbolForVA(va) || g.program->hasName(va) || row.find("stru_") != std::string::npos) && (row.find("db \"" + text.substr(0, 400)) != std::string::npos || row.find("text \"UTF-16LE\", \"" + text.substr(0, 400)) != std::string::npos), "the row is " + row);
        }
        draw();
    }
    need(made > 8, "only " + std::to_string(made) + " were made");
    const auto all = g.program->madeStrings();
    const std::vector<std::string> kept = rows(*g.listing);
    const std::string db = testFile("strings.veldb");
    std::string err;
    need(g.dirty && saveDatabaseTo(db, err), "saving " + err);
    const VA base = g.image->imageBase();
    rebase(0);
    draw(2);
    rebase(base);
    need(rows(*g.listing) == kept, "another listing after a rebase and back");
    reanalyze();
    ready();
    need(rows(*g.listing) == kept, "another listing after analyzing again");
    load(db);
    need(rows(*g.listing) == kept && g.program->madeStrings().size() == all.size(), "another listing after opening the database");
    for (const auto& [rva, s] : all) toggleString(g.image->rvaToVA(rva));
    const std::vector<std::string> undone = rows(*g.listing);
    if (undone != before) for (size_t i = 0; i < std::min(undone.size(), before.size()); ++i) if (undone[i] != before[i]) { std::printf("  row %zu was: %s\n  and is now: %s\n", i, before[i].c_str(), undone[i].c_str()); break; }
    need(g.program->madeStrings().empty() && undone == before, "undoing all of them does not give the old listing");

    size_t used = 0;
    for (const VA va : texts) {
        const auto* fn = [&]() -> const analysis::Function* {
            for (const auto& x : g.program->xrefsTo(va)) if (const auto* f = g.program->functionContaining(x.from); f && f->insns.size() < 1500) return f;
            return nullptr;
        }();
        if (!fn || g.program->hasName(va) || g.image->symbolForVA(va)) continue;
        const std::string plain = decomp::Decompiler(*g.program).decompile(*fn);
        toggleString(va);
        if (!g.program->madeStringAt(va)) continue;
        const std::string code = decomp::Decompiler(*g.program).decompile(*fn), text = analysis::escapeC(g.program->stringAt(va)->text);
        const std::string old = "xmmword_" + g.program->refName(va).substr(4);
        need(code.find(old) == std::string::npos, "the pseudocode still has " + old);
        used += code != plain && code.find("\"" + text + "\"") != std::string::npos;
        toggleString(va);
        need(decomp::Decompiler(*g.program).decompile(*fn) == plain, "the pseudocode is another one after undoing");
        if (used >= 20) break;
    }

    if (!texts.empty()) {
        for (const VA va : texts) {
            if (g.listing->addressOf(g.listing->itemRow(va)) != va) continue;
            jumpTo(va, true, true);
            g.focusPane = 0;
            draw(3);
            const i64 row = g.disasmView.caretRow();
            key(ImGuiKey_A);
            draw(2);
            if (!g.program->madeStringAt(va)) continue;
            need(g.disasmView.caretRow() == g.listing->itemRow(va) && std::abs(g.disasmView.caretRow() - row) < 3, "the cursor moved away");
            key(ImGuiKey_A, true);
            draw();
            need(g.program->madeStringAt(va) != nullptr, "Ctrl+A changes it");
            jumpTo(va, true, true);
            draw();
            key(ImGuiKey_A);
            draw(2);
            need(!g.program->madeStringAt(va), "A does not undo it");
            break;
        }
    }
    need(rows(*g.listing) == before, "the listing is not as it was");
    std::printf("  %zu strings and %zu things in tables with labels, %zu strings made, %zu refused, %zu undone from inside, %zu seen in pseudocode\n", strings, offsets, made, refused, inside, used);
    clearAll();
    draw(2);
}

static void labels(const std::string& path) {
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("labels: " + what + " [" + g.status + "]").c_str()); };
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    g_size = ImVec2(1424, 1012);
    showMode(kLinear);
    draw(2);
    const auto rows = [](const analysis::Listing& l) { std::vector<std::string> v; for (i64 r = 0; r < l.rowCount(); ++r) v.push_back(l.row(r)); return v; };
    const std::vector<std::string> before = rows(*g.listing);
    std::vector<VA> bare;
    size_t named = 0, jumps = 0;
    for (const auto& [entry, fn] : g.program->functions())
        for (const auto& b : fn.blocks) {
            if (b.start == fn.entry || g.program->functionContaining(b.start) != &fn) continue;
            const i64 r = g.listing->itemRow(b.start);
            const bool there = r > 0 && before[(size_t)r - 1].find(g.program->fullName(b.start) + ":") != std::string::npos;
            need(there == b.label, "the label of " + g.program->where(b.start) + " is wrong");
            need(g.listing->addressOf(r) == b.start && (!there || g.listing->addressOf(r - 1) == b.start), "a row of " + g.program->where(b.start) + " has another address");
            (b.label ? named : jumps) += 1;
            if (!b.label) bare.push_back(b.start);
        }
    need(named > 10 && bare.size() > 10, "too few blocks");
    std::shuffle(bare.begin(), bare.end(), g_rng);
    bare.resize(std::min<size_t>(bare.size(), 30));
    for (size_t i = 0; i < bare.size(); ++i) {
        const VA va = bare[i];
        const i64 r = g.listing->itemRow(va), count = g.listing->rowCount();
        const std::vector<std::string> was = rows(*g.listing);
        jumpTo(va, true, true);
        draw();
        const std::string name = "bare_" + std::to_string(i);
        if (i % 3) need(renameAddress(va, name).empty(), "no name for " + g.program->where(va));
        else { askRename(va, g.program->symbolName(va)); draw(2); type(name); key(ImGuiKey_Enter); draw(2); }
        need(g.program->nameForVA(va) == name, "it has another name");
        const std::vector<std::string> now = rows(*g.listing);
        need(g.listing->rowCount() == count + 1 && (i64)now.size() == count + 1, "not one row more");
        need(now[(size_t)r].find(" " + name + ":") != std::string::npos && now[(size_t)r + 1] == was[(size_t)r] && now.back() == was.back(), "the new row is " + now[(size_t)r]);
        need(g.disasmView.caretRow() == r + 1 && g.listing->itemRow(va) == r + 1, "the cursor stayed behind");
        const analysis::Listing whole(*g.program, g.pool.get());
        need(now == rows(whole), "the listing is another one than after building it all, at " + g.program->where(va));
        draw();
    }
    for (const VA va : bare) need(renameAddress(va, "").empty(), "the name does not go away");
    need(g.listing->rowCount() == (i64)before.size() + (i64)bare.size(), "rows went missing");
    size_t followed = 0;
    for (i64 r = 0; r < g.listing->rowCount() && followed < 200; ++r) {
        const Line line(g.listing->markedRow(r));
        const size_t at = line.s.find("CODE XREF: ");
        if (at == std::string::npos) continue;
        const auto from = wordToVA(line.wordAt((int)at + 12));
        const i64 to = from ? g.listing->itemRow(*from) : -1;
        need(from && g.listing->addressOf(to) == from, "a reference leads nowhere: " + line.s);
        if (from) if (const auto* in = g.listing->info(to).insn; in && in->hasTarget) need(in->target == g.listing->addressOf(r), "a reference leads to another jump: " + line.s);
        ++followed;
    }
    std::printf("  %zu labels, %zu blocks without one, %zu of them named, %zu references followed\n", named, jumps, bare.size(), followed);
    clearAll();
    draw(2);
}

static void lineAddresses(const std::string& path) {
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("lines: " + what).c_str()); return ok; };
    g_size = ImVec2(1424, 1012);
    g.resetLayout = true;
    draw(3);
    while (g.panes.size() < 2) { addPane(); draw(); }
    setMode(0, kDecompiler);
    setMode(1, kLinear);
    draw(3);
    const auto clickRow = [](i64 row, bool margin) {
        const ImGuiWindow* w = ImGui::FindWindowByName("View 1");
        const auto at = g.pseudoView.spot();
        if (!w || row < at.top || row >= at.top + 28) return false;
        g.focusPane = 0;
        draw();
        click(ImVec2(w->InnerRect.Min.x + (margin ? 5 : g.pseudoView.gutter() + 14), w->InnerRect.Min.y + 40 + 18 * (float)(row - at.top) + 9), 0);
        draw(2);
        return true;
    };
    const auto points = [] { return debug().breakpoints().size(); };
    size_t tops = 0, lines = 0, own = 0, none = 0, graphs = 0, again = 0;
    for (size_t f = 0; f < g.sortedFns.size() && tops < 70; f += 1 + g.sortedFns.size() / 90) {
        const analysis::Function* fn = g.sortedFns[f];
        if (fn->insns.size() > 2000) continue;
        setMode(1, kLinear);
        jumpTo(fn->entry);
        draw(2);
        if (g.selectedFuncVA != fn->entry || !g.details.body) continue;
        const std::string name = g.program->nameForVA(fn->entry);
        const i64 body = g.details.body, rows = std::min<i64>(pseudocodeRows(), 28), head = g.details.head;
        i64 deep = -1;
        for (i64 r = body; r < rows; ++r) if (g.details.rows[r] && lineStart(r) != fn->entry) deep = r;
        ++tops;
        for (const i64 r : {head, head + 1, body - 1}) {
            if (r >= rows) continue;
            if (deep >= 0) { clickRow(deep, false); need(cursor() == lineStart(deep), name + ": the linear view isn't at line " + std::to_string(deep + 1)); }
            clickRow(r, false);
            need(cursor() == fn->entry && addressHere() == fn->entry, name + ": line " + std::to_string(r + 1) + " isn't the start of the function");
            key(ImGuiKey_F2);
            need(points() == 1 && debugMark(fn->entry).point == RowMark::On && pseudocodeMark(head).point == RowMark::On, name + ": F2 on line " + std::to_string(r + 1) + " sets no breakpoint at the top");
            for (i64 k = body; k < rows; ++k) need(!pseudocodeMark(k).point || lineStart(k) == fn->entry, name + ": the breakpoint at the top is shown on line " + std::to_string(k + 1));
            clickRow(head, true);
            need(points() == 0, name + ": a click next to the first line doesn't remove it");
        }
        for (i64 r = body; r < rows; ++r) {
            const auto want = lineStart(r);
            clickRow(r, true);
            ++lines;
            if (!want) { ++none; need(points() == 0 && g.status == "This line has no code of its own", name + ": a breakpoint somewhere else for line " + std::to_string(r + 1)); continue; }
            need(points() == 1 && debugMark(*want).point == RowMark::On, name + ": no breakpoint at line " + std::to_string(r + 1) + " [" + g.status + "]");
            if (g.details.rows[r]) { ++own; need(pseudocodeMark(r).point == RowMark::On, name + ": the breakpoint isn't shown on line " + std::to_string(r + 1)); }
            clickRow(r, true);
            need(points() == 0, name + ": it stays at line " + std::to_string(r + 1));
        }
        if (deep >= 0) {
            const analysis::Function* other = g.sortedFns[(f + g.sortedFns.size() / 2) % g.sortedFns.size()];
            clickRow(deep, false);
            g.focusPane = 1;
            draw(2);
            g.disasmView.moveTo(g.listing->rowForVA(other->entry));
            draw(2);
            if (other != fn && g.program->functionContaining(*cursor()) == other) {
                need(functionHere() == other, name + ": the function at the cursor is another one");
                key(ImGuiKey_X, true);
                need(g.xrefVA == other->entry, name + ": Ctrl+X shows the references of another function");
                ++again;
            }
            clickRow(deep, false);
            need(cursor() == lineStart(deep), name + ": a second click on the same line doesn't go there");
            setMode(1, kGraph);
            g.focusPane = 1;
            draw(3);
            for (size_t k = 0; k < fn->insns.size(); k += 1 + fn->insns.size() / 6) {
                const VA va = fn->insns[k].address;
                const auto want = pseudocodeRowsOf(va);
                if (want.empty() || g.program->functionContaining(va) != fn) continue;
                GraphView::Event ev;
                ev.action = GraphView::Action::Select;
                ev.va = va;
                handleGraphEvent(ev);
                draw(2);
                ++graphs;
                need(cursor() == va && std::find(want.begin(), want.end(), (u32)g.pseudoView.caretRow()) != want.end(), name + ": the pseudocode doesn't follow the graph");
            }
        }
        const auto vars = g.details.vars;
        for (const auto& v : vars) {
            if (!v.pointer || deep < 0) continue;
            g.pane = 0;
            g.pseudoView.moveTo(deep);
            draw(2);
            const VA was = g.details.rows[deep];
            switchType(v.shown);
            draw(2);
            const auto& now = g.details.rows;
            const i64 at = g.pseudoView.caretRow();
            if (std::find(now.begin(), now.end(), was) != now.end()) need(at < (i64)now.size() && now[at] == was, name + ": the cursor is on another line after a new type");
            break;
        }
        g.edits.clear();
    }
    setMode(0, kDecompiler);
    setMode(1, kLinear);
    size_t found = 0;
    for (size_t f = 3; f < g.sortedFns.size() && found < 200; f += 1 + g.sortedFns.size() / 12) {
        jumpTo(g.sortedFns[f]->entry);
        g.focusPane = 0;
        draw(2);
        VA last = cursor().value_or(0);
        for (int k = 0; k < 12; ++k) {
            g.pane = 0;
            jumpToRow(g.disasmView.caretRow() + 1 + k % 3, 0, 1);
            const auto at = cursor();
            draw(3);
            need(cursor() == at, "the linear view goes back after a jump to a row");
            if (at && *at >= last) { last = *at; ++found; }
        }
    }
    need(tops > 20 && own > 200, "only " + std::to_string(tops) + " functions and " + std::to_string(own) + " lines");
    std::printf("  %zu functions, %zu lines, %zu with code, %zu without, %zu other functions, %zu places in graphs\n", tops, lines, own, none, again, graphs);
    clearAll();
    draw(2);
}

static std::string g_target;
static unsigned    g_process = 0;

#ifdef _WIN32
constexpr int         kEnded = 1, kRaised = 312;
constexpr const char* kFaultText = "Access violation";
struct Other {
    PROCESS_INFORMATION p{};
    bool start(const std::string& path, const std::string& arguments) {
        STARTUPINFOA si{};
        si.cb = sizeof si;
        std::string line = "\"" + path + "\" " + arguments;
        return CreateProcessA(nullptr, line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &p) != 0;
    }
    unsigned id() const { return p.dwProcessId; }
    bool runs() const { return WaitForSingleObject(p.hProcess, 100) == WAIT_TIMEOUT; }
    ~Other() { TerminateProcess(p.hProcess, 0); CloseHandle(p.hThread); CloseHandle(p.hProcess); }
};
#else
constexpr int         kEnded = 128 + SIGKILL, kRaised = 312 & 0xFF;
constexpr const char* kFaultText = "SIGSEGV";
struct Other {
    pid_t p = 0;
    bool start(const std::string& path, const std::string& arguments) {
        p = fork();
        if (!p) { execl(path.c_str(), path.c_str(), arguments.c_str(), nullptr); _exit(127); }
        return p > 0;
    }
    unsigned id() const { return (unsigned)p; }
    bool runs() { Sleep(100); if (waitpid(p, nullptr, WNOHANG) == p) p = 0; return p != 0; }
    ~Other() { if (p > 0) { kill(p, SIGKILL); waitpid(p, nullptr, 0); } }
};
#endif

static void debugging() {
    using debugger::State;
    using debugger::Why;
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("debugger: " + what + " [" + g.status + "]").c_str()); return ok; };
    const auto wait = [&](bool until, const std::string& what) {
        for (int i = 0; i < 1500 && debugStopped() != until; ++i) { draw(); Sleep(2); if (debug().state() == State::None && until && i > 20) break; }
        draw(3);
        return need(debugStopped() == until, std::string("it isn't ") + (until ? "stopped" : "running") + " after " + what);
    };
    const auto over = [&](int code) {
        for (int i = 0; i < 1500 && debug().state() != State::None; ++i) { draw(); Sleep(2); }
        draw(3);
        need(debug().state() == State::None && debugStatus().empty(), "it doesn't end");
        if (code >= 0) need(debug().exitCode() == (u32)code, "it ended with another code, " + std::to_string((int)debug().exitCode().value_or(~0u)));
    };
    const auto start = [&](const char* arguments) {
        key(ImGuiKey_F9);
        draw(2);
        need(ImGui::GetTopMostPopupModal() != nullptr, "no dialog to start");
        type(arguments);
        key(ImGuiKey_Enter);
        return wait(true, "the start");
    };
    const auto rowOf = [&](const std::string& text) { for (i64 r = 0; r < pseudocodeRows(); ++r) if (unmarked(pseudocodeRow(r)).find(text) != std::string::npos) return r; return (i64)-1; };
    const auto settleCode = [&] { for (int i = 0; i < 500 && (g.pseudocode.empty() || g_decompiling); ++i) { draw(); Sleep(1); } draw(2); };
    const auto windowAt = [&](const char* name, float x, float y) { const ImGuiWindow* w = ImGui::FindWindowByName(name); return w ? ImVec2(w->InnerRect.Min.x + (x < 1 ? w->InnerRect.GetWidth() * x : x), w->InnerRect.Min.y + y) : ImVec2(-1, -1); };

    load(g_target);
    g_size = ImVec2(1424, 1012);
    g.resetLayout = true;
    draw(3);
    const VA outer = g.program->resolveName("outer").value_or(0), middle = g.program->resolveName("middle").value_or(0), leaf = g.program->resolveName("leaf").value_or(0), value = g.program->resolveName("g_value").value_or(0);
    if (!need(outer && middle && leaf && value, "the target has no names")) return;

    showMode(kLinear);
    draw(3);
    jumpTo(outer, true, true);
    draw(3);
    key(ImGuiKey_F2);
    need(debug().breakpoints().size() == 1 && debugMark(outer).point == RowMark::On && listingMark(g.listing->itemRow(outer)).point == RowMark::On, "F2 sets no breakpoint in the linear view");
    need(g.dirty, "a breakpoint isn't something to save");
    key(ImGuiKey_F2);
    need(debug().breakpoints().empty() && debugMark(outer).point == RowMark::None, "F2 doesn't remove it");
    const auto spot = g.disasmView.spot();
    click(windowAt("View 1", 5, 40 + 18 * (float)(spot.row - spot.top) + 9), 0);
    draw(2);
    need(debug().breakpoints().size() == 1 && debugMark(outer).point == RowMark::On, "a click next to the row sets no breakpoint");
    jumpTo(value, true, true);
    draw(3);
    key(ImGuiKey_F2);
    need(debug().breakpoints().size() == 1, "a breakpoint on data");
    jumpTo(middle, true, true);
    showMode(kDecompiler);
    settleCode();
    g.pseudoView.moveTo(0);
    draw();
    key(ImGuiKey_F2);
    need(debugMark(middle).point == RowMark::On && debug().breakpoints().size() == 2, "F2 on the first line isn't the function's start");
    key(ImGuiKey_F2);
    const i64 call = rowOf("leaf(");
    if (need(call >= 0, "no call in the pseudocode")) {
        g.pseudoView.moveTo(call);
        draw();
        key(ImGuiKey_F2);
        need(pseudocodeMark(call).point == RowMark::On && debug().breakpoints().size() == 2, "F2 sets no breakpoint in the pseudocode");
        const auto at = g.pseudoView.spot();
        click(windowAt("View 1", 6, 40 + 18 * (float)(at.row - at.top) + 9), 0);
        need(pseudocodeMark(call).point == RowMark::None && debug().breakpoints().size() == 1, "a click next to the line doesn't remove it");
    }

    if (!start("plain")) return;
    need(cursor() == g.image->entryPoint() && debugMark(g.image->entryPoint()).here, "it isn't shown at the entry point");
    need(ImGui::FindWindowByName("Registers") && ImGui::FindWindowByName("Debugger"), "no panels");
    key(ImGuiKey_F9);
    if (!wait(true, "F9")) return;
    settleCode();
    need(cursor() == outer && debugMark(outer).here, "it isn't shown at the breakpoint");
    const auto regs = debug().registers(debug().stop().thread);
    if (!need(regs.has_value(), "no registers")) return;
    const u64 live = liveOf(outer).value_or(0), sp = regs->general[debugger::kSp];
    need(regs->ip == live && localOf(live) == outer && !localOf(sp) && liveOf(1).has_value() == g.image->vaInImage(1), "wrong addresses");
    need(describe(live) == "outer" && describe(live + 4) == "outer+4" && describe(5).empty(), "describes it as " + describe(live));
    need(parseLive("outer") == live && parseLive(regs->x64 ? "rsp+8" : "ESP + 8") == sp + 8 && parseLive("0x10-8", true) == 8 && parseLive("0x10-8") == liveOf(8).value_or(8) && !parseLive("nothing here") && !parseLive("") && !parseLive("5+"), "addresses in words are wrong");
    size_t lines = 0, seen = 0;
    for (; lines < 60 && debugStopped(); ++lines) {
        const auto now = debug().registers(debug().stop().thread);
        const auto va = now ? localOf(now->ip) : std::nullopt;
        if (!va || g.program->functionContaining(*va) != g.program->function(outer)) break;
        const i64 row = pseudocodeRowOf(*va, true);
        seen += row >= 0 && pseudocodeMark(row).here;
        need(row < 0 || pseudocodeMark(row).here, "the line isn't marked");
        key(ImGuiKey_F8);
        if (!wait(true, "F8")) return;
        const auto next = debug().registers(debug().stop().thread);
        const auto to = next ? localOf(next->ip) : std::nullopt;
        if (to && g.program->functionContaining(*to) == g.program->function(outer)) need(pseudocodeRowOf(*to, true) != row, "F8 stays on the same line");
    }
    need(lines > 5 && lines < 60 && seen > 5, "stepped " + std::to_string(lines) + " lines");

    click(windowAt("Registers", 60, 41), 1);
    draw(2);
    need(ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "no menu for a register");
    key(ImGuiKey_Escape);
    draw(2);
    click(windowAt("Registers", 60, 41), 0, 2);
    draw(2);
    if (need(ImGui::GetTopMostPopupModal() != nullptr, "no dialog to change a register")) {
        type("1234");
        key(ImGuiKey_Enter);
        draw(2);
        const auto now = debug().registers(debug().stop().thread);
        need(now && now->general[0] == 0x1234, "the register didn't change");
        if (ImGui::GetTopMostPopupModal()) key(ImGuiKey_Escape);
    }
    for (int page = 0; page < 7; ++page) {
        click(windowAt("Debugger", (page + 0.5f) / 7, 42), 0);
        draw(3);
        for (const float y : {70.0f, 90.0f, 130.0f}) for (const int button : {1, 0}) { click(windowAt("Debugger", 0.3f, y), button); draw(); if (button) { key(ImGuiKey_DownArrow); key(ImGuiKey_Escape); } }
        for (int k = 0; k < 3 && ImGui::GetTopMostPopupModal(); ++k) key(ImGuiKey_Escape);
        if (!debugStopped() && !wait(true, "a click on page " + std::to_string(page))) return;
    }
    tour();
    g.resetLayout = true;
    draw(3);

    const std::string db = testFile("debugged.veldb");
    std::string err;
    const auto points = savedBreakpoints();
    need(!points.empty() && saveDatabaseTo(db, err), "saving: " + err);
    rebase(0x20000000);
    draw(3);
    const auto now = debug().registers(debug().stop().thread);
    need(now && liveOf(g.image->rvaToVA(0x1000)) == debug().program()->base + 0x1000 && savedBreakpoints().size() == points.size(), "wrong after a rebase");
    load(db);
    draw(3);
    const auto again = savedBreakpoints();
    need(again.size() == points.size() && !again.empty() && again[0].at == points[0].at && again[0].on == points[0].on, "the breakpoints aren't in the database");
    need(debugStopped() && debug().program() && liveOf(outer) == live, "the running program is lost after opening the database");
    key(ImGuiKey_F2, true);
    over(kEnded);

    for (const auto& b : debug().breakpoints()) debug().remove(b.id);
    draw(2);

    const VA asking = g.program->resolveName("asking").value_or(0), asked = g.program->resolveName("asked").value_or(0), calls = g.program->resolveName("g_calls").value_or(0), throwing = g.program->resolveName("throwing").value_or(0);
    const auto called = [&] { u32 n = ~0u; const auto at = liveOf(calls); return at && debug().read(*at, &n, 4) == 4 ? n : ~0u; };
    const auto clickLine = [&](i64 row, float x) { const auto at = g.pseudoView.spot(); click(windowAt("View 1", x, 40 + 18 * (float)(row - at.top) + 9), 0); draw(2); };
    if (need(asking && asked && calls && throwing, "the target has no asking")) {
        jumpTo(asking);
        showMode(kDecompiler);
        settleCode();
        const i64 line = rowOf("asked("), top = g.details.head;
        need(line > top && unmarked(pseudocodeRow(line)).find("if (") != std::string::npos, "no line that calls and compares");
        clickLine(line, 300);
        clickLine(top, 300);
        key(ImGuiKey_F2);
        need(debug().breakpoints().size() == 1 && pseudocodeMark(top).point == RowMark::On && !pseudocodeMark(line).point, "the breakpoint at the top isn't shown at the top");
        clickLine(line, 6);
        need(debug().breakpoints().size() == 2 && pseudocodeMark(line).point == RowMark::On, "no breakpoint on the line with the call");
        if (start("asks")) {
            key(ImGuiKey_F9);
            if (wait(true, "the top")) need(debug().stop().address == liveOf(asking) && pseudocodeMark(top).here && !pseudocodeMark(line).here && g.pseudoView.caretRow() == top, "it doesn't stop at the top");
            key(ImGuiKey_F9);
            if (wait(true, "the line")) need(pseudocodeMark(line).here && called() == 0, "the call has run before the line stops, " + std::to_string(called()));
            key(ImGuiKey_F8);
            if (wait(true, "a step over the line")) need(!pseudocodeMark(line).here && called() == 1, "a step over the line is something else");
            key(ImGuiKey_F9);
            wait(true, "the top again");
            key(ImGuiKey_F9);
            if (wait(true, "the line again")) need(pseudocodeMark(line).here && called() == 1, "the second time is different");
            for (int i = 0; i < 6 && debugStopped(); ++i) {
                key(ImGuiKey_F7);
                if (!wait(true, "a step into the line")) break;
                if (const auto va = localOf(debug().stop().address); va && g.program->functionContaining(*va) == g.program->function(asked)) break;
            }
            need(g.selectedFuncVA == asked && pseudocodeMark(g.details.head).here, "F7 doesn't go into the call");
            key(ImGuiKey_F7, true);
            if (wait(true, "the return")) need(g.selectedFuncVA == asking && pseudocodeMark(rowOf("asked(")).here, "it isn't shown on the line of the call after the return");
            key(ImGuiKey_F9);
            over(13);
        }
        for (const auto& b : debug().breakpoints()) debug().remove(b.id);
        draw(2);
        jumpTo(throwing);
        showMode(kDecompiler);
        settleCode();
        i64 in = rowOf("catch");
        while (in >= 0 && in < (i64)g.details.rows.size() && !g.details.rows[in]) ++in;
        if (need(in > 0 && in < (i64)g.details.rows.size(), "no code in the catch")) {
            clickLine(in, 6);
            need(debug().breakpoints().size() == 1 && pseudocodeMark(in).point == RowMark::On, "a breakpoint in a catch isn't shown");
            if (start("raising")) {
                for (int i = 0; i < 6 && debugStopped() && debug().stop().why != Why::Breakpoint; ++i) { key(ImGuiKey_F9); if (!wait(true, "the catch")) break; }
                need(debug().stop().why == Why::Breakpoint && g.selectedFuncVA == throwing && pseudocodeMark(rowOf("catch") < 0 ? 0 : in).here, "it isn't shown in the catch");
                key(ImGuiKey_F2, true);
                over(kEnded);
            }
            for (const auto& b : debug().breakpoints()) debug().remove(b.id);
            draw(2);
        }
    }
    showMode(kLinear);
    draw(2);
    if (start("raising")) {
        key(ImGuiKey_F9);
        if (wait(true, "an exception")) need(debug().stop().why == Why::Exception && g.status.find(kFaultText) != std::string::npos, "no exception");
        key(ImGuiKey_F9);
        over(kRaised);
    }
    if (start("values")) {
        jumpTo(value, true, true);
        draw(2);
        addWatch(value, debugger::Kind::Write, 4);
        draw(2);
        key(ImGuiKey_F9);
        if (wait(true, "a write")) need(debug().stop().why == Why::Watch && g.status.find("written") != std::string::npos && g.program->functionContaining(*cursor()) == g.program->function(*g.program->resolveName("setValue")), "the write isn't shown");
        clearAll();
        draw(3);
        need(debug().breakpoints().empty() && debugStopped() && !localOf(debug().stop().address), "something is left of the closed program");
        key(ImGuiKey_F7);
        wait(true, "a step without a program");
        tour();
        load(g_target);
        draw(3);
        need(localOf(debug().stop().address).has_value(), "the program isn't found again");
        key(ImGuiKey_F9);
        over(57);
    }

#ifndef _WIN32
    if (start("talks")) {
        click(windowAt("Debugger", 6.5f / 7, 42), 0);
        key(ImGuiKey_F9);
        const auto logged = [&](const std::string& what) { for (int i = 0; i < 500; ++i) { draw(); Sleep(2); for (const std::string& s : debug().log(0)) if (s == what) return true; } return false; };
        need(logged("Program: your name? "), "what the program prints isn't in the log");
        const ImGuiWindow* w = ImGui::FindWindowByName("Debugger");
        click(ImVec2(w->InnerRect.GetCenter().x, w->InnerRect.Max.y - 14), 0);
        type("Clack");
        key(ImGuiKey_Enter);
        need(logged("Program: hello Clack"), "the program doesn't get what is typed");
        over(5);
    }
#endif

    if (Other p; need(p.start(g_target, "beats"), "the target doesn't start")) {
        g_process = p.id();
        Sleep(100);
        debugger::Launch l;
        l.process = g_process;
        if (need(startDebugging(l), "it can't be attached") && wait(true, "attaching")) {
            const VA beat = g.program->resolveName("beat").value_or(0);
            jumpTo(beat, true, true);
            draw(2);
            toggleBreakpoint(beat);
            for (int i = 0; i < 6; ++i) { key(ImGuiKey_F9); if (!wait(true, "F9 in a running program")) break; need(cursor() == beat, "it isn't shown at beat"); key(ImGuiKey_F7); wait(true, "F7"); }
            toggleBreakpoint(beat);
            draw(2);
            key(ImGuiKey_F9);
            for (int i = 0; i < 30; ++i) { draw(); Sleep(8); }
            need(!debugStopped() && debugStatus() == "Debugger: running", "it doesn't run: " + debugStatus());
            tour();
            key(ImGuiKey_Pause);
            wait(true, "a pause");
            debug().detach();
            over(-1);
            need(p.runs(), "the program ended after detaching");
        }
        g_process = 0;
    }
    g.resetLayout = true;
    std::printf("  debugger: %zu lines stepped, %zu breakpoints saved\n", lines, points.size());
    clearAll();
    draw(2);
}

static void large(const std::string& path) {
    load(path);
    if (g.askPdb != App::Pdb::None || !g.program) { draw(3); press(180); ready(); }
    const auto need = [](bool ok, const char* what) { if (!ok) complain((std::string("large function: ") + what).c_str()); };
    const analysis::Function *big = nullptr, *small = nullptr;
    for (const auto* f : g.sortedFns) (f->insns.size() > decomp::Decompiler::kLarge ? big : small) = f;
    if (!big) return;
    const auto working = [] { return g.pseudocode.compare(0, 14, "// Decompiling") == 0; };
    const auto settle = [&] { for (int i = 0; i < 20000 && (working() || g_decompiling); ++i) { draw(); Sleep(1); } };
    g_size = ImVec2(1424, 1012);
    showMode(kDecompiler);
    jumpTo(big->entry);
    draw(3);
    need(working(), "nothing says that it is being decompiled");
    settle();
    const i64 rows = pseudocodeRows();
    need(!working() && rows > 100, "it never arrived");
    const std::string text = g.pseudocode;
    decomp::Details d;
    need(decomp::Decompiler(*g.program).decompile(*big, tweaksOf(g.image->vaToRVA(big->entry)), &d, true) == text, "another text than without the window");
    need(d.vars.size() == g.details.vars.size(), "another list of variables");
    g.pseudoView.select(rows / 2, 0, 1);
    draw(2);
    const auto spot = g.pseudoView.spot();
    if (!d.vars.empty()) {
        renameVariable(big->entry, d.vars[0].key, "first_one");
        need(!working() && pseudocodeRows() == rows, "the text went away while renaming");
        settle();
        need(g.pseudocode.find("first_one") != std::string::npos && g.pseudoView.spot() == spot, "renaming lost the name or the place");
    }
    if (small) {
        jumpTo(small->entry);
        draw(2);
        need(!working() && g.selectedFuncVA == small->entry, "a small function has to be there at once");
        step(-1);
        draw(2);
        settle();
        need(g.selectedFuncVA == big->entry && g.pseudoView.spot() == spot, "going back lost the place");
        jumpTo(small->entry);
        step(-1);
        jumpTo(small->entry);
        draw(2);
        need(g.selectedFuncVA == small->entry && !working(), "an old result took the place of the shown function");
    }
    jumpTo(big->entry);
    reanalyze();
    ready();
    settle();
    jumpTo(g.sortedFns.back()->entry);
    jumpTo(g.program->functions().at(0).entry);
    rebase(0x10000000);
    settle();
    clearAll();
    draw(2);
}

static std::string post(int port, const std::string& body) {
    const SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_port = htons((unsigned short)port);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::string out;
    const std::string all = "POST /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    if (!connect(s, (const sockaddr*)&at, sizeof at) && send(s, all.data(), (int)all.size(), 0) == (int)all.size()) {
        char b[4096];
        for (int n; (n = (int)recv(s, b, sizeof b, 0)) > 0;) out.append(b, n);
    }
    closesocket(s);
    const size_t head = out.find("\r\n\r\n");
    return out.compare(0, 12, "HTTP/1.1 200") || head == std::string::npos ? std::string() : out.substr(head + 4);
}

static std::atomic<bool> g_talking{false};
static std::atomic<long> g_answers{0}, g_refused{0};
static std::mutex        g_wrongMtx;
static std::string       g_wrong;
static void talk(unsigned seed) {
    std::mt19937 rng(seed);
    const auto any = [&](int n) { return (int)(rng() % (unsigned)n); };
    while (g_talking) {
        const int port = g_port, starts = g_starts;
        if (!port) { Sleep(1); continue; }
        char at[24];
        std::snprintf(at, sizeof at, "0x%X", 0x1000 + any(0x9000));
        const std::string where = any(4) ? at : any(2) ? "start" : "t_switch", a = "\"" + where + "\"";
        const std::string calls[] = {
            "\"decompile\",\"arguments\":{\"addr\":" + a + "}", "\"analyze_function\",\"arguments\":{\"include_asm\":true,\"addr\":" + a + "}", "\"disasm\",\"arguments\":{\"addr\":" + a + "}",
            "\"xrefs_to\",\"arguments\":{\"addrs\":" + a + "}", "\"make_signature\",\"arguments\":{\"addrs\":" + a + "}", "\"survey_binary\"", "\"server_health\"", "\"get_cursor\"",
            "\"list_funcs\",\"arguments\":{\"queries\":{\"filter\":\"*1*\"}}", "\"list_globals\"", "\"search_text\",\"arguments\":{\"pattern\":\"rcx\",\"limit\":500}", "\"find_regex\",\"arguments\":{\"pattern\":\"e.*r\"}",
            "\"find\",\"arguments\":{\"type\":\"immediate\",\"targets\":\"16\"}", "\"callgraph\",\"arguments\":{\"roots\":" + a + "}", "\"basic_blocks\",\"arguments\":{\"addrs\":" + a + "}",
            "\"rename\",\"arguments\":{\"batch\":{\"func\":[{\"addr\":" + a + ",\"name\":\"Mcp" + std::to_string(any(40)) + "\"}]}}",
            "\"rename\",\"arguments\":{\"batch\":{\"local\":[{\"func_addr\":" + a + ",\"old\":\"" + (any(2) ? "a1" : "v" + std::to_string(3 + any(9))) + "\",\"new\":\"" + (any(4) ? "mine" + std::to_string(any(9)) : "") + "\"}]}}", "\"jump_to\",\"arguments\":{\"addr\":" + a + "}",
            "\"idb_save\",\"arguments\":{\"path\":" + Json(testFile("mcp" + std::to_string(any(3)) + ".veldb")).dump() + "}"};
        const std::string& call = calls[any((int)std::size(calls))];
        const std::string got = post(port, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":" + call + "}}");
        std::string err;
        const auto j = Json::parse(got, err);
        const Json* r = j ? j->get("result") : nullptr;
        if (r && r->get("isError")) { ++(r->get("isError")->flag().value_or(true) ? g_refused : g_answers); continue; }
        if (got.empty() && (g_port != port || g_starts != starts || !g_talking)) continue;
        if (got.empty()) { Sleep(50); if (g_port != port || g_starts != starts) continue; }
        const std::lock_guard lock(g_wrongMtx);
        if (g_wrong.empty()) g_wrong = call.substr(0, 90) + " got \"" + got.substr(0, 90) + "\"";
    }
}

static SOCKET take(int& port, bool everywhere) {
    for (;; ++port) {
        const SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_port = htons((unsigned short)port);
        at.sin_addr.s_addr = htonl(everywhere ? INADDR_ANY : INADDR_LOOPBACK);
        if (!bind(s, (const sockaddr*)&at, sizeof at) && !listen(s, 5)) return s;
        closesocket(s);
    }
}

static std::string swapped(const std::string& marked, const std::string& from, const std::string& to) {
    std::string out;
    for (size_t i = 0; i < marked.size();) {
        size_t e = i + 1;
        if (marked[i] == '\x01') e = marked.find('\x03', i) + 1;
        else if (marked[i] == '"') { while (e < marked.size() && marked[e] != '"') e += marked[e] == '\\' ? 2 : 1; ++e; }
        else if (isWord(marked[i])) while (e < marked.size() && isWord(marked[e])) ++e;
        const std::string w = marked.substr(i, e - i);
        out += w == from ? to : w;
        i = e;
    }
    return out;
}

static void variables(const std::string& file) {
    load(file);
    showMode(kDecompiler);
    draw(3);
    std::vector<VA> fns;
    for (const auto& [va, fn] : g.program->functions()) if (fn.blocks.size() > 3 && fn.blocks.size() < 400) fns.push_back(va);
    std::vector<std::pair<RVA, std::string>> kept;
    size_t count = 0, pointers = 0;
    for (size_t i = 0; i < 60 && !fns.empty(); ++i) {
        const VA at = fns[(size_t)roll(0, (int)fns.size() - 1)];
        jumpTo(at);
        draw(2);
        if (g.selectedFuncVA != at || g.pseudocode.empty()) continue;
        if (std::any_of(kept.begin(), kept.end(), [&](auto& k) { return k.first == g.image->vaToRVA(at); })) continue;
        const std::string before = g.pseudocode;
        std::string want = before;
        std::set<std::string> keys;
        const auto vars = g.details.vars;
        for (size_t k = 0; k < vars.size(); ++k) {
            const auto& v = vars[k];
            if (!keys.insert(v.key).second) expect(false, "variables: two with the key " + v.key);
            const std::string name = "my_" + std::to_string(k) + (k % 3 ? "x" : "");
            if (k < 2) {
                key(ImGuiKey_Escape);
                jumpTo(at);
                renameFromView(v.shown, kDecompiler);
                draw(3);
                type(name);
                key(ImGuiKey_Enter);
                draw(2);
            } else expect(renameVariable(at, v.key, name).empty(), "variables: " + v.shown + " to " + name);
            want = swapped(want, v.shown, name);
            if (g.pseudocode != want) { expect(false, "variables: more changed than " + v.shown + " in " + g.program->nameForVA(at)); break; }
            ++count;
            const auto* now = variableNamed(name);
            expect(now && now->key == v.key && now->own == v.own && !variableNamed(v.shown), "variables: found under the new name");
            if (v.pointer && now) {
                switchType(name);
                expect(variableNamed(name) && !variableNamed(name)->pointer, "variables: no pointer any more");
                switchType(name);
                expect(g.pseudocode == want, "variables: a pointer again");
                ++pointers;
            }
        }
        if (vars.size() > 1) {
            const std::string own = vars[0].own, was = g.pseudocode;
            for (const std::string& bad : {std::string("my_1x"), std::string("int"), std::string("3x"), std::string("a b"), std::string("LABEL_2"), g.program->nameForVA(at)})
                expect(!renameVariable(at, vars[0].key, bad).empty() && g.pseudocode == was, "variables: " + bad + " is no name for one");
            expect(renameVariable(at, vars[1].key, own).empty() && variableNamed(own) && variableNamed(own)->key == vars[1].key, "variables: a name that is free");
            expect(renameVariable(at, vars[0].key, "").empty() && variableNamed(own)->key == vars[1].key && variableNamed(own + "_1"), "variables: its own name is taken, so it gets another");
            expect(renameVariable(at, vars[1].key, "my_1x").empty() && renameVariable(at, vars[0].key, "my_0").empty() && g.pseudocode == was, "variables: and back");
        }
        if (i % 2) for (const auto& v : vars) renameVariable(at, v.key, "");
        if (i % 2) expect(g.pseudocode == before, "variables: all as before");
        kept.push_back({g.image->vaToRVA(at), g.pseudocode});
    }
    std::string err;
    const std::string db = g_dir + "/variables.veldb";
    expect(saveDatabaseTo(db, err), "variables: saved " + err);
    load(db);
    showMode(kDecompiler);
    expect(!g.edits.empty() && !g.dirty, "variables: the database has them");
    const VA base = g.image->imageBase();
    for (int round = 0; round < 2; ++round) {
        for (const auto& [rva, text] : kept) {
            jumpTo(g.image->rvaToVA(rva));
            draw();
            if (!round) expect(g.pseudocode == text, "variables: the same after opening the database");
            else expect(tweaksOf(rva).names.empty() || variableNamed("my_0"), "variables: still there after a rebase");
        }
        if (!round) rebase(base + 0x10000000);
    }
    std::error_code ec;
    clearAll();
    std::filesystem::remove(db, ec);
    std::printf("  %zu variables renamed in %zu functions, %zu of them pointers\n", count, kept.size(), pointers);
}

static void unwinding(const std::string& path) {
    load(path);
    ready();
    if (!g.program) return;
    const auto need = [](bool ok, const std::string& what) { if (!ok) complain(("object unwinding: " + what).c_str()); };
    const auto text = [] { std::string t; for (size_t i = 0; i < g.pseudoRows.size(); ++i) t += pseudoLine((i64)i) + "\n"; return t; };
    const auto saved = [] { size_t n = 0; return std::string(ImGui::SaveIniSettingsToMemory(&n)); };
    need(viewSettings.unwinds, "it's off at the start");
    size_t with = 0, tried = 0;
    for (const auto& [va, fn] : g.program->functions()) {
        if (fn.insns.size() > 900 || with >= 12 || ++tried > 4000) continue;
        const std::string code = decomp::Decompiler(*g.program).decompile(fn);
        if (code.find("__wind\n") == std::string::npos) continue;
        ++with;
        jumpTo(va, true, true);
        showMode(kDecompiler);
        for (int k = 0; k < 400 && (g.selectedFuncVA != va || g.pseudocode.empty()); ++k) { draw(); Sleep(1); }
        const std::string on = text();
        need(on.find("__unwind") != std::string::npos, "a function with cleanup code doesn't show it");
        changeView(viewSettings.unwinds, false);
        draw(2);
        const std::string off = text();
        need(off.find("__wind") == std::string::npos && off.find("__unwind") == std::string::npos, "it's still shown after turning it off");
        need(saved().find("Unwinds=0") != std::string::npos, "the setting isn't saved");
        need(!tweaksOf(g.image->vaToRVA(va)).unwinds, "exports would still have it");
        changeView(viewSettings.unwinds, true);
        draw(2);
        need(text() == on, "another text after turning it on again");
        need(saved().find("Unwinds=1") != std::string::npos, "the setting isn't saved when it's on");
        for (const auto& [at, row] : g.details.places) if (row >= g.pseudoRows.size()) { need(false, "a line outside the text"); break; }
        need(viewSettings.untangle && tweaksOf(g.image->vaToRVA(va)).untangle, "obfuscated code isn't simplified at the start");
        changeView(viewSettings.untangle, false);
        draw(2);
        need(text() == on, "another text for a normal function when obfuscated code isn't simplified");
        need(saved().find("Untangle=0") != std::string::npos && !tweaksOf(g.image->vaToRVA(va)).untangle, "turning off the simplifying isn't saved");
        changeView(viewSettings.untangle, true);
        draw(2);
        need(text() == on && saved().find("Untangle=1") != std::string::npos, "turning the simplifying on again isn't saved");
    }
    std::printf("object unwinding: %zu functions with cleanup code\n", with);
}

static void threadsDialog() {
    const auto open = [](const std::string& n) { key(ImGuiKey_Escape); draw(2); g.openThreads = true; draw(3); type(n); key(ImGuiKey_Enter); draw(2); };
    const int all = threadsHere();
    const auto used = [] { load(g_files[0]); return (int)g.pool->size(); };
    expect(analysisSettings.threads == 0 && used() == std::max(2, all / 2), "threads: half of them");
    open("1");
    expect(analysisSettings.threads == 1 && used() == 1, "threads: one");
    open(std::to_string(all));
    expect(analysisSettings.threads == all && used() == all, "threads: all");
    for (const std::string& bad : {std::string("0"), std::to_string(all + 1), std::string("-3")}) {
        open(bad);
        expect(analysisSettings.threads == all && ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "threads: " + bad + " is too many or none");
    }
    size_t size = 0;
    const std::string ini = ImGui::SaveIniSettingsToMemory(&size);
    expect(ini.find("[Velocity][Analysis]\nThreads=" + std::to_string(all) + "\n") != std::string::npos, "threads: kept");
    analysisSettings.threads = 3;
    ImGui::LoadIniSettingsFromMemory(ini.c_str(), ini.size());
    expect(analysisSettings.threads == all, "threads: and read again");
    open(std::to_string(std::max(2, all / 2)));
    expect(analysisSettings.threads == 0, "threads: half again");
    key(ImGuiKey_Escape);
    draw(2);
}

static void mcpDialog() {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
#endif
    const auto open = [](const std::string& port) { key(ImGuiKey_Escape); draw(2); g.openMcp = true; draw(3); type(port); };
    const auto ask = [](const std::string& method) {
        std::atomic<bool> done{false};
        std::string got;
        const int port = mcpPort();
        std::thread t([&] { got = post(port, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":" + method + "}"); done = true; });
        while (!done) { draw(); Sleep(1); }
        t.join();
        return got;
    };
    int first = 21000 + (int)(processId() % 4000) * 8, second;
    const SOCKET one = take(first, false);
    second = first + 1;
    const SOCKET two = take(second, true);
    expect(!mcpPort(), "MCP: off until it is wanted");
    open(std::to_string(first));
    press(60);
    expect(mcpSettings.port == first && mcpPort() > first && (second != first + 1 || mcpPort() > second), "MCP: the next free port");
    expect(ask("\"ping\"").find("\"result\":{}") != std::string::npos, "MCP: ping");
    expect(ask("\"tools/call\",\"params\":{\"name\":\"server_health\"}").find("\\\"status\\\":\\\"ok\\\"") != std::string::npos, "MCP: health");
    press(60);
    expect(!mcpPort(), "MCP: Stop");
    closesocket(one);
    closesocket(two);
    for (int i = 0; i < 3; ++i) {
        press(60);
        expect(mcpPort() == first && !ask("\"tools/list\"").empty(), "MCP: Start again at the same port");
        press(60);
    }
    press(60);
    open(std::to_string(first + 1));
    press(60);
    expect(mcpPort() >= first + 1 && mcpSettings.port == first + 1, "MCP: Restart at another port");
    const int now = mcpPort();
    for (const char* bad : {"70000", "0", "-5", ""}) {
        open(bad);
        if (!*bad) key(ImGuiKey_Delete);
        press(60);
        expect(mcpPort() == now && mcpSettings.port == first + 1, std::string("MCP: \"") + bad + "\" is no port");
    }
    key(ImGuiKey_Escape);
    draw(2);
    expect(!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), "MCP: Escape closes the dialog");
    mcpSettings.autostart = true;
    const std::string kept = ImGui::SaveIniSettingsToMemory();
    mcpSettings = {};
    ImGui::LoadIniSettingsFromMemory(kept.c_str(), kept.size());
    expect(mcpSettings.port == first + 1 && mcpSettings.autostart, "MCP: settings are kept");
    mcpSettings.autostart = false;
    draw(2);
    clearAll();
    draw(2);
    expect(ask("\"tools/call\",\"params\":{\"name\":\"survey_binary\"}").find("No program is open") != std::string::npos, "MCP: nothing is open");
    stopMcp();
    draw();
}

static long g_debugged = 0;
static void monkey(int steps) {
    static const ImGuiKey kPlain[] = {ImGuiKey_Escape, ImGuiKey_Enter, ImGuiKey_Space, ImGuiKey_Tab, ImGuiKey_F5, ImGuiKey_G, ImGuiKey_N, ImGuiKey_X, ImGuiKey_H, ImGuiKey_A, ImGuiKey_F2, ImGuiKey_F4, ImGuiKey_F7, ImGuiKey_F8, ImGuiKey_F9, ImGuiKey_Pause, ImGuiKey_DownArrow,
                                      ImGuiKey_UpArrow, ImGuiKey_LeftArrow, ImGuiKey_RightArrow, ImGuiKey_PageDown, ImGuiKey_PageUp, ImGuiKey_Home, ImGuiKey_End, ImGuiKey_Backspace, ImGuiKey_Delete};
    static const ImGuiKey kCtrl[] = {ImGuiKey_A, ImGuiKey_C, ImGuiKey_S, ImGuiKey_G, ImGuiKey_F, ImGuiKey_X, ImGuiKey_O, ImGuiKey_W, ImGuiKey_Enter,
                                     ImGuiKey_T, ImGuiKey_I, ImGuiKey_B, ImGuiKey_D, ImGuiKey_U, ImGuiKey_F7, ImGuiKey_F2};
    static const ImGuiKey kAlt[] = {ImGuiKey_T, ImGuiKey_I, ImGuiKey_B, ImGuiKey_C, ImGuiKey_UpArrow, ImGuiKey_DownArrow, ImGuiKey_UpArrow, ImGuiKey_DownArrow};
    ImGuiIO& io = ImGui::GetIO();
    ImVec2 at(500, 500);
    int menu = 0;
    for (int i = 0; i < steps; ++i) {
        const int what = roll(0, 119);
        g_doing = "step " + std::to_string(i) + " action " + std::to_string(what);
        if (what >= 100) { work(); continue; }
        if (debug().state() != debugger::State::None && roll(0, 3) == 0) {
            static const ImGuiKey kDebug[] = {ImGuiKey_F7, ImGuiKey_F8, ImGuiKey_F8, ImGuiKey_F9, ImGuiKey_F2, ImGuiKey_F4, ImGuiKey_Pause};
            key(kDebug[roll(0, 6)], false);
            if (roll(0, 20) == 0) key(ImGuiKey_F7, true);
            if (roll(0, 60) == 0) debug().detach();
            if (debugStopped() && g.program) if (const auto va = localOf(debug().stop().address)) if (roll(0, 5) == 0) toggleBreakpoint(*va);
        }
        if (debuggerWorks() && roll(0, 40) == 0 && debug().state() == debugger::State::None) {
            static const wchar_t* const kWhat[] = {L"plain", L"values", L"beats", L"raising", L"hammer", L"says", L"breaking"};
            debugger::Launch l;
            l.path = std::filesystem::path(g_target).wstring();
            l.arguments = kWhat[roll(0, 6)];
            startDebugging(l);
            ++g_debugged;
        }
        ImVec2 p((float)roll(0, (int)g_size.x - 1), (float)roll(0, (int)g_size.y - 1));
        if (roll(0, 5) == 0) p.y = (float)roll(0, 60);
        if (menu > 0) { --menu; p = ImVec2(at.x + roll(5, 160), at.y + roll(3, 130)); }
        if (what < 40) { click(p, 0, roll(0, 4) == 0 ? 2 : 1); if (p.y < 30) { at = p; menu = 1; } }
        else if (what < 52) { click(p, 1); at = p; menu = 2; }
        else if (what < 58) {
            io.AddMousePosEvent(p.x, p.y);
            draw();
            io.AddMouseButtonEvent(0, true);
            for (int k = 0; k < 5; ++k) { io.AddMousePosEvent(p.x + roll(-300, 300), p.y + roll(-300, 300)); draw(); }
            io.AddMouseButtonEvent(0, false);
            draw();
        } else if (what < 64) {
            io.AddMousePosEvent(p.x, p.y);
            const ImGuiKey mod = roll(0, 1) ? ImGuiMod_Ctrl : ImGuiMod_Shift;
            const bool held = roll(0, 2) == 0;
            if (held) io.AddKeyEvent(mod, true);
            for (int k = roll(1, 6); k--;) { io.AddMouseWheelEvent(0, (float)roll(-3, 3)); draw(); }
            if (held) io.AddKeyEvent(mod, false);
            draw();
        } else if (what < 80) key(kPlain[roll(0, IM_ARRAYSIZE(kPlain) - 1)]);
        else if (what < 82) {
            if (roll(0, 3)) key(kAlt[roll(0, IM_ARRAYSIZE(kAlt) - 1)], false, roll(0, 2) == 0, true);
            else key((ImGuiKey)(ImGuiKey_0 + roll(0, 9)), true, false, true);
        } else if (what < 85) key(kCtrl[roll(0, IM_ARRAYSIZE(kCtrl) - 1)], true, roll(0, 3) == 0);
        else if (what < 86) key(roll(0, 1) ? ImGuiKey_F12 : ImGuiKey_F4, false, true);
        else if (what < 88) click(p, roll(3, 4));
        else if (what < 95) {
            static const char* const kWords[] = {"t_s", "start", "180001", "1890", "sub_", "Name::x", "zzz", "0", "%s%n", "10001990", "\"", "vector", "9 9", ";a note", "/another // ; one", ";", ";%s%n"};
            for (const char* c = kWords[roll(0, IM_ARRAYSIZE(kWords) - 1)]; *c; ++c) { io.AddInputCharacter(*c); if (roll(0, 2) == 0) draw(); }
            draw(2);
        } else if (what < 96) { g_size = ImVec2((float)roll(200, 2600), (float)roll(120, 1500)); draw(2); }
        else if (what < 97) { static const float kScales[] = {1, 1.25f, 1.5f, 2}; g_scale = kScales[roll(0, 3)]; draw(2); }
        else if (what < 98) { io.AddMousePosEvent(-FLT_MAX, -FLT_MAX); draw(roll(1, 60)); }
        else if (what < 99) {
            if (roll(0, 1)) g_close = true;
            else g_drop = g_files[roll(0, (int)g_files.size() - 1)];
            draw(2);
        }
        else reanalyze();
        if (!g.program && !g.analyzing.load() && roll(0, 6) == 0) openFile(g_files[roll(0, (int)g_files.size() - 1)], roll(0, 1) != 0);
        if (g.analyzing.load() && roll(0, 3)) while (g.analyzing.load()) { draw(); Sleep(1); }
    }
}

int main(int argc, char** argv) {
    if (argc < 3) { std::printf("usage: gui_check a.dll b.dll [seed] [steps]\n"); return 2; }
    std::setvbuf(stdout, nullptr, _IONBF, 0);
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
    useLargeStacks();
#endif
    const int seed = argc > 3 ? std::atoi(argv[3]) : 1, steps = argc > 4 ? std::atoi(argv[4]) : 3000;
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("velocity_gui_check_" + std::to_string(processId()) + "_" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    g_dir = dir.string();
    for (int i = 1; i <= 2; ++i) {
        const fs::path to = dir / ("file" + std::to_string(i) + ".dll");
        fs::copy_file(argv[i], to, fs::copy_options::overwrite_existing);
        g_files.push_back(to.string());
    }
    for (int i = 0; i < 2; ++i) if (const std::string pdb = velocity_dism::pdb::findFor(g_files[i]); !pdb.empty()) g_files.push_back(pdb);
    if (FILE* f = std::fopen((dir / "broken.dll").string().c_str(), "wb")) { std::fputs("MZ not a program", f); std::fclose(f); }
    g_files.push_back((dir / "broken.dll").string());

    if (debuggerWorks()) {
#ifdef _WIN32
        g_target = (dir / "target.exe").string();
        fs::copy_file(exeFolder() / "debugger_target.exe", g_target, fs::copy_options::overwrite_existing);
#else
        g_target = (dir / "target").string();
        fs::copy_file(exeFolder() / "debugger_target", g_target, fs::copy_options::overwrite_existing);
#endif
        g_files.push_back(g_target);
    }
    debugHooks.allowed = [](const debugger::Launch& l) { return l.process ? l.process == g_process : l.path == std::filesystem::path(g_target).wstring(); };
    debugHooks.processes = [] {
        std::vector<debugger::Process> all;
        for (int i = 0; i < 40; ++i) all.push_back({(u32)(1000 + i * 4), "other" + std::to_string(i % 7) + ".exe", i % 5 ? "C:\\somewhere\\other.exe" : "", i % 2 == 0, i % 3 != 0});
        return all;
    };

    fs::create_directories(dir / "plugins");
    setPluginFolder(dir / "plugins");
    place(lib("test_plugins/probe"), lib("probe"));
    place(lib("plugins/sig_maker"), lib("sig_maker"));
    fs::create_directories(dir / "others");
    for (const char* n : {"probe", "crash_load", "crash_event", "crash_unload", "refuses", "second"}) {
        const fs::path to = dir / "others" / lib(n);
        fs::copy_file(dir / "plugins" / lib("probe"), to);
        g_plugins.push_back(to);
    }
    g_plugins.push_back(dir / "broken.dll");

    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard | ImGuiConfigFlags_DockingEnable;
    io.ConfigWindowsMoveFromTitleBarOnly = true;
    io.ConfigErrorRecoveryEnableAssert = false;
    io.BackendFlags |= ImGuiBackendFlags_RendererHasTextures | ImGuiBackendFlags_RendererHasVtxOffset;
    ImGui::GetPlatformIO().Platform_SetClipboardTextFn = [](ImGuiContext*, const char*) {};
    ImGui::GetPlatformIO().Platform_GetClipboardTextFn = [](ImGuiContext*) { return "start"; };
    ImGui::GetCurrentContext()->ErrorCallback = [](ImGuiContext*, void*, const char* msg) { complain(msg); };
    setupTheme(1);
    addSettings();

    const auto finish = [&] {
        stopDebugger();
        stopPlugins();
        clearAll();
        if (g.bgThread.joinable()) g.bgThread.join();
        std::error_code ignored;
        fs::remove_all(dir, ignored);
        return g_errors.empty() ? 0 : 1;
    };
    if (seed < 0 && argc > 4) g_rng.seed((unsigned)steps);
    if (seed == -2) { g_doing = "following references"; for (int i = 0; i < 2; ++i) following(g_files[i]); return finish(); }
    if (seed == -9 && debuggerWorks()) { g_doing = "addresses of lines"; for (int i = 0; i < 2; ++i) lineAddresses(g_files[i]); return finish(); }
    if (seed == -8) { g_doing = "debugger"; debugging(); return finish(); }
    if (seed == -7) { g_doing = "made strings"; for (int i = 0; i < 2; ++i) madeStrings(g_files[i]); return finish(); }
    if (seed == -11) { g_doing = "labels"; for (int i = 0; i < 2; ++i) labels(g_files[i]); return finish(); }
    if (seed == -10) { g_doing = "object unwinding"; for (int i = 0; i < 2; ++i) unwinding(g_files[i]); return finish(); }
    if (seed == -6) { g_doing = "numbers"; for (int i = 0; i < 2; ++i) numbers(g_files[i]); return finish(); }
    if (seed == -5) { g_doing = "comments"; for (int i = 0; i < 2; ++i) comments(g_files[i]); return finish(); }
    if (seed == -4) { g_doing = "plugins"; for (int i = 0; i < 2; ++i) pluginChecks(g_files[i]); return finish(); }
    if (seed == -3) { g_doing = "strings and names"; for (int i = 0; i < 2; ++i) quotes(g_files[i]); return finish(); }
    if (seed == -1) { g_doing = "large functions"; large(g_files[0]); std::printf("  large functions done, %d complaints\n", (int)g_errors.size()); return finish(); }
    if (seed == 0) { g_doing = "long searches"; load(g_files[0]); draw(2); longSearches(); }
    if (seed == 1) {
        g_doing = "PDB";
        for (int i = 0; i < 2; ++i) pdbs(g_files[i], g_files[1 - i]);
        g_doing = "dropped files";
        for (int i = 0; i < 2; ++i) drops(g_files[i], g_files[1 - i]);
        g_doing = "following references";
        for (int i = 0; i < 2; ++i) following(g_files[i]);
        g_doing = "strings and names";
        for (int i = 0; i < 2; ++i) quotes(g_files[i]);
        g_doing = "debugger";
        debugging();
        g_doing = "addresses of lines";
        for (int i = 0; i < 2 && debuggerWorks(); ++i) lineAddresses(g_files[i]);
        g_doing = "made strings";
        for (int i = 0; i < 2; ++i) madeStrings(g_files[i]);
        g_doing = "labels";
        for (int i = 0; i < 2; ++i) labels(g_files[i]);
        g_doing = "numbers";
        for (int i = 0; i < 2; ++i) numbers(g_files[i]);
        g_doing = "comments";
        for (int i = 0; i < 2; ++i) comments(g_files[i]);
        g_doing = "plugins";
        for (int i = 0; i < 2; ++i) pluginChecks(g_files[i]);
        g_doing = "large functions";
        for (int i = 0; i < 2; ++i) large(g_files[i]);
        g_doing = "variables";
        for (int i = 0; i < 2; ++i) variables(g_files[i]);
        g_doing = "object unwinding";
        for (int i = 0; i < 2; ++i) unwinding(g_files[i]);
        g_doing = "threads";
        threadsDialog();
        g_doing = "MCP server";
        mcpDialog();
        clearAll();
        g_doing = "empty";
        tour();
        g_doing = "analyzing";
        g.analyzing.store(true);
        tour();
        g.analyzing.store(false);
        for (int i = 0; i < 2; ++i) {
            load(g_files[i]);
            g_doing = "file " + std::to_string(i + 1);
            tour();
            g_doing = "searches in file " + std::to_string(i + 1);
            searches();
            if (g.listing->rowCount() > 1000000) { longSearches(); load(g_files[i]); }
            for (const char* where : {"t_item", "t_switch"}) if (auto va = parseTarget(where)) { jumpTo(*va); tour(); }
            for (const auto& s : g.image->sections()) { g_doing = "section " + s.name; jumpTo(g.image->rvaToVA(s.rva)); tour(); }
        }
    }
    const long toured = g_frames;
    if (seed == 1) std::printf("  toured, %d complaints\n", (int)g_errors.size());
    g_shown.clear();
    g_loaded = g_popups = 0;
    g_places = g_named = 0;
    g_rng.seed(seed);
    mcpSettings.port = 25000 + (int)(processId() % 4000) * 8;
    std::string why;
    if (!startMcp(why)) complain(("MCP: " + why).c_str());
    g_talking = true;
    std::vector<std::thread> talkers;
    for (unsigned i = 0; i < 3; ++i) talkers.emplace_back(talk, (unsigned)seed * 10 + i);
    monkey(steps);
    while (g.analyzing.load()) { draw(); Sleep(1); }
    if (roll(0, 1)) clearAll();
    g_talking = false;
    g_port = 0;
    stopMcp();
    for (auto& t : talkers) t.join();
    if (!g_wrong.empty()) complain(("MCP: " + g_wrong).c_str());
    if (g.bgThread.joinable()) g.bgThread.join();
    stopDebugger();
    stopPlugins();
    int bad = 0;
    for (const auto& [msg, n] : g_errors) bad += n;
    std::error_code ignored;
    fs::remove_all(dir, ignored);
    std::printf("  %ld frames with a program, %ld with a menu or dialog, %zu functions seen, %zu places, %zu names\n", g_loaded, g_popups, g_shown.size(), g_places, g_named);
    std::printf("  %ld programs debugged\n", g_debugged);
    std::printf("  %ld answers through MCP, %ld times no\n", g_answers.load(), g_refused.load());
    std::printf("gui check: seed %d, %ld frames toured, %ld frames of random input, %d complaints\n", seed, toured, g_frames - toured, bad);
    return bad ? 1 : 0;
}
