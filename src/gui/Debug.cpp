#include "gui/Debug.h"
#include "debugger/Remote.h"
#include "disasm/Disassembler.h"
#include "gui/App.h"
#include "gui/Window.h"
#include "imgui_internal.h"
#ifdef _WIN32
#include <windows.h>
#endif
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <thread>

namespace velocity_dism::gui {

using namespace debugger;

DebugSettings debugSettings;
DebugHooks    debugHooks;

debugger::Debugger& debug() {
    static debugger::Debugger d;
    return d;
}

namespace {

#ifdef _WIN32
constexpr Format      kNative = Format::PE;
constexpr const char *kLoaded = "DLL", *kSystem = "Windows", *kPathHint = "Path of the .exe";
#else
constexpr Format      kNative = Format::Elf;
constexpr const char *kLoaded = "library", *kSystem = "Linux", *kPathHint = "Path of the program";
#endif

enum Page { kCode, kCalls, kPoints, kThreads, kModules, kMemory, kLog };

struct Shot {
    u64   changes = ~0ull, shown = 0;
    State state = State::None;
    Stop  stop;
    u32   thread = 0;
    double since = 0;
    std::vector<Thread>     threads;
    std::vector<Module>     modules;
    std::optional<Module>   program;
    std::optional<Registers> now, before;
    std::vector<Frame>      stack;
    std::vector<Breakpoint> points;
} g_shot;

struct Launching { char path[1024] = "", arguments[1024] = "", folder[1024] = ""; } g_launch;
std::string g_launchFor;

bool g_open = false, g_startOpen = false, g_attachOpen = false, g_editOpen = false;
int  g_page = kCode, g_raise = 0;
bool g_vectors = false;
std::map<i64, RowMark> g_lines;

struct Known {
    u64 changes = ~0ull, base = 0;
    const void* program = nullptr;
    std::map<u64, std::string> names, values;
    void check() {
        const VA at = g.image ? g.image->imageBase() : 0;
        if (changes == g_shot.changes && program == g.program.get() && base == at && names.size() < 20000 && values.size() < 20000) return;
        changes = g_shot.changes;
        program = g.program.get();
        base = at;
        names.clear();
        values.clear();
    }
} g_known;

struct Edit { enum What { Register, Bytes } what = Register; int index = 0; u64 at = 0; u32 thread = 0; std::string title; char text[256] = ""; std::string why; } g_edit;

u64 g_code = 0, g_memory = 0;
bool g_memoryShow = false, g_codeShow = false;

const char* const kNames64[] = {"RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP", "EFL"};
const char* const kNames32[] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "", "", "", "", "", "", "", "", "EIP", "EFL"};

std::string hex(u64 v, int digits = 0) {
    char b[32];
    std::snprintf(b, sizeof b, "%0*llX", digits, (unsigned long long)v);
    return b;
}
int digits() { return g_shot.now && !g_shot.now->x64 ? 8 : debug().x64() ? 16 : 8; }
int word() { return debug().x64() ? 8 : 4; }

#ifdef _WIN32
std::wstring wide(const std::string& s, UINT page = CP_UTF8) {
    std::wstring w(s.size(), L'\0');
    w.resize((size_t)std::max(0, MultiByteToWideChar(page, 0, s.c_str(), (int)s.size(), w.data(), (int)w.size())));
    return w;
}
std::string utf8(const std::wstring& w) {
    std::string s(w.size() * 3 + 1, '\0');
    s.resize((size_t)std::max(0, WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), (int)s.size(), nullptr, nullptr)));
    return s;
}
std::string pathUtf8(const std::string& path) { return utf8(wide(path, CP_ACP)); }
#else
std::wstring wide(const std::string& s) { return {s.begin(), s.end()}; }
std::string pathUtf8(const std::string& path) { return path; }
#endif

std::string lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string fileOf(const std::string& path) { return path.substr(path.find_last_of("\\/") + 1); }

std::string localName(VA va) {
    if (const analysis::Function* fn = g.program->functionContaining(va)) return fn->name + (va == fn->entry ? "" : "+" + hex(va - fn->entry));
    return g.program->refName(va);
}

std::string textAtLive(u64 at) {
    u8 b[128] = {};
    const size_t n = debug().read(at, b, sizeof b);
    size_t k = 0;
    while (k < n && b[k] >= 0x20 && b[k] < 0x7F) ++k;
    if (k >= 4 && (k == n || !b[k])) return "\"" + std::string((char*)b, std::min<size_t>(k, 80)) + "\"";
    std::string s;
    for (k = 0; k + 1 < n && b[k] >= 0x20 && b[k] < 0x7F && !b[k + 1]; k += 2) s += (char)b[k];
    return s.size() >= 4 ? "L\"" + s + "\"" : "";
}

std::string nameLive(u64 at) {
    g_known.check();
    const auto [it, fresh] = g_known.names.try_emplace(at);
    if (fresh) { const auto va = localOf(at); it->second = va ? localName(*va) : debug().nameOf(at); }
    return it->second;
}

void goTo(u64 at) {
    if (const auto va = localOf(at)) { jumpToCode(*va); return; }
    g_code = at;
    g_codeShow = true;
    g_page = kCode;
}

std::string callerName(u64 back) {
    std::string name = nameLive(back - 1);
    if (name.empty()) return name;
    const size_t plus = name.rfind('+');
    u64 by = 0;
    if (plus != std::string::npos) { by = std::strtoull(name.c_str() + plus + 1, nullptr, 16); name.resize(plus); }
    return name + "+" + hex(by + 1);
}

void goToCall(u64 back) {
    const auto va = localOf(back - 1);
    if (const analysis::Function* fn = va ? g.program->functionContaining(*va) : nullptr)
        for (const auto& i : fn->insns) if (i.address + i.length == *va + 1) { jumpToCode(i.address); return; }
    goTo(back);
}

void showMemory(u64 at) {
    g_memory = at;
    g_memoryShow = true;
    g_page = kMemory;
    g_open = true;
    ImGui::SetWindowFocus("Debugger");
}

void askEdit(Edit e) {
    g_edit = std::move(e);
    g_editOpen = true;
}

void editRegister(int index) {
    if (!g_shot.now || g_shot.state != State::Stopped) return;
    Edit e;
    e.index = index;
    e.thread = g_shot.thread;
    e.title = std::string("Change ") + (g_shot.now->x64 ? kNames64 : kNames32)[index];
    const u64 v = index < 16 ? g_shot.now->general[index] : index == kIp ? g_shot.now->ip : g_shot.now->flags;
    std::snprintf(e.text, sizeof e.text, "%llX", (unsigned long long)v);
    askEdit(std::move(e));
}

void editBytes(u64 at) {
    u8 b[8] = {};
    const size_t n = debug().read(at, b, sizeof b);
    if (!n) { g.status = "Nothing to read at " + hex(at); return; }
    Edit e;
    e.what = Edit::Bytes;
    e.at = at;
    e.title = "Change the bytes at " + hex(at);
    for (size_t i = 0; i < n; ++i) std::snprintf(e.text + i * 3, 4, "%02X ", b[i]);
    e.text[n * 3 - 1] = 0;
    askEdit(std::move(e));
}

void selectThread(u32 id) {
    g_shot.thread = id;
    g_shot.now = debug().registers(id);
    g_shot.before = g_shot.now;
    g_shot.stack = debug().stack(id);
    if (g_shot.now) goTo(g_shot.now->ip);
}

std::string reason(const Stop& s) {
    const std::string at = nameLive(s.address);
    const std::string where = at.empty() ? hex(s.address) : at;
    switch (s.why) {
        case Why::System:     return "Stopped before the program starts";
        case Why::Entry:      return "Stopped at the entry point, " + where;
        case Why::Attached:   return "Attached and stopped at " + where;
        case Why::Breakpoint: return "Breakpoint at " + where;
        case Why::Watch:      return "Memory " + s.text + " before " + where;
        case Why::Step:       return "Stopped at " + where;
        case Why::RunTo:      return "Reached " + where;
        case Why::Pause:      return "Paused at " + where;
        case Why::Exception:  return (s.last ? "Not handled by the program: " : "") + s.text + " at " + where;
        case Why::Code:       return "The program has a breakpoint of its own before " + where;
        default:              return "Stopped";
    }
}

void refresh() {
    Shot& s = g_shot;
    const u64 changes = debug().changes();
    if (changes == s.changes) return;
    s.changes = changes;
    const State was = s.state;
    s.state = debug().state();
    s.points = debug().breakpoints();
    s.program = debug().program();
    if (s.state != was) s.since = ImGui::GetTime();
    if (s.state == State::None) {
        if (was != State::None) {
            const auto code = debug().exitCode();
            g.status = code ? "The program ended with code " + std::to_string((i32)*code) : "Detached";
            g_page = kLog;
        }
        s.threads.clear(); s.modules.clear(); s.stack.clear();
        s.now.reset(); s.before.reset();
        s.shown = 0;
        return;
    }
    s.modules = debug().modules();
    if (s.state != State::Stopped) return;
    s.threads = debug().threads();
    s.stop = debug().stop();
    const bool fresh = s.stop.id != s.shown;
    if (fresh) { s.before = s.now; s.thread = s.stop.thread; s.shown = s.stop.id; }
    s.now = debug().registers(s.thread);
    s.stack = debug().stack(s.thread);
    if (!fresh) return;
    if (!s.before) s.before = s.now;
    g.status = reason(s.stop);
    const u64 ip = s.now ? s.now->ip : s.stop.address;
    g_code = ip;
    g_codeShow = true;
    if (const auto va = localOf(ip)) showStop(*va);
    else if (s.stop.why != Why::System) g_page = kCode;
}

bool settled() { return g_shot.state == State::Stopped || (g_shot.state == State::Running && ImGui::GetTime() - g_shot.since < 0.12 && g_shot.now); }

void computeLines() {
    g_lines.clear();
    if (!g.program || !g.listing || g.pseudocode.empty()) return;
    const analysis::Function* fn = g.program->function(g.selectedFuncVA);
    if (!fn) return;
    const auto put = [&](i64 row, const RowMark& m) {
        RowMark& r = g_lines[row];
        if (m.point && (!r.point || m.point == RowMark::On)) r.point = m.point;
    };
    const u64 size = g.image->imageSize();
    for (const Breakpoint& b : g_shot.points) {
        if (!b.at.module.empty() || (b.kind != Kind::Code && b.kind != Kind::Execute) || b.at.rva >= size) continue;
        const VA va = g.image->rvaToVA(b.at.rva);
        const RowMark m = debugMark(va);
        for (const u32 row : pseudocodeRowsOf(va)) put(row, m);
        if (va == fn->entry && g.details.body) put(g.details.head, m);
    }
    if (settled() && g_shot.now)
        if (const auto va = localOf(g_shot.now->ip)) if (const i64 row = rowOfStop(*va); row >= 0) g_lines[row].here = true;
}

bool head(const char* title, float& right, float& left, ImVec2& p, float& h) {
    p = ImGui::GetCursorScreenPos();
    const float w = ImGui::GetContentRegionAvail().x;
    h = std::floor(px(29));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(ImVec2(p.x, p.y + h - 1), ImVec2(p.x + w, p.y + h), col::kBorder);
    left = p.x + px(9);
    right = p.x + w - px(5);
    if (title) { textAt(dl, fonts.ui, 13, ImVec2(left, std::floor(p.y + h / 2) - px(7)), col::kText2, title); left += textWidth(fonts.ui, 13, title) + px(10); }
    return true;
}

void hint(const char* text) {
    const ImVec2 p = ImGui::GetCursorScreenPos(), room = ImGui::GetContentRegionAvail();
    const std::string s = fit(fonts.ui, 13, text, room.x - px(16));
    textAt(ImGui::GetWindowDrawList(), fonts.ui, 13, ImVec2(p.x + (room.x - textWidth(fonts.ui, 13, s)) / 2, p.y + px(18)), col::kDim, s);
}

struct Column { const char* title; float width; };

float columns(const std::vector<Column>& all) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  h = std::floor(px(20));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    float x = p.x + px(9);
    for (const Column& c : all) { textAt(dl, fonts.ui, 12, ImVec2(x, std::floor(p.y + (h - px(12)) / 2)), col::kFaint, c.title); x += px(c.width); }
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
    return h;
}

float rowTall() { return std::floor(px(20)); }

struct Cells {
    ImDrawList* dl;
    ImVec2 a, b;
    float x, y;
    Cells(ImVec2 min, ImVec2 max) : dl(ImGui::GetWindowDrawList()), a(min), b(max), x(min.x + px(9)), y(std::floor(min.y + (max.y - min.y - px(12)) / 2)) {}
    void put(const std::string& s, ImU32 color, float width = 0) {
        const float room = width ? px(width) - px(8) : b.x - x - px(4);
        if (room > px(6)) textAt(dl, fonts.mono, 12, ImVec2(x, y), color, fit(fonts.mono, 12, s, room));
        x += px(width);
    }
};

void copyEntry(const char* label, const std::string& text) { if (ImGui::MenuItem(label)) ImGui::SetClipboardText(text.c_str()); }

void addressEntries(u64 v, bool back = false) {
    u8 b = 0;
    const bool there = debug().read(v, &b, 1) == 1;
    const auto va = localOf(v);
    if (ImGui::MenuItem("Show in memory", nullptr, false, there)) showMemory(v);
    if (ImGui::MenuItem(va ? "Show in the program" : "Show as code", nullptr, false, there)) { if (back) goToCall(v); else goTo(v); }
}

ListState g_listCalls, g_listPoints, g_listThreads, g_listModules, g_listLog, g_listCode, g_listStack;

void drawCalls() {
    if (!settled()) { hint("The call stack is here when the program is stopped."); return; }
    columns({{"#", 34}, {"Address", 150}, {"Function", 0}});
    const auto& all = g_shot.stack;
    const ListHit hit = list("calls", g_listCalls, (ImS64)all.size(), rowTall(), ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const Frame& f = all[(size_t)i];
        if (over || i == g_listCalls.cursor) ImGui::GetWindowDrawList()->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        Cells c(a, b);
        c.put(std::to_string(i), i ? col::kDim : col::kGreen, 34);
        c.put(hex(f.ip, digits()), col::kText2, 150);
        const std::string n = i ? callerName(f.ip) : nameLive(f.ip);
        c.put((n.empty() ? "?" : n) + (f.guess ? "   (guessed)" : ""), localOf(f.ip) ? col::kText : col::kDim);
    });
    if (hit.clicked > 0) goToCall(all[(size_t)hit.clicked].ip); else if (!hit.clicked) goTo(all[0].ip);
    if (ImGui::BeginPopupContextItem("##menu")) {
        const ImS64 on = g_listCalls.menu;
        const bool ok = on >= 0 && on < (ImS64)all.size();
        if (ImGui::MenuItem("Run to here", nullptr, false, ok && on && g_shot.state == State::Stopped)) debug().runTo(all[(size_t)on].ip);
        if (ok) copyEntry("Copy address", hex(all[(size_t)on].ip));
        if (ImGui::MenuItem("Copy all")) {
            std::string s;
            for (const Frame& f : all) s += hex(f.ip, digits()) + "  " + (&f == all.data() ? nameLive(f.ip) : callerName(f.ip)) + "\r\n";
            ImGui::SetClipboardText(s.c_str());
        }
        ImGui::EndPopup();
    }
}

std::string pointPlace(const Breakpoint& b) {
    if (b.at.module.empty() && g.program && b.at.rva < g.image->imageSize()) return localName(g.image->rvaToVA(b.at.rva));
    if (b.at.module == "*") return hex(b.at.rva);
    if (b.address) if (const std::string n = nameLive(b.address); !n.empty()) return n;
    return (b.at.module.empty() ? "" : b.at.module + "+") + hex(b.at.rva);
}

const char* kindText(const Breakpoint& b) {
    switch (b.kind) {
        case Kind::Code:    return "Code";
        case Kind::Execute: return "Hardware";
        case Kind::Write:   return b.size == 1 ? "Write, 1 byte" : b.size == 2 ? "Write, 2 bytes" : b.size == 4 ? "Write, 4 bytes" : "Write, 8 bytes";
        default:            return b.size == 1 ? "Access, 1 byte" : b.size == 2 ? "Access, 2 bytes" : b.size == 4 ? "Access, 4 bytes" : "Access, 8 bytes";
    }
}

void pointsChanged(bool saved = true) { if (saved && g.program) g.dirty = true; }

void drawPoints() {
    const auto all = g_shot.points;
    if (all.empty()) { hint("No breakpoints. Press F2 on an instruction, or click left of it."); return; }
    columns({{"", 24}, {"Place", 260}, {"Kind", 120}, {"Hits", 60}, {"Now at", 0}});
    const ListHit hit = list("points", g_listPoints, (ImS64)all.size(), rowTall(), ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const Breakpoint& p = all[(size_t)i];
        if (over || i == g_listPoints.cursor) ImGui::GetWindowDrawList()->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        Cells c(a, b);
        drawMark(c.dl, ImVec2(c.x + px(4), (a.y + b.y) / 2), px(4), {!p.enabled ? RowMark::Off : g_shot.state != State::None && !p.address ? RowMark::Waiting : RowMark::On, false});
        c.x += px(24);
        c.put(pointPlace(p), p.enabled ? col::kText : col::kDim, 260);
        c.put(kindText(p), col::kText2, 120);
        c.put(counted((size_t)p.hits), p.hits ? col::kCyan : col::kFaint, 60);
        c.put(!p.problem.empty() ? p.problem : p.address ? hex(p.address, digits()) : g_shot.state == State::None ? "" : "Not loaded yet", !p.problem.empty() ? col::kRed : col::kDim);
        if (over && ImGui::IsMouseClicked(ImGuiMouseButton_Left) && ImGui::GetIO().MousePos.x < a.x + px(26)) { debug().enable(p.id, !p.enabled); pointsChanged(); }
    });
    const auto go = [&](const Breakpoint& p) {
        if (p.at.module.empty() && g.program && p.at.rva < g.image->imageSize()) jumpToCode(g.image->rvaToVA(p.at.rva));
        else if (p.address) goTo(p.address);
    };
    if (hit.clicked >= 0 && ImGui::GetIO().MousePos.x > ImGui::GetWindowPos().x + px(26)) go(all[(size_t)hit.clicked]);
    if (ImGui::IsWindowFocused() && ImGui::IsKeyPressed(ImGuiKey_Delete, false) && g_listPoints.cursor >= 0 && g_listPoints.cursor < (ImS64)all.size()) { debug().remove(all[(size_t)g_listPoints.cursor].id); pointsChanged(); }
    if (ImGui::BeginPopupContextItem("##menu")) {
        const ImS64 on = g_listPoints.menu;
        if (on >= 0 && on < (ImS64)all.size()) {
            const Breakpoint& p = all[(size_t)on];
            if (ImGui::MenuItem("Go to")) go(p);
            if (ImGui::MenuItem(p.enabled ? "Disable" : "Enable")) { debug().enable(p.id, !p.enabled); pointsChanged(); }
            if (ImGui::MenuItem("Remove", "Del")) { debug().remove(p.id); pointsChanged(); }
            ImGui::Separator();
        }
        if (ImGui::MenuItem("Enable all")) { for (const auto& p : all) debug().enable(p.id, true); pointsChanged(); }
        if (ImGui::MenuItem("Disable all")) { for (const auto& p : all) debug().enable(p.id, false); pointsChanged(); }
        if (ImGui::MenuItem("Remove all")) { debug().setBreakpoints({}); pointsChanged(); }
        ImGui::EndPopup();
    }
}

void drawThreads() {
    if (!settled()) { hint("The threads are here when the program is stopped."); return; }
    columns({{"", 22}, {"Thread", 70}, {"Now at", 330}, {"Name", 160}, {"Started at", 0}});
    const auto& all = g_shot.threads;
    const ListHit hit = list("threads", g_listThreads, (ImS64)all.size(), rowTall(), ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const Thread& t = all[(size_t)i];
        if (over || t.id == g_shot.thread) ImGui::GetWindowDrawList()->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        Cells c(a, b);
        if (t.id == g_shot.thread) drawMark(c.dl, ImVec2(c.x + px(4), (a.y + b.y) / 2), px(4), {RowMark::None, true});
        c.x += px(22);
        c.put(std::to_string(t.id), t.current ? col::kGreen : col::kText2, 70);
        const std::string at = nameLive(t.ip);
        c.put(at.empty() ? hex(t.ip) : at, localOf(t.ip) ? col::kText : col::kDim, 330);
        c.put(t.name.empty() ? t.main ? "Main thread" : "" : t.name, t.name.empty() ? col::kFaint : col::kText2, 160);
        const std::string from = nameLive(t.start);
        c.put(!t.start ? "" : from.empty() ? hex(t.start) : from, col::kDim);
    });
    if (hit.clicked >= 0 && g_shot.state == State::Stopped) selectThread(all[(size_t)hit.clicked].id);
}

void drawModules() {
    const auto& all = g_shot.modules;
    if (all.empty()) { hint("The loaded files are here while a program runs."); return; }
    columns({{"Base", 150}, {"Size", 90}, {"Name", 220}, {"File", 0}});
    list("modules", g_listModules, (ImS64)all.size(), rowTall(), ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const Module& m = all[(size_t)i];
        if (over || i == g_listModules.cursor) ImGui::GetWindowDrawList()->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        Cells c(a, b);
        c.put(hex(m.base, digits()), col::kText2, 150);
        c.put(hex(m.size), col::kDim, 90);
        c.put(m.name, m.program ? col::kGreen : col::kText, 220);
        c.put(m.path, col::kDim);
    });
    if (ImGui::BeginPopupContextItem("##menu")) {
        const ImS64 on = g_listModules.menu;
        if (on >= 0 && on < (ImS64)all.size()) {
            const Module m = all[(size_t)on];
            if (ImGui::MenuItem("This is the open program", nullptr, m.program, g.program != nullptr)) debug().setProgram(m.base);
            if (ImGui::MenuItem("Show in memory")) showMemory(m.base);
            if (m.entry && ImGui::MenuItem("Go to its entry point")) goTo(m.entry);
            ImGui::Separator();
            copyEntry("Copy base", hex(m.base));
            copyEntry("Copy path", m.path);
        } else ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

struct LiveRow { u64 at = 0; int size = 0; std::string text, note; };

std::vector<LiveRow> disassembleLive(u64 at) {
    std::vector<LiveRow> out;
    const disasm::Disassembler dis(debug().x64() ? Bitness::Bits64 : Bitness::Bits32);
    std::vector<u8> b(4096 + 128);
    u64 from = at;
    for (u64 back = 128; back > 0 && from == at; back -= 1) {
        if (back > at || debug().read(at - back, b.data(), (size_t)back) != back) continue;
        size_t k = 0;
        for (disasm::Instruction i; k < back && dis.decode(at - back + k, b.data() + k, (size_t)back - k, i);) k += i.length;
        if (k == back) from = at - back;
    }
    const size_t n = debug().read(from, b.data(), b.size());
    for (size_t k = 0; k < n && out.size() < 700;) {
        disasm::Instruction i;
        LiveRow r;
        r.at = from + k;
        if (!dis.decode(r.at, b.data() + k, n - k, i)) {
            if (n - k < 16) break;
            r.size = 1;
            r.text = "db " + hex(b[k], 2) + "h";
        } else {
            r.size = i.length;
            r.text = dis.format(i);
            if (i.hasTarget) r.note = nameLive(i.target);
        }
        k += (size_t)r.size;
        out.push_back(std::move(r));
    }
    return out;
}

void drawCode() {
    static std::vector<LiveRow> rows;
    static u64 of = 0, version = 0;
    if (g_shot.state == State::None) { hint("Start a program with F9 or attach to one."); return; }
    if (!g_code) { hint("The code that runs is here when the program is stopped."); return; }
    if (of != g_code || (version != g_shot.changes && settled())) {
        const bool inside = std::any_of(rows.begin(), rows.end(), [](const LiveRow& r) { return r.at == g_code; });
        const u64 anchor = inside && of && std::exchange(version, g_shot.changes) ? of : g_code;
        rows = disassembleLive(anchor);
        if (std::none_of(rows.begin(), rows.end(), [](const LiveRow& r) { return r.at == g_code; })) rows = disassembleLive(g_code);
        of = anchor;
        if (anchor != g_code) of = g_code;
        version = g_shot.changes;
    }
    if (rows.empty()) { hint("There is nothing to read at this address."); return; }
    const ImVec2 room = ImGui::GetContentRegionAvail();
    const float tall = rowTall();
    if (std::exchange(g_codeShow, false))
        for (size_t i = 0; i < rows.size(); ++i)
            if (rows[i].at == g_code) { g_listCode.cursor = (ImS64)i; listShow(g_listCode, (ImS64)i, std::max<ImS64>(1, (ImS64)(room.y / tall))); }
    const Pen pen{ImGui::GetWindowDrawList(), fonts.mono, px(12), textWidth(fonts.mono, 12, "0")};
    const u64 ip = g_shot.now && settled() ? g_shot.now->ip : 0;
    std::map<u64, const Breakpoint*> points;
    for (const Breakpoint& b : g_shot.points) if (b.address && (b.kind == Kind::Code || b.kind == Kind::Execute)) points[b.address] = &b;
    const auto toggle = [&](u64 at) {
        if (const auto va = localOf(at)) { toggleBreakpoint(*va); return; }
        if (const auto p = points.find(at); p != points.end()) { debug().remove(p->second->id); return; }
        std::string err;
        if (const auto place = debug().placeOf(at); place && !debug().add(*place, Kind::Code, 1, err)) g.status = err;
    };
    const ListHit hit = list("code", g_listCode, (ImS64)rows.size(), tall, room, [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const LiveRow& r = rows[(size_t)i];
        const auto p = points.find(r.at);
        const RowMark mark{p == points.end() ? RowMark::None : p->second->enabled ? RowMark::On : RowMark::Off, r.at == ip};
        if (over || i == g_listCode.cursor) pen.dl->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        if (const ImU32 tint = markColor(mark)) pen.dl->AddRectFilled(a, b, tint);
        Cells c(a, b);
        drawMark(pen.dl, ImVec2(c.x + px(3), (a.y + b.y) / 2), px(4), mark);
        c.x += px(16);
        c.put(hex(r.at, digits()), col::kDim, 136);
        const Line line(r.text);
        drawAsm(pen, ImVec2(c.x, c.y), line, 0, {});
        if (!r.note.empty()) { c.x += std::max(px(300), (line.s.size() + 3) * pen.cw); c.put("; " + r.note, col::kComment); }
        if (over && ImGui::IsMouseClicked(ImGuiMouseButton_Left) && ImGui::GetIO().MousePos.x < a.x + px(22)) toggle(r.at);
    });
    if (hit.opened >= 0) if (const auto va = localOf(rows[(size_t)hit.opened].at)) jumpToCode(*va);
    const ImS64 on = ImGui::IsPopupOpen("##menu") || ImGui::IsMouseClicked(ImGuiMouseButton_Right) ? g_listCode.menu : g_listCode.cursor;
    if (ImGui::IsWindowFocused() && ImGui::IsKeyPressed(ImGuiKey_F2, false) && on >= 0 && on < (ImS64)rows.size()) toggle(rows[(size_t)on].at);
    if (ImGui::BeginPopupContextItem("##menu")) {
        if (on >= 0 && on < (ImS64)rows.size()) {
            const u64 at = rows[(size_t)on].at;
            const bool still = g_shot.state == State::Stopped;
            if (ImGui::MenuItem("Toggle breakpoint", "F2")) toggle(at);
            if (ImGui::MenuItem("Run to here", nullptr, false, still)) debug().runTo(at);
            if (ImGui::MenuItem("Continue from here instead", nullptr, false, still)) { std::string err; if (!debug().setRegister(g_shot.thread, kIp, at, err)) g.status = err; }
            ImGui::Separator();
            if (localOf(at) && ImGui::MenuItem("Show in the program")) goTo(at);
            if (ImGui::MenuItem("Show in memory")) showMemory(at);
            copyEntry("Copy address", hex(at));
        } else ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void drawMemory() {
    static CodeView view(CodeView::Syntax::Hex);
    static int  bits = 0;
    static char where[128] = "";
    static std::string why;
    if (g_shot.state == State::None) { hint("The memory is here while a program runs."); return; }
    const int now = debug().x64() ? 64 : 32;
    if (std::exchange(bits, now) != now) {
        view.setContent(now == 64 ? i64(1) << 43 : i64(1) << 28, [](i64 r) {
            u8 b[16];
            const u64 at = (u64)r << 4;
            const size_t n = debug().read(at, b, 16);
            std::string s = hex(at, digits()), text;
            char c[8];
            for (size_t i = 0; i < 16; ++i) {
                std::snprintf(c, sizeof c, i < n ? " %02X" : " ??", i < n ? b[i] : 0);
                s += c;
                text += i >= n ? ' ' : b[i] >= 0x20 && b[i] < 0x7F ? (char)b[i] : '.';
            }
            return s + "   " + text;
        });
        g_memoryShow = g_memory != 0;
        if (!g_memory && g_shot.now) { g_memory = g_shot.now->general[kSp]; g_memoryShow = true; }
    }
    {
        FontScope f(fonts.mono, 12);
        ImGui::SetCursorPos(ImVec2(ImGui::GetCursorPosX() + px(8), ImGui::GetCursorPosY() + px(4)));
        ImGui::SetNextItemWidth(std::min(px(340), ImGui::GetContentRegionAvail().x - px(16)));
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(8), px(4)));
        if (ImGui::InputTextWithHint("##where", "Address, register or name, like rsp+20", where, sizeof where, ImGuiInputTextFlags_EnterReturnsTrue)) {
            const auto at = parseLive(where);
            why = at ? "" : "That isn't an address";
            if (at) { g_memory = *at; g_memoryShow = true; }
        }
        ImGui::PopStyleVar();
    }
    if (!why.empty()) { ImGui::SameLine(0, px(10)); ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(col::kRed), "%s", why.c_str()); }
    ImGui::Dummy(ImVec2(0, px(4)));
    FontScope f(fonts.mono, 12);
    if (std::exchange(g_memoryShow, false)) view.scrollTo((i64)(g_memory >> 4));
    view.setGlow([](i64 r) -> std::pair<int, int> {
        if ((u64)r != g_memory >> 4) return {0, 0};
        const int k = (int)(g_memory & 15), from = digits() + 1 + k * 3;
        return {from, from + 2};
    });
    const auto byteAt = [](i64 row, int column) { return ((u64)row << 4) + (u64)std::clamp((column - digits() - 1) / 3, 0, 15); };
    view.setMenu([&] {
        const auto [row, column] = view.picked();
        const u64 at = byteAt(row, column);
        ImGui::Separator();
        if (ImGui::MenuItem("Change bytes...", "Double click")) editBytes(at);
        u64 to = 0;
        const bool points = debug().read(at, &to, (size_t)word()) == (size_t)word();
        if (ImGui::MenuItem(("Go to " + hex(to)).c_str(), nullptr, false, points && to)) { g_memory = to; g_memoryShow = true; }
        if (ImGui::BeginMenu("Stop when it's written")) { for (int n : {1, 2, 4, 8}) if (ImGui::MenuItem((std::to_string(n) + (n == 1 ? " byte" : " bytes")).c_str())) { std::string err; if (const auto place = debug().placeOf(at); place && !debug().add(*place, Kind::Write, n, err)) g.status = err; else pointsChanged(); } ImGui::EndMenu(); }
        if (ImGui::BeginMenu("Stop when it's read or written")) { for (int n : {1, 2, 4, 8}) if (ImGui::MenuItem((std::to_string(n) + (n == 1 ? " byte" : " bytes")).c_str())) { std::string err; if (const auto place = debug().placeOf(at); place && !debug().add(*place, Kind::Access, n, err)) g.status = err; else pointsChanged(); } ImGui::EndMenu(); }
        copyEntry("Copy address", hex(at));
        if (localOf(at) && ImGui::MenuItem("Show in the program")) goTo(at);
    });
    const auto ev = view.draw("memory");
    if (!ev.message.empty()) g.status = ev.message;
    if (ev.action == CodeView::Action::Jump) editBytes(byteAt(ev.row, ev.index));
}

void drawLog() {
    static size_t seen = 0;
    static std::vector<std::string> lines;
    if (const size_t n = debug().logged(); n != seen) { seen = n; lines = debug().log(0); g_listLog.top = (ImS64)lines.size(); }
    const bool talks = debug().console();
    if (lines.empty() && !talks) { hint("Loaded files, exceptions and the program's debug texts show up here."); return; }
    ImVec2 room = ImGui::GetContentRegionAvail();
    const float bar = std::floor(px(30));
    if (talks) room.y = std::max(px(20), room.y - bar);
    list("log", g_listLog, (ImS64)lines.size(), rowTall(), room, [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        const std::string& s = lines[(size_t)i];
        if (over || i == g_listLog.cursor) ImGui::GetWindowDrawList()->AddRectFilled(a, b, over ? col::kHeader : col::kSelect);
        Cells(a, b).put(s, s.rfind("Program: ", 0) == 0 ? col::kGreen : s.rfind("Loaded ", 0) == 0 || s.rfind("Unloaded ", 0) == 0 ? col::kDim : col::kText);
    });
    if (ImGui::BeginPopupContextItem("##menu")) {
        const ImS64 on = g_listLog.menu;
        if (on >= 0 && on < (ImS64)lines.size()) copyEntry("Copy", lines[(size_t)on]);
        if (ImGui::MenuItem("Copy all")) { std::string s; for (const auto& l : lines) s += l + "\r\n"; ImGui::SetClipboardText(s.c_str()); }
        if (ImGui::MenuItem("Clear")) debug().clearLog();
        ImGui::EndPopup();
    }
    if (!talks) return;
    static char typed[1024] = "";
    static bool again = false;
    FontScope f(fonts.mono, 12);
    ImGui::SetCursorPos(ImVec2(ImGui::GetCursorPosX() + px(8), ImGui::GetCursorPosY() + px(3)));
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - px(8));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(8), px(4)));
    if (std::exchange(again, false)) ImGui::SetKeyboardFocusHere();
    if (ImGui::InputTextWithHint("##typed", "Type here and press Enter to send a line to the program", typed, sizeof typed, ImGuiInputTextFlags_EnterReturnsTrue)) {
        debug().type(typed);
        typed[0] = 0;
        again = true;
    }
    ImGui::PopStyleVar();
}

void drawMain() {
    static const char* const kTabs[] = {"Code", "Call stack", "Breakpoints", "Threads", "Files", "Memory", "Log"};
    ImVec2 p;
    float left, right, h;
    head(nullptr, right, left, p, h);
    const float mid = std::floor(p.y + h / 2), bh = std::floor(px(23)), by = std::floor(mid - bh / 2);
    const State s = g_shot.state;
    const bool still = s == State::Stopped, runs = s == State::Running && !settled();
    float x = p.x + px(6);
    const auto button = [&](const char* id, Icon icon, bool on, const char* tip) {
        ImGui::SetCursorScreenPos(ImVec2(x, by));
        const bool hit = iconButton(id, icon, ImVec2(px(24), bh), on, tip);
        x += px(26);
        return hit;
    };
    if (button("go", Icon::Play, s != State::Running, s == State::None ? "Start (F9)" : "Continue (F9)")) { if (s == State::None) g_startOpen = true; else debug().go(Go::Continue, g_shot.thread); }
    if (button("pause", Icon::Pause, runs, "Pause")) debug().pause();
    if (button("stop", Icon::Stop, s != State::None, "End the program (Ctrl+F2)")) debug().kill();
    x += px(6);
    if (button("into", Icon::Into, still, "Step into (F7)")) stepLine(Go::Into);
    if (button("over", Icon::Over, still, "Step over (F8)")) stepLine(Go::Over);
    if (button("out", Icon::Out, still, "Run until the function returns (Ctrl+F7)")) debug().go(Go::Out, g_shot.thread);
    x += px(8);
    ImGui::SetCursorScreenPos(ImVec2(right - px(20), by));
    if (iconButton("close", Icon::Close, ImVec2(px(20), bh), true, "Hide this panel")) g_open = false;
    const std::string what = s == State::None ? "Nothing is being debugged" : runs ? "Running, process " + std::to_string(debug().process()) : reason(g_shot.stop);
    textAt(ImGui::GetWindowDrawList(), fonts.mono, 12, ImVec2(x, mid - px(6)), still ? g_shot.stop.why == Why::Exception ? col::kRed : col::kOrange : runs ? col::kGreen : col::kDim, fit(fonts.mono, 12, what, right - px(28) - x));
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
    tabStrip("pages", kTabs, 7, g_page);
    ImGui::PushID(g_page);
    switch (g_page) {
        case kCode: drawCode(); break;
        case kCalls: drawCalls(); break;
        case kPoints: drawPoints(); break;
        case kThreads: drawThreads(); break;
        case kModules: drawModules(); break;
        case kMemory: drawMemory(); break;
        default: drawLog(); break;
    }
    ImGui::PopID();
}

void registerRow(int index, float w) {
    const Registers& r = *g_shot.now;
    const Registers& old = g_shot.before ? *g_shot.before : r;
    const auto value = [&](const Registers& x) { return index < 16 ? x.general[index] : index == kIp ? x.ip : (u64)x.flags; };
    const u64 v = value(r);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float  h = std::floor(px(18));
    ImGui::PushID(index);
    ImGui::InvisibleButton("reg", ImVec2(w, h), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    const bool over = ImGui::IsItemHovered();
    if (over && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) editRegister(index);
    if (over) ImGui::GetWindowDrawList()->AddRectFilled(p, ImVec2(p.x + w, p.y + h), col::kHeader);
    Cells c(p, ImVec2(p.x + w, p.y + h));
    c.put((r.x64 ? kNames64 : kNames32)[index], col::kCyan, 34);
    c.put(hex(v, index == kFlags ? 8 : r.x64 ? 16 : 8), v != value(old) ? col::kRed : col::kText, r.x64 ? 126.f : 70.f);
    if (index != kFlags) c.put(describe(v), col::kDim);
    if (over && index != kFlags && !ImGui::IsPopupOpen("##menu")) if (const std::string d = describe(v); !d.empty()) { ImGui::BeginTooltip(); ImGui::PushFont(fonts.mono, 12); ImGui::TextUnformatted((hex(v) + "  " + std::to_string((i64)v) + "\n" + d).c_str()); ImGui::PopFont(); ImGui::EndTooltip(); }
    if (ImGui::BeginPopupContextItem("##menu")) {
        if (ImGui::MenuItem("Change...", "Double click", false, g_shot.state == State::Stopped)) editRegister(index);
        copyEntry("Copy", hex(v));
        if (index != kFlags) { ImGui::Separator(); addressEntries(v); }
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

void drawFlags(float w) {
    static const struct { const char* name; int bit; const char* about; } kFlagBits[] = {
        {"CF", 0, "Carry"}, {"PF", 2, "Parity"}, {"AF", 4, "Auxiliary carry"}, {"ZF", 6, "Zero"}, {"SF", 7, "Sign"}, {"DF", 10, "Direction"}, {"OF", 11, "Overflow"}};
    const u32 now = g_shot.now->flags, old = g_shot.before ? g_shot.before->flags : now;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float h = std::floor(px(22)), cell = std::floor((w - px(12)) / 7);
    for (int i = 0; i < 7; ++i) {
        const auto& f = kFlagBits[i];
        const ImVec2 a(p.x + px(6) + cell * i, p.y + px(2)), b(a.x + cell - px(3), p.y + h - px(2));
        ImGui::SetCursorScreenPos(a);
        ImGui::PushID(100 + i);
        const bool hit = ImGui::InvisibleButton("flag", ImVec2(std::max(1.0f, b.x - a.x), b.y - a.y)), over = ImGui::IsItemHovered();
        ImGui::PopID();
        const bool on = now >> f.bit & 1, fresh = (now ^ old) >> f.bit & 1;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(a, b, on ? col::kSelect : over ? col::kHeader : col::kBack, px(3));
        dl->AddRect(a, b, over ? col::kAccent : col::kBorder, px(3));
        textAt(dl, fonts.mono, 11, ImVec2((a.x + b.x - textWidth(fonts.mono, 11, f.name)) / 2, std::floor((a.y + b.y) / 2 - px(5.5f))), fresh ? col::kRed : on ? col::kText : col::kFaint, f.name);
        if (over) ImGui::SetTooltip("%s: %d. Click to change it", f.about, (int)on);
        std::string err;
        if (hit && !debug().setRegister(g_shot.thread, kFlags, now ^ 1u << f.bit, err)) g.status = err;
    }
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
}

void drawStack() {
    const u64 sp = g_shot.now->general[kSp];
    const int size = word(), before = 32, count = 4096;
    static u64 shownFor = 0;
    if (std::exchange(shownFor, sp) != sp) { g_listStack.top = before - 1; g_listStack.cursor = -1; }
    const ImVec2 room = ImGui::GetContentRegionAvail();
    std::map<u64, size_t> returns;
    for (size_t i = 1; i < g_shot.stack.size(); ++i) returns[g_shot.stack[i].slot] = i;
    const auto valueAt = [&](ImS64 i, u64& at, u64& v) { at = sp + (u64)((i64)(i - before) * size); v = 0; return debug().read(at, &v, (size_t)size) == (size_t)size; };
    const ListHit hit = list("stack", g_listStack, count, std::floor(px(18)), room, [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
        u64 at, v;
        const bool there = valueAt(i, at, v);
        if (over) ImGui::GetWindowDrawList()->AddRectFilled(a, b, col::kHeader);
        if (i == before) ImGui::GetWindowDrawList()->AddRectFilled(a, b, col::kSelect);
        Cells c(a, b);
        char off[16];
        std::snprintf(off, sizeof off, "%c%llX", i < before ? '-' : '+', (unsigned long long)std::llabs((long long)(i - before) * size));
        c.put(off, i == before ? col::kGreen : i < before ? col::kFaint : col::kCyan, 46);
        c.put(there ? hex(v, size * 2) : "?", i < before ? col::kDim : col::kText, size == 8 ? 126.f : 70.f);
        if (!there) return;
        const auto r = returns.find(at);
        c.put(r != returns.end() ? "return to " + callerName(v) : describe(v), r != returns.end() ? col::kOrange : col::kDim);
    });
    if (hit.opened >= 0 || (hit.hovered >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))) { u64 at, v; if (valueAt(hit.opened >= 0 ? hit.opened : hit.hovered, at, v)) editBytes(at); }
    if (ImGui::BeginPopupContextItem("##menu")) {
        u64 at = 0, v = 0;
        if (g_listStack.menu >= 0 && valueAt(g_listStack.menu, at, v)) {
            if (ImGui::MenuItem("Change bytes...", "Double click")) editBytes(at);
            copyEntry("Copy value", hex(v));
            copyEntry("Copy address", hex(at));
            ImGui::Separator();
            addressEntries(v, returns.count(at) != 0);
        } else ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void drawRegisters() {
    ImVec2 p;
    float left, right, h;
    head("Registers", right, left, p, h);
    if (g_shot.now && settled()) textAt(ImGui::GetWindowDrawList(), fonts.mono, 12, ImVec2(left, std::floor(p.y + h / 2) - px(6)), col::kDim, "thread " + std::to_string(g_shot.thread));
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
    if (!g_shot.now || !settled()) { hint("The registers are here when the program is stopped."); return; }
    ImGui::Dummy(ImVec2(0, px(3)));
    const float w = ImGui::GetContentRegionAvail().x;
    ImGui::BeginDisabled(g_shot.state != State::Stopped);
    static const int kOrder64[] = {0, 3, 1, 2, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15, kIp, kFlags};
    static const int kOrder32[] = {0, 3, 1, 2, 6, 7, 5, 4, kIp, kFlags};
    if (g_shot.now->x64) for (const int i : kOrder64) registerRow(i, w); else for (const int i : kOrder32) registerRow(i, w);
    drawFlags(w);
    const ImVec2 v = ImGui::GetCursorScreenPos();
    const float vh = std::floor(px(21));
    if (ImGui::InvisibleButton("vectors", ImVec2(w, vh))) g_vectors = !g_vectors;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImU32 color = ImGui::IsItemHovered() ? col::kText : col::kText2;
    drawIcon(dl, g_vectors ? Icon::ChevronDown : Icon::ChevronRight, ImVec2(v.x + px(14), v.y + vh / 2), 7, color);
    textAt(dl, fonts.ui, 12.5f, ImVec2(v.x + px(24), v.y + px(4)), color, "XMM registers");
    if (g_vectors)
        for (int i = 0; i < (g_shot.now->x64 ? 16 : 8); ++i) {
            const ImVec2 a = ImGui::GetCursorScreenPos();
            const float rh = std::floor(px(17));
            ImGui::PushID(200 + i);
            ImGui::InvisibleButton("xmm", ImVec2(w, rh), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
            const u8* b = g_shot.now->vectors[i];
            const bool fresh = g_shot.before && std::memcmp(b, g_shot.before->vectors[i], 16) != 0;
            float f[4];
            double d[2];
            std::memcpy(f, b, 16);
            std::memcpy(d, b, 16);
            std::string whole;
            for (int k = 15; k >= 0; --k) whole += hex(b[k], 2) + (k == 8 ? " " : "");
            Cells c(a, ImVec2(a.x + w, a.y + rh));
            c.put("XMM" + std::to_string(i), col::kCyan, 46);
            c.put(whole, fresh ? col::kRed : col::kText);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("float  %g  %g  %g  %g\ndouble  %g  %g", f[0], f[1], f[2], f[3], d[0], d[1]);
            if (ImGui::BeginPopupContextItem("##menu")) { copyEntry("Copy", whole); ImGui::EndPopup(); }
            ImGui::PopID();
        }
    const ImVec2 s = ImGui::GetCursorScreenPos();
    const float sh = std::floor(px(24));
    dl->AddRectFilled(ImVec2(s.x, s.y + px(2)), ImVec2(s.x + w, s.y + px(3)), col::kBorder);
    textAt(dl, fonts.ui, 12.5f, ImVec2(s.x + px(9), s.y + px(7)), col::kText2, "Stack");
    textAt(dl, fonts.mono, 12, ImVec2(s.x + px(46), s.y + px(7)), col::kDim, hex(g_shot.now->general[kSp], digits()));
    ImGui::Dummy(ImVec2(w, sh));
    if (ImGui::GetContentRegionAvail().y > px(20)) drawStack();
    ImGui::EndDisabled();
}

bool panel(const char* name, const char* beside, ImVec2 size) {
    if (const ImGuiWindow* w = ImGui::FindWindowByName(beside); w && w->DockId) ImGui::SetNextWindowDockID(w->DockId, ImGuiCond_FirstUseEver);
    else if (const ImGuiWindowSettings* saved = ImGui::FindWindowSettingsByID(ImHashStr(beside)); saved && saved->DockId) ImGui::SetNextWindowDockID(saved->DockId, ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(px(size.x), px(size.y)), ImGuiCond_FirstUseEver);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, col::kPanel);
    const bool on = ImGui::Begin(name, nullptr, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoNavInputs);
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    return on;
}

void endPanel() {
    ImGui::PopStyleVar();
    if (ImGui::GetCurrentWindow()->DC.IsSetPos) ImGui::Dummy(ImVec2(0, 0));
    ImGui::End();
}

bool dialog(const char* title, float width) {
    const ImGuiViewport* v = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(ImVec2(v->Pos.x + v->Size.x / 2, v->Pos.y + v->Size.y * 0.42f), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(std::min(px(width), v->Size.x - px(10)), 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(16), px(14)));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(8)));
    const bool open = ImGui::BeginPopupModal(title, nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);
    ImGui::PopStyleVar(2);
    if (!open) return false;
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(8)));
    FontScope f(fonts.bold, 14);
    ImGui::TextUnformatted(title);
    return true;
}

void endDialog() {
    ImGui::PopStyleVar();
    ImGui::EndPopup();
}

void colored(const std::string& s, ImU32 c) {
    ImGui::PushStyleColor(ImGuiCol_Text, c);
    ImGui::TextWrapped("%s", s.c_str());
    ImGui::PopStyleColor();
}

bool field(const char* id, const char* label, const char* hintText, char* buf, size_t size, bool focus = false, float room = 0) {
    colored(label, col::kText2);
    ImGui::SetNextItemWidth(room ? -px(room) : -FLT_MIN);
    if (focus) ImGui::SetKeyboardFocusHere();
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(8), std::floor((px(25) - ImGui::GetFontSize()) / 2)));
    const bool done = ImGui::InputTextWithHint(id, hintText, buf, size, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    ImGui::PopStyleVar();
    return done;
}

bool enter() { return !ImGui::IsAnyItemActive() && (ImGui::IsKeyPressed(ImGuiKey_Enter, false) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter, false)); }

Identity identity() {
    Identity id;
    if (!g.image || g.image->format() != kNative) return id;
    id.file = pathUtf8(fileOf(g.sourcePath));
    const Reader read = [](u64 at, void* to, size_t n) {
        const u64 size = g.image->imageSize();
        if (at >= size) return (size_t)0;
        n = (size_t)std::min<u64>(n, size - at);
        std::memcpy(to, g.image->imageData() + at, n);
        return n;
    };
#ifdef _WIN32
    Headers h;
    if (readHeaders(read, 0, h)) { id.stamp = h.stamp; id.size = h.size; }
#else
    elf::Headers h;
    if (elf::readHeaders(read, 0, h)) { id.stamp = h.stamp; id.size = (u32)h.size; }
#endif
    return id;
}

}

std::optional<VA> localOf(u64 address) {
    const auto& m = g_shot.program;
    if (!m || !g.image || address < m->base || address - m->base >= g.image->imageSize()) return std::nullopt;
    return g.image->rvaToVA(address - m->base);
}

std::optional<u64> liveOf(VA va) {
    const auto& m = g_shot.program;
    if (!m || !g.image || !g.image->vaInImage(va)) return std::nullopt;
    return m->base + g.image->vaToRVA(va);
}

static std::string about(u64 v) {
    if (const auto va = localOf(v)) {
        if (!g.program->functionContaining(*va)) if (const std::string s = textAtLive(v); !s.empty()) return s;
        return localName(*va);
    }
    if (std::string n = nameLive(v); !n.empty()) return n;
    if (std::string s = textAtLive(v); !s.empty()) return s;
    u64 to = 0;
    if (debug().read(v, &to, (size_t)word()) != (size_t)word()) return {};
    const std::string n = to > 0x1000 ? nameLive(to) : "";
    return n.empty() ? "-> " + hex(to) : "-> " + n;
}

std::string describe(u64 v) {
    if (v < 0x1000) return {};
    g_known.check();
    if (const auto it = g_known.values.find(v); it != g_known.values.end()) return it->second;
    return g_known.values[v] = about(v);
}

std::optional<u64> parseLive(const std::string& text, bool exact) {
    u64 sum = 0;
    bool any = false, minus = false;
    size_t at = 0;
    const auto& now = g_shot.now;
    while (at <= text.size()) {
        const size_t end = std::min(text.find_first_of("+-", at), text.size());
        std::string t = text.substr(at, end - at);
        t.erase(0, t.find_first_not_of(" \t"));
        t.erase(t.find_last_not_of(" \t") + 1);
        if (t.empty()) return std::nullopt;
        std::optional<u64> v;
        if (now)
            for (int i = 0; i <= kIp && !v; ++i)
                for (const char* const* names : {kNames64, kNames32}) if (*names[i] && lower(names[i]) == lower(t)) v = i < 16 ? now->general[i] : now->ip;
        if (!v) {
            const std::string digits = t.rfind("0x", 0) == 0 || t.rfind("0X", 0) == 0 ? t.substr(2) : t;
            if (!digits.empty() && digits.size() <= 16 && digits.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos) v = std::strtoull(digits.c_str(), nullptr, 16);
        }
        if (!v && g.program) if (const auto va = g.program->resolveName(t)) v = liveOf(*va);
        if (!v) return std::nullopt;
        sum += minus ? 0 - *v : *v;
        any = true;
        if (end == text.size()) break;
        minus = text[end] == '-';
        at = end + 1;
    }
    u8 b = 0;
    if (any && !exact && debug().read(sum, &b, 1) != 1) if (const auto live = liveOf(sum)) return live;
    return any ? std::optional<u64>(sum) : std::nullopt;
}

bool debuggerWorks() { return canDebug(true) || canDebug(false); }

bool debugStopped() { return g_shot.state == State::Stopped; }

std::string debugStatus() { return g_shot.state == State::None ? "" : settled() ? "Debugger: stopped" : "Debugger: running"; }

RowMark debugMark(VA va) {
    RowMark m;
    if (!g.image) return m;
    const RVA rva = g.image->vaToRVA(va);
    for (const Breakpoint& b : g_shot.points)
        if (b.at.module.empty() && b.at.rva == rva) m.point = !b.enabled ? std::max(m.point, RowMark::Off) : g_shot.state != State::None && !b.address ? RowMark::Waiting : RowMark::On;
    if (g_shot.now && settled()) if (const auto ip = localOf(g_shot.now->ip)) m.here = *ip == va;
    return m;
}

RowMark listingMark(i64 row) {
    if (g_shot.points.empty() && !g_shot.now) return {};
    const auto i = g.listing->info(row);
    return i.item || i.insn ? debugMark(g.image->rvaToVA(i.rva)) : RowMark{};
}

RowMark pseudocodeMark(i64 row) {
    const auto it = g_lines.find(row);
    return it == g_lines.end() ? RowMark{} : it->second;
}

std::vector<analysis::Database::Point> savedBreakpoints() {
    std::vector<analysis::Database::Point> out;
    for (const Breakpoint& b : debug().breakpoints()) if (b.at.module != "*") out.push_back({b.at.module, b.at.rva, (u8)b.kind, (u8)b.size, b.enabled});
    return out;
}

void loadBreakpoints(const std::vector<analysis::Database::Point>& all) {
    std::vector<Breakpoint> points;
    for (const auto& p : all) {
        Breakpoint b;
        b.at = {p.module, p.at};
        b.kind = (Kind)p.kind;
        b.size = p.size;
        b.enabled = p.on;
        points.push_back(std::move(b));
    }
    debug().setBreakpoints(std::move(points));
}

void debugOpened() {
    debug().setIdentity(identity());
    loadBreakpoints({});
    const std::string path = g.image->format() == kNative && !g.image->isDll() ? pathUtf8(g.sourcePath) : "";
    if (g_launchFor == g.sourcePath) return;
    g_launch = {};
    g_launchFor = g.sourcePath;
    std::snprintf(g_launch.path, sizeof g_launch.path, "%s", path.c_str());
}

void debugClosed() {
    debug().setIdentity({});
    loadBreakpoints({});
    g_lines.clear();
}

void serveDebugger() {
    Options o;
    o.stopAt = (StopAt)debugSettings.stopAt;
    o.exceptions = debugSettings.exceptions;
    debug().setOptions(o);
    refresh();
    computeLines();
}

void stopDebugger() {
    if (debug().state() == State::None) return;
    if (debug().attached()) debug().detach(); else debug().kill();
    for (int i = 0; i < 300 && debug().state() != State::None; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
}

bool startDebugging(const Launch& what) {
    if (debugHooks.allowed && !debugHooks.allowed(what)) { g.status = "Not allowed here"; return false; }
    std::string err;
    Launch l = what;
    l.program = identity();
    serveDebugger();
    if (!debug().start(l, err)) { g.status = "Can't debug it: " + err; return false; }
    g_open = true;
    g_page = kCode;
    g_code = g_memory = 0;
    g_raise = 5;
    g_shot.now.reset();
    g_shot.before.reset();
    g.status = what.process ? "Attaching..." : "Starting...";
    return true;
}

void toggleBreakpoint(VA va) {
    if (!debuggerWorks()) return;
    if (!g.program || !g.image->vaInImage(va)) return;
    const Place at{"", g.image->vaToRVA(va)};
    bool gone = false;
    for (const Breakpoint& b : debug().breakpoints()) if (b.at == at && (b.kind == Kind::Code || b.kind == Kind::Execute || !g.program->isCodeByte(va))) { debug().remove(b.id); gone = true; }
    if (!gone) {
        if (!g.program->isCodeByte(va)) { g.status = "That's data. Right-click it to stop when it's read or written"; return; }
        const analysis::Function* fn = g.program->functionContaining(va);
        if (fn && std::none_of(fn->insns.begin(), fn->insns.end(), [&](const auto& i) { return i.address == va; })) { g.status = "That's in the middle of an instruction"; return; }
        std::string err;
        if (!debug().add(at, Kind::Code, 1, err)) { g.status = err; return; }
    }
    g.status = (gone ? "Removed the breakpoint at " : "Breakpoint at ") + localName(va);
    pointsChanged();
}

void addWatch(VA va, Kind kind, int size) {
    std::string err;
    if (!debug().add({"", g.image->vaToRVA(va)}, kind, size, err)) { g.status = err; return; }
    g.status = "Added for " + localName(va);
    pointsChanged();
}

void runToCursor() {
    const auto va = addressHere();
    if (g_shot.state != State::Stopped) { g.status = g_shot.state == State::None ? "Start the program first (F9)" : "Pause the program first"; return; }
    const auto live = va && g.program->isCodeByte(*va) ? liveOf(*va) : std::nullopt;
    if (live) debug().runTo(*live); else g.status = "There is no code of the running program at the cursor";
}

void stepLine(Go how) {
    if (g_shot.state != State::Stopped) return;
    Debugger::Ranges line;
    if (g.program && g.listing && g.panes[g.pane] == kDecompiler && g_shot.now)
        if (const auto va = localOf(g_shot.now->ip))
            for (const auto& [from, to] : lineOf(*va)) line.push_back({*liveOf(from), *liveOf(from) + (to - from)});
    debug().go(how, g_shot.thread, std::move(line));
}

static void breakpointHere() {
    if (const auto va = addressHere()) toggleBreakpoint(*va); else g.status = "This line has no code of its own";
}

void debugKeys() {
    if (!debuggerWorks()) return;
    const ImGuiIO& io = ImGui::GetIO();
    const auto pressed = [](ImGuiKey k, bool again = false) { return ImGui::IsKeyPressed(k, again); };
    const bool plain = !io.KeyCtrl && !io.KeyAlt && !io.KeyShift, ctrl = io.KeyCtrl && !io.KeyAlt && !io.KeyShift;
    const bool still = g_shot.state == State::Stopped;
    if (plain && pressed(ImGuiKey_F9)) { if (g_shot.state == State::None) g_startOpen = true; else if (still) debug().go(Go::Continue, g_shot.thread); }
    if (plain && pressed(ImGuiKey_F7, true) && still) stepLine(Go::Into);
    if (plain && pressed(ImGuiKey_F8, true) && still) stepLine(Go::Over);
    if (ctrl && pressed(ImGuiKey_F7) && still) debug().go(Go::Out, g_shot.thread);
    if (ctrl && pressed(ImGuiKey_F2) && g_shot.state != State::None) debug().kill();
    if (pressed(ImGuiKey_Pause)) debug().pause();
    if (plain && pressed(ImGuiKey_F4) && g.listing) runToCursor();
    if (plain && pressed(ImGuiKey_F2) && g.paneFocused && g.listing) breakpointHere();
}

void drawDebugMenu() {
    const State s = g_shot.state;
    const bool still = s == State::Stopped, on = s != State::None, ready = g.program && g.listing;
    if (ImGui::MenuItem("Start...", "F9", false, !on)) g_startOpen = true;
    if (ImGui::MenuItem("Attach to a process...", nullptr, false, !on)) g_attachOpen = true;
    ImGui::Separator();
    if (ImGui::MenuItem("Continue", "F9", false, still)) debug().go(Go::Continue, g_shot.thread);
    if (ImGui::MenuItem("Continue without the exception", nullptr, false, still && g_shot.stop.why == Why::Exception)) debug().go(Go::Swallow, g_shot.thread);
    if (ImGui::MenuItem("Pause", "Pause", false, s == State::Running)) debug().pause();
    if (ImGui::MenuItem("Step into", "F7", false, still)) stepLine(Go::Into);
    if (ImGui::MenuItem("Step over", "F8", false, still)) stepLine(Go::Over);
    if (ImGui::MenuItem("Run until the function returns", "Ctrl+F7", false, still)) debug().go(Go::Out, g_shot.thread);
    if (ImGui::MenuItem("Run to the cursor", "F4", false, still && ready)) runToCursor();
    ImGui::Separator();
    if (ImGui::MenuItem("Toggle breakpoint", "F2", false, ready)) breakpointHere();
    if (ImGui::MenuItem("Breakpoints")) { g_open = true; g_page = kPoints; g_raise = 1; }
    ImGui::Separator();
    if (ImGui::MenuItem("Detach", nullptr, false, on)) debug().detach();
    if (ImGui::MenuItem("End the program", "Ctrl+F2", false, on)) debug().kill();
    ImGui::Separator();
    if (ImGui::BeginMenu("When a program starts")) {
        static const char* const kWhere[] = {"Stop at the entry point", "Stop before anything runs", "Don't stop"};
        for (int i = 0; i < 3; ++i) if (ImGui::MenuItem(kWhere[i], nullptr, debugSettings.stopAt == i)) { debugSettings.stopAt = i; ImGui::MarkIniSettingsDirty(); }
        ImGui::EndMenu();
    }
    if (ImGui::MenuItem("Stop at exceptions", nullptr, &debugSettings.exceptions)) ImGui::MarkIniSettingsDirty();
    if (ImGui::MenuItem("Show the debugger panel", nullptr, &g_open) && g_open) g_raise = 1;
}

void drawDebugEntries() {
    if (!debuggerWorks()) return;
    const auto va = addressHere();
    if (!va || !g.image->vaInImage(*va)) return;
    ImGui::Separator();
    if (g.program->isCodeByte(*va)) {
        const bool still = g_shot.state == State::Stopped;
        if (ImGui::MenuItem("Toggle breakpoint", "F2")) toggleBreakpoint(*va);
        if (ImGui::MenuItem("Hardware breakpoint")) addWatch(*va, Kind::Execute, 1);
        if (g_shot.state == State::None) return;
        if (ImGui::MenuItem("Run to here", "F4", false, still)) runToCursor();
        if (ImGui::MenuItem("Continue from here instead", nullptr, false, still && liveOf(*va))) { std::string err; if (!debug().setRegister(g_shot.thread, kIp, *liveOf(*va), err)) g.status = err; }
        return;
    }
    const int have = g.program->dataWidth(*va), whole = g.image->is64() ? 8 : 4;
    int size = have == 1 || have == 2 || have == 4 || have == 8 ? have : whole;
    while (*va & (VA)(size - 1)) size /= 2;
    if (ImGui::MenuItem("Stop when it's written")) addWatch(*va, Kind::Write, size);
    if (ImGui::MenuItem("Stop when it's read or written")) addWatch(*va, Kind::Access, size);
    if (const auto live = liveOf(*va); live && ImGui::MenuItem("Show in memory")) showMemory(*live);
}

void drawDebugger() {
    if (g_shot.state != State::None) {
        if (panel("Registers", "Inspector", ImVec2(330, 700))) drawRegisters();
        endPanel();
    }
    if (g_open) {
        if (panel("Debugger", "Results", ImVec2(760, 260))) drawMain();
        endPanel();
    }
    if (g_raise && --g_raise < 2) {
        ImGui::SetWindowFocus(g_raise ? "Registers" : "Debugger");
        if (!g_raise) g.focusPane = (int)g.pane;
    }
}

void drawDebugStart() {
    static std::string why;
    if (g_startOpen) { g_startOpen = false; why.clear(); ImGui::OpenPopup("Start a program"); }
    if (!dialog("Start a program", 520)) return;
    if (g.image && g.image->format() != kNative) colored(std::string("The open file is for ") + (g.image->format() == Format::PE ? "Windows" : g.image->format() == Format::Elf ? "Linux" : "a Mac") + ", only " + kSystem + " programs can be debugged here.", col::kOrange);
    else if (g.image && g.image->isDll()) colored(std::string("The open file is a ") + kLoaded + ". Choose the program that loads it.", col::kDim);
    const bool first = ImGui::IsWindowAppearing(), known = g_launch.path[0] != 0;
    bool ok = !first && enter();
    ok |= field("##path", "Program", kPathHint, g_launch.path, sizeof g_launch.path, first && !known, 92);
    ImGui::SameLine();
    if (pushButton("Browse...", false, 84)) if (const std::string p = askProgram(); !p.empty()) std::snprintf(g_launch.path, sizeof g_launch.path, "%s", pathUtf8(p).c_str());
    ok |= field("##arguments", "Arguments", "None", g_launch.arguments, sizeof g_launch.arguments, first && known);
    ok |= field("##folder", "Start in", "The program's own folder", g_launch.folder, sizeof g_launch.folder);
    if (!why.empty()) colored(why, col::kRed);
    ok |= pushButton("Start", true, 90);
    ImGui::SameLine();
    if (pushButton("Cancel", false, 90) || ImGui::IsKeyPressed(ImGuiKey_Escape, false)) ImGui::CloseCurrentPopup();
    else if (ok) {
        Launch l;
        l.path = wide(g_launch.path);
        l.arguments = wide(g_launch.arguments);
        l.folder = wide(g_launch.folder);
        if (l.path.empty()) why = "Choose a program first";
        else if (startDebugging(l)) ImGui::CloseCurrentPopup();
        else why = g.status;
    }
    endDialog();
}

void drawDebugAttach() {
    static std::vector<Process> all;
    static std::vector<size_t>  shown;
    static char find[128] = "";
    static ListState st;
    static std::string why;
    const auto fill = [&] {
        all = debugHooks.processes ? debugHooks.processes() : processes();
        const std::string own = lower(identity().file);
        std::stable_sort(all.begin(), all.end(), [&](const Process& a, const Process& b) { return (lower(a.name) == own) > (lower(b.name) == own); });
        st = {};
    };
    if (g_attachOpen) { g_attachOpen = false; why.clear(); find[0] = 0; fill(); ImGui::OpenPopup("Attach to a process"); }
    if (!dialog("Attach to a process", 560)) return;
    searchBox("##find", "Name or number", find, sizeof find, ImGui::IsWindowAppearing());
    shown.clear();
    const std::string f = lower(find);
    for (size_t i = 0; i < all.size(); ++i) if (f.empty() || lower(all[i].name).find(f) != std::string::npos || std::to_string(all[i].id).find(f) != std::string::npos) shown.push_back(i);
    ImS64 go = -1;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    if (ImGui::BeginChild("all", ImVec2(0, std::min(px(330), ImGui::GetMainViewport()->Size.y * 0.5f)), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoNavInputs)) {
        const ListHit hit = list("rows", st, (ImS64)shown.size(), rowTall(), ImGui::GetContentRegionAvail(), [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
            const Process& p = all[shown[(size_t)i]];
            if (over || i == st.cursor) ImGui::GetWindowDrawList()->AddRectFilled(a, b, i == st.cursor ? col::kSelect : col::kHeader);
            Cells c(a, b);
            c.put(std::to_string(p.id), col::kDim, 64);
            c.put(p.name, p.here ? col::kText : col::kFaint, 190);
            c.put(p.path.empty() ? "" : p.x64 ? "64-bit" : "32-bit", col::kDim, 58);
            c.put(p.path, col::kFaint);
        });
        go = hit.opened;
        if (hit.hovered >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) go = hit.hovered;
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    if (!why.empty()) colored(why, col::kRed);
    if (pushButton("Attach", true, 90)) go = st.cursor;
    ImGui::SameLine();
    if (pushButton("Refresh", false, 90)) fill();
    ImGui::SameLine();
    if (pushButton("Cancel", false, 90) || ImGui::IsKeyPressed(ImGuiKey_Escape, false)) ImGui::CloseCurrentPopup();
    else if (go >= 0 && go < (ImS64)shown.size()) {
        Launch l;
        l.process = all[shown[(size_t)go]].id;
        if (startDebugging(l)) ImGui::CloseCurrentPopup(); else why = g.status;
    }
    endDialog();
}

void drawDebugEdit() {
    if (g_editOpen) { g_editOpen = false; ImGui::OpenPopup("Change a value"); }
    if (!dialog("Change a value", 420)) return;
    Edit& e = g_edit;
    colored(e.title, col::kDim);
    bool ok;
    {
        FontScope f(fonts.mono, 13);
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ok = ImGui::InputText("##value", e.text, sizeof e.text, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    }
    colored(!e.why.empty() ? e.why : e.what == Edit::Register ? "A hex number, a register or a name, like rax+10" : "Bytes in hex, or a text in quotes", e.why.empty() ? col::kDim : col::kRed);
    ok |= pushButton("Change", true, 90);
    ImGui::SameLine();
    if (pushButton("Cancel", false, 90) || ImGui::IsKeyPressed(ImGuiKey_Escape, false)) ImGui::CloseCurrentPopup();
    else if (ok) {
        std::string err;
        if (e.what == Edit::Register) {
            const auto v = parseLive(e.text, true);
            if (!v) err = "That isn't a value";
            else debug().setRegister(e.thread, e.index, *v, err);
        } else {
            std::vector<u8> b;
            const std::string s = e.text;
            if (s.size() >= 2 && s.front() == '"' && s.back() == '"') b.assign(s.begin() + 1, s.end() - 1);
            else {
                std::string h;
                for (const char c : s) if (c != ' ' && c != ',') h += c;
                if (h.size() % 2 || h.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) h.clear();
                for (size_t i = 0; i + 1 < h.size(); i += 2) b.push_back((u8)std::strtoul(h.substr(i, 2).c_str(), nullptr, 16));
            }
            if (b.empty()) err = "Those aren't bytes";
            else debug().write(e.at, b.data(), b.size(), err);
        }
        e.why = err;
        if (err.empty()) ImGui::CloseCurrentPopup();
    }
    endDialog();
}

}
