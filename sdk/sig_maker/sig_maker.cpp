#include "velocity_sdk.h"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

VD_PLUGIN_INFO("Sig Maker", "1.0", "Velocity", "Makes byte signatures that fit only one place in the program, and finds signatures.")

static const VdApi* vd = nullptr;
static VdPlugin*    self = nullptr;

struct Pattern {
    std::vector<uint8_t> bytes, mask;
    size_t size() const { return bytes.size(); }
    void resize(size_t n) { bytes.resize(n); mask.resize(n); }
};

struct Signature {
    uint64_t    at = 0;
    Pattern     pattern;
    std::string line;
};

struct Options { int addresses = 1, numbers = 1, format = 0; };

static const char* const kMakeWindow = "Sig Maker";
static const char* const kFindWindow = "Find a signature";
static const char* const kFormats[] = {"IDA", "x64dbg", "Bytes and mask", "C++ array"};
static constexpr size_t  kLongest = 512, kMostReferences = 400;

static Options                g_options;
static std::thread            g_worker;
static std::atomic<bool>      g_stop{false}, g_busy{false};
static std::atomic<float>     g_done{0};
static std::mutex             g_lock;
static std::vector<Signature> g_made;
static std::string            g_problem;
static uint64_t               g_target = 0;
static bool                   g_fromReferences = false;
static size_t                 g_chosen = 0;

static char                  g_search[2048] = "";
static std::vector<uint64_t> g_hits;
static std::string           g_searchNote;

static std::string hex(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}

static std::string text(const char* s) { return s ? s : ""; }

static std::string written(const Pattern& p, int format) {
    std::string bytes, mask;
    for (size_t i = 0; i < p.size(); ++i) {
        char b[8];
        const bool fixed = p.mask[i] == 0xFF;
        std::snprintf(b, sizeof b, format == 2 ? "\\x%02X" : format == 3 ? "0x%02X" : "%02X", p.bytes[i]);
        if (format == 2) { bytes += b; mask += fixed ? 'x' : '?'; continue; }
        if (i) bytes += format == 3 ? ", " : " ";
        bytes += fixed ? b : format == 0 ? "?" : format == 1 ? "??" : "-1";
    }
    return format == 2 ? bytes + " " + mask : format == 3 ? "{ " + bytes + " }" : bytes;
}

static bool only(const Pattern& p) { return vd->find(p.bytes.data(), p.mask.data(), p.size(), 0, 0, nullptr, 2) == 1; }

static bool append(Pattern& p, uint64_t at, const Options& options) {
    VdInstruction in;
    if (!vd->instruction(at, &in)) return false;
    const size_t start = p.size();
    p.bytes.insert(p.bytes.end(), in.bytes, in.bytes + in.length);
    p.mask.insert(p.mask.end(), in.length, 0xFF);
    const auto open = [&](size_t where, size_t size, bool address) {
        if (size < 4 || !(address ? options.addresses : options.numbers)) return;
        for (size_t i = start + where; i < start + where + size && i < p.size(); ++i) p.bytes[i] = p.mask[i] = 0;
    };
    const bool jumps = in.target_kind == VD_TARGET_CODE, memory = in.target_kind == VD_TARGET_MEMORY || in.target_kind == VD_TARGET_ADDRESS;
    open(in.displacement_at, in.displacement_size, memory && in.displacement_size);
    open(in.immediate_at, in.immediate_size, jumps || (memory && !in.displacement_size));
    open(in.second_immediate_at, in.second_immediate_size, false);
    return true;
}

static bool make(uint64_t at, size_t longest, const Options& options, Pattern& p, std::string& problem) {
    p = {};
    size_t before = 0;
    for (;;) {
        before = p.size();
        if (!append(p, at + before, options)) { problem = before ? "The code ends at " + hex(at + before) + " and everything before it is somewhere else as well" : "There is no code at " + hex(at); return false; }
        if (g_stop) { problem = "Stopped"; return false; }
        if (std::count(p.mask.begin(), p.mask.end(), 0xFF) >= 4 && only(p)) break;
        if (p.size() >= longest) { problem = "The first " + std::to_string(p.size()) + " bytes are somewhere else as well"; return false; }
    }
    size_t low = before, high = p.size();
    const Pattern whole = p;
    while (high - low > 1) {
        const size_t middle = low + (high - low) / 2;
        p = whole;
        p.resize(middle);
        (only(p) ? high : low) = middle;
    }
    p = whole;
    p.resize(high);
    return true;
}

static void finish(std::vector<Signature> made, std::string problem) {
    const std::lock_guard<std::mutex> hold(g_lock);
    g_made = std::move(made);
    g_problem = std::move(problem);
    g_chosen = 0;
    g_busy = false;
}

static void makeHere(uint64_t at, Options options) {
    Signature s;
    s.at = at;
    s.line = text(vd->disassembly(at));
    std::string problem;
    if (make(at, kLongest, options, s.pattern, problem)) finish({s}, {});
    else finish({}, problem);
}

static void makeFromReferences(uint64_t to, Options options) {
    std::vector<VdReference> all(vd->references(to, nullptr, 0));
    all.resize(std::min(all.size(), vd->references(to, all.data(), all.size())));
    std::vector<uint64_t> from;
    for (const VdReference& r : all) {
        VdFunction f;
        if (vd->function_at(r.from, &f)) from.push_back(r.from);
    }
    const size_t total = from.size();
    if (from.size() > kMostReferences) from.resize(kMostReferences);
    std::vector<Signature> made;
    size_t shortest = 64;
    for (size_t i = 0; i < from.size() && !g_stop; ++i) {
        Signature s;
        std::string problem;
        s.at = from[i];
        if (make(s.at, shortest + 16, options, s.pattern, problem)) {
            s.line = text(vd->disassembly(s.at));
            made.push_back(std::move(s));
        }
        g_done = (float)(i + 1) / (float)from.size();
    }
    std::stable_sort(made.begin(), made.end(), [](const Signature& a, const Signature& b) { return a.pattern.size() < b.pattern.size(); });
    std::string problem;
    if (made.empty()) problem = g_stop ? "Stopped" : total ? "None of the " + std::to_string(from.size()) + " references has a signature of its own" : "No code refers to " + hex(to);
    else if (total > from.size()) problem = "Only the first " + std::to_string(from.size()) + " of " + std::to_string(total) + " references were tried";
    finish(std::move(made), problem);
}

static void stop() {
    g_stop = true;
    if (g_worker.joinable()) g_worker.join();
    g_stop = false;
}

static void start(uint64_t at, bool references) {
    stop();
    {
        const std::lock_guard<std::mutex> hold(g_lock);
        g_made.clear();
        g_problem.clear();
    }
    g_target = at;
    g_fromReferences = references;
    g_done = 0;
    g_busy = true;
    g_worker = std::thread(references ? makeFromReferences : makeHere, at, g_options);
}

static void saveOptions() {
    vd->set_setting(self, "addresses", g_options.addresses ? "1" : "0");
    vd->set_setting(self, "numbers", g_options.numbers ? "1" : "0");
    vd->set_setting(self, "format", std::to_string(g_options.format).c_str());
}

static void loadOptions() {
    const auto number = [](const char* key, int otherwise, int most) {
        const char* v = vd->setting(self, key);
        return v ? std::clamp(std::atoi(v), 0, most) : otherwise;
    };
    g_options.addresses = number("addresses", 1, 1);
    g_options.numbers = number("numbers", 1, 1);
    g_options.format = number("format", 0, 3);
}

static const char* VD_CALL madeCell(void*, uint64_t row, int column) {
    static std::string s;
    const Signature& m = g_made[(size_t)row];
    s = column == 0 ? std::to_string(m.pattern.size()) : column == 1 ? hex(m.at) : column == 2 ? m.line : written(m.pattern, g_options.format);
    return s.c_str();
}

static void VD_CALL drawMake(void*) {
    uint64_t at = 0;
    const bool here = vd->cursor(&at) != 0;
    vd->ui_disabled(!here || g_busy);
    if (vd->ui_button("At the cursor")) start(at, false);
    vd->ui_same_line();
    VdFunction f;
    const bool inside = here && vd->function_at(at, &f);
    vd->ui_disabled(!inside || g_busy);
    if (vd->ui_button("Start of the function")) start(f.start, false);
    vd->ui_same_line();
    if (vd->ui_button("From references")) start(f.start, true);
    vd->ui_disabled(0);

    bool changed = vd->ui_checkbox("Leave addresses open", &g_options.addresses) != 0;
    vd->ui_same_line();
    changed |= vd->ui_checkbox("Leave other 4-byte numbers open", &g_options.numbers) != 0;
    const bool again = changed;
    changed |= vd->ui_choice("Format", &g_options.format, kFormats, 4) != 0;
    if (changed) saveOptions();
    if (again && g_target) start(g_target, g_fromReferences);

    vd->ui_separator();
    if (g_busy) {
        vd->ui_progress(g_fromReferences ? (float)g_done : -1, "Searching");
        if (vd->ui_button("Stop")) g_stop = true;
        return;
    }
    const std::lock_guard<std::mutex> hold(g_lock);
    if (!g_target) { vd->ui_note("Click an instruction, then press one of the buttons."); return; }
    vd->ui_note(((g_fromReferences ? "References to " : "") + hex(g_target) + "  " + text(vd->name(g_target))).c_str());
    if (!g_problem.empty()) vd->ui_text(g_problem.c_str());
    if (g_made.empty()) return;
    g_chosen = std::min(g_chosen, g_made.size() - 1);
    const Signature& s = g_made[g_chosen];
    const std::string out = written(s.pattern, g_options.format);
    vd->ui_code("signature", out.c_str(), 3);
    if (vd->ui_button("Copy")) { vd->copy(out.c_str()); vd->status("Signature copied"); }
    vd->ui_same_line();
    if (vd->ui_button("Go to")) vd->jump(s.at);
    vd->ui_same_line();
    vd->ui_note((std::to_string(s.pattern.size()) + " bytes at " + hex(s.at) + ", only one match").c_str());
    if (!g_fromReferences) return;
    static const char* const kColumns[] = {"Bytes", "Address", "Instruction", "Signature"};
    const int64_t row = vd->ui_table("made", kColumns, 4, g_made.size(), 0, madeCell, nullptr);
    if (row >= 0) g_chosen = (size_t)row;
}

static bool parse(const std::string& s, Pattern& p) {
    p = {};
    const auto digit = [](char c) { return std::isdigit((unsigned char)c) ? c - '0' : std::isxdigit((unsigned char)c) ? std::toupper((unsigned char)c) - 'A' + 10 : -1; };
    if (s.find("\\x") != std::string::npos) {
        size_t i = 0;
        for (; (i = s.find("\\x", i)) != std::string::npos && i + 3 < s.size() && digit(s[i + 2]) >= 0 && digit(s[i + 3]) >= 0; i += 4) {
            p.bytes.push_back((uint8_t)(digit(s[i + 2]) << 4 | digit(s[i + 3])));
            p.mask.push_back(0xFF);
        }
        std::string mask;
        for (size_t k = s.rfind("\\x") + 4; k < s.size(); ++k) if (s[k] == 'x' || s[k] == '?') mask += s[k];
        if (!mask.empty() && mask.size() != p.size()) return false;
        for (size_t k = 0; k < mask.size(); ++k) if (mask[k] == '?') p.bytes[k] = p.mask[k] = 0;
        return p.size() != 0;
    }
    for (size_t i = 0; i < s.size();) {
        const char c = s[i];
        if (std::isspace((unsigned char)c) || c == ',' || c == '{' || c == '}') { ++i; continue; }
        if (c == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) { i += 2; continue; }
        if (c == '-' && i + 1 < s.size() && s[i + 1] == '1') { p.bytes.push_back(0); p.mask.push_back(0); i += 2; continue; }
        const char next = i + 1 < s.size() ? s[i + 1] : ' ';
        const int high = digit(c), low = digit(next);
        if (c != '?' && high < 0) return false;
        if (c == '?' && next != '?' && low < 0) { p.bytes.push_back(0); p.mask.push_back(0); ++i; continue; }
        if (next != '?' && low < 0) { p.bytes.push_back((uint8_t)high); p.mask.push_back(0xFF); ++i; continue; }
        p.bytes.push_back((uint8_t)((high < 0 ? 0 : high << 4) | (low < 0 ? 0 : low)));
        p.mask.push_back((uint8_t)((high < 0 ? 0 : 0xF0) | (low < 0 ? 0 : 0x0F)));
        i += 2;
    }
    return p.size() != 0;
}

static void search() {
    static constexpr size_t kMost = 100000;
    Pattern p;
    g_hits.clear();
    if (!parse(g_search, p)) { g_searchNote = "Write bytes like 48 8B ? ? E8"; return; }
    if (std::all_of(p.mask.begin(), p.mask.end(), [](uint8_t m) { return m == 0; })) { g_searchNote = "At least one byte has to be fixed"; return; }
    g_hits.resize(kMost);
    g_hits.resize(vd->find(p.bytes.data(), p.mask.data(), p.size(), 0, 0, g_hits.data(), kMost));
    g_searchNote = g_hits.empty() ? "Not found" : g_hits.size() == 1 ? "Only one match" : (g_hits.size() == kMost ? "The first " : "") + std::to_string(g_hits.size()) + " matches";
}

static const char* VD_CALL hitCell(void*, uint64_t row, int column) {
    static std::string s;
    const uint64_t at = g_hits[(size_t)row];
    VdFunction f;
    s = column == 0 ? hex(at) : column == 2 ? text(vd->disassembly(at)) : vd->function_at(at, &f) ? text(f.name) + (at == f.start ? "" : "+" + hex(at - f.start).substr(2)) : text(vd->name(at));
    return s.c_str();
}

static void VD_CALL drawFind(void*) {
    VdProgram program;
    const bool open = vd->program(&program) != 0;
    const int typed = vd->ui_input("##signature", "48 8B ? ? E8", g_search, sizeof g_search);
    vd->ui_same_line();
    vd->ui_disabled(!open);
    if ((vd->ui_button("Find") || typed == VD_INPUT_ENTER) && open) search();
    vd->ui_disabled(0);
    if (!g_searchNote.empty()) vd->ui_note(g_searchNote.c_str());
    if (g_hits.empty()) return;
    static const char* const kColumns[] = {"Address", "Place", "Instruction"};
    const int64_t row = vd->ui_table("hits", kColumns, 3, g_hits.size(), 0, hitCell, nullptr);
    if (row >= 0) vd->jump(g_hits[(size_t)row]);
}

static void openMake() { vd->open_window(self, kMakeWindow, 620, 420, drawMake, nullptr); }

static void VD_CALL runMake(void*) {
    uint64_t at = 0;
    if (!vd->cursor(&at)) return;
    openMake();
    start(at, false);
}

static void VD_CALL runReferences(void*) {
    uint64_t at = 0;
    VdFunction f;
    if (!vd->cursor(&at)) return;
    openMake();
    start(vd->function_at(at, &f) ? f.start : at, true);
}

static void VD_CALL runFind(void*) { vd->open_window(self, kFindWindow, 620, 380, drawFind, nullptr); }

VD_EXPORT int VD_CALL vd_plugin_load(const VdApi* api, VdPlugin* plugin) {
    vd = api;
    self = plugin;
    loadOptions();
    const VdCommand commands[] = {
        {"Make a signature", "Ctrl+Alt+S", VD_NEEDS_PROGRAM | VD_CODE_MENU, 0, runMake, nullptr},
        {"Make signatures from references", nullptr, VD_NEEDS_PROGRAM | VD_CODE_MENU, 0, runReferences, nullptr},
        {"Find a signature...", "Ctrl+Alt+F", VD_NEEDS_PROGRAM, 0, runFind, nullptr},
    };
    for (const VdCommand& c : commands) if (!vd->add_command(self, &c)) return 0;
    return 1;
}

VD_EXPORT void VD_CALL vd_plugin_unload(void) { stop(); }

VD_EXPORT void VD_CALL vd_plugin_event(int event) {
    if (event == VD_EVENT_RENAMED) return;
    stop();
    const std::lock_guard<std::mutex> hold(g_lock);
    g_made.clear();
    g_problem.clear();
    g_hits.clear();
    g_searchNote.clear();
    g_target = 0;
    g_busy = false;
}
