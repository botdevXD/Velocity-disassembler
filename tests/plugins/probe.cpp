#include "velocity_sdk.h"
#ifdef _WIN32
#include <windows.h>
#pragma warning(disable : 4717)
#else
#include <dlfcn.h>
#endif
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

static const VdApi* vd = nullptr;
static VdPlugin*    self = nullptr;
static int          g_events[8] = {0}, g_runs = 0, g_draws = 0;
static int          g_check = 1, g_pick = 0;
static char         g_input[64] = "text";
static volatile int* volatile g_nowhere = nullptr;

static std::string stem() {
#ifdef _WIN32
    HMODULE me = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)&stem, &me);
    char b[MAX_PATH] = "";
    GetModuleFileNameA(me, b, sizeof b);
    std::string s = b;
#else
    Dl_info me{};
    dladdr((void*)&stem, &me);
    std::string s = me.dli_fname ? me.dli_fname : "";
#endif
    s = s.substr(s.find_last_of("\\/") + 1);
    return s.substr(0, s.find('.'));
}

static void crash() { *g_nowhere = 1; }
static void thrower() { throw std::runtime_error("no"); }
static void (*volatile g_thrower)() = thrower;

static const char* VD_CALL cell(void* user, uint64_t row, int column) {
    static char b[32];
    if (user && row == 3) crash();
    if (column == 2) return nullptr;
    std::snprintf(b, sizeof b, "%d.%d", (int)row, column);
    return b;
}

static void VD_CALL draw(void* user) {
    static const char* const items[] = {"one", "two", "three"};
    static const char* const columns[] = {"first", "second", "third"};
    ++g_draws;
    vd->ui_text("A longer text that has to wrap when the window is small, which happens all the time in this test.");
    vd->ui_note("A note with %s %n in it");
    vd->ui_separator();
    if (vd->ui_button("Press")) ++g_runs;
    vd->ui_same_line();
    vd->ui_disabled(1);
    vd->ui_disabled(1);
    vd->ui_button("Never");
    if (!user) vd->ui_disabled(0);
    vd->ui_checkbox("Check", &g_check);
    vd->ui_choice("Pick", &g_pick, items, 3);
    vd->ui_input("##input", "hint", g_input, sizeof g_input);
    vd->ui_code("one", "48 8B ? ?", 1);
    vd->ui_code("more", "a\nb\nc\nd\ne", 3);
    vd->ui_progress(0.4f, "40%");
    vd->ui_progress(-1, nullptr);
    vd->ui_table("table", columns, 3, 1000000, 120, cell, user);
}

static void VD_CALL run(void* user) {
    const std::string what = (const char*)user;
    ++g_runs;
    if (what == "crash") crash();
    if (what == "throw") throw std::runtime_error("nobody catches this");
    if (what == "window") vd->open_window(self, "Probe", 400, 500, draw, nullptr);
    if (what == "bad window") vd->open_window(self, "Bad", 400, 500, draw, (void*)1);
    if (what == "print") { vd->print(self, "one\r\ntwo"); vd->message(self, "hello from the probe"); vd->status("probe"); }
}

static void VD_CALL deeper(void* user) { volatile char room[4096]; room[0] = 1; deeper((void*)(room + (user ? 1 : 0))); room[1] = room[0]; }

VD_EXPORT const VdPluginInfo* VD_CALL vd_plugin_info(void) {
    static const std::string name = stem();
    static VdPluginInfo info = {VD_SDK_VERSION, 0, name.c_str(), "1.2", "the tests", "Does what its file name says"};
    if (name == "newer") info.sdk = VD_SDK_VERSION + 1;
    if (name == "nothing") return nullptr;
    if (name == "crash_info") crash();
    return &info;
}

VD_EXPORT int VD_CALL vd_plugin_load(const VdApi* api, VdPlugin* plugin) {
    vd = api;
    self = plugin;
    const std::string name = stem();
    if (name == "crash_load") crash();
    if (name == "throw_load") g_thrower();
    if (name == "refuses") return 0;
    if (name == "deep") deeper(nullptr);
    const VdCommand all[] = {{"Print", "Ctrl+Shift+F9", VD_CODE_MENU, 0, run, (void*)"print"}, {"Window", "Ctrl+S", 0, 0, run, (void*)"window"}, {"Bad window", "nonsense", 0, 0, run, (void*)"bad window"},
                             {"Crash", "F7", 0, 0, run, (void*)"crash"}, {"Throw", "Q", VD_NEEDS_PROGRAM, 0, run, (void*)"throw"}};
    for (const VdCommand& c : all) if (name == "probe" || name == "second") vd->add_command(self, &c);
    return 1;
}

VD_EXPORT void VD_CALL vd_plugin_unload(void) { if (stem() == "crash_unload") crash(); }
VD_EXPORT void VD_CALL vd_plugin_event(int event) {
    if (stem() == "crash_event") crash();
    if (event > 0 && event < 8) ++g_events[event];
}

VD_EXPORT void VD_CALL probe_run(void* what) { run(what); }
VD_EXPORT const VdApi* VD_CALL probe_api(void) { return vd; }
VD_EXPORT VdPlugin* VD_CALL probe_self(void) { return self; }
VD_EXPORT int VD_CALL probe_events(int event) { return g_events[event]; }
VD_EXPORT int VD_CALL probe_runs(void) { return g_runs; }
VD_EXPORT int VD_CALL probe_draws(void) { return g_draws; }
