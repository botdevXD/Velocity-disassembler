#include "gui/App.h"
#include "gui/Debug.h"
#include "gui/Plugins.h"
#include "gui/Window.h"
#include "imgui_internal.h"
#include "mcp/Server.h"
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <mutex>
#include <shared_mutex>

namespace velocity_dism::gui {

static std::shared_mutex    g_reading;
static std::mutex           g_turn;
static std::mutex           g_callsMtx;
static std::set<mcp::Call*> g_calls;
static bool                 g_changing = false;
static int                  g_changes = 0;
static u64                  g_programs = 0;

Change::Change() {
    if (g_changes++) return;
    interruptDecompiling();
    {
        const std::lock_guard lock(g_callsMtx);
        g_changing = true;
        for (mcp::Call* c : g_calls) c->progress.stop = true;
    }
    const std::lock_guard turn(g_turn);
    g_reading.lock();
}

Change::~Change() {
    if (--g_changes) return;
    g_reading.unlock();
    const std::lock_guard lock(g_callsMtx);
    g_changing = false;
}

void programOpened() { ++g_programs; }
u64  programsOpened() { return g_programs; }
std::shared_lock<std::shared_mutex> holdProgram() {
    const std::lock_guard turn(g_turn);
    return std::shared_lock(g_reading);
}

bool readProgram(const std::atomic<bool>& stop, const std::function<void()>& read) {
    while (!stop) {
        if (std::shared_lock lock(g_reading, std::try_to_lock); lock) {
            if (stop) break;
            read();
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}

static std::atomic<bool> g_asking{false};
static const char* closedReason() {
    if (g.analyzing.load()) return "The program is still being analyzed";
    return g_asking.load() ? "No program is open yet, the window is waiting for an answer from the user" : "No program is open";
}

namespace {
struct Work {
    std::function<void()>   run;
    std::string             error;
    enum { Waiting, Running, Done, Dropped } state = Waiting;
};
}
static std::mutex                        g_workMtx;
static std::condition_variable           g_workDone;
static std::deque<std::shared_ptr<Work>> g_work;
static bool                              g_closed = true;

static void onWindow(std::function<void()> f) {
    const auto w = std::make_shared<Work>();
    w->run = std::move(f);
    std::unique_lock lock(g_workMtx);
    if (g_closed) throw mcp::Error("Velocity Dism is closing");
    g_work.push_back(w);
    window::wake();
    const bool started = g_workDone.wait_for(lock, std::chrono::seconds(20), [&] { return w->state != Work::Waiting; });
    if (!started) { w->state = Work::Dropped; throw mcp::Error("The window is busy, a dialog may be open"); }
    g_workDone.wait(lock, [&] { return w->state == Work::Done || w->state == Work::Dropped; });
    if (w->state == Work::Dropped) throw mcp::Error("Velocity Dism is closing");
    if (!w->error.empty()) throw mcp::Error(w->error);
}

void serveMcp() {
    g_asking = ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel);
    std::unique_lock lock(g_workMtx);
    while (!g_work.empty()) {
        const auto w = g_work.front();
        g_work.pop_front();
        if (w->state != Work::Waiting) continue;
        w->state = Work::Running;
        lock.unlock();
        try { w->run(); } catch (const std::exception& e) { w->error = e.what(); }
        lock.lock();
        w->state = Work::Done;
        g_workDone.notify_all();
    }
}

namespace {
class WindowHost : public mcp::Host {
public:
    void read(mcp::Call& call, const std::function<void(const mcp::Open&)>& f) override {
        while (!call.late()) {
            {
                const std::shared_lock hold = holdProgram();
                if (!g.program || !g.listing) throw mcp::Error(closedReason());
                {
                    const std::lock_guard lock(g_callsMtx);
                    if (!g_changing) call.progress.stop = false;
                    g_calls.insert(&call);
                }
                struct Leave { mcp::Call& c; ~Leave() { const std::lock_guard lock(g_callsMtx); g_calls.erase(&c); } } leave{call};
                const mcp::Open open{g_programs, *g.image, *g.program, *g.listing, *g.pool, tweaksOf};
                try { if (!call.cancelled) { f(open); return; } } catch (const mcp::Changed&) {}
            }
            if (call.cancelled) throw mcp::Error("Cancelled");
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        throw mcp::Error("The program kept changing");
    }

    State state() override {
        State s;
        onWindow([&] {
            s.open = g.program && g.listing;
            s.analyzing = g.analyzing.load();
            s.dirty = g.dirty;
            if (!s.open) s.closed = closedReason();
            s.program = g.sourcePath.empty() ? g.imagePath : g.sourcePath;
            s.database = g.dbPath;
            if (!s.open) return;
            s.base = g.image->imageBase();
            s.cursor = cursor().value_or(0);
            if (const auto* fn = functionHere()) s.function = fn->entry;
        });
        return s;
    }

    std::vector<std::string> rename(const std::vector<Name>& names) override {
        std::vector<std::string> why;
        onWindow([&] {
            if (!g.program || !g.listing) throw mcp::Error("No program is open");
            size_t done = 0, others = 0;
            {
                const Change change;
                for (const Name& n : names) {
                    if (n.variable.empty()) others += (why.emplace_back(renameAddress(n.va, n.name))).empty();
                    else { setVariable(n.va, n.variable, n.name); why.emplace_back(); }
                    done += why.back().empty();
                }
            }
            if (!done) return;
            if (others) renamed();
            g.status = counted(done) + (done == 1 ? " name" : " names") + " set through MCP";
        });
        return why;
    }

    void comment(const std::vector<std::pair<VA, std::string>>& comments) override {
        onWindow([&] {
            if (!g.program || !g.listing) throw mcp::Error("No program is open");
            {
                const Change change;
                for (const auto& [va, text] : comments) g.program->setComment(g.image->vaToRVA(va), text);
            }
            commentsChanged();
            g.status = counted(comments.size()) + (comments.size() == 1 ? " comment" : " comments") + " set through MCP";
        });
    }

    std::string save(const std::string& path) override {
        std::string where;
        onWindow([&] {
            if (!g.program || !g.listing) throw mcp::Error("No program is open");
            namespace fs = std::filesystem;
            std::error_code ec;
            where = path.empty() ? g.dbPath.empty() ? databaseFor(g.sourcePath) : g.dbPath : path;
            if (fs::path(where).extension() != std::string(".") + kDatabaseExt) throw mcp::Error("The path has to end with ." + std::string(kDatabaseExt));
            const bool own = !g.dbPath.empty() && fs::equivalent(where, g.dbPath, ec);
            if (!own && fs::exists(where, ec)) throw mcp::Error(where + " is there already and not the open database");
            std::string err;
            if (!saveDatabaseTo(where, err)) throw mcp::Error("Not saved: " + err);
        });
        return where;
    }

    void show(VA va) override {
        onWindow([&] { if (!jumpTo(va)) throw mcp::Error("That address is not in any segment"); });
    }
};
}

static WindowHost  g_host;
static mcp::Server g_server{g_host};
McpSettings        mcpSettings;
AnalysisSettings   analysisSettings;
ViewSettings       viewSettings;
static char        g_pluginSection;

int threadsHere() { return std::max(2, (int)std::thread::hardware_concurrency()); }

int  mcpPort() { return g_server.port(); }
std::string mcpAddress() { return g_server.address(); }

bool startMcp(std::string& err) {
    stopMcp();
    { const std::lock_guard lock(g_workMtx); g_closed = false; }
    if (!g_server.start(mcpSettings.port, err)) { stopMcp(); g.status = "MCP server not started: " + err; return false; }
    g.status = "MCP server at " + g_server.address();
    if (g_server.port() != mcpSettings.port) g.status += ", port " + std::to_string(mcpSettings.port) + " is taken";
    return true;
}

void stopMcp() {
    {
        const std::lock_guard lock(g_workMtx);
        g_closed = true;
        for (auto& w : g_work) if (w->state == Work::Waiting) w->state = Work::Dropped;
        g_work.clear();
    }
    g_workDone.notify_all();
    g_server.stop();
}

void addSettings() {
    ImGuiSettingsHandler h;
    h.TypeName = "Velocity";
    h.TypeHash = ImHashStr(h.TypeName);
    h.ReadOpenFn = [](ImGuiContext*, ImGuiSettingsHandler*, const char* name) -> void* {
        return !std::strcmp(name, "MCP") ? (void*)&mcpSettings : !std::strcmp(name, "Analysis") ? (void*)&analysisSettings : !std::strcmp(name, "Plugins") ? (void*)&g_pluginSection : !std::strcmp(name, "Debugger") ? (void*)&debugSettings : !std::strcmp(name, "View") ? (void*)&viewSettings : nullptr;
    };
    h.ReadLineFn = [](ImGuiContext*, ImGuiSettingsHandler*, void* of, const char* line) {
        int n = 0;
        if (of == &g_pluginSection) return readPluginSetting(line);
        if (of == &debugSettings) {
            if (std::sscanf(line, "StopAt=%d", &n) == 1 && n >= 0 && n < 3) debugSettings.stopAt = n;
            if (std::sscanf(line, "Exceptions=%d", &n) == 1) debugSettings.exceptions = n != 0;
            return;
        }
        if (of == &viewSettings) {
            if (std::sscanf(line, "Unwinds=%d", &n) == 1) viewSettings.unwinds = n != 0;
            if (std::sscanf(line, "Untangle=%d", &n) == 1) viewSettings.untangle = n != 0;
            return;
        }
        if (of == &analysisSettings) {
            if (std::sscanf(line, "Threads=%d", &n) == 1 && n >= 0) analysisSettings.threads = std::min(n, threadsHere());
            return;
        }
        if (std::sscanf(line, "Port=%d", &n) == 1 && n > 0 && n <= 65535) mcpSettings.port = n;
        if (std::sscanf(line, "Autostart=%d", &n) == 1) mcpSettings.autostart = n != 0;
    };
    h.WriteAllFn = [](ImGuiContext*, ImGuiSettingsHandler* own, ImGuiTextBuffer* out) {
        out->appendf("[%s][MCP]\nPort=%d\nAutostart=%d\n\n", own->TypeName, mcpSettings.port, mcpSettings.autostart ? 1 : 0);
        out->appendf("[%s][Analysis]\nThreads=%d\n\n", own->TypeName, analysisSettings.threads);
        out->appendf("[%s][View]\nUnwinds=%d\nUntangle=%d\n\n", own->TypeName, viewSettings.unwinds ? 1 : 0, viewSettings.untangle ? 1 : 0);
        out->appendf("[%s][Debugger]\nStopAt=%d\nExceptions=%d\n\n", own->TypeName, debugSettings.stopAt, debugSettings.exceptions ? 1 : 0);
        writePluginSettings(*out, own->TypeName);
    };
    ImGui::AddSettingsHandler(&h);
}

}
