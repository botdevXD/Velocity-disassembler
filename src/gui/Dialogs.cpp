#include "gui/App.h"
#include "gui/Window.h"
#include "gui/Plugins.h"
#include "gui/Debug.h"
#include "imgui_internal.h"
#include <algorithm>
#include <cstdio>
#include <utility>

namespace velocity_dism::gui {

static bool begin(const char* title, float width) {
    const ImGuiViewport* v = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(ImVec2(v->Pos.x + v->Size.x / 2, v->Pos.y + v->Size.y * 0.38f), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(px(width), 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(16), px(14)));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(8)));
    const bool open = ImGui::BeginPopupModal(title, nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);
    ImGui::PopStyleVar(2);
    if (open) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(8)));
        FontScope f(fonts.bold, 14);
        ImGui::PushStyleColor(ImGuiCol_Text, col::kText);
        ImGui::TextUnformatted(title);
        ImGui::PopStyleColor();
    }
    return open;
}

static void end() {
    ImGui::PopStyleVar();
    ImGui::EndPopup();
}

static bool escape() { return ImGui::IsKeyPressed(ImGuiKey_Escape, false); }

static void dim(const std::string& s) {
    ImGui::PushStyleColor(ImGuiCol_Text, col::kDim);
    ImGui::TextWrapped("%s", s.c_str());
    ImGui::PopStyleColor();
}

static void complain(const std::string& why) {
    ImGui::PushStyleColor(ImGuiCol_Text, col::kRed);
    ImGui::TextWrapped("%s", why.c_str());
    ImGui::PopStyleColor();
}

static void drawRebase() {
    static char buf[64] = "";
    if (g.openRebase) { g.openRebase = false; buf[0] = 0; ImGui::OpenPopup("Rebase program"); }
    if (!begin("Rebase program", 360)) return;
    char now[64] = "";
    if (g.image) std::snprintf(now, sizeof now, "Image base now: 0x%llX", (unsigned long long)g.image->imageBase());
    dim(now);
    bool ok;
    {
        FontScope f(fonts.mono, 13);
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ok = ImGui::InputTextWithHint("##base", "New base, in hex", buf, sizeof buf, ImGuiInputTextFlags_EnterReturnsTrue);
    }
    ok |= pushButton("Rebase", true, 100);
    ImGui::SameLine();
    const bool cancel = pushButton("Cancel", false, 90) || escape();
    if (ok && g.program && g.listing) {
        char* stop = nullptr;
        const VA base = std::strtoull(buf, &stop, 16);
        if (buf[0] && !*stop) rebase(base);
        else g.status = std::string("\"") + buf + "\" is not a hex number";
    }
    if (ok || cancel) ImGui::CloseCurrentPopup();
    end();
}

static void drawRename() {
    static char        buf[512];
    static std::string why;
    static bool        focus = false;
    if (g.openRename && !ImGui::IsKeyDown(ImGuiKey_N)) {
        g.openRename = false;
        std::snprintf(buf, sizeof buf, "%s", g.renameFrom.c_str());
        why.clear();
        ImGui::OpenPopup("Rename");
    }
    if (!begin("Rename", 460)) return;
    if (!g.program) { ImGui::CloseCurrentPopup(); end(); return; }
    const bool variable = !g.renameVariable.empty();
    dim(variable ? "Variable of " + g.program->nameForVA(g.renameVA) : g.program->where(g.renameVA));
    bool ok;
    {
        FontScope f(fonts.mono, 13);
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (focus || ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        focus = false;
        ok = ImGui::InputText("##name", buf, sizeof buf, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    }
    if (why.empty()) dim("Leave it empty for the default name.");
    else complain(why);
    ok |= pushButton("Rename", true, 100);
    ImGui::SameLine();
    const bool cancel = pushButton("Cancel", false, 90) || escape();
    if (ok && g.renameFrom != buf) {
        std::string name = buf;
        name.erase(0, name.find_first_not_of(" \t"));
        name.erase(name.find_last_not_of(" \t") + 1);
        const std::string was = g.program->refName(g.renameVA);
        if (variable) why = renameVariable(g.renameVA, g.renameVariable, name);
        else { const Change change; why = g.program->rename(g.renameVA, name); }
        if (!why.empty()) focus = true;
        else if (!variable) {
            renamed();
            g.status = shortWord(was) + " is now " + shortWord(g.program->refName(g.renameVA));
        }
    }
    if (cancel || (ok && why.empty())) ImGui::CloseCurrentPopup();
    end();
}

static void drawComment() {
    static char buf[4096];
    if (g.openComment && !ImGui::IsKeyDown(ImGuiKey_Semicolon) && !ImGui::IsKeyDown(ImGuiKey_Slash)) {
        g.openComment = false;
        std::snprintf(buf, sizeof buf, "%s", g.comment.text.c_str());
        ImGui::OpenPopup("Comment");
    }
    if (!begin("Comment", 560)) return;
    if (!g.program) { ImGui::CloseCurrentPopup(); end(); return; }
    {
        FontScope f(fonts.mono, 12);
        dim(fit(fonts.mono, 12, g.comment.where, px(520)));
    }
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    bool ok = ImGui::InputTextWithHint("##comment", "Your comment", buf, sizeof buf, ImGuiInputTextFlags_EnterReturnsTrue);
    ok |= pushButton("OK", true, 90);
    ImGui::SameLine();
    bool cancel = false, gone = false;
    if (!g.comment.text.empty()) { gone = pushButton("Delete", false, 90); ImGui::SameLine(); }
    cancel = pushButton("Cancel", false, 90) || escape();
    if (gone) buf[0] = 0;
    if ((ok || gone) && g.comment.text != buf) {
        if (g.comment.key.empty()) setComment(g.comment.va, buf);
        else setNote(g.comment.fn, g.comment.key, buf);
    }
    if (ok || gone || cancel) ImGui::CloseCurrentPopup();
    end();
}

static void drawLeave() {
    if (g.askSave) { g.askSave = false; ImGui::OpenPopup("Save changes?"); }
    if (!begin("Save changes?", 440)) return;
    ImGui::TextUnformatted("Your names and changes are not saved yet.");
    dim(g.dbPath.empty() ? databaseFor(g.sourcePath) : g.dbPath);
    bool go = false, stay = false;
    if (pushButton("Save", true, 100)) { go = saveDatabase(false); stay = !go; }
    ImGui::SameLine();
    if (pushButton("Don't save", false, 100)) go = true;
    ImGui::SameLine();
    stay |= pushButton("Cancel", false, 90) || escape();
    if (go || stay) ImGui::CloseCurrentPopup();
    end();
    if (go || stay) {
        const App::Next what = g.next;
        g.next = App::Next::None;
        if (go) proceed(what, std::string(g.nextPath));
    }
}

static void drawDatabase() {
    if (g.askDatabase) { g.askDatabase = false; ImGui::OpenPopup("Saved database found"); }
    if (!begin("Saved database found", 460)) return;
    const std::string program = g.nextPath, db = databaseFor(program);
    ImGui::TextUnformatted("You worked on this file before.");
    dim(db);
    int pick = 0;
    if (pushButton("Open database", true, 120)) pick = 1;
    ImGui::SameLine();
    if (pushButton("Start fresh", false, 100)) pick = 2;
    ImGui::SameLine();
    if (pushButton("Cancel", false, 90) || escape()) pick = 3;
    if (pick) ImGui::CloseCurrentPopup();
    end();
    if (pick == 1) openFile(db);
    if (pick == 2) openFile(program, false);
}

static void drawPdb() {
    static App::Pdb what = App::Pdb::None;
    const char* const title = "Load PDB?";
    if (g.askPdb != App::Pdb::None) { what = std::exchange(g.askPdb, App::Pdb::None); ImGui::OpenPopup(title); }
    if (!begin(title, 480)) return;
    const bool found = what == App::Pdb::Found;
    if (found) ImGui::TextWrapped("The PDB of this program was found. It has the names and types its developers gave everything.");
    else if (what == App::Pdb::Other) complain("This PDB was not made with this program. Names and types can end up in the wrong places.");
    else ImGui::TextWrapped("The program does not say which PDB belongs to it, so there is no way to check this one.");
    dim(g.pdbPath);
    int pick = 0;
    if (pushButton(found ? "Load PDB" : "Load anyway", true, 110)) pick = 1;
    ImGui::SameLine();
    if (found) { if (pushButton("Without it", false, 100)) pick = 2; ImGui::SameLine(); }
    if (pushButton("Cancel", false, 90) || escape()) pick = 3;
    if (pick) ImGui::CloseCurrentPopup();
    end();
    const std::string pdb = g.pdbPath;
    if (found && pick == 1) openWith(g.nextPath, pdb);
    if (found && pick == 2) openWith(g.nextPath);
    if (!found && pick == 1) reanalyze(pdb);
}

static void searchText(char* buf, size_t size, const char* hint, bool& focus, int& pick) {
    FontScope f(fonts.mono, 13);
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (focus || ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    focus = false;
    if (ImGui::InputTextWithHint("##what", hint, buf, size, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll)) pick = 1;
}

static void searchButtons(int& pick) {
    if (pushButton("Find next", true, 100)) pick = 1;
    ImGui::SameLine();
    if (pushButton("Find all", false, 90)) pick = 2;
    ImGui::SameLine();
    if (pushButton("Cancel", false, 90) || escape()) pick = 3;
}

static bool check(const char* label, bool& on, bool sameLine = true) {
    if (sameLine) ImGui::SameLine(0, px(14));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(px(2), px(2)));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1);
    const bool hit = ImGui::Checkbox(label, &on);
    ImGui::PopStyleVar(2);
    return hit;
}

static bool opening(bool& asked, ImGuiKey key) { return asked && !ImGui::IsKeyDown(key) && std::exchange(asked, false); }

static void search(const analysis::Query& q, int pick) {
    if (pick == 1) findNext(q, g.searchUp);
    if (pick == 2) findAll(q);
}

static void drawFindText() {
    static char            buf[512] = "";
    static analysis::Query q;
    static std::string     why;
    static bool            focus = false;
    if (opening(g.openText, ImGuiKey_T)) {
        if (!buf[0]) std::snprintf(buf, sizeof buf, "%s", highlighted().c_str());
        why.clear();
        ImGui::OpenPopup("Search text");
    }
    if (!begin("Search text", 480)) return;
    if (!g.program) { ImGui::CloseCurrentPopup(); end(); return; }
    int pick = 0;
    searchText(buf, sizeof buf, "Instructions, names, strings, comments", focus, pick);
    check("Match case", q.matchCase, false);
    check("Whole word", q.wholeWord);
    check("Regular expression", q.regex);
    check("Search up", g.searchUp);
    if (!why.empty()) complain(why);
    else dim(inPseudocode() ? "Searches the pseudocode on screen." : "Searches the disassembly of the whole program.");
    searchButtons(pick);
    if (pick == 1 || pick == 2) {
        q.kind = analysis::Query::Kind::Text;
        q.text = buf;
        why = buf[0] ? "" : "Type something to search for.";
        try { analysis::TextMatcher test(q); } catch (const std::regex_error&) { why = "This is not a valid regular expression."; }
        if (!why.empty()) { pick = 0; focus = true; }
    }
    if (pick) ImGui::CloseCurrentPopup();
    end();
    search(q, pick);
}

static void drawFindValue() {
    static char            buf[64] = "";
    static analysis::Query q;
    static std::string     why;
    static bool            focus = false, decimal = false;
    if (opening(g.openValue, ImGuiKey_I)) { why.clear(); ImGui::OpenPopup("Search immediate value"); }
    if (!begin("Search immediate value", 480)) return;
    if (!g.program) { ImGui::CloseCurrentPopup(); end(); return; }
    int pick = 0;
    searchText(buf, sizeof buf, decimal ? "Decimal number" : "Hex number", focus, pick);
    check("Decimal", decimal, false);
    check("Search up", g.searchUp);
    check("Constants", q.constants, false);
    check("Offsets like [rcx+10h]", q.offsets);
    check("Data", q.data);
    const bool ok = analysis::parseValue(buf, decimal, q.value);
    if (!why.empty() && !ok) complain(why);
    else if (ok) {
        char s[96];
        const i64 v = (i64)q.value;
        std::snprintf(s, sizeof s, v < 0 ? "0x%llX, decimal %lld" : "0x%llX, decimal %llu", (unsigned long long)q.value, (unsigned long long)q.value);
        dim(s);
    } else dim("Finds the number whatever its size, also when it is written as -1.");
    searchButtons(pick);
    if (pick == 1 || pick == 2) {
        q.kind = analysis::Query::Kind::Value;
        why = ok ? "" : decimal ? "This is not a decimal number." : "This is not a hex number.";
        if (!ok) { pick = 0; focus = true; }
        else if (!q.constants && !q.offsets && !q.data) q.constants = q.offsets = q.data = true;
    }
    if (pick) ImGui::CloseCurrentPopup();
    end();
    search(q, pick);
}

static void drawFindBytes() {
    static char            buf[1024] = "";
    static analysis::Query q;
    static bool            focus = false, wide = false, tried = false;
    if (opening(g.openBytes, ImGuiKey_B)) { tried = false; ImGui::OpenPopup("Search bytes"); }
    if (!begin("Search bytes", 480)) return;
    if (!g.program) { ImGui::CloseCurrentPopup(); end(); return; }
    int pick = 0;
    searchText(buf, sizeof buf, "48 8B ?? 10  or  \"text\"", focus, pick);
    check("Quoted text as UTF-16", wide, false);
    check("Search up", g.searchUp);
    const std::string why = analysis::parseBytes(buf, wide, q);
    if (why.empty()) dim(analysis::bytesText(q) + "  (" + std::to_string(q.bytes.size()) + (q.bytes.size() == 1 ? " byte)" : " bytes)"));
    else if (tried) complain(why + ".");
    else dim("Bytes in the order they are in memory, ? for any digit.");
    searchButtons(pick);
    if ((pick == 1 || pick == 2) && !why.empty()) { pick = 0; focus = tried = true; }
    if (pick) ImGui::CloseCurrentPopup();
    end();
    search(q, pick);
}

static void drawSearching() {
    const float done = searchProgress();
    if (done >= 0 && !ImGui::IsPopupOpen("Searching")) ImGui::OpenPopup("Searching");
    if (!begin("Searching", 360)) return;
    ImGui::PushStyleColor(ImGuiCol_PlotHistogram, col::kAccent);
    ImGui::ProgressBar(std::max(done, 0.0f), ImVec2(-FLT_MIN, px(8)), "");
    ImGui::PopStyleColor();
    if (pushButton("Cancel", false, 90) || escape()) cancelSearch();
    if (done < 0) ImGui::CloseCurrentPopup();
    end();
}

static void drawMcp() {
    static char        port[8];
    static std::string why;
    const char* const  title = "MCP server";
    if (std::exchange(g.openMcp, false)) { std::snprintf(port, sizeof port, "%d", mcpSettings.port); why.clear(); ImGui::OpenPopup(title); }
    if (!begin(title, 460)) return;
    dim("Lets Claude Code and other AI tools work with the open program: pseudocode, disassembly, references, strings, searches, names.");
    const int running = mcpPort(), wanted = std::atoi(port);
    bool go = false;
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Port");
    ImGui::SameLine();
    {
        FontScope f(fonts.mono, 13);
        ImGui::SetNextItemWidth(px(90));
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        go = ImGui::InputText("##port", port, sizeof port, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CharsDecimal | ImGuiInputTextFlags_AutoSelectAll);
    }
    if (check(("Start with " + std::string(kAppName)).c_str(), mcpSettings.autostart)) ImGui::MarkIniSettingsDirty();
    if (!why.empty()) complain(why);
    else if (running) {
        ImGui::PushStyleColor(ImGuiCol_Text, col::kGreen);
        ImGui::TextUnformatted(("Running at " + mcpAddress()).c_str());
        ImGui::PopStyleColor();
        if (running != mcpSettings.port) dim("Port " + std::to_string(mcpSettings.port) + " is taken, so it uses the next free one.");
    } else dim("Not running. When the port is taken, the next free one is used.");
    const bool move = running && wanted != mcpSettings.port;
    if (pushButton(!running ? "Start" : move ? "Restart" : "Stop", true, 100)) {
        if (running && !move) { stopMcp(); g.status = "MCP server stopped"; }
        else go = true;
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(!running);
    if (pushButton("Copy address", false, 110)) { ImGui::SetClipboardText(mcpAddress().c_str()); g.status = "Copied " + mcpAddress(); }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (pushButton("Close", false, 90) || escape()) ImGui::CloseCurrentPopup();
    if (go) {
        why = wanted < 1 || wanted > 65535 ? "The port has to be from 1 to 65535." : "";
        if (why.empty()) {
            mcpSettings.port = wanted;
            ImGui::MarkIniSettingsDirty();
            startMcp(why);
        }
    }
    end();
}

static void drawThreads() {
    static char       count[8];
    static std::string why;
    const char* const title = "Analysis threads";
    const int all = threadsHere(), half = std::max(2, all / 2);
    if (std::exchange(g.openThreads, false)) { std::snprintf(count, sizeof count, "%d", analysisSettings.threads ? std::min(analysisSettings.threads, all) : half); why.clear(); ImGui::OpenPopup(title); }
    if (!begin(title, 420)) return;
    dim("How many threads may work on a program at once. More are faster, but need more memory and leave less for everything else.");
    bool ok = false;
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Threads");
    ImGui::SameLine();
    {
        FontScope f(fonts.mono, 13);
        ImGui::SetNextItemWidth(px(70));
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ok = ImGui::InputText("##threads", count, sizeof count, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_CharsDecimal | ImGuiInputTextFlags_AutoSelectAll);
    }
    ImGui::SameLine();
    ImGui::TextUnformatted(("of " + std::to_string(all)).c_str());
    if (why.empty()) dim("Used from the next program on, or after Analysis, Reanalyze.");
    else complain(why);
    ok |= pushButton("Set", true, 100);
    ImGui::SameLine();
    if (pushButton(("Half (" + std::to_string(half) + ")").c_str(), false, 100)) { std::snprintf(count, sizeof count, "%d", half); ok = true; }
    ImGui::SameLine();
    const bool cancel = pushButton("Cancel", false, 90) || escape();
    if (ok) {
        const int n = std::atoi(count);
        why = n < 1 || n > all ? "It has to be from 1 to " + std::to_string(all) + "." : "";
        if (why.empty()) {
            analysisSettings.threads = n == half ? 0 : n;
            ImGui::MarkIniSettingsDirty();
            g.status = "Analysis uses " + std::to_string(n) + (n == 1 ? " thread" : " threads") + " from the next program on";
        }
    }
    if (cancel || (ok && why.empty())) ImGui::CloseCurrentPopup();
    end();
}

static void drawAbout() {
    if (g.openAbout) { g.openAbout = false; ImGui::OpenPopup(kAppName); }
    if (!begin(kAppName, 430)) return;
    dim("Disassembler and decompiler for 32-bit and 64-bit Windows, Linux and Intel Mac programs, by CG & Claude.");
    static const char* const kKeys[][2] = {
        {"G", "Go to an address, RVA or name"}, {"Esc, Ctrl+Enter", "Back, forward"}, {"Space", "Graph / linear"},
        {"Tab, F5", "Decompiler and back"},     {"N", "Rename, variables too"}, {"; or /", "Comment"}, {"A", "Turn data into a string"},                     {"X", "References to a name"},
        {"H", "Constant in hex / decimal"},     {"Double click", "Jump to a name"},  {"Ctrl+C, Ctrl+A", "Copy, select all"},
        {"Ctrl+F", "Filter names or strings"},  {"Shift+F12, Shift+F4", "Strings, names"},            {"Ctrl+S", "Save the database"},
        {"Ctrl+wheel", "Zoom the graph"},       {"Alt+T, I, B", "Search text, values, bytes"}, {"Ctrl+T, I, B", "Find the next one"},
        {"Alt+Up, Down", "Search the highlighted word"}, {"Alt+Shift+Up, Down", "Where a register is set, used"},
        {"Ctrl+Alt+0", "Keep a word highlighted"}, {"F9, F2", "Debug and continue, breakpoint"}, {"F7, F8, Ctrl+F7", "Step into, over, out"}, {"F4", "Run to the cursor"},
    };
    if (ImGui::BeginTable("keys", 2)) {
        ImGui::TableSetupColumn("key", ImGuiTableColumnFlags_WidthFixed, px(142));
        for (const auto& k : kKeys) {
            ImGui::TableNextColumn();
            { FontScope f(fonts.mono, 12); ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(col::kCyan), "%s", k[0]); }
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(k[1]);
        }
        ImGui::EndTable();
    }
    if (pushButton("Close", true, 90) || escape()) ImGui::CloseCurrentPopup();
    end();
}

static void drawPluginManager() {
    if (takePluginManager()) ImGui::OpenPopup("Plugins");
    if (!begin("Plugins", 620)) return;
    const std::vector<PluginRow> all = pluginRows();
    if (all.empty()) dim("No plugins yet. Put their .dll files into the plugins folder and press Reload.");
    const float most = ImGui::GetMainViewport()->Size.y * 0.5f;
    ImGui::SetNextWindowSizeConstraints(ImVec2(0, 0), ImVec2(FLT_MAX, most));
    if (!all.empty() && ImGui::BeginChild("all", ImVec2(0, 0), ImGuiChildFlags_AutoResizeY)) {
        for (size_t i = 0; i < all.size(); ++i) {
            const PluginRow& r = all[i];
            ImGui::PushID((int)i);
            if (i) ImGui::Separator();
            bool on = r.on;
            if (ImGui::Checkbox((r.name + (r.version.empty() ? "" : " " + r.version)).c_str(), &on)) switchPlugin(i, on);
            ImGui::Indent(px(26));
            if (!r.about.empty()) ImGui::TextWrapped("%s", r.about.c_str());
            dim((r.author.empty() ? "" : "By " + r.author + ". ") + r.path);
            if (r.on && !r.running) complain(r.problem.empty() ? "Not running" : r.problem);
            for (const std::string& n : r.notes) complain("No shortcut for " + n);
            ImGui::Unindent(px(26));
            ImGui::PopID();
        }
        ImGui::Dummy(ImVec2(0, px(3)));
    }
    if (!all.empty()) ImGui::EndChild();
    if (pushButton("Close", true, 90) || escape()) ImGui::CloseCurrentPopup();
    ImGui::SameLine();
    if (pushButton("Reload", false, 90)) reloadPlugins();
    ImGui::SameLine();
    if (pushButton("Load plugin...", false, 120)) askLoadPlugin();
    ImGui::SameLine();
    if (pushButton("Open folder", false, 110)) openPluginFolder();
    end();
}

static void drawPluginMessage() {
    static std::string from, text;
    constexpr const char* kTitle = "Message from a plugin";
    if (!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup) && pluginMessage(from, text)) ImGui::OpenPopup(kTitle);
    if (!begin(kTitle, 420)) return;
    dim(from);
    ImGui::TextWrapped("%s", text.c_str());
    if (pushButton("OK", true, 90) || escape() || ImGui::IsKeyPressed(ImGuiKey_Enter, false)) ImGui::CloseCurrentPopup();
    end();
}

void drawDialogs() {
    drawRebase();
    drawRename();
    drawComment();
    drawLeave();
    drawDatabase();
    drawPdb();
    drawMcp();
    drawThreads();
    drawAbout();
    drawFindText();
    drawFindValue();
    drawFindBytes();
    drawSearching();
    drawPluginManager();
    drawPluginMessage();
    drawDebugStart();
    drawDebugAttach();
    drawDebugEdit();
}

}
