#include "gui/App.h"
#include "gui/Window.h"
#include "gui/Plugins.h"
#include "gui/Debug.h"
#include "imgui_internal.h"
#include <shellapi.h>

#pragma comment(lib, "shell32.lib")

using namespace velocity_dism;
using namespace velocity_dism::gui;

static void shortcuts() {
    ImGuiIO& io = ImGui::GetIO();
    static bool popupBefore = false;
    const bool open = ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopup), popup = open || popupBefore, typing = io.WantTextInput;
    popupBefore = open;
    auto pressed = [](ImGuiKey k) { return ImGui::IsKeyPressed(k, false); };
    if (window::closeAsked()) leave(App::Next::Exit);
    static bool gHeld = false;
    if (pressed(ImGuiKey_G)) gHeld = !typing && !popup && !io.KeyCtrl && !io.KeyAlt;
    if (gHeld && ImGui::IsKeyReleased(ImGuiKey_G)) { gHeld = false; if (g.program) g.openGoto = true; }
    if (popup) {
        if (open && pressed(ImGuiKey_Escape) && !ImGui::GetTopMostPopupModal()) ImGui::ClosePopupToLevel(0, true);
        return;
    }
    searchKeys(typing);
    if (!typing) { pluginKeys(); debugKeys(); }
    if (io.KeyCtrl && !io.KeyAlt) {
        if (pressed(ImGuiKey_O)) askOpen();
        if (pressed(ImGuiKey_W)) leave(App::Next::Close);
        if (pressed(ImGuiKey_S)) saveDatabase(io.KeyShift);
        if (pressed(ImGuiKey_G) && g.program) g.openGoto = true;
        if (pressed(ImGuiKey_F) && g.program) { if (g.explorerTab == kSegments) g.explorerTab = kSymbols; g.focusFilter = true; }
        if (pressed(ImGuiKey_X) && !typing && g.listing) xrefsHere();
        if (pressed(ImGuiKey_Enter) && !typing) step(1);
    }
    if (ImGui::IsMouseClicked(3)) step(-1);
    if (ImGui::IsMouseClicked(4)) step(1);
    if (typing || !g.listing) return;
    if (pressed(ImGuiKey_Escape)) step(-1);
    if (io.KeyShift && pressed(ImGuiKey_F12)) { g.explorerTab = kStrings; g.focusFilter = true; }
    if (io.KeyShift && !io.KeyCtrl && !io.KeyAlt && pressed(ImGuiKey_F4)) { g.explorerTab = kNames; g.focusFilter = true; }
    if (io.KeyCtrl || io.KeyAlt) return;
    if (!g.paneFocused && g.selectedFunc >= 0) {
        if (pressed(ImGuiKey_N)) renameFromView("", kDecompiler);
        if (pressed(ImGuiKey_X)) showXrefs(g.selectedFuncVA);
    }
    const int mode = g.panes[g.pane];
    if (pressed(ImGuiKey_Space)) showMode(mode == kGraph ? kLinear : kGraph);
    if (pressed(ImGuiKey_Tab)) showMode(mode == kDecompiler ? g.lastAsm : kDecompiler);
    if (pressed(ImGuiKey_F5)) showMode(kDecompiler);
}

static void frame() {
    static float scale = window::scale();
    if (scale != window::scale()) setScale(scale = window::scale());
    static bool first = true;
    if (std::exchange(first, false) && mcpSettings.autostart) { std::string why; startMcp(why); }
    finishAnalysis();
    finishDecompiling();
    if (const std::wstring path = window::dropped(); !path.empty()) dropFile(pathText(path));
    serveMcp();
    servePlugins();
    serveDebugger();
    shortcuts();

    static std::string shown;
    std::string title = kAppName;
    if (!g.imagePath.empty()) title += " - " + g.imagePath;
    if (g.dirty) title += " *";
    if (g.analyzing.load()) title += " (analyzing...)";
    if (title != shown) SetWindowTextA(window::handle(), (shown = title).c_str());

    drawTitleBar();
    drawStatusBar();
    drawPanels();
    if (const auto va = std::exchange(g.toString, std::nullopt)) toggleString(*va);
    drawDebugger();
    drawPlugins();
    syncViews();
    drawDialogs();
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int show) {
    if (!window::create(inst, show, L"Velocity Dism")) return 1;
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard | ImGuiConfigFlags_DockingEnable;
    io.ConfigWindowsMoveFromTitleBarOnly = true;
    setupTheme(window::scale());
    addSettings();

    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        if (argc > 1) openFile(pathText(argv[1]));
        LocalFree(argv);
    }

    window::run(frame);
    stopDebugger();
    stopPlugins();
    stopMcp();
    stopSearch();
    stopDecompiling();
    if (g.bgThread.joinable()) g.bgThread.join();
    window::destroy();
    return 0;
}
