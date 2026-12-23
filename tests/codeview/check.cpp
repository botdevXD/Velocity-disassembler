#include "gui/CodeView.h"
#include "gui/Numbers.h"
#include "imgui_internal.h"
#include <cstdio>
#include <cstdlib>
#include <random>

using velocity_dism::i64;
using velocity_dism::gui::CodeView;

static std::string g_clip;
static std::mt19937 g_rng(1);
static int roll(int a, int b) { return a + (int)(g_rng() % (unsigned)(b - a + 1)); }

struct Rig {
    CodeView         view;
    CodeView::Event  last;
    ImVec2           origin;
    float            cw = 0, lh = 0;
    explicit Rig(CodeView::Syntax s) : view(s) {}

    void frame() {
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(1000, 600);
        io.DeltaTime = roll(4, 34) / 1000.0f;
        ImGui::NewFrame();
        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("w", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);
        origin = ImGui::GetCursorScreenPos();
        cw = CodeView::charWidth();
        lh = CodeView::rowHeight();
        auto ev = view.draw("view");
        if (ev.action != CodeView::Action::None || !ev.message.empty()) last = ev;
        ImGui::End();
        ImGui::Render();
    }
    void frames(int n) { while (n--) frame(); }
    ImVec2 at(int row, int col) const { return ImVec2(origin.x + CodeView::leftPad() + (col + 0.2f) * cw, origin.y + (row + 0.5f) * lh); }
    void move(ImVec2 p) { ImGui::GetIO().AddMousePosEvent(p.x, p.y); }
    void button(int b, bool down) { ImGui::GetIO().AddMouseButtonEvent(b, down); }
    void click(ImVec2 p, int b = 0) { move(p); button(b, true); frames(roll(1, 2)); button(b, false); frame(); }
    void ctrl(ImGuiKey k) {
        ImGuiIO& io = ImGui::GetIO();
        io.AddKeyEvent(ImGuiMod_Ctrl, true); io.AddKeyEvent(k, true); frames(2);
        io.AddKeyEvent(k, false); io.AddKeyEvent(ImGuiMod_Ctrl, false); frames(2);
    }
    void key(ImGuiKey k) { ImGui::GetIO().AddKeyEvent(k, true); frames(2); ImGui::GetIO().AddKeyEvent(k, false); frames(2); }
    void rest() { frames(80); }
};

int main() {
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.BackendFlags |= ImGuiBackendFlags_RendererHasTextures;
    ImGui::GetPlatformIO().Platform_SetClipboardTextFn = [](ImGuiContext*, const char* t) { g_clip = t; };
    int bad = 0, runs = 0;
    auto expect = [&](bool ok, const char* what) { ++runs; if (!ok && ++bad <= 10) std::printf("  FAILED: %s (clipboard \"%.60s\")\n", what, g_clip.c_str()); };

    for (auto syntax : {CodeView::Syntax::C, CodeView::Syntax::Asm}) {
        Rig r(syntax);
        auto text = [](i64 n) { return "  v" + std::to_string(n) + " = sub_" + std::to_string(140000000 + n) + "(a1, qword_146C1B2B8);"; };
        r.view.setContent(5000, text);
        r.frames(3);
        for (int i = 0; i < 300; ++i) {
            r.view.scrollTo(roll(3, 4900));
            const i64 top = r.view.caretRow() - 3;
            r.frames(2);
            const int row = roll(0, 20);
            const std::string line = text(top + row);
            const int col = (int)line.find("sub_") + roll(0, 12);

            r.last = {};
            for (int k = 0; k < 2; ++k) r.click(r.at(row, col));
            expect(r.last.action == CodeView::Action::Jump && r.last.word == line.substr(line.find("sub_"), 13), "double click jumps");
            r.rest();

            g_clip.clear();
            r.click(r.at(row, col)); r.ctrl(ImGuiKey_C);
            expect(g_clip == line, "click + Ctrl+C");
            r.rest();

            const int to = roll(0, 20) == row ? (row + 1) % 21 : (row + roll(1, 20)) % 21;
            r.move(r.at(row, 0)); r.button(0, true); r.frame();
            for (int k = 1; k <= 4; ++k) { r.move(r.at(row + (to - row) * k / 4, 6)); r.frame(); }
            if (i % 3 == 0) { r.move(ImVec2(-FLT_MAX, -FLT_MAX)); r.frame(); }
            r.button(0, false); r.frames(2);
            const int lo = std::min(row, to), hi = std::max(row, to);
            std::string want = text(top + lo).substr(row < to ? 0 : 6);
            for (int k = lo + 1; k < hi; ++k) want += "\r\n" + text(top + k);
            want += "\r\n" + text(top + hi).substr(0, row < to ? 6 : 0);
            g_clip.clear(); r.ctrl(ImGuiKey_C);
            expect(g_clip == want, "drag + Ctrl+C");
            r.rest();

            g_clip.clear();
            r.move(r.at((lo + hi) / 2 + (hi - lo < 2 && row >= to ? 0 : 0), 8)); r.frame();
            const ImVec2 m = r.at(hi - lo >= 2 ? lo + 1 : lo, 8);
            r.click(m, 1); r.frames(2);
            const std::string whole = hi - lo >= 2 || row > to ? want : std::string();
            r.move(ImVec2(m.x + 20, m.y + 6)); r.frame();
            if (ImGuiWindow* pop = ImGui::GetCurrentContext()->OpenPopupStack.empty() ? nullptr : ImGui::GetCurrentContext()->OpenPopupStack.back().Window) {
                const ImVec2 item(pop->Pos.x + 30, pop->Pos.y + pop->WindowPadding.y + r.lh * 0.5f);
                r.move(item); r.frame(); r.click(item); r.frames(3);
                expect(whole.empty() ? !g_clip.empty() : g_clip == whole, "menu Copy");
            } else expect(false, "menu opens");
            r.rest();
        }
        g_clip.clear(); r.click(r.at(5, 2)); r.ctrl(ImGuiKey_A); r.ctrl(ImGuiKey_C);
        std::string all; for (i64 n = 0; n < 5000; ++n) all += (n ? "\r\n" : "") + text(n);
        expect(g_clip == all, "Ctrl+A, Ctrl+C");
    }
    {
        using velocity_dism::gui::literals;
        using velocity_dism::gui::NumberBases;
        using velocity_dism::gui::withBases;
        auto conv = [&](const char* line, int index, bool hex, bool asmLine, const char* want) {
            NumberBases b;
            b[7][index].hex = hex;
            const std::string got = withBases(line, 7, b, asmLine);
            expect(got == want, want);
            expect(withBases(line, 6, b, asmLine) == line, "other rows stay as they are");
            if (got != want) std::printf("    got %s\n", got.c_str());
        };
        conv("  v2 = v3 + 56; // [rsp+30h] 12", 0, true, false, "  v2 = v3 + 0x38; // [rsp+30h] 12");
        conv("  sub_140001000(v1, 10, 0x20);", 1, false, false, "  sub_140001000(v1, 10, 32);");
        conv("  v1 = 5580781926353383260LL >> 4;", 0, true, false, "  v1 = 0x4D72EB980136AF5CLL >> 4;");
        conv("  v1 = 0xFFFFFFFFFFFFFFFFuLL;", 0, false, false, "  v1 = 18446744073709551615uLL;");
        conv("  f(\"100%\", 'a', 1.5, 2.0e-7, 100);", 0, true, false, "  f(\"100%\", 'a', 1.5, 2.0e-7, 0x64);");
        conv(".text:0000000140001000     lea     r8, [rdi+0x10]    ; 32", 0, false, true, ".text:0000000140001000     lea     r8, [rdi+16]    ; 32");
        conv("  if ( v1 == -1 )", 0, true, false, "  if ( v1 == -0x1 )");
        expect(literals("LABEL_2: v12 = xmm0; // 5", false).empty(), "names are not numbers");
        expect(literals("  *((_QWORD *)a1 + 3) = v2[4];", false).size() == 2, "indices are numbers");
    }
    for (auto syntax : {CodeView::Syntax::C, CodeView::Syntax::Asm}) {
        Rig r(syntax);
        r.view.setContent(200, [](i64 n) { return "  v1 = sub_1000(a1, " + std::to_string(1000 + n) + ", 0x20);"; });
        r.frames(3);
        for (int i = 0; i < 100; ++i) {
            const int row = roll(0, 20), k = roll(0, 1), col = k ? 26 + roll(0, 3) : 20 + roll(0, 3);
            r.last = {};
            r.click(r.at(row, col));
            r.key(ImGuiKey_H);
            expect(r.last.action == CodeView::Action::Number && r.last.row == row && r.last.index == k, "H picks the clicked number");
            r.last = {};
            r.click(r.at(row, 8));
            r.key(ImGuiKey_H);
            expect(r.last.action == CodeView::Action::None, "H does nothing on a name");
            r.rest();
        }
    }
    for (auto syntax : {CodeView::Syntax::C, CodeView::Syntax::Asm}) {
        Rig r(syntax);
        r.view.setContent(400, [](i64) { return std::string("  v1 = Game::Player::Update(a1 ? b : c, x:y, LABEL_2:);"); });
        r.frames(3);
        auto word = [&](int col) { r.last = {}; r.click(r.at(4, col)); r.key(ImGuiKey_N); return r.last.action == CodeView::Action::Rename ? r.last.word : std::string("-"); };
        for (int i = 0; i < 40; ++i) {
            expect(word(roll(7, 26)) == "Game::Player::Update", "a click anywhere in A::B::C takes the whole name");
            expect(word(42) == "y" && word(40) == "x", "a single colon separates words");
            expect(word(54) == "", "N without a name");
            r.rest();
            r.view.scrollTo(roll(0, 300));
            r.move(r.at(roll(0, 10), 9)); r.button(0, true); r.frames(1); r.button(0, false); r.frames(2);
            const CodeView::Spot was = r.view.spot();
            r.rest();
            r.view.scrollTo(roll(0, 300));
            r.frames(2);
            r.view.restore(was);
            r.frames(3);
            expect(r.view.spot() == was, "restore brings scroll and caret back");
            r.last = {};
            r.click(r.at(4, 10)); r.ctrl(ImGuiKey_Enter);
            expect(r.last.action == CodeView::Action::None, "Ctrl+Enter is not a jump");
            r.rest();
        }
    }
    std::printf("%d checks, %d failed\n", runs, bad);
    return bad ? 1 : 0;
}
