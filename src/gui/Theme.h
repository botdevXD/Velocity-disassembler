#pragma once
#include "core/Names.h"
#include "core/Words.h"
#include "imgui.h"
#include <array>
#include <functional>
#include <string>

namespace velocity_dism::gui {

namespace col {
constexpr ImU32 rgb(unsigned v, unsigned a = 255) { return IM_COL32(v >> 16 & 255, v >> 8 & 255, v & 255, a); }
constexpr ImU32 kBack    = rgb(0x0D0E11);
constexpr ImU32 kPanel   = rgb(0x1B1B1F);
constexpr ImU32 kRaised  = rgb(0x1F1F23);
constexpr ImU32 kHeader  = rgb(0x292A2D);
constexpr ImU32 kBorder  = rgb(0x3B3743);
constexpr ImU32 kBorder2 = rgb(0x433E4D);
constexpr ImU32 kAccent  = rgb(0x8B5CF6);
constexpr ImU32 kSelect  = rgb(0x352B4D);
constexpr ImU32 kLilac   = rgb(0xD0BCFF);
constexpr ImU32 kOnLilac = rgb(0x3C0091);
constexpr ImU32 kText    = rgb(0xE3E2E6);
constexpr ImU32 kText2   = rgb(0xCBC3D7);
constexpr ImU32 kDim     = rgb(0x958EA0);
constexpr ImU32 kFaint   = rgb(0x5C5866);
constexpr ImU32 kCyan    = rgb(0x7BD0FF);
constexpr ImU32 kOrange  = rgb(0xFFB869);
constexpr ImU32 kGreen   = rgb(0x34D399);
constexpr ImU32 kRed     = rgb(0xFB7185);
constexpr ImU32 kKeyword = rgb(0xB69DF8);
constexpr ImU32 kDots    = rgb(0x232328);
constexpr ImU32 kComment = rgb(0xF2D98D);
}

struct Fonts {
    ImFont* ui = nullptr;
    ImFont* bold = nullptr;
    ImFont* mono = nullptr;
};
extern Fonts fonts;

void  setupTheme(float dpiScale);
void  setScale(float dpiScale);
float px(float v);

struct FontScope {
    FontScope(ImFont* f, float size) { ImGui::PushFont(f, size); }
    ~FontScope() { ImGui::PopFont(); }
    FontScope(const FontScope&) = delete;
};

enum class Icon { Search, Terminal, Refresh, Graph, Linear, Code, ZoomIn, ZoomOut, Fit, ChevronDown, ChevronRight,
                  Function, Minimize, Maximize, Restore, Close, Back, Forward, Play, Pause, Stop, Into, Over, Out };
void drawIcon(ImDrawList* dl, Icon icon, ImVec2 centre, float size, ImU32 color);

bool iconButton(const char* id, Icon icon, ImVec2 size, bool enabled = true, const char* tip = nullptr);
void tabStrip(const char* id, const char* const* labels, int count, int& current);
void sectionTitle(const std::string& title, const std::string& note, ImU32 noteColor = col::kDim);
bool pushButton(const char* label, bool primary = false, float width = 0);
bool searchBox(const char* id, const char* hint, char* buf, size_t size, bool focus = false);

struct ListState {
    ImS64 top = 0;
    ImS64 cursor = -1;
    ImS64 menu = -1;
    bool  grab = false;
};
struct ListHit {
    ImS64 clicked = -1, opened = -1, hovered = -1;
};
using RowPainter = std::function<void(ImS64 row, ImVec2 min, ImVec2 max, bool hovered)>;
ListHit list(const char* id, ListState& st, ImS64 count, float rowHeight, ImVec2 size, const RowPainter& draw);
void    listShow(ListState& st, ImS64 row, ImS64 page);
void textAt(ImDrawList* dl, ImFont* font, float size, ImVec2 pos, ImU32 color, const std::string& s);
float textWidth(ImFont* font, float size, const std::string& s);
std::string fit(ImFont* font, float size, const std::string& s, float width);

enum class Name { None, Function, Data };
using NameKind = std::function<Name(const std::string&)>;

struct Pen { ImDrawList* dl; ImFont* font; float size; float cw; };
void drawAsm(const Pen& pen, ImVec2 at, const Line& line, size_t from, const NameKind& kind, bool links = false);
void drawC(const Pen& pen, ImVec2 at, const Line& line, const NameKind& kind);
void drawListing(const Pen& pen, ImVec2 at, const Line& line, const NameKind& kind, bool address = true);

std::string shortWord(const std::string& word);
bool commentTyped();

struct LitWords {
    std::array<std::string, 8> words;
    int find(const std::string& w) const { for (int i = 0; i < 8; ++i) if (!w.empty() && words[i] == w) return i; return -1; }
};
extern LitWords lit;
ImU32 litColor(int i);
void drawLit(ImDrawList* dl, const Line& line, const std::string& mark, ImVec2 at, float cw, float height);

}
