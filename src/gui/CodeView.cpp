#include "gui/CodeView.h"
#include "gui/Numbers.h"
#include "imgui_internal.h"
#include <algorithm>
#include <utility>

namespace velocity_dism::gui {

void CodeView::setContent(i64 rows, std::function<std::string(i64)> row) {
    rows_ = rows;
    row_ = std::move(row);
    top_ = left_ = 0;
    maxCols_ = 0;
    anchor_ = caret_ = pick_ = Pos{};
    mark_.clear();
}

void CodeView::refresh(i64 rows) {
    rows_ = rows;
    mark_.clear();
    for (Pos* p : {&anchor_, &caret_, &pick_}) p->row = std::clamp<i64>(p->row, 0, std::max<i64>(rows_ - 1, 0));
}

void CodeView::restore(const Spot& s) {
    if (rows_ <= 0) return;
    top_ = std::clamp<i64>(s.top, 0, rows_ - 1);
    caret_.row = std::clamp<i64>(s.row, 0, rows_ - 1);
    caret_.col = s.col;
    anchor_ = pick_ = caret_;
    left_ = 0;
    mark_.clear();
}

int CodeView::literalAt(const Pos& p, bool* hex) const {
    if (p.row < 0 || p.row >= rows_ || syntax_ == Syntax::Hex) return -1;
    const auto all = literals(row_(p.row), syntax_ == Syntax::Asm);
    for (size_t i = 0; i < all.size(); ++i)
        if (p.col >= all[i].column && p.col < all[i].column + all[i].to - all[i].from) { if (hex) *hex = all[i].hex; return (int)i; }
    return -1;
}

void CodeView::scrollTo(i64 row) {
    if (rows_ <= 0) return;
    row = std::clamp<i64>(row, 0, rows_ - 1);
    top_ = std::max<i64>(0, row - 3);
    left_ = 0;
    anchor_ = caret_ = Pos{row, 0};
}

void CodeView::show(i64 row) {
    if (rows_ <= 0 || (row >= top_ && row < top_ + page_)) return;
    top_ = std::clamp<i64>(row - std::max<i64>(page_ / 3, 8), 0, rows_ - 1);
}

void CodeView::moveTo(i64 row) {
    if (rows_ <= 0) return;
    row = std::clamp<i64>(row, 0, rows_ - 1);
    show(row);
    anchor_ = caret_ = pick_ = Pos{row, 0};
}

ImU32 markColor(const RowMark& m) { return m.here ? col::rgb(0x34D399, 46) : m.point == RowMark::On ? col::rgb(0xFB7185, 42) : m.point ? col::rgb(0xFB7185, 18) : 0; }

void drawMark(ImDrawList* dl, ImVec2 c, float size, const RowMark& m) {
    if (m.point == RowMark::On) dl->AddCircleFilled(c, m.here ? size * 1.35f : size, col::kRed);
    else if (m.point) dl->AddCircle(c, size - 0.5f, m.point == RowMark::Off ? col::kDim : col::kRed, 0, std::max(1.0f, size * 0.3f));
    if (!m.here) return;
    const float r = size * 0.95f;
    dl->AddTriangleFilled(ImVec2(c.x - r * 0.75f, c.y - r), ImVec2(c.x + r, c.y), ImVec2(c.x - r * 0.75f, c.y + r), m.point == RowMark::On ? IM_COL32_WHITE : col::kGreen);
}

float CodeView::gutter() const {
    if (!numbers_) return 0;
    int digits = 3;
    for (i64 n = rows_; n >= 1000; n /= 10) ++digits;
    return ImFloor(digits * charWidth() + px(18));
}

void CodeView::select(i64 row, int from, int to) {
    if (rows_ <= 0) return;
    row = std::clamp<i64>(row, 0, rows_ - 1);
    show(row);
    anchor_ = pick_ = Pos{row, from};
    caret_ = Pos{row, to};
    sideways_ = true;
}

float CodeView::charWidth() { return ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0, "0").x; }
float CodeView::rowHeight() { return ImFloor(ImGui::GetTextLineHeight() * 1.42f); }
float CodeView::leftPad()   { return ImFloor(px(12)); }

void CodeView::selectAll() {
    if (rows_ <= 0) return;
    anchor_ = Pos{0, 0};
    caret_ = Pos{rows_ - 1, (int)line(rows_ - 1).s.size()};
}

std::string CodeView::copySelection() {
    if (rows_ <= 0) return {};
    Pos a = anchor_, b = caret_;
    if (b < a) std::swap(a, b);
    if (a == b) {
        ImGui::SetClipboardText(line(a.row).s.c_str());
        return "Copied 1 line";
    }
    i64 total = b.row - a.row + 1, last = std::min(b.row, a.row + kMaxCopyRows - 1);
    std::string out;
    for (i64 r = a.row; r <= last; ++r) {
        const std::string s = line(r).s;
        size_t from = r == a.row ? std::min<size_t>(a.col, s.size()) : 0;
        size_t to = r == b.row ? std::min<size_t>(b.col, s.size()) : s.size();
        if (to > from) out.append(s, from, to - from);
        if (r != b.row) out += "\r\n";
    }
    ImGui::SetClipboardText(out.c_str());
    if (last != b.row)
        return "Copied the first " + std::to_string(kMaxCopyRows) + " of " + std::to_string(total) +
               " lines. Use File > Export for everything.";
    return "Copied " + std::to_string(total) + (total == 1 ? " line" : " lines");
}

void CodeView::drawRow(ImDrawList* dl, ImVec2 at, const Line& line, float cw) const {
    const std::string& s = line.s;
    const Pen pen{dl, ImGui::GetFont(), ImGui::GetFontSize(), cw};
    if (syntax_ == Syntax::C) { drawC(pen, at, line, nameKind_); return; }
    if (syntax_ == Syntax::Hex) {
        const size_t a = std::min(s.find(' '), s.size()), b = std::min(s.find("   ", a), s.size());
        dl->AddText(at, col::kDim, s.c_str(), s.c_str() + a);
        dl->AddText(ImVec2(at.x + a * cw, at.y), col::kText, s.c_str() + a, s.c_str() + b);
        dl->AddText(ImVec2(at.x + b * cw, at.y), col::kDim, s.c_str() + b, s.c_str() + s.size());
        return;
    }
    drawListing(pen, at, line, nameKind_);
}

CodeView::Event CodeView::draw(const char* id) {
    Event ev;
    ImGui::PushID(id);
    ImGuiIO& io = ImGui::GetIO();
    const float cw = charWidth(), lh = rowHeight(), pad = leftPad(), side = gutter();
    const float bar = ImGui::GetStyle().ScrollbarSize;
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    ImVec2 size = ImGui::GetContentRegionAvail();
    size.x = std::max(size.x, bar + side + cw * 4);
    size.y = std::max(size.y, bar + lh * 2);
    const ImVec2 area(size.x - bar, size.y - bar);
    const i64 page = page_ = std::max<i64>(1, (i64)(area.y / lh));
    const ImS64 maxTop = std::max<i64>(0, rows_ - page);
    if (std::exchange(sideways_, false)) {
        const ImS64 a = (ImS64)(std::min(anchor_.col, caret_.col) * cw), b = (ImS64)(std::max(anchor_.col, caret_.col) * cw + pad);
        if (b > left_ + (ImS64)(area.x - side)) left_ = b - (ImS64)((area.x - side) * 0.7f);
        if (a < left_) left_ = std::max<ImS64>(0, a - (ImS64)(cw * 8));
    }

    ImGui::PushItemFlag(ImGuiItemFlags_NoNav, true);
    ImGui::InvisibleButton("##text", area, ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    ImGui::PopItemFlag();
    const bool hovered = ImGui::IsItemHovered(), active = ImGui::IsItemActive();
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_TextInput);

    auto hit = [&](ImVec2 m) {
        Pos p;
        p.row = std::clamp<i64>(top_ + (i64)ImFloor((m.y - p0.y) / lh), 0, std::max<i64>(rows_ - 1, 0));
        int len = (int)line(p.row).s.size();
        p.col = std::clamp((int)((m.x - p0.x - side - pad + (float)left_) / cw + 0.4f), 0, len);
        return p;
    };
    auto under = [&](ImVec2 m) {
        Pos p = hit(m);
        p.col = std::max(0, (int)((m.x - p0.x - side - pad + (float)left_) / cw));
        return p;
    };
    auto wordUnder = [&](ImVec2 m, int* a, int* b) {
        const Pos p = under(m);
        return line(p.row).wordAt(p.col, a, b);
    };

    if (hovered && rows_ > 0 && (ImGui::IsMouseClicked(ImGuiMouseButton_Left) || ImGui::IsMouseClicked(ImGuiMouseButton_Right))) ++clicks_;
    if (rows_ > 0) {
        const bool margin = marks_ && io.MousePos.x < p0.x + (numbers_ ? side : pad) && io.MousePos.x >= p0.x;
        if (hovered && margin) ImGui::SetMouseCursor(ImGuiMouseCursor_Arrow);
        if (hovered && margin && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
            if (const i64 r = top_ + (i64)ImFloor((io.MousePos.y - p0.y) / lh); r < rows_) { ev.action = Action::Point; ev.row = r; anchor_ = caret_ = pick_ = Pos{r, 0}; }
            ImGui::ClearActiveID();
        } else if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
            int n = ImGui::GetMouseClickedCount(ImGuiMouseButton_Left), a = 0, b = 0;
            Pos p = hit(io.MousePos);
            std::string w = wordUnder(io.MousePos, &a, &b);
            pick_ = under(io.MousePos);
            if (n >= 3) {
                anchor_ = Pos{p.row, 0};
                caret_ = Pos{p.row, (int)line(p.row).s.size()};
            } else if (n == 2 && !w.empty()) {
                anchor_ = Pos{p.row, a};
                caret_ = Pos{p.row, b};
                ev.action = Action::Jump;
                ev.word = w;
                ev.row = p.row;
                ev.index = pick_.col;
            } else {
                caret_ = p;
                if (!io.KeyShift) anchor_ = p;
                mark_ = w;
            }
        } else if (active && ImGui::IsMousePosValid() && ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f)) {
            if (io.MousePos.y < p0.y) top_ -= 1 + (i64)((p0.y - io.MousePos.y) / lh);
            if (io.MousePos.y > p0.y + area.y) top_ += 1 + (i64)((io.MousePos.y - p0.y - area.y) / lh);
            top_ = std::clamp<ImS64>(top_, 0, maxTop);
            caret_ = hit(ImVec2(io.MousePos.x, std::clamp(io.MousePos.y, p0.y, p0.y + area.y - 1)));
        }
        if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Right)) {
            menuWord_ = wordUnder(io.MousePos, nullptr, nullptr);
            pick_ = under(io.MousePos);
            Pos p = hit(io.MousePos), a = std::min(anchor_, caret_), b = std::max(anchor_, caret_);
            if (p < a || b < p) anchor_ = caret_ = p;
            if (!menuWord_.empty()) mark_ = menuWord_;
        }
        if (hovered && io.MouseWheel != 0.0f) top_ -= (i64)(io.MouseWheel * (io.KeyCtrl ? (float)page : 3.0f));
        if (hovered && io.MouseWheelH != 0.0f) left_ -= (i64)(io.MouseWheelH * cw * 4);
    }

    if (ImGui::IsWindowFocused() && rows_ > 0 && !io.WantTextInput && !io.KeyAlt) {
        if (io.KeyCtrl && (ImGui::IsKeyPressed(ImGuiKey_C, false) || ImGui::IsKeyPressed(ImGuiKey_Insert, false)))
            ev.message = copySelection();
        if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_A, false)) selectAll();
        i64 move = 0;
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) move = 1;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) move = -1;
        if (ImGui::IsKeyPressed(ImGuiKey_PageDown)) { move = page; top_ += page; }
        if (ImGui::IsKeyPressed(ImGuiKey_PageUp)) { move = -page; top_ -= page; }
        if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_Home)) move = -rows_;
        if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_End)) move = rows_;
        if (move) {
            caret_ = Pos{std::clamp<i64>(caret_.row + move, 0, rows_ - 1), 0};
            if (!io.KeyShift) anchor_ = caret_;
            pick_ = caret_;
            if (caret_.row < top_) top_ = caret_.row;
            if (caret_.row >= top_ + page) top_ = caret_.row - page + 1;
        }
        const bool names = !io.KeyCtrl && syntax_ != Syntax::Hex;
        if (names && ImGui::IsKeyPressed(ImGuiKey_Enter, false) && !mark_.empty()) { ev.action = Action::Jump; ev.word = mark_; }
        if (names && ImGui::IsKeyPressed(ImGuiKey_X, false) && !mark_.empty()) { ev.action = Action::Xrefs; ev.word = mark_; }
        if (names && ImGui::IsKeyPressed(ImGuiKey_N, false)) { ev.action = Action::Rename; ev.word = mark_; }
        if (names && ImGui::IsKeyPressed(ImGuiKey_A, false)) { ev.action = Action::String; ev.word = mark_; ev.row = caret_.row; }
        if (names && commentTyped()) { ev.action = Action::Comment; ev.row = caret_.row; }
    }

    auto flip = [&](int index) { ev.action = Action::Number; ev.row = pick_.row; ev.index = index; };
    if (ImGui::IsWindowFocused() && rows_ > 0 && !io.WantTextInput && !io.KeyCtrl && !io.KeyAlt && ImGui::IsKeyPressed(ImGuiKey_H, false))
        if (const int k = literalAt(pick_); k >= 0) flip(k);

    if (ImGui::BeginPopupContextItem("##menu")) {
        if (ImGui::MenuItem(anchor_ == caret_ ? "Copy line" : "Copy", "Ctrl+C")) ev.message = copySelection();
        if (ImGui::MenuItem("Select all", "Ctrl+A")) selectAll();
        bool hex = false;
        const int lit = literalAt(pick_, &hex);
        if (lit >= 0) {
            ImGui::Separator();
            if (ImGui::MenuItem(hex ? "Decimal" : "Hexadecimal", "H")) flip(lit);
        }
        if (!menuWord_.empty()) {
            ImGui::Separator();
            const bool text = isQuoted(menuWord_);
            std::string word = unmarked(menuWord_), brief = shortWord(menuWord_);
            if (text) {
                const size_t from = word.find('"') + 1;
                word = word.substr(from, word.size() - from - 1);
                for (size_t k; (k = brief.find("##")) != std::string::npos;) brief.insert(k + 1, " ");
            }
            if (ImGui::MenuItem((text ? "Copy " + brief : "Copy \"" + brief + "\"").c_str())) {
                ImGui::SetClipboardText(word.c_str());
                ev.message = "Copied " + word;
            }
            if (lit < 0 && syntax_ != Syntax::Hex) {
                if (wordMenu_) wordMenu_(menuWord_);
                if (ImGui::MenuItem(("Jump to " + brief).c_str(), "Double click")) { ev.action = Action::Jump; ev.word = menuWord_; }
                if (ImGui::MenuItem(("Xrefs to " + brief).c_str(), "X")) { ev.action = Action::Xrefs; ev.word = menuWord_; }
            }
        }
        if (syntax_ != Syntax::Hex && rows_ > 0) {
            ImGui::Separator();
            if (ImGui::MenuItem(line(pick_.row).note >= 0 ? "Edit comment..." : "Add comment...", ";")) { ev.action = Action::Comment; ev.row = pick_.row; }
        }
        if (menu_) menu_();
        ImGui::EndPopup();
    }

    top_ = std::clamp<ImS64>(top_, 0, maxTop);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p1(p0.x + area.x, p0.y + area.y);
    dl->PushClipRect(p0, p1, true);
    const Pos a = std::min(anchor_, caret_), b = std::max(anchor_, caret_);
    const float x0 = p0.x + side + pad - (float)left_, down = ImFloor((lh - ImGui::GetFontSize()) / 2);
    for (i64 i = 0; i <= page && top_ + i < rows_; ++i) {
        const i64 r = top_ + i;
        const Line row = line(r);
        const std::string& s = row.s;
        const float y = p0.y + i * lh;
        maxCols_ = std::max(maxCols_, (int)s.size());
        const RowMark mark = marks_ ? marks_(r) : RowMark{};
        if (r == caret_.row)
            dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p1.x, y + lh), col::rgb(0x352B4D, 150));
        if (const ImU32 tint = markColor(mark)) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p1.x, y + lh), tint);
        if (numbers_) {
            const std::string number = std::to_string(r + 1);
            dl->AddText(ImVec2(p0.x + side - px(9) - number.size() * cw, y + down), r == caret_.row ? col::kText2 : col::kFaint, number.c_str());
            if (mark.point || mark.here) drawMark(dl, ImVec2(p0.x + px(7), y + lh / 2), px(4), mark);
            dl->PushClipRect(ImVec2(p0.x + side, p0.y), p1, true);
        } else if (mark.point || mark.here) drawMark(dl, ImVec2(p0.x + pad / 2, y + lh / 2), px(4), mark);
        drawLit(dl, row, mark_, ImVec2(x0, y), cw, lh);
        if (!(a == b) && r >= a.row && r <= b.row) {
            float from = r == a.row ? a.col * cw : 0.0f;
            float to = r == b.row ? b.col * cw : (s.size() + 1) * cw;
            dl->AddRectFilled(ImVec2(x0 + from, y), ImVec2(x0 + to, y + lh), col::rgb(0x8B5CF6, 90));
        }
        if (glow_)
            if (const auto [from, to] = glow_(r); to > from)
                dl->AddRectFilled(ImVec2(x0 + (from - 0.3f) * cw, y), ImVec2(x0 + (to + 0.3f) * cw, y + lh), col::rgb(0x5B4694), px(2));
        drawRow(dl, ImVec2(x0, y + down), row, cw);
        if (numbers_) dl->PopClipRect();
    }
    if (numbers_) dl->AddRectFilled(ImVec2(p0.x + side - 1, p0.y), ImVec2(p0.x + side, p1.y), col::kBorder);
    dl->PopClipRect();

    ImGuiWindow* win = ImGui::GetCurrentWindow();
    ImGui::ScrollbarEx(ImRect(ImVec2(p1.x, p0.y), ImVec2(p1.x + bar, p1.y)), win->GetID("##vbar"), ImGuiAxis_Y,
                       &top_, page, std::max<ImS64>(rows_, 1));
    const ImS64 wide = (ImS64)((maxCols_ + 2) * cw + pad);
    left_ = std::clamp<ImS64>(left_, 0, std::max<ImS64>(0, wide - (ImS64)(area.x - side)));
    ImGui::ScrollbarEx(ImRect(ImVec2(p0.x, p1.y), ImVec2(p1.x, p1.y + bar)), win->GetID("##hbar"), ImGuiAxis_X,
                       &left_, (ImS64)(area.x - side), std::max<ImS64>(wide, 1));
    ImGui::PopID();
    return ev;
}

}
