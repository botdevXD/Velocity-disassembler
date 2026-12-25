#include "gui/GraphView.h"
#include "gui/Numbers.h"
#include "imgui_internal.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace velocity_dism::gui {

static constexpr float kFont = 12, kChar = 7.2f, kRow = 17.8f, kHead = 25, kPadX = 9, kPadY = 4;

void GraphView::setFunction(const analysis::Program* prog, const analysis::Function* fn) {
    if (prog != prog_) { asm_.reset(); mark_.clear(); }
    prog_ = prog;
    fn_ = fn;
    pick_ = {};
    blocks_.clear();
    graph_ = {};
    if (!fn_) return;
    if (!asm_) asm_ = std::make_unique<analysis::AsmPrinter>(*prog_);
    build();
    at_ = {};
    fresh_ = true;
}

void GraphView::refresh() {
    if (!fn_) return;
    blocks_.clear();
    graph_ = {};
    build();
}

void GraphView::reveal(VA va) { reveal_ = va; }

void GraphView::build() {
    using disasm::FlowKind;
    char buf[64];
    for (const auto& b : fn_->blocks) {
        Block box;
        box.entry = b.start == fn_->entry;
        const bool ret = b.term == FlowKind::Return, dead = !ret && b.succs.empty() && b.term != FlowKind::Jump;
        std::snprintf(buf, sizeof buf, b.label || box.entry ? "loc_%llx" : "%llx", (unsigned long long)b.start);
        box.title = prog_->hasName(b.start) || prog_->image()->symbolForVA(b.start) ? prog_->nameForVA(b.start) : buf;
        if (box.title.size() > 80) box.title = box.title.substr(0, 77) + "...";
        box.title += box.entry ? " (entry)" : ret ? " (ret)" : "";
        box.color = box.entry ? col::kLilac : ret ? col::kGreen : dead ? col::kRed : col::kText;
        size_t widest = box.title.size() + 14;
        for (size_t i = 0; i < b.insnCount; ++i) {
            const auto& in = fn_->insns[b.firstInsn + i];
            std::snprintf(buf, sizeof buf, "%llx", (unsigned long long)in.address);
            Row row{in.address, std::string(buf) + "  " + (rewrite_ ? rewrite_(in.address, asm_->text(in)) : asm_->text(in)), {}};
            if (std::string c = asm_->comment(in); !c.empty()) row.marked += " ; " + (c.size() > 60 ? c.substr(0, 57) + "..." : c);
            if (const std::string* note = prog_->comment(in.address)) row.marked += "  " + std::string(1, kNoteMark) + "; " + *note;
            row.text = row.marked;
            if (row.text.s.size() > 160) {
                row.text.s = row.text.s.substr(0, 157) + "...";
                if (row.text.note > 157) row.text.note = -1;
                for (Link& l : row.text.links) { l.from = std::min(l.from, 157); l.to = std::min(l.to, 157); }
            }
            widest = std::max(widest, row.text.s.size());
            box.rows.push_back(std::move(row));
        }
        graph_.nodes.push_back({std::ceil(widest * kChar + kPadX * 2), std::ceil(kHead + kPadY * 2 + kRow * box.rows.size())});
        blocks_.push_back(std::move(box));
        const int from = (int)graph_.nodes.size() - 1;
        for (VA s : b.succs) {
            const size_t to = fn_->blockIndex(s);
            if (to == analysis::Function::kNoBlock) continue;
            const Graph::Kind k = b.term != FlowKind::CondJump || (fn_->insns[b.firstInsn + b.insnCount - 1].way & disasm::Instruction::kFake) ? Graph::Always : s == b.end ? Graph::NotTaken : Graph::Taken;
            graph_.edges.push_back({from, (int)to, k});
        }
    }
    drawn_ = graph_.layout();
}

void GraphView::zoomTo(float zoom, ImVec2 around) {
    zoom = std::clamp(zoom, 0.1f, 2.0f);
    const float a = px(at_.zoom), b = px(zoom);
    at_.x += around.x / a - around.x / b;
    at_.y += around.y / a - around.y / b;
    at_.zoom = zoom;
}

void GraphView::drawZoom(ImVec2 p1, ImVec2 size) {
    const ImVec2 box(px(134), px(33)), at(p1.x - box.x - px(16), p1.y - box.y - px(16));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(at, ImVec2(at.x + box.x, at.y + box.y), col::kRaised, px(4));
    dl->AddRect(at, ImVec2(at.x + box.x, at.y + box.y), col::kBorder2, px(4));
    const ImVec2 b(px(26), px(25)), middle(size.x / 2, size.y / 2);
    auto place = [&](float x) { ImGui::SetCursorScreenPos(ImVec2(at.x + px(x), at.y + px(4))); };
    place(4);
    if (iconButton("out", Icon::ZoomOut, b, true, "Zoom out (Ctrl+wheel)")) zoomTo(at_.zoom / 1.2f, middle);
    char pct[16];
    std::snprintf(pct, sizeof pct, "%d%%", (int)std::lround(at_.zoom * 100));
    place(32);
    const ImVec2 t = ImGui::GetCursorScreenPos();
    if (ImGui::InvisibleButton("full", ImVec2(px(40), b.y))) zoomTo(1, middle);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Back to 100%%");
    textAt(dl, fonts.mono, 12, ImVec2(t.x + (px(40) - textWidth(fonts.mono, 12, pct)) / 2, t.y + px(6.5f)), col::kText, pct);
    place(73);
    if (iconButton("in", Icon::ZoomIn, b, true, "Zoom in (Ctrl+wheel)")) zoomTo(at_.zoom * 1.2f, middle);
    dl->AddLine(ImVec2(at.x + px(101.5f), at.y + px(8)), ImVec2(at.x + px(101.5f), at.y + box.y - px(8)), col::kBorder2);
    place(104);
    if (iconButton("fit", Icon::Fit, b, true, "Show the whole graph")) {
        const float z = std::clamp(std::min((size.x - px(60)) / px(graph_.w), (size.y - px(60)) / px(graph_.h)), 0.1f, 1.0f);
        at_.zoom = z;
        at_.x = graph_.w / 2 - size.x / 2 / px(z);
        at_.y = std::min(-px(20) / px(z), graph_.h / 2 - size.y / 2 / px(z));
    }
}

GraphView::Event GraphView::draw(const char* id, VA cursor) {
    Event ev;
    ImGui::PushID(id);
    ImGuiIO& io = ImGui::GetIO();
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    ImVec2 size = ImGui::GetContentRegionAvail();
    size = ImVec2(std::max(size.x, px(60)), std::max(size.y, px(60)));
    const ImVec2 p1(p0.x + size.x, p0.y + size.y);
    ImDrawList* dl = ImGui::GetWindowDrawList();

    if (width_ && width_ != size.x) at_.x += (width_ - size.x) / 2 / px(at_.zoom);
    width_ = size.x;
    if (fresh_ && fn_ && drawn_) {
        fresh_ = false;
        const size_t e = fn_->blockIndex(fn_->entry);
        const Graph::Node& n = graph_.nodes[e == analysis::Function::kNoBlock ? 0 : e];
        at_ = {n.x + n.w / 2 - size.x / 2 / px(1), n.y - 24, 1};
    }
    if (reveal_ && fn_ && drawn_) {
        for (size_t i = 0; i < fn_->blocks.size(); ++i) {
            const auto& b = fn_->blocks[i];
            if (reveal_ < b.start || reveal_ >= b.end) continue;
            size_t r = 0;
            while (r + 1 < blocks_[i].rows.size() && blocks_[i].rows[r + 1].va <= reveal_) ++r;
            const Graph::Node& n = graph_.nodes[i];
            const float z = px(at_.zoom), y = n.y + kHead + kPadY + r * kRow, wide = size.x / z, tall = size.y / z;
            if (n.x < at_.x || n.x + std::min(n.w, wide) > at_.x + wide) at_.x = n.x + n.w / 2 - wide / 2;
            if (y < at_.y + kHead + 10 || y + kRow * 2 > at_.y + tall) at_.y = b.start == fn_->entry && r < 3 ? n.y - 24 : y - tall / 3;
            break;
        }
        reveal_ = 0;
    }

    ImGui::PushItemFlag(ImGuiItemFlags_NoNav, true);
    dl->ChannelsSplit(2);
    if (fn_ && drawn_) {
        dl->ChannelsSetCurrent(1);
        drawZoom(p1, size);
        ImGui::SetCursorScreenPos(p0);
    }
    dl->ChannelsSetCurrent(0);
    ImGui::InvisibleButton("##canvas", size, ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight | ImGuiButtonFlags_MouseButtonMiddle);
    ImGui::PopItemFlag();
    const bool hovered = ImGui::IsItemHovered(), active = ImGui::IsItemActive();
    const bool menuOpen = ImGui::BeginPopupContextItem("##menu");
    if (menuOpen) {
        if (!menuWord_.empty()) {
            const std::string word = unmarked(menuWord_), brief = shortWord(menuWord_);
            if (ImGui::MenuItem(("Copy \"" + brief + "\"").c_str())) { ImGui::SetClipboardText(word.c_str()); ev.message = "Copied " + word; }
            if (wordMenu_) wordMenu_(menuWord_);
            if (ImGui::MenuItem(("Jump to " + brief).c_str(), "Double click")) { ev.action = Action::Jump; ev.word = menuWord_; }
            if (ImGui::MenuItem(("Xrefs to " + brief).c_str(), "X")) { ev.action = Action::Xrefs; ev.word = menuWord_; }
        }
        if (pick_.index >= 0 && ImGui::MenuItem(pick_.hex ? "Decimal" : "Hexadecimal", "H")) { ev.action = Action::Number; ev.va = pick_.va; ev.index = pick_.index; }
        if (menuWord_.empty() && ImGui::MenuItem("Rename function...", "N")) ev.action = Action::Rename;
        if (prog_ && cursor && ImGui::MenuItem(prog_->comment(cursor) ? "Edit comment..." : "Add comment...", ";")) { ev.action = Action::Comment; ev.va = cursor; }
        if (menu_) menu_();
        ImGui::EndPopup();
    }
    if (hovered && io.MouseWheel != 0) {
        if (io.KeyCtrl) zoomTo(at_.zoom * std::pow(1.15f, io.MouseWheel), ImVec2(io.MousePos.x - p0.x, io.MousePos.y - p0.y));
        else if (io.KeyShift) at_.x -= io.MouseWheel * 80 / at_.zoom;
        else at_.y -= io.MouseWheel * 80 / at_.zoom;
    }
    if (hovered && io.MouseWheelH != 0) at_.x += io.MouseWheelH * 80 / at_.zoom;
    if (active && (ImGui::IsMouseDragging(ImGuiMouseButton_Left, 4) || ImGui::IsMouseDragging(ImGuiMouseButton_Middle, 4))) {
        at_.x -= io.MouseDelta.x / px(at_.zoom);
        at_.y -= io.MouseDelta.y / px(at_.zoom);
        ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeAll);
    }
    if (fn_ && drawn_ && size.x > px(80)) {
        const float z = px(at_.zoom), wide = size.x / z, tall = size.y / z;
        float best = FLT_MAX, dx = 0, dy = 0;
        for (const Graph::Node& n : graph_.nodes) {
            const float mx = std::min({60.0f, n.w, wide}), my = std::min({30.0f, n.h, tall});
            const float x = std::clamp(at_.x, n.x + mx - wide, n.x + n.w - mx) - at_.x, y = std::clamp(at_.y, n.y + my - tall, n.y + n.h - my) - at_.y;
            if (const float d = x * x + y * y; d < best) { best = d; dx = x; dy = y; }
            if (best == 0) break;
        }
        at_.x += dx;
        at_.y += dy;
    }
    const float z = px(at_.zoom);
    auto X = [&](float x) { return p0.x + (x - at_.x) * z; };
    auto Y = [&](float y) { return p0.y + (y - at_.y) * z; };

    dl->PushClipRect(p0, p1, true);
    dl->AddRectFilled(p0, p1, col::kBack);
    float grid = 20 * z;
    while (grid < px(12)) grid *= 2;
    const float gx = std::fmod(-at_.x * z, grid), gy = std::fmod(-at_.y * z, grid);
    for (float y = gy < 0 ? gy + grid : gy; y < size.y; y += grid)
        for (float x = gx < 0 ? gx + grid : gx; x < size.x; x += grid) {
            const ImVec2 d(std::floor(p0.x + x), std::floor(p0.y + y));
            dl->AddRectFilled(d, ImVec2(d.x + px(2), d.y + px(2)), col::kDots);
        }
    if (!fn_ || !drawn_) {
        char why[96] = "Select a function to see its graph.";
        if (fn_) std::snprintf(why, sizeof why, "This function has %zu blocks, too many to draw. Use Linear or Decompiler.", fn_->blocks.size());
        textAt(dl, fonts.ui, 13, ImVec2(p0.x + (size.x - textWidth(fonts.ui, 13, why)) / 2, p0.y + size.y / 2 - px(8)), col::kDim, why);
        dl->PopClipRect();
        dl->ChannelsMerge();
        ImGui::PopID();
        return ev;
    }

    static const ImU32 edgeColor[3] = {col::kGreen, col::kRed, col::kCyan};
    const float thick = std::max(1.0f, 1.6f * z);
    for (const Graph::Line& l : graph_.lines) {
        const float x0 = X(std::min(l.x0, l.x1)), x1 = X(std::max(l.x0, l.x1)), y0 = Y(std::min(l.y0, l.y1)), y1 = Y(std::max(l.y0, l.y1));
        if (x1 < p0.x - 4 || x0 > p1.x + 4 || y1 < p0.y - 4 || y0 > p1.y + 4) continue;
        const float t = thick / 2;
        dl->AddRectFilled(ImVec2(x0 - t, y0 - t), ImVec2(x1 + t, y1 + t), edgeColor[l.kind]);
    }
    for (const Graph::Arrow& a : graph_.arrows) {
        const float x = X(a.x), y = Y(a.y), s = std::max(2.0f, 4 * z);
        if (x < p0.x - 9 || x > p1.x + 9 || y < p0.y - 9 || y > p1.y + 9) continue;
        dl->AddTriangleFilled(ImVec2(x - s, y - s * 1.8f), ImVec2(x + s, y - s * 1.8f), ImVec2(x, y), edgeColor[a.kind]);
    }

    const float fs = kFont * z, cw = fonts.mono->CalcTextSizeA(fs, FLT_MAX, 0, "0").x;
    const bool  text = fs > 3.5f;
    const Pen   pen{dl, fonts.mono, fs, cw};
    std::string under;
    VA          underVA = 0;
    Constant    constant;
    for (size_t i = 0; i < blocks_.size(); ++i) {
        const Graph::Node& n = graph_.nodes[i];
        const ImVec2 a(std::floor(X(n.x)), std::floor(Y(n.y))), b(std::floor(X(n.x + n.w)), std::floor(Y(n.y + n.h)));
        if (b.x < p0.x || a.x > p1.x || b.y < p0.y || a.y > p1.y) continue;
        const Block& box = blocks_[i];
        const float round = std::min(px(4), 4 * z), head = kHead * z;
        dl->AddRectFilled(a, b, col::kRaised, round);
        dl->AddRectFilled(a, ImVec2(b.x, a.y + head), col::kHeader, round, ImDrawFlags_RoundCornersTop);
        dl->AddLine(ImVec2(a.x, a.y + head), ImVec2(b.x, a.y + head), col::kBorder2);
        dl->AddRect(a, b, box.entry ? col::kAccent : col::kBorder2, round);
        if (!text) continue;
        const float hy = std::floor(a.y + (head - fs) / 2), tx = a.x + kPadX * z;
        dl->AddText(fonts.mono, fs, ImVec2(tx, hy), box.color, box.title.c_str());
        char count[32];
        std::snprintf(count, sizeof count, "%zu insn%s", box.rows.size(), box.rows.size() == 1 ? "" : "s");
        dl->AddText(fonts.mono, fs, ImVec2(b.x - kPadX * z - cw * std::strlen(count), hy), col::kText2, count);

        const float top = Y(n.y + kHead + kPadY), rh = kRow * z;
        const int from = std::max(0, (int)((p0.y - top) / rh)), to = std::min((int)box.rows.size(), (int)((p1.y - top) / rh) + 1);
        for (int r = from; r < to; ++r) {
            const Row& row = box.rows[r];
            const float y = top + r * rh, ty = std::floor(y + (rh - fs) / 2);
            const VA next = r + 1 < (int)box.rows.size() ? box.rows[r + 1].va : fn_->blocks[i].end;
            if (cursor >= row.va && cursor < next) dl->AddRectFilled(ImVec2(a.x + 5 * z, y), ImVec2(b.x - 5 * z, y + rh), col::kSelect);
            const std::string& s = row.text.s;
            if (const RowMark mark = marks_ ? marks_(row.va) : RowMark{}; mark.point || mark.here) {
                dl->AddRectFilled(ImVec2(a.x + 5 * z, y), ImVec2(b.x - 5 * z, y + rh), markColor(mark));
                drawMark(dl, ImVec2(a.x + kPadX * z * 0.45f, y + rh / 2), 2.9f * z, mark);
            }
            drawLit(dl, row.text, mark_, ImVec2(tx, y), cw, rh);
            const size_t sp = s.find(' ');
            dl->AddText(fonts.mono, fs, ImVec2(tx, ty), col::kDim, s.c_str(), s.c_str() + sp);
            drawAsm(pen, ImVec2(tx, ty), row.text, sp, nameKind_, true);
            if (hovered && io.MousePos.y >= y && io.MousePos.y < y + rh && io.MousePos.x >= a.x && io.MousePos.x < b.x) {
                underVA = row.va;
                const int c = (int)((io.MousePos.x - tx) / cw);
                if (io.MousePos.x >= tx && c > (int)sp && !(under = row.text.wordAt(c)).empty()) {
                    static const std::string kPlace = ".:0 ";
                    const int skip = (int)kPlace.size() - (int)sp;
                    const auto lits = literals(kPlace + row.marked.substr(sp), true);
                    for (size_t k = 0; k < lits.size(); ++k)
                        if (c + skip >= lits[k].column && c + skip < lits[k].column + lits[k].to - lits[k].from) { constant = {row.va, (int)k, lits[k].hex}; under.clear(); }
                }
            }
        }
    }
    dl->PopClipRect();
    dl->ChannelsMerge();

    if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
        mark_ = under;
        pick_ = constant;
        if (underVA) { ev.action = Action::Select; ev.va = underVA; }
        if (ImGui::GetMouseClickedCount(ImGuiMouseButton_Left) == 2 && !under.empty()) { ev.action = Action::Jump; ev.word = under; }
    }
    if (hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Right)) {
        menuWord_ = under;
        pick_ = constant;
        if (!under.empty()) mark_ = under;
        if (underVA) { ev.action = Action::Select; ev.va = underVA; }
    }
    if (ImGui::IsWindowFocused() && !io.WantTextInput && !io.KeyCtrl && !io.KeyAlt) {
        if (ImGui::IsKeyPressed(ImGuiKey_X, false)) { ev.action = Action::Xrefs; ev.word = mark_; }
        if (ImGui::IsKeyPressed(ImGuiKey_N, false)) { ev.action = Action::Rename; ev.word = mark_; }
        if (ImGui::IsKeyPressed(ImGuiKey_A, false)) { ev.action = Action::String; ev.word = mark_; }
        if (commentTyped() && cursor) { ev.action = Action::Comment; ev.va = cursor; }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) && !mark_.empty()) { ev.action = Action::Jump; ev.word = mark_; }
        if (ImGui::IsKeyPressed(ImGuiKey_H, false) && pick_.index >= 0) { ev.action = Action::Number; ev.va = pick_.va; ev.index = pick_.index; pick_.index = -1; }
        const float step = 60 / at_.zoom;
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) at_.y += step;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) at_.y -= step;
        if (ImGui::IsKeyPressed(ImGuiKey_RightArrow)) at_.x += step;
        if (ImGui::IsKeyPressed(ImGuiKey_LeftArrow)) at_.x -= step;
        if (ImGui::IsKeyPressed(ImGuiKey_PageDown)) at_.y += size.y / z * 0.8f;
        if (ImGui::IsKeyPressed(ImGuiKey_PageUp)) at_.y -= size.y / z * 0.8f;
    }
    ImGui::PopID();
    return ev;
}

}
