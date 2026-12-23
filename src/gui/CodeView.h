#pragma once
#include "core/Names.h"
#include "core/Types.h"
#include "gui/Theme.h"
#include "imgui.h"
#include <functional>
#include <string>

namespace velocity_dism::gui {

class CodeView {
public:
    enum class Syntax { C, Asm, Hex };
    enum class Action { None, Jump, Xrefs, Number, Rename, Comment, String };

    struct Event {
        Action      action = Action::None;
        std::string word;
        std::string message;
        i64         row = 0;
        int         index = 0;
    };

    explicit CodeView(Syntax syntax) : syntax_(syntax) {}

    void  setContent(i64 rows, std::function<std::string(i64)> row);
    void  refresh(i64 rows);
    void  setWordMenu(std::function<void(const std::string&)> items) { wordMenu_ = std::move(items); }
    void  setMenu(std::function<void()> items) { menu_ = std::move(items); }
    void  setNameKind(NameKind kind) { nameKind_ = std::move(kind); }
    void  setGlow(std::function<std::pair<int, int>(i64)> columns) { glow_ = std::move(columns); }
    void  scrollTo(i64 row);
    void  show(i64 row);
    void  moveTo(i64 row);
    void  setLineNumbers(bool on) { numbers_ = on; }
    float gutter() const;
    void  select(i64 row, int from, int to);
    const std::string& mark() const { return mark_; }
    void  setMark(std::string word) { mark_ = std::move(word); }
    static float rowHeight();
    static float charWidth();
    static float leftPad();
    Event draw(const char* id);

    i64 caretRow() const { return caret_.row; }

    struct Spot {
        i64 top = 0, row = 0;
        int col = 0;
        bool operator==(const Spot& o) const { return top == o.top && row == o.row && col == o.col; }
    };
    Spot spot() const { return {top_, caret_.row, caret_.col}; }
    void restore(const Spot& s);

private:
    struct Pos {
        i64 row = 0;
        int col = 0;
        bool operator<(const Pos& o) const { return row != o.row ? row < o.row : col < o.col; }
        bool operator==(const Pos& o) const { return row == o.row && col == o.col; }
    };

    Line        line(i64 r) const { return r >= 0 && r < rows_ ? Line(row_(r)) : Line(); }
    int         literalAt(const Pos& p, bool* hex = nullptr) const;
    std::string copySelection();
    void        selectAll();
    void        drawRow(ImDrawList* dl, ImVec2 at, const Line& line, float cw) const;

    static constexpr i64 kMaxCopyRows = 200000;

    Syntax                          syntax_;
    i64                             rows_ = 0;
    std::function<std::string(i64)> row_;
    ImS64                           top_ = 0;
    ImS64                           left_ = 0;
    int                             maxCols_ = 0;
    Pos                             anchor_, caret_;
    std::string                     mark_;
    std::string                     menuWord_;
    Pos                             pick_;
    std::function<void(const std::string&)> wordMenu_;
    std::function<void()>           menu_;
    NameKind                        nameKind_;
    std::function<std::pair<int, int>(i64)> glow_;
    i64                             page_ = 1;
    bool                            sideways_ = false;
    bool                            numbers_ = false;
};

}
