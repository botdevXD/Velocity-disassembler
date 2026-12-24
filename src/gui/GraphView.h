#pragma once
#include "analysis/AsmPrinter.h"
#include "analysis/Program.h"
#include "gui/CodeView.h"
#include "gui/Graph.h"
#include "gui/Theme.h"
#include <memory>
#include <string>
#include <vector>

namespace velocity_dism::gui {

class GraphView {
public:
    enum class Action { None, Select, Jump, Xrefs, Rename, Number, Comment, String };
    struct Event {
        Action      action = Action::None;
        VA          va = 0;
        int         index = 0;
        std::string word;
        std::string message;
    };
    struct Spot { float x = 0, y = 0, zoom = 1; };

    void  setFunction(const analysis::Program* prog, const analysis::Function* fn);
    void  refresh();
    void  reveal(VA va);
    const std::string& mark() const { return mark_; }
    void  setMark(std::string word) { mark_ = std::move(word); }
    void  setNameKind(NameKind kind) { nameKind_ = std::move(kind); }
    void  setRewrite(std::function<std::string(VA, std::string)> f) { rewrite_ = std::move(f); }
    void  setMenu(std::function<void()> items) { menu_ = std::move(items); }
    void  setMarks(std::function<RowMark(VA)> marks) { marks_ = std::move(marks); }
    void  setWordMenu(std::function<void(const std::string&)> items) { wordMenu_ = std::move(items); }
    Event draw(const char* id, VA cursor);

    Spot  spot() const { return at_; }
    void  restore(const Spot& s) { at_ = s; reveal_ = 0; fresh_ = false; }

private:
    struct Row { VA va = 0; std::string marked; Line text; };
    struct Block { std::string title; ImU32 color = 0; bool entry = false; std::vector<Row> rows; };

    void build();
    void zoomTo(float zoom, ImVec2 around);
    void drawZoom(ImVec2 p1, ImVec2 size);

    const analysis::Program*              prog_ = nullptr;
    const analysis::Function*             fn_ = nullptr;
    std::unique_ptr<analysis::AsmPrinter> asm_;
    std::vector<Block>                    blocks_;
    Graph                                 graph_;
    bool                                  drawn_ = false;
    Spot                                  at_;
    float                                 width_ = 0;
    bool                                  fresh_ = false;
    VA                                    reveal_ = 0;
    std::string                           mark_, menuWord_;
    struct Constant { VA va = 0; int index = -1; bool hex = false; };
    Constant                              pick_;
    std::function<std::string(VA, std::string)> rewrite_;
    NameKind                              nameKind_;
    std::function<void(const std::string&)> wordMenu_;
    std::function<void()> menu_;
    std::function<RowMark(VA)> marks_;
};

}
