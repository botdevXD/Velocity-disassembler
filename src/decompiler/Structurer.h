#pragma once
#include "decompiler/Flow.h"
#include <memory>
#include <vector>

namespace velocity_dism::decomp {

struct Node;
using Seq = std::vector<std::unique_ptr<Node>>;

struct Node {
    enum class K : u8 { Stmt, If, While, DoWhile, For, Switch, Goto, Break, Continue, Label, Try };
    struct Case { std::vector<i64> values; bool other = false; Seq body; };

    K                 k = K::Stmt;
    const ir::Stmt*   st = nullptr;
    const ir::Stmt*   init = nullptr;
    std::vector<const ir::Stmt*> tests;
    ir::ExprPtr       cond;
    Seq               body, other;
    std::vector<Case> cases;
    int               label = -1;
    bool              clean = false;
};

class Structurer {
public:
    explicit Structurer(const Flow& f) : f_(f) {}
    Seq run();

    std::vector<int> refs;

private:
    struct Ctx { int brk = -1, cont = -1, loop = -1; };

    Seq  gen(int b, int next, const Ctx& c);
    Seq  genLoop(int h, int next, const Ctx& c);
    void body(int b, int next, const Ctx& c, Seq& out);
    void go(int to, int next, const Ctx& c, Seq& out);
    void place(int b, Seq code, Seq& out);
    Seq  arm(int from, int to, int next, const Ctx& c);
    bool tiny(int b) const;
    void level(Seq& s);

    void tidy(Seq& s, bool loopEnd);
    void toFor(Seq& s, std::vector<ir::ExprPtr>& known);
    bool shapeLoop(Node& n, Seq& in, size_t at);
    void countRefs(const Seq& s);

    const Flow&                   f_;
    std::vector<std::vector<int>> kids_;
    std::vector<char>             placed_;
    std::vector<char>             open_;
    std::vector<char>             alone_;
    std::vector<int>              size_;
};

bool leaves(const Seq& s);

}
