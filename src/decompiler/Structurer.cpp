#include "decompiler/Structurer.h"
#include <algorithm>
#include <functional>
#include <map>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

using NK = Node::K;

static std::unique_ptr<Node> node(NK k) {
    auto n = std::make_unique<Node>();
    n->k = k;
    return n;
}

static bool forks(const Node& n) { return n.k == NK::If || n.k == NK::Try; }

static bool hasBreak(const Seq& s) {
    for (auto& n : s) {
        if (n->k == NK::Break) return true;
        if (forks(*n) && (hasBreak(n->body) || hasBreak(n->other))) return true;
    }
    return false;
}

bool leaves(const Seq& s) {
    if (s.empty()) return false;
    const Node& n = *s.back();
    switch (n.k) {
        case NK::Goto: case NK::Break: case NK::Continue: return true;
        case NK::Stmt: return n.st->k == SK::Ret || n.st->noret;
        case NK::If: case NK::Try: return n.clean ? leaves(n.body) : !n.other.empty() && leaves(n.body) && leaves(n.other);
        case NK::While: return !n.cond && !hasBreak(n.body);
        case NK::Switch: {
            bool other = false;
            for (auto& c : n.cases) {
                other |= c.other;
                if (hasBreak(c.body)) return false;
            }
            return other && !n.cases.empty() && leaves(n.cases.back().body);
        }
        default: return false;
    }
}

void Structurer::level(Seq& s) {
    for (size_t i = 0; i < s.size(); ++i) {
        level(s[i]->body);
        level(s[i]->other);
        for (auto& c : s[i]->cases) level(c.body);
        if (s[i]->k != NK::Try || !leaves(s[i]->other)) continue;
        Seq& in = s[i]->body;
        size_t at = 0;
        while (at < in.size() && in[at]->k == NK::Label) ++at;
        if (at + 1 >= in.size() || in[at]->k != NK::Try) continue;
        const Trap &out = f_.traps[(size_t)s[i]->st->target], &own = f_.traps[(size_t)in[at]->st->target];
        if (!out.guard->cpp || !own.guard->cpp || out.guard->cleanup || own.guard->cleanup || out.guard->block != own.guard->block || out.parent != own.parent) continue;
        s.insert(s.begin() + (ptrdiff_t)i + 1, std::make_move_iterator(in.begin() + (ptrdiff_t)at + 1), std::make_move_iterator(in.end()));
        in.resize(at + 1);
    }
}

Seq Structurer::run() {
    const int n = (int)f_.B.size();
    kids_.assign(n, {});
    placed_.assign(n, 0);
    open_.assign(n, 0);
    alone_.assign(n, 0);
    for (int b : f_.traps.empty() ? std::vector<int>{} : f_.rpo) {
        if (!f_.B[b].succ.empty()) continue;
        bool acts = false, calls = false, mixed = false, soft = true;
        for (const auto& s : f_.B[b].st) {
            acts |= s->k == SK::Call || s->k == SK::Store || s->k == SK::Asm;
            calls |= s->k == SK::Call || s->k == SK::Asm;
            const auto look = [&](const ExprPtr& e) { acts |= e->k == EK::Call || e->k == EK::Load; calls |= e->k == EK::Call; };
            walk(s->e, look);
            walk(s->addr, look);
        }
        for (int p : f_.B[b].pred) {
            const std::vector<int>&one = f_.B[p].tries, &two = f_.B[b].tries;
            mixed |= one != two;
            std::vector<int> apart;
            std::set_symmetric_difference(one.begin(), one.end(), two.begin(), two.end(), std::back_inserter(apart));
            for (int g : apart) soft &= f_.traps[(size_t)g].guard->cleanup && f_.traps[(size_t)g].guard->cpp;
        }
        alone_[b] = (soft ? calls : acts) && mixed;
    }
    refs.assign(n, 0);
    for (int b : f_.rpo) if (b != f_.rpo[0]) kids_[f_.idom[b]].push_back(b);
    Seq out = gen(f_.rpo[0], -1, Ctx{});
    if (!f_.traps.empty()) level(out);
    tidy(out, false);
    {
        std::vector<ExprPtr> known;
        toFor(out, known);
    }
    if (!out.empty() && out.back()->k == NK::Stmt && out.back()->st->k == SK::Ret && !out.back()->st->e) out.pop_back();
    std::fill(refs.begin(), refs.end(), 0);
    countRefs(out);
    return out;
}

bool Structurer::tiny(int b) const {
    const Block& x = f_.B[b];
    if (!x.succ.empty() || alone_[b] || x.joint) return false;
    if (x.term == Block::T::Ret) return x.st.size() <= 2;
    return x.st.size() == 1;
}

void Structurer::place(int b, Seq code, Seq& out) {
    if (code.empty() || code[0]->k != NK::Label || code[0]->label != b) {
        out.push_back(node(NK::Label));
        out.back()->label = b;
    }
    for (auto& n : code) out.push_back(std::move(n));
}

void Structurer::go(int to, int next, const Ctx& c, Seq& out) {
    if (to == next) return;
    if (to == c.cont) { out.push_back(node(NK::Continue)); return; }
    if (to == c.brk)  { out.push_back(node(NK::Break)); return; }
    if (tiny(to)) {
        for (auto& s : f_.B[to].st) { out.push_back(node(NK::Stmt)); out.back()->st = s.get(); }
        return;
    }
    out.push_back(node(NK::Goto));
    out.back()->label = to;
}

Seq Structurer::arm(int from, int to, int next, const Ctx& c) {
    if (f_.idom[to] == from && f_.B[to].pred.size() == 1 && !placed_[to] && to != next) return gen(to, next, c);
    Seq s;
    go(to, next, c, s);
    return s;
}

Seq Structurer::gen(int b, int next, const Ctx& c) {
    const int l = f_.loopOf[b];
    if (l >= 0 && f_.loops[l].header == b && !open_[b]) return genLoop(b, next, c);
    Seq out;
    body(b, next, c, out);
    return out;
}

void Structurer::body(int b, int next, const Ctx& c, Seq& out) {
    using T = Block::T;
    const Block& x = f_.B[b];

    std::vector<int> after;
    for (int k : kids_[b]) {
        if (placed_[k]) continue;
        if (f_.B[k].pred.size() == 1 && x.term != T::Next &&
            std::find(x.succ.begin(), x.succ.end(), k) != x.succ.end()) continue;
        after.push_back(k);
    }
    std::sort(after.begin(), after.end(), [&](int p, int q) { return f_.rpoIdx[p] < f_.rpoIdx[q]; });
    const bool gate = x.term == T::Branch && !x.st.empty() && isTry(*x.st.back());
    auto rank = [&](int k) { return gate && f_.B[k].joint ? -1 : !f_.B[k].succ.empty() ? 0 : f_.B[k].term == T::Ret ? 1 : 2; };
    std::stable_sort(after.begin(), after.end(), [&](int p, int q) { return rank(p) < rank(q); });
    for (size_t i = after.size(); i-- > 0;)
        if (tiny(after[i]) && (i > 0 || next >= 0 || next == -2)) after.erase(after.begin() + i);

    for (auto& s : x.st) {
        if (s->k == SK::Branch || s->k == SK::Switch) break;
        out.push_back(node(NK::Stmt));
        out.back()->st = s.get();
    }

    const int nx = after.empty() ? next : after[0];
    if (x.term == T::Next) {
        go(x.succ[0], nx, c, out);
    } else if (x.term == T::Branch) {
        const bool trap = isTry(*x.st.back());
        auto n = node(trap ? NK::Try : NK::If);
        n->st = x.st.back().get();
        if (!trap) { n->tests.push_back(n->st); n->cond = x.st.back()->e; }
        else if (const Trap& t = f_.traps[(size_t)n->st->target]; t.guard->cleanup && !t.called) n->clean = true;
        n->body = arm(b, x.succ[0], nx, c);
        n->other = arm(b, x.succ[1], nx, c);
        out.push_back(std::move(n));
    } else if (x.term == T::Switch) {
        auto n = node(NK::Switch);
        n->st = x.st.back().get();
        n->cond = x.st.back()->e;
        Ctx in = c;
        in.brk = nx;
        std::vector<std::pair<int, std::vector<i64>>> groups;
        std::map<int, size_t> at;
        for (auto& [v, t] : x.cases) {
            auto [it, fresh] = at.try_emplace(t, groups.size());
            if (fresh) groups.push_back({t, {}});
            groups[it->second].second.push_back(v);
        }
        const bool def = x.other >= 0;
        for (auto& [t, vals] : groups) {
            if (t == x.other || (t == nx && !def)) continue;
            Node::Case cs;
            cs.values = vals;
            cs.body = arm(b, t, -2, in);
            if (!leaves(cs.body)) cs.body.push_back(node(NK::Break));
            n->cases.push_back(std::move(cs));
        }
        if (def && x.other != nx) {
            Node::Case cs;
            cs.other = true;
            cs.body = arm(b, x.other, -2, in);
            if (!leaves(cs.body)) cs.body.push_back(node(NK::Break));
            n->cases.push_back(std::move(cs));
        }
        out.push_back(std::move(n));
    }

    for (size_t i = 0; i < after.size(); ++i) {
        place(after[i], gen(after[i], i + 1 < after.size() ? after[i + 1] : next, c), out);
    }
}

Seq Structurer::genLoop(int h, int next, const Ctx& c) {
    const int l = f_.loopOf[h];
    std::vector<int> exits;
    for (int b : f_.loops[l].body)
        for (int k : kids_[b]) if (!f_.inLoop(k, l) && !placed_[k]) exits.push_back(k);
    std::sort(exits.begin(), exits.end(), [&](int p, int q) { return f_.rpoIdx[p] < f_.rpoIdx[q]; });

    std::vector<int> after;
    for (int e : exits) if (f_.B[e].pred.size() > 1 && !tiny(e)) after.push_back(e);
    if (after.empty()) {
        if (size_.empty()) {
            size_.assign(f_.B.size(), 0);
            for (size_t i = f_.rpo.size(); i-- > 1;) {
                int b = f_.rpo[i];
                size_[b] += 1 + (int)f_.B[b].st.size();
                size_[f_.idom[b]] += size_[b];
            }
        }
        int best = -1, score = -1;
        for (int e : exits) {
            if (tiny(e) && exits.size() > 1 && next >= 0) continue;
            int s = size_[e] * 2;
            for (int p : f_.B[e].pred) if (p == h) s += 1;
            if (f_.B[e].succ.empty() && next >= 0) s = 0;
            if (s > score) { score = s; best = e; }
        }
        bool direct = false;
        for (int b : f_.loops[l].body) for (int t : f_.B[b].succ) direct |= t == next && next >= 0;
        if (best >= 0 && (!direct || (size_[best] > 12 && !f_.B[best].succ.empty()))) after.push_back(best);
    }
    for (int e : after) placed_[e] = 1;

    open_[h] = 1;
    Ctx in;
    in.loop = l;
    in.cont = h;
    in.brk = after.empty() ? next : after[0];
    auto loop = node(NK::While);
    body(h, h, in, loop->body);
    open_[h] = 0;

    Seq out;
    out.push_back(node(NK::Label));
    out.back()->label = h;
    out.push_back(std::move(loop));
    for (size_t i = 0; i < after.size(); ++i) {
        placed_[after[i]] = 0;
        place(after[i], gen(after[i], i + 1 < after.size() ? after[i + 1] : next, c), out);
    }
    return out;
}

void Structurer::countRefs(const Seq& s) {
    for (auto& n : s) {
        if (n->k == NK::Goto) ++refs[n->label];
        countRefs(n->body);
        countRefs(n->other);
        for (auto& c : n->cases) countRefs(c.body);
    }
}

static void splice(Seq& to, size_t at, Seq& from) {
    to.insert(to.begin() + at, std::make_move_iterator(from.begin()), std::make_move_iterator(from.end()));
    from.clear();
}

static size_t weight(const Seq& s) {
    size_t n = 0;
    for (auto& x : s) {
        n += 1 + weight(x->body) + weight(x->other);
        for (auto& c : x->cases) n += weight(c.body);
    }
    return n;
}

static bool usesContinue(const Seq& s) {
    for (auto& n : s) {
        if (n->k == NK::Continue) return true;
        if (forks(*n) && (usesContinue(n->body) || usesContinue(n->other))) return true;
        if (n->k == NK::Switch) for (auto& c : n->cases) if (usesContinue(c.body)) return true;
    }
    return false;
}

static int toContinue(Seq& s, int label, bool nested) {
    int left = 0;
    for (auto& n : s) {
        if (n->k == NK::Goto && n->label == label) { if (nested) ++left; else n->k = NK::Continue; }
        const bool in = nested || n->k == NK::While || n->k == NK::DoWhile || n->k == NK::For;
        left += toContinue(n->body, label, in) + toContinue(n->other, label, in);
        for (auto& c : n->cases) left += toContinue(c.body, label, in);
    }
    return left;
}

static void dropTail(Seq& s) {
    if (s.empty()) return;
    Node& n = *s.back();
    if (n.k == NK::Continue) { s.pop_back(); dropTail(s); return; }
    if (forks(n)) { dropTail(n.body); dropTail(n.other); }
}

bool Structurer::shapeLoop(Node& n, Seq& in, size_t at) {
    Seq& b = n.body;
    auto label = [&](size_t i) { return i < b.size() && b[i]->k == NK::Label; };
    size_t f = 0;
    while (label(f)) ++f;
    auto breaks = [&](const Node& x) { return x.k == NK::If && x.other.empty() && x.body.size() == 1 && x.body[0]->k == NK::Break; };

    if (f < b.size() && breaks(*b[f])) {
        ExprPtr c = negate(b[f]->cond);
        n.cond = n.cond ? mkBin(Op::LAnd, n.cond, c, 1) : c;
        n.tests.insert(n.tests.end(), b[f]->tests.begin(), b[f]->tests.end());
        b.erase(b.begin() + f);
    } else if (!n.cond && b.size() > 1 && breaks(*b.back())) {
        ExprPtr c = negate(b.back()->cond);
        auto last = std::move(b.back());
        b.pop_back();
        int lbl = !b.empty() && b.back()->k == NK::Label ? b.back()->label : -1;
        if (usesContinue(b)) { b.push_back(std::move(last)); return false; }
        if (lbl >= 0 && toContinue(b, lbl, false) == 0) b.pop_back();
        n.k = NK::DoWhile;
        n.cond = c;
        n.tests = last->tests;
        return false;
    }
    dropTail(b);
    if (!n.cond || b.empty()) return false;

    const Node& tail = *b.back();
    if (tail.k != NK::Stmt || tail.st->k != SK::Assign || !at) return false;
    size_t p = at;
    while (p > 0 && in[p - 1]->k == NK::Label && !refs[in[p - 1]->label]) --p;
    if (!p || in[p - 1]->k != NK::Stmt || in[p - 1]->st->k != SK::Assign) return false;
    const int v = f_.cls(tail.st->def);
    if (f_.cls(in[p - 1]->st->def) != v) return false;
    auto reads = [&](const ExprPtr& e) {
        bool r = false;
        walk(e, [&](const ExprPtr& x) { r |= x->k == EK::Var && f_.cls(x->var) == v; });
        return r;
    };
    if (!reads(n.cond) || !reads(tail.st->e) || hasKind(tail.st->e, EK::Call)) return false;
    if (usesContinue(b)) return false;
    const Stmt* step = tail.st;
    auto saved = std::move(b.back());
    b.pop_back();
    if (!b.empty() && b.back()->k == NK::Label) {
        const int lbl = b.back()->label;
        if (toContinue(b, lbl, false) == 0) b.pop_back();
    }
    n.k = NK::For;
    n.st = step;
    n.init = in[p - 1]->st;
    in.erase(in.begin() + (p - 1));
    return true;
}

static bool pure(const ExprPtr& e) {
    return !hasKind(e, EK::Load) && !hasKind(e, EK::Call) && !hasKind(e, EK::Intrin);
}
static ExprPtr swapVar(const ExprPtr& e, const std::function<bool(int)>& is, const ExprPtr& with) {
    if (e->k == EK::Var) return is(e->var) ? resize(with, e->w, false) : e;
    if (e->a.empty()) return e;
    auto c = std::make_shared<Expr>(*e);
    for (auto& a : c->a) a = swapVar(a, is, with);
    return c;
}
static bool implies(const ExprPtr& fact, const ExprPtr& want) {
    if (equal(fact, want)) return true;
    if (fact->k == EK::Bin && fact->op == Op::LAnd) return implies(fact->a[0], want) || implies(fact->a[1], want);
    if (fact->k != EK::Bin || want->k != EK::Bin || !isCompare(fact->op) || !isCompare(want->op)) return false;
    auto norm = [](ExprPtr e) {
        static const std::map<Op, Op> flip = {{Op::Slt, Op::Sgt}, {Op::Sgt, Op::Slt}, {Op::Sle, Op::Sge}, {Op::Sge, Op::Sle}, {Op::Ult, Op::Ugt},
                                              {Op::Ugt, Op::Ult}, {Op::Ule, Op::Uge}, {Op::Uge, Op::Ule}, {Op::Eq, Op::Eq}, {Op::Ne, Op::Ne}};
        if (e->a[0]->k == EK::Const && e->a[1]->k != EK::Const) e = mkBin(flip.at(e->op), e->a[1], e->a[0], e->w);
        if (e->a[1]->k == EK::Const && e->a[1]->imm == 0 && e->op == Op::Ugt) e = mkBin(Op::Ne, e->a[0], e->a[1], e->w);
        if (e->a[1]->k == EK::Const && e->a[1]->imm == 1 && (e->op == Op::Uge || e->op == Op::Sge)) e = mkBin(e->op == Op::Uge ? Op::Ne : Op::Sgt, e->a[0], mkConst(0, e->a[1]->w), e->w);
        return e;
    };
    const ExprPtr f = norm(fact), w = norm(want);
    if (f->op != w->op) return false;
    if (equal(f->a[0], w->a[0]) && equal(f->a[1], w->a[1])) return true;
    auto bare = [](const ExprPtr& e, bool sgn) { return e->k == EK::Cast && !e->fp && e->sgn == sgn && e->w > e->a[0]->w ? e->a[0] : e; };
    const bool sgn = f->op == Op::Sgt;
    return (f->op == Op::Sgt || f->op == Op::Ne) && f->a[1]->k == EK::Const && w->a[1]->k == EK::Const && !f->a[1]->imm && !w->a[1]->imm &&
           equal(bare(f->a[0], sgn), bare(w->a[0], sgn));
}

void Structurer::toFor(Seq& s, std::vector<ExprPtr>& known) {
    const size_t base = known.size();
    for (size_t i = 0; i < s.size(); ++i) {
        Node& n = *s[i];
        if (n.k == NK::Label && refs[n.label]) known.resize(std::min(known.size(), base));
        if (n.k == NK::If) {
            const size_t at = known.size();
            known.push_back(n.cond);
            toFor(n.body, known);
            known.resize(at);
            known.push_back(negate(n.cond));
            toFor(n.other, known);
            known.resize(at);
            if (n.other.empty() && leaves(n.body)) known.push_back(negate(n.cond));
            continue;
        }
        if (n.k == NK::Switch) { for (auto& c : n.cases) toFor(c.body, known); continue; }
        if (n.k == NK::Try) {
            for (Seq* q : {&n.body, &n.other}) { std::vector<ExprPtr> inner = known; toFor(*q, inner); }
            continue;
        }
        if (n.k == NK::While || n.k == NK::For || n.k == NK::DoWhile) {
            std::vector<ExprPtr> inner = known;
            toFor(n.body, inner);
        }
        if (n.k != NK::DoWhile || !n.cond || !pure(n.cond) || usesContinue(n.body)) continue;
        for (size_t k = n.body.size(); k-- > 0;) {
            const Node& t = *n.body[k];
            if (t.k != NK::Stmt || t.st->k != SK::Assign) break;
            const int v = f_.cls(t.st->def);
            auto isV = [&](int x) { return f_.cls(x) == v; };
            auto reads = [&](const ExprPtr& e) { bool r = false; if (e) walk(e, [&](const ExprPtr& x) { r |= x->k == EK::Var && isV(x->var); }); return r; };
            if (!reads(n.cond) || !reads(t.st->e) || !pure(t.st->e)) {
                if (reads(n.cond)) break;
                continue;
            }
            bool ok = true;
            for (size_t j = k + 1; j < n.body.size(); ++j) {
                const Stmt* o = n.body[j]->k == NK::Stmt ? n.body[j]->st : nullptr;
                if (!o || o->k != SK::Assign || reads(o->e) || isV(o->def)) { ok = false; break; }
                walk(t.st->e, [&](const ExprPtr& x) { if (x->k == EK::Var && f_.cls(x->var) == f_.cls(o->def)) ok = false; });
            }
            size_t p = i;
            while (ok && p > 0) {
                const Node& q = *s[p - 1];
                if (q.k == NK::Label && !refs[q.label]) { --p; continue; }
                if (q.k != NK::Stmt || q.st->k != SK::Assign) { ok = false; break; }
                if (isV(q.st->def)) break;
                if (reads(q.st->e)) { ok = false; break; }
                --p;
            }
            if (!ok || !p) break;
            const Stmt* init = s[p - 1]->st;
            if (!pure(init->e) || (init->e->k != EK::Const && init->e->k != EK::Var)) break;
            const ExprPtr want = simplify(swapVar(n.cond, isV, init->e));
            bool sure = want->k == EK::Const && want->imm;
            for (auto& f : known) sure = sure || implies(f, want);
            if (!sure) break;
            for (size_t j = p; j < i; ++j)
                if (s[j]->k == NK::Stmt) walk(init->e, [&](const ExprPtr& x) { if (x->k == EK::Var && f_.cls(x->var) == f_.cls(s[j]->st->def)) sure = false; });
            if (!sure) break;
            n.k = NK::For;
            n.st = t.st;
            n.init = init;
            n.body.erase(n.body.begin() + k);
            s.erase(s.begin() + (p - 1));
            --i;
            break;
        }
    }
    known.resize(std::min(known.size(), base));
}

static void fall(Seq& s, int label) {
    if (s.empty()) return;
    Node& n = *s.back();
    if (n.k == NK::Goto && n.label == label && s.size() > 1) { s.pop_back(); return; }
    if (n.k == NK::Try && n.clean) fall(n.body, label);
    if (n.k == NK::If) { fall(n.body, label); fall(n.other, label); }
}

void Structurer::tidy(Seq& s, bool) {
    std::fill(refs.begin(), refs.end(), 0);
    countRefs(s);
    std::function<void(Seq&)> go = [&](Seq& q) {
        for (size_t i = 0; i < q.size(); ++i) {
            Node& n = *q[i];
            if (n.k == NK::If) {
                go(n.body);
                go(n.other);
                if (n.body.empty() && n.other.empty()) {
                    ExprPtr call;
                    walk(n.cond, [&](const ExprPtr& e) { if (e->k == EK::Call && !call) call = e; });
                    if (!call) { q.erase(q.begin() + i); --i; }
                    continue;
                }
                if (n.body.empty()) { std::swap(n.body, n.other); n.cond = negate(n.cond); }
                if (n.other.empty()) continue;
                const bool a = leaves(n.body), b = leaves(n.other);
                if (b && (!a || weight(n.other) < weight(n.body))) { std::swap(n.body, n.other); n.cond = negate(n.cond); }
                if (!a && !b && (n.cond->k == EK::Un || (n.cond->k == EK::Bin && n.cond->op == Op::Eq && n.cond->a[1]->k == EK::Const &&
                                                         n.cond->a[1]->imm == 0 && n.other[0]->k != NK::If))) {
                    std::swap(n.body, n.other);
                    n.cond = negate(n.cond);
                }
                if (a || b) {
                    Seq rest = std::move(n.other);
                    n.other.clear();
                    splice(q, i + 1, rest);
                }
                continue;
            }
            if (n.k == NK::Switch) { for (auto& c : n.cases) go(c.body); continue; }
            if (n.k == NK::Try) {
                go(n.body);
                go(n.other);
                if (n.body.empty()) { q.erase(q.begin() + i); --i; }
                else if (n.clean && std::none_of(n.other.begin(), n.other.end(), [&](const auto& x) { return x->k != NK::Label || refs[x->label]; })) {
                    Seq code = std::move(n.body);
                    const size_t len = code.size();
                    q.erase(q.begin() + i);
                    splice(q, i, code);
                    i += len;
                    --i;
                }
                continue;
            }
            if (n.k == NK::While) {
                go(n.body);
                dropTail(n.body);
                go(n.body);
                if (!n.cond && !n.body.empty() && n.body.back()->k == NK::Break) {
                    auto last = std::move(n.body.back());
                    n.body.pop_back();
                    if (!hasBreak(n.body) && !usesContinue(n.body)) {
                        Seq code = std::move(n.body);
                        const size_t len = code.size();
                        q.erase(q.begin() + i);
                        splice(q, i, code);
                        i += len;
                        --i;
                        continue;
                    }
                    n.body.push_back(std::move(last));
                }
                if (shapeLoop(n, q, i)) --i;
            }
        }
        for (auto& x : q)
            if (x->k == NK::If && x->other.empty() && x->body.size() == 1 && x->body[0]->k == NK::If && x->body[0]->other.empty()) {
                auto in = std::move(x->body[0]);
                x->cond = mkBin(Op::LAnd, x->cond, in->cond, 1);
                x->tests.insert(x->tests.end(), in->tests.begin(), in->tests.end());
                x->body = std::move(in->body);
            }
        for (size_t i = 0; i + 1 < q.size(); ++i) {
            Seq one;
            one.push_back(std::move(q[i]));
            const bool out = leaves(one);
            q[i] = std::move(one[0]);
            if (!out) continue;
            size_t e = i + 1;
            while (e < q.size() && (q[e]->k != NK::Label || (q[i]->clean && !refs[q[e]->label]))) {
                bool inner = false;
                std::function<void(const Seq&)> look = [&](const Seq& z) {
                    for (auto& m : z) {
                        if (m->k == NK::Label && refs[m->label]) inner = true;
                        look(m->body); look(m->other);
                        for (auto& c : m->cases) look(c.body);
                    }
                };
                look(q[e]->body); look(q[e]->other);
                for (auto& c : q[e]->cases) look(c.body);
                if (inner) break;
                ++e;
            }
            q.erase(q.begin() + i + 1, q.begin() + e);
        }
        for (size_t i = 0; i + 1 < q.size(); ++i) if (q[i]->k == NK::Try && q[i]->clean) for (size_t e = i + 1; e < q.size() && q[e]->k == NK::Label; ++e) fall(q[i]->body, q[e]->label);
    };
    go(s);
}

}
