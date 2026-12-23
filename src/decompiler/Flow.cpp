#include "decompiler/Flow.h"
#include "analysis/Signature.h"
#include "core/Demangle.h"
#include "debug/CodeView.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <functional>
#include <numeric>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

static constexpr i64 kEscapeSpan = 0x200;

static StmtPtr stmt(SK k, VA ea) {
    auto s = std::make_unique<Stmt>();
    s->k = k;
    s->ea = ea;
    return s;
}
static StmtPtr assignStmt(int def, ExprPtr e, VA ea) {
    auto s = stmt(SK::Assign, ea);
    s->def = def;
    s->e = std::move(e);
    return s;
}
static ExprPtr softVar(int loc, int w, bool fp = false) {
    ExprPtr v = mkVar(loc, w, fp);
    v->soft = true;
    return v;
}
static bool isTerm(const Stmt& s) { return s.k == SK::Branch || s.k == SK::Switch || s.k == SK::Ret; }

Flow::Flow(const analysis::Program& p, const analysis::Function& f)
    : prog(p), fn(f), abi(analysis::abiOf(*p.image())), ptr(p.image()->is64() ? 8 : 4), x64(p.image()->is64()), proto(protoOf(p, f)), types(p) {
    if (!proto) { regs_ = placesOf(fn, true); return; }
    for (const Param& q : proto->params) regs_.push_back({q.loc, -1, q.off, q.w, q.fp});
}

void Flow::run() {
    build();
    computeGraph();
    hoistFlagLoads();
    stackPass();
    splitReturns();
    buildSsa();
    indexStmts();
    webs();
    findWideReturn();
    propagate();
    mergePhis();
    trimArgs();
    decideReturn();
    demand();
    propagate();
    recoverDivision();
    demand();
    inlineSingle();
    propagate();
    demand();
    recoverDivision();
    demand();
    inlineSingle();
    leaveSsa();
    dropUnused();
    simplifyGraph();
    dropUnused();
    simplifyGraph();
    computeGraph();
}

int Flow::newBlock(VA start) {
    B.emplace_back();
    B.back().start = start;
    return (int)B.size() - 1;
}
void Flow::link(int from, int to) {
    auto& s = B[from].succ;
    if (B[from].term != Block::T::Branch && std::find(s.begin(), s.end(), to) != s.end()) return;
    s.push_back(to);
    B[to].pred.push_back(from);
}

bool Flow::prepareCall(Stmt& s) const {
    Expr& c = *s.e;
    if (c.k != EK::Call) return true;
    int guard = 0;
    if (c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const) guard = prog.image()->guardSlot(c.tgt->a[0]->imm);
    const analysis::Function* f = c.target ? prog.function(c.target) : nullptr;
    if (f && x64 && f->thunk && f->insns[0].length <= 3 && f->insns[0].bytes[f->insns[0].length - 1] == 0xE0) guard = 2;
    if (guard == 1) return false;
    if (guard == 2) { c.target = 0; c.tgt = mkVar(kRax, ptr); return true; }
    const auto real = [&](int w) {
        s.def = kXmm0;
        s.clob.erase(std::remove(s.clob.begin(), s.clob.end(), (int)kXmm0), s.clob.end());
        s.clob.push_back(kRax);
        c.fp = true;
        c.w = (u8)w;
    };
    const analysis::Function* to = callee(c);
    const auto p = to ? protoOf(prog, *to) : std::nullopt;
    if (!p && s.def == kRax) {
        const VA at = c.target ? c.target : c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const ? c.tgt->a[0]->imm : 0;
        const char kind = at ? prog.returnKind(at) : 0;
        if (x64 && (kind == 'f' || kind == 'd')) real(kind == 'f' ? 4 : 8);
        else if (kind) { s.def = -1; s.clob.push_back(kRax); }
    }
    if (!f) return true;
    if (p) {
            if (!p->retW && s.def == kRax) { s.def = -1; s.clob.push_back(kRax); }
            else if (p->retFp && x64 && s.def == kRax) real(p->retW);
            else if (!p->retFp && p->retW && p->retW < ptr) c.w = (u8)p->retW;
        }
    auto keeps = [&](int loc) {
        return loc < 32 && (abi.scratch >> loc & 1) && !(f->clobbers >> loc & 1);
    };
    s.clob.erase(std::remove_if(s.clob.begin(), s.clob.end(), keeps), s.clob.end());
    if (keeps(kRax) && s.def == kRax) s.def = -1;
    return true;
}

void Flow::build() {
    using T = Block::T;
    nLocs_ = kFirstFree + (int)fn.switches.size();
    Lifter lifter(prog, fn, [this] { return nLocs_++; });

    std::unordered_map<VA, int> at;
    B.reserve(fn.blocks.size() + 16);
    newBlock(fn.entry);
    for (const auto& b : fn.blocks) at[b.start] = newBlock(b.start);
    B[0].term = T::Next;
    entry_ = at.at(fn.entry);
    link(0, entry_);

    auto ret = [&](int b, VA ea, ExprPtr st0 = nullptr) {
        auto r = stmt(SK::Ret, ea);
        r->e = proto && proto->retW && !proto->retFp && proto->retW < ptr ? mkVar(kRax, proto->retW) : softVar(kRax, ptr);
        r->addr = x64 ? proto && proto->retFp ? mkVar(kXmm0, proto->retW, true) : softVar(kXmm0, 8, true) : mkIntrin("", {st0 ? st0 : mkConst(0, 4), mkVar(kRdx, 4)}, 4);
        B[b].st.push_back(std::move(r));
        B[b].term = T::Ret;
    };
    auto tail = [&](int b, VA ea, VA target, ExprPtr tgt) {
        auto s = stmt(SK::Call, ea);
        auto c = std::make_shared<Expr>();
        c->k = EK::Call;
        c->w = (u8)ptr;
        c->target = target;
        c->tgt = std::move(tgt);
        VA slot = c->tgt && c->tgt->k == EK::Load && c->tgt->a[0]->k == EK::Const ? c->tgt->a[0]->imm : 0;
        s->e = c;
        const bool never = prog.neverReturns(target ? target : slot);
        if (never) s->noret = true; else s->def = kRax;
        s->clob = {x64 ? kXmm0 : kSt0};
        if (!x64) s->clob.push_back(kRdx);
        s->w = 1;
        prepareCall(*s);
        B[b].st.push_back(std::move(s));
        if (never) B[b].term = T::Stop; else ret(b, ea, softVar(kSt0, 8, true));
    };
    auto dest = [&](int from, VA ea, VA target) {
        auto it = at.find(target);
        if (it != at.end()) { link(from, it->second); return; }
        int t = newBlock(ea);
        tail(t, ea, target, nullptr);
        link(from, t);
    };

    for (const auto& bb : fn.blocks) {
        int cur = at[bb.start];
        bool done = false;
        for (auto& s : lifter.lift(bb)) {
            if (s->k == SK::Assign && s->e->k == EK::Select) {
                int t = newBlock(s->ea), j = newBlock(s->ea);
                auto br = stmt(SK::Branch, s->ea);
                br->e = s->e->a[0];
                B[cur].st.push_back(std::move(br));
                B[cur].term = T::Branch;
                link(cur, t);
                link(cur, j);
                B[t].st.push_back(assignStmt(s->def, s->e->a[1], s->ea));
                B[t].term = T::Next;
                link(t, j);
                cur = j;
                continue;
            }
            if (s->k == SK::Branch) {
                VA to = s->target, ft = bb.end;
                if (to == ft) { B[cur].term = T::Next; dest(cur, s->ea, ft); done = true; break; }
                VA ea = s->ea;
                B[cur].st.push_back(std::move(s));
                B[cur].term = T::Branch;
                dest(cur, ea, to);
                dest(cur, ea, ft);
                done = true;
                break;
            }
            if (s->k == SK::Jump) {
                if (s->target && at.count(s->target)) { B[cur].term = T::Next; link(cur, at[s->target]); }
                else tail(cur, s->ea, s->target, s->e);
                done = true;
                break;
            }
            if (s->k == SK::Switch) {
                const auto* sw = fn.switchAt(s->target);
                B[cur].st.push_back(std::move(s));
                B[cur].term = T::Switch;
                for (auto& [i, va] : sw->cases) {
                    auto it = at.find(va);
                    if (it == at.end()) continue;
                    link(cur, it->second);
                    B[cur].cases.push_back({(i64)i, it->second});
                }
                done = true;
                break;
            }
            if (s->k == SK::Ret) { floatRet_ |= s->addr != nullptr; ret(cur, s->ea, s->addr); done = true; break; }
            if (s->k == SK::Call && !prepareCall(*s)) continue;
            if (s->k == SK::Call) {
                VA t = s->e->target;
                if (!t && s->e->tgt && s->e->tgt->k == EK::Load && s->e->tgt->a[0]->k == EK::Const) t = s->e->tgt->a[0]->imm;
                if ((s->e->k == EK::Call && t && prog.neverReturns(t)) || (s->e->k == EK::Intrin && s->e->name == "__fastfail")) {
                    s->noret = true;
                    s->def = -1;
                    B[cur].st.push_back(std::move(s));
                    B[cur].term = T::Stop;
                    done = true;
                    break;
                }
            }
            B[cur].st.push_back(std::move(s));
        }
        if (done) continue;
        const bool falls = bb.term != disasm::FlowKind::Interrupt && bb.term != disasm::FlowKind::Invalid;
        if (falls && at.count(bb.end)) { B[cur].term = T::Next; link(cur, at[bb.end]); }
        else if (falls && prog.function(bb.end)) tail(cur, bb.start, bb.end, nullptr);
        else B[cur].term = T::Stop;
    }
}

void Flow::computeGraph() {
    const int n = (int)B.size();
    rpo.clear();
    rpoIdx.assign(n, -1);
    idom.assign(n, -1);
    std::vector<std::pair<int, size_t>> stack{{0, 0}};
    std::vector<char> seen(n, 0);
    seen[0] = 1;
    while (!stack.empty()) {
        auto& [b, i] = stack.back();
        if (i < B[b].succ.size()) {
            int s = B[b].succ[i++];
            if (!seen[s]) { seen[s] = 1; stack.push_back({s, 0}); }
        } else {
            rpo.push_back(b);
            stack.pop_back();
        }
    }
    std::reverse(rpo.begin(), rpo.end());
    for (size_t i = 0; i < rpo.size(); ++i) rpoIdx[rpo[i]] = (int)i;
    for (int b = 0; b < n; ++b) {
        if (!seen[b]) { B[b].gone = true; B[b].pred.clear(); continue; }
        auto& p = B[b].pred;
        p.erase(std::remove_if(p.begin(), p.end(), [&](int x) { return !seen[x]; }), p.end());
    }

    idom[0] = 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : rpo) {
            if (b == 0) continue;
            int d = -1;
            for (int p : B[b].pred) {
                if (idom[p] < 0) continue;
                if (d < 0) { d = p; continue; }
                int x = p, y = d;
                while (x != y) {
                    while (rpoIdx[x] > rpoIdx[y]) x = idom[x];
                    while (rpoIdx[y] > rpoIdx[x]) y = idom[y];
                }
                d = x;
            }
            if (idom[b] != d) { idom[b] = d; changed = true; }
        }
    }
    std::vector<std::vector<int>> kids(n);
    for (int b : rpo) if (b) kids[idom[b]].push_back(b);
    dfsIn_.assign(n, 0);
    dfsOut_.assign(n, 0);
    int clock = 0;
    std::vector<std::pair<int, size_t>> walk{{0, 0}};
    dfsIn_[0] = clock++;
    while (!walk.empty()) {
        auto& [b, i] = walk.back();
        if (i < kids[b].size()) {
            int c = kids[b][i++];
            dfsIn_[c] = clock++;
            walk.push_back({c, 0});
        } else {
            dfsOut_[b] = clock++;
            walk.pop_back();
        }
    }

    loops.clear();
    loopOf.assign(n, -1);
    std::vector<int> mark(n, -1);
    for (int h : rpo) {
        LoopInfo l;
        for (int p : B[h].pred) {
            if (!dominates(h, p)) continue;
            if (l.header < 0) { l.header = h; l.body.push_back(h); mark[h] = h; }
            std::vector<int> todo{p};
            while (!todo.empty()) {
                int b = todo.back();
                todo.pop_back();
                if (mark[b] == h) continue;
                mark[b] = h;
                l.body.push_back(b);
                for (int q : B[b].pred) todo.push_back(q);
            }
        }
        if (l.header < 0) continue;
        l.parent = loopOf[h];
        l.depth = l.parent < 0 ? 1 : loops[l.parent].depth + 1;
        for (int b : l.body) loopOf[b] = (int)loops.size();
        loops.push_back(std::move(l));
    }
}

bool Flow::dominates(int a, int b) const { return dfsIn_[a] <= dfsIn_[b] && dfsOut_[b] <= dfsOut_[a]; }

bool Flow::inLoop(int blk, int loop) const {
    if (loop < 0) return true;
    for (int l = loopOf[blk]; l >= 0; l = loops[l].parent) if (l == loop) return true;
    return false;
}

void Flow::hoistFlagLoads() {
    for (int b : rpo) {
        std::vector<StmtPtr> out;
        for (auto& s : B[b].st) {
            if (s->k == SK::Assign && s->def == kFlags && s->e->k == EK::Flags)
                for (auto& a : s->e->a)
                    if (hasKind(a, EK::Load)) {
                        int t = nLocs_++;
                        const bool fp = a->fp;
                        const int w = a->w;
                        out.push_back(assignStmt(t, a, s->ea));
                        a = mkVar(t, w, fp);
                    }
            out.push_back(std::move(s));
        }
        B[b].st = std::move(out);
    }
}

ExprPtr Flow::onStack(const ExprPtr& e, const State& s) const {
    if (!e) return e;
    std::function<ExprPtr(const ExprPtr&)> go = [&](const ExprPtr& x) -> ExprPtr {
        if (x->k == EK::Var) {
            if (x->var < 16 && s[x->var].k == 1) return mkCast(mkStack(s[x->var].v, ptr), x->w, false);
            return x;
        }
        if (x->a.empty() && !x->tgt) return x;
        auto r = std::make_shared<Expr>(*x);
        if (r->tgt) r->tgt = go(r->tgt);
        for (auto& c : r->a) c = go(c);
        return r;
    };
    return simplify(go(e));
}

const analysis::Function* Flow::callee(const Expr& call) const {
    const analysis::Function* f = call.target ? prog.function(call.target) : nullptr;
    for (int hop = 0; f && f->thunk && hop < 4; ++hop)
        f = f->insns[0].hasTarget ? prog.function(f->insns[0].target) : nullptr;
    return f;
}

void Flow::transfer(int b, State& s, bool rewrite) {
    auto& st = B[b].st;
    int pushes = 0;
    u32 written = 0;
    std::set<i64> stored;
    std::map<i64, i64> given;
    RegState raxBefore;
    int lastCall = -1;
    for (size_t i = 0; i < st.size(); ++i) {
        Stmt& x = *st[i];
        if (x.dead) continue;
        ExprPtr raw = x.e;
        ExprPtr e = onStack(x.e, s), a = onStack(x.addr, s);
        if (rewrite) { x.e = e; x.addr = a; }
        if (x.k == SK::Assign && x.def < 16) {
            RegState n{3, 0};
            if (e->k == EK::StackAddr) n = {1, (i64)e->imm};
            else if (e->k == EK::Const && !e->isAddr) n = {2, (i64)e->imm};
            if (x.def == kRsp && n.k != 1 && e->k == EK::Bin && e->a[0]->k == EK::StackAddr) {
                const i64 at = (i64)e->a[0]->imm;
                if (e->op == Op::And && e->a[1]->k == EK::Const) {
                    n = {1, at + signedOf(e->a[1]->imm, e->w)};
                    if (rewrite && b == entry_) alignedSp = n.v;
                }
                else if (e->op == Op::Sub && e->a[1]->k == EK::Var && e->a[1]->var == kRax) {
                    RegState v = lastCall >= 0 && lastCall + 3 >= (int)i ? raxBefore : s[kRax];
                    if (v.k == 2) {
                        n = {1, at - v.v};
                        if (rewrite && lastCall >= 0) st[lastCall]->dead = true;
                    }
                }
            }
            if (rewrite && x.def == kRsp && n.k == 1 && (x64 || (b == entry_ && lastCall < 0))) minSp = std::min(minSp, n.v);
            if (rewrite && x.def == kRbp && n.k == 1 && !hasFrame) { hasFrame = true; frameOff = n.v; }
            s[x.def] = n;
            written |= 1u << x.def;
        } else if (x.k == SK::Store && a->k == EK::StackAddr) {
            stored.insert((i64)a->imm);
            if (e->k == EK::StackAddr) given[(i64)a->imm] = (i64)e->imm; else given.erase((i64)a->imm);
            const bool push = i && st[i - 1]->k == SK::Assign && st[i - 1]->def == kRsp && s[kRsp].k == 1 && (i64)a->imm == s[kRsp].v;
            const bool saves = raw->k == EK::Var && b == entry_ && raw->var < 16 && !(written >> raw->var & 1) &&
                               (raw->var == kRbx || raw->var == kRbp || raw->var == kRsi || raw->var == kRdi);
            if (push && !saves) ++pushes;
        } else if (x.k == SK::Call && x.e->k == EK::Call) {
            if (rewrite)
                for (size_t k = i; k-- > 0 && k + 4 > i;)
                    if (st[k]->k == SK::Assign && st[k]->def == kRcx) {
                        const auto& c = st[k]->e;
                        if (c->k == EK::Bin && c->op == Op::Xor && (c->a[0]->k == EK::StackAddr || c->a[1]->k == EK::StackAddr)) x.dead = true;
                        break;
                    }
            if (x.dead) continue;
            CallInfo ci;
            ci.sp = s[kRsp].v;
            const analysis::Function* f = callee(*x.e);
            i64 pops = 0;
            i64 fix = 0;
            if (!x64 && i + 1 < st.size() && st[i + 1]->k == SK::Assign && st[i + 1]->def == kRsp) {
                const auto& c = st[i + 1]->e;
                if (c->k == EK::Bin && c->op == Op::Add && c->a[1]->k == EK::Const) fix = signedOf(c->a[1]->imm, 4);
            }
            const auto p = f ? protoOf(prog, *f) : std::nullopt;
            if (f && f->fixedArgs >= 0) ci.fixed = p && p->variadic ? (int)p->params.size() : f->fixedArgs;
            else if (p && p->variadic) ci.fixed = (int)p->params.size();
            if (f && ci.fixed < 0) {
                ci.known = true;
                ci.stack = f->stackArgs;
                if (p) {
                    ci.typed = true;
                    ci.stack = 0;
                    for (const Param& q : p->params) {
                        ci.args.push_back({q.loc, -1, q.off, q.w, q.fp});
                        if (!rewrite) continue;
                        const Ty to = q.byRef ? Ty{q.type} : types.pointee({q.type});
                        if (!types.isUdt(to)) continue;
                        const auto on = given.find(ci.sp + (x.w ? ptr : 0) - ptr + q.off);
                        if (q.loc >= 0 && q.loc < 16 && s[q.loc].k == 1) hints_.try_emplace(s[q.loc].v, to);
                        else if (q.loc < 0 && on != given.end()) hints_.try_emplace(on->second, to);
                    }
                } else ci.args = placesOf(*f, false);
                if (!x64 && p) pops = f->retPop;
                else if (!x64) {
                    ci.stack = std::max<int>(ci.stack, f->retPop / 4);
                    if (!f->retPop && fix > 0) ci.stack = std::max(ci.stack, std::min<int>((int)fix / 4, pushes));
                    pops = f->retPop;
                }
            } else if (!x64) {
                ci.stack = fix > 0 ? std::min<int>((int)fix / 4, pushes) : pushes;
                pops = fix > 0 || ci.fixed >= 0 ? 0 : pushes * 4;
                if (rewrite) x.e->imm = pops ? 1 : 0;
            }
            if (!ci.known) for (int k = 0; k < abi.ints; ++k) ci.args.push_back({abi.intReg[k]});
            if (rewrite) {
                for (const Place& q : ci.args)
                    if (q.loc >= 0 && q.loc < 16 && s[q.loc].k == 1) taken_.insert(s[q.loc].v);
                ci.stored = stored;
                calls_[&x] = ci;
            }
            raxBefore = s[kRax];
            lastCall = (int)i;
            if (x.def == kRax) s[kRax] = {3, 0};
            for (int c : x.clob) if (c < 16) s[c] = {3, 0};
            if (s[kRsp].k == 1 && !x.w) s[kRsp].v += pops;
            pushes = 0;
            stored.clear();
            given.clear();
        } else {
            for (int c : x.clob) if (c < 16) s[c] = {3, 0};
        }
    }
}

void Flow::stackPass() {
    const int n = (int)B.size();
    std::vector<u32> live(n, 0), gen(n, 0), kill(n, 0);
    for (int b : rpo)
        for (auto& s : B[b].st) {
            auto use = [&](const ExprPtr& e) {
                walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var && x->var < 16 && !(kill[b] >> x->var & 1)) gen[b] |= 1u << x->var; });
            };
            use(s->e);
            use(s->addr);
            if (s->k == SK::Call && s->e->k == EK::Call)
                for (int k = 0; k < abi.ints; ++k) gen[b] |= (1u << abi.intReg[k]) & ~kill[b];
            if (s->def >= 0 && s->def < 16) kill[b] |= 1u << s->def;
            for (int c : s->clob) if (c < 16) kill[b] |= 1u << c;
        }
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = rpo.size(); i-- > 0;) {
            int b = rpo[i];
            u32 out = 0;
            for (int t : B[b].succ) out |= live[t];
            u32 in = gen[b] | (out & ~kill[b]);
            if (in != live[b]) { live[b] = in; changed = true; }
        }
    }

    std::vector<State> in(n);
    std::vector<char> seen(n, 0);
    for (auto& r : in[0]) r = {3, 0};
    in[0][kRsp] = {1, 0};
    seen[0] = 1;
    bool changed = true;
    for (int round = 0; changed && round < 40; ++round) {
        changed = false;
        for (int b : rpo) {
            if (!seen[b]) continue;
            State s = in[b];
            transfer(b, s, false);
            for (int t : B[b].succ) {
                if (!seen[t]) { in[t] = s; seen[t] = 1; changed = true; continue; }
                for (int r = 0; r < 16; ++r) {
                    RegState& d = in[t][r];
                    if ((d.k == s[r].k && d.v == s[r].v) || r == kRsp) continue;
                    if (live[t] >> r & 1) {
                        if (d.k == 1) taken_.insert(d.v);
                        if (s[r].k == 1) taken_.insert(s[r].v);
                    }
                    if (d.k != 3) { d = {3, 0}; changed = true; }
                }
            }
        }
    }
    for (int b : rpo) { State s = in[b]; transfer(b, s, true); }
    collectSlots();
    toSlots();
    attachArgs();
}

bool Flow::escaped(i64 off) const {
    auto it = taken_.upper_bound(off);
    if (it == taken_.begin()) return false;
    --it;
    return off - *it < kEscapeSpan && (off < 0) == (*it < 0);
}

void Flow::collectSlots() {
    auto note = [&](i64 off, int w) {
        Slot& s = slots[off];
        s.off = off;
        s.w = std::max(s.w, w);
    };
    bool flags = false;
    std::function<void(const ExprPtr&)> scan = [&](const ExprPtr& e) {
        if (!e) return;
        if (e->k == EK::Load && e->a[0]->k == EK::StackAddr) {
            note((i64)e->a[0]->imm, e->w);
            loaded_[(i64)e->a[0]->imm] = true;
            return;
        }
        if (e->k == EK::StackAddr && flags) return;
        if (e->k == EK::StackAddr) { taken_.insert((i64)e->imm); bare_.insert((i64)e->imm); return; }
        if (e->k == EK::Bin && e->op == Op::Add && e->a[0]->k == EK::StackAddr && e->a[1]->k != EK::Const) {
            taken_.insert((i64)e->a[0]->imm);
            scan(e->a[1]);
            return;
        }
        scan(e->tgt);
        for (auto& a : e->a) scan(a);
    };
    eachStmt([&](Stmt& s, int) {
        if (s.k == SK::Assign && s.def < 16 && s.e->k == EK::StackAddr) return;
        flags = s.k == SK::Assign && s.def == kFlags;
        if (s.k == SK::Store && s.addr->k == EK::StackAddr) note((i64)s.addr->imm, s.w);
        else scan(s.addr);
        scan(s.e);
    });
    for (i64 t : taken_) { Slot& s = slots[t]; s.off = t; s.taken = true; }
    for (auto it = slots.begin(); it != slots.end(); ++it) {
        Slot& s = it->second;
        s.local = s.w > 0 && s.w <= 16 && !(s.w & (s.w - 1)) && !escaped(s.off);
    }
    for (auto it = slots.begin(); it != slots.end(); ++it) {
        auto nx = std::next(it);
        if (nx != slots.end() && it->second.off + it->second.w > nx->second.off) it->second.local = nx->second.local = false;
    }
    for (auto it = slots.begin(); it != slots.end();) {
        auto nx = std::next(it);
        if (nx != slots.end() && !nx->second.taken && it->second.w > nx->second.w &&
            nx->first + nx->second.w <= it->first + it->second.w) { slots.erase(nx); continue; }
        it = nx;
    }
    if (!x64)
        for (int k = 0, no = 0; k < 40; ++k, ++no) {
            stackArgNo_.push_back(no);
            auto it = slots.find(4 + 4 * k);
            if (it != slots.end() && it->second.w == 8) { stackArgNo_.push_back(no); ++k; }
        }
    for (auto it = slots.begin(); it != slots.end();) {
        auto nx = std::next(it);
        if (nx == slots.end()) break;
        const i64 gap = nx->first - it->first;
        if (!it->second.w && !bare_.count(it->first) && !nx->second.w && nx->second.taken && gap <= 8 && it->first < 0) {
            rebased[it->first] = nx->first;
            it = slots.erase(it);
        } else it = nx;
    }
    if (types.any()) placeObjects();
    for (auto& [off, s] : slots) if (s.local) { s.loc = nLocs_++; slotArg_[s.loc] = argIndexOfSlot(off); }
}

void Flow::placeObjects() {
    const DebugInfo& d = *types.debug();
    std::map<i64, Object> all;
    std::set<i64> bad;
    auto add = [&](i64 off, Ty type, const char* name) {
        const u64 size = types.size(type);
        if (!size || (off < 0 && off + (i64)size > 0)) return;
        bool whole = !types.scalar(type);
        if (!whole && (int)size > ptr) {
            const auto at = slots.find(off);
            whole = slots.count(off + ptr) || (at != slots.end() && at->second.w <= ptr);
        }
        auto [it, fresh] = all.try_emplace(off, Object{type, name, size, whole});
        if (!fresh && !types.same(it->second.type, type)) bad.insert(off);
    };
    if (proto)
        for (const Param& q : proto->params)
            if (q.loc < 0 && !q.byRef && (types.isUdt({q.type}) || q.w > ptr)) add(q.off, {q.type}, q.name.c_str());
    if (const auto* f = d.functionAt((u32)prog.image()->vaToRVA(fn.entry)))
        for (u32 i = 0; i < f->locals; ++i) {
            const auto& l = d.locals(*f)[i];
            i64 off;
            switch (l.reg) {
                case cv::kRegRsp: off = minSp + l.offset; break;
                case cv::kRegRbp: case cv::kRegEbp: if (!hasFrame) continue; off = frameOff + l.offset; break;
                case cv::kRegVFrame: off = alignedSp + l.offset; break;
                default: continue;
            }
            if (argIndexOfSlot(off) >= 0 && !x64) continue;
            if (l.param && argIndexOfSlot(off) >= 0) continue;
            add(off, {l.type}, d.text(l.name));
        }
    for (const i64 off : bad) all.erase(off);
    for (auto it = all.begin(); it != all.end();) {
        auto nx = std::next(it);
        if (nx == all.end() || it->first + (i64)it->second.size <= nx->first) { it = nx; continue; }
        if (it->second.whole == nx->second.whole) { all.erase(it); it = all.erase(nx); }
        else if (it->second.whole) all.erase(nx);
        else it = all.erase(it);
        if (it != all.begin() && it != all.end()) it = std::prev(it);
    }
    for (const auto& [off, type] : hints_) {
        const i64 end = off + (i64)types.size(type);
        auto it = all.lower_bound(off);
        const bool after = it != all.end() && it->first < end;
        const bool before = it != all.begin() && std::prev(it)->first + (i64)std::prev(it)->second.size > off;
        if (end > off && !(off < 0 && end > 0) && !after && !before && argIndexOfSlot(off) < 0) all[off] = {type, "", (u64)(end - off), true};
    }
    for (auto& [off, o] : all) {
        if (!o.whole) { objects[off] = std::move(o); continue; }
        const i64 end = off + (i64)o.size;
        auto it = slots.lower_bound(off);
        if (it != slots.begin()) {
            const Slot& p = std::prev(it)->second;
            if (p.off + p.w > off) continue;
        }
        bool used = false, fits = true;
        for (auto i = it; i != slots.end() && i->first < end; ++i) { used = true; fits &= i->first + i->second.w <= end; }
        if (!used || !fits) continue;
        slots.erase(it, slots.lower_bound(end));
        Slot& s = slots[off];
        s.off = off;
        s.taken = true;
        objects[off] = std::move(o);
    }
}

void Flow::toSlots() {
    std::function<ExprPtr(const ExprPtr&)> go = [&](const ExprPtr& e) -> ExprPtr {
        if (!e) return e;
        if (e->k == EK::Load && e->a[0]->k == EK::StackAddr) {
            auto it = slots.find((i64)e->a[0]->imm);
            if (it != slots.end() && it->second.local) return mkVar(it->second.loc, e->w, e->fp);
            return e;
        }
        if (e->a.empty() && !e->tgt) return e;
        auto r = std::make_shared<Expr>(*e);
        r->tgt = go(r->tgt);
        for (auto& a : r->a) a = go(a);
        return r;
    };
    eachStmt([&](Stmt& s, int) {
        s.e = go(s.e);
        if (s.k != SK::Store || s.addr->k != EK::StackAddr) { s.addr = go(s.addr); return; }
        auto it = slots.find((i64)s.addr->imm);
        if (it == slots.end() || !it->second.local) return;
        const Slot& sl = it->second;
        s.k = SK::Assign;
        s.def = sl.loc;
        s.addr = nullptr;
        if (s.w < sl.w) {
            auto ins = std::make_shared<Expr>();
            ins->k = EK::Insert;
            ins->w = (u8)sl.w;
            ins->a = {mkVar(sl.loc, sl.w), s.e};
            s.e = ins;
        }
    });
}

void Flow::attachArgs() {
    eachStmt([&](Stmt& s, int) {
        if (s.k != SK::Call || s.e->k != EK::Call) return;
        auto ci = calls_.find(&s);
        if (ci == calls_.end()) return;
        const CallInfo& c = ci->second;
        auto& a = s.e->a;
        const i64 entrySp = c.sp + (s.w ? ptr : 0) - ptr;
        if (c.typed) {
            for (const Place& q : c.args) {
                if (q.loc >= 0) { a.push_back(mkVar(q.loc, q.w, q.fp)); continue; }
                const int step = q.w > 8 ? ptr : q.w;
                for (int i = 0; i < q.w; i += step) {
                    const i64 off = entrySp + q.off + i;
                    auto it = slots.find(off);
                    const Slot* in = slotAt(off);
                    if (it != slots.end() && it->second.local && it->second.w >= step) a.push_back(mkVar(it->second.loc, step, q.fp));
                    else if (in && in->local && in->w == 8 && step == 4 && off == in->off + 4)
                        a.push_back(resize(simplify(mkCast(mkBin(Op::Shr, mkVar(in->loc, 8), mkConst(32, 1), 8), 4, false)), 4, q.fp));
                    else a.push_back(mkLoad(mkStack(off, ptr), step, q.fp));
                }
            }
            return;
        }
        if (!c.known && !x64) a.push_back(softVar(kRcx, 4));
        else for (const Place& q : c.args) a.push_back(q.fp ? softVar(q.loc, 16, true) : softVar(q.loc, ptr));
        if (!c.known && x64) {
            std::vector<ExprPtr> vec;
            for (int i = 0; i < abi.vecs; ++i) vec.push_back(softVar(kXmm0 + i, 16, true));
            s.addr = mkIntrin("", std::move(vec), 4);
        }
        for (int k = 0;; ++k) {
            const i64 off = entrySp + abi.firstStack + ptr * k;
            if (c.known || !x64 ? k >= c.stack : !c.stored.count(off) || loaded_.count(off) || taken_.count(off)) break;
            auto it = slots.find(off);
            if (it == slots.end() || !it->second.w) break;
            a.push_back(it->second.local ? softVar(it->second.loc, it->second.w) : mkLoad(mkStack(off, ptr), it->second.w));
            if (!x64 && it->second.w == 8) ++k;
        }
    });
}

void Flow::splitReturns() {
    bool any = false;
    for (int b : rpo) {
        if (B[b].term != Block::T::Ret || B[b].pred.size() < 2 || B[b].pred.size() > 16) continue;
        bool ok = true, sets = false;
        int live = 0;
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            ++live;
            if (s->k == SK::Assign) sets |= s->def == kRax;
            else if (s->k != SK::Ret) ok = false;
        }
        if (!ok || sets || live > 24) continue;
        bool given = false;
        for (int p : B[b].pred) for (auto& s : B[p].st) given |= !s->dead && s->k == SK::Assign && s->def == kRax;
        if (!given) continue;
        while (B[b].pred.size() > 1) {
            const int p = B[b].pred.back();
            B[b].pred.pop_back();
            const int n = newBlock(B[b].start);
            B[n].term = Block::T::Ret;
            for (auto& s : B[b].st) {
                if (s->dead) continue;
                auto c = std::make_unique<Stmt>(*s);
                c->e = clone(c->e);
                c->addr = clone(c->addr);
                B[n].st.push_back(std::move(c));
            }
            for (int& t : B[p].succ) if (t == b) { t = n; break; }
            for (auto& c : B[p].cases) if (c.second == b) c.second = n;
            B[n].pred.push_back(p);
            any = true;
        }
    }
    if (any) computeGraph();
}

const Slot* Flow::slotAt(i64 off) const {
    auto it = slots.upper_bound(off);
    if (it == slots.begin()) return nullptr;
    return &std::prev(it)->second;
}

std::vector<Place> Flow::placesOf(const analysis::Function& f, bool all) const {
    std::vector<Place> out;
    int ints = 0, vecs = 0;
    for (int i = 0; i < abi.ints; ++i) if (f.argMask >> i & 1) ints = i + 1;
    for (int i = 0; i < abi.vecs; ++i) if (f.argMask >> (8 + i) & 1) vecs = i + 1;
    if (!x64) {
        for (int i = 0; i < abi.ints; ++i) if (f.argMask >> i & 1) out.push_back({abi.intReg[i]});
    } else if (abi.shared) {
        const int n = all || f.stackArgs ? abi.ints : std::max(ints, vecs);
        for (int i = 0; i < n; ++i) {
            const bool fp = (f.argMask >> (8 + i) & 1) && !(f.argMask >> i & 1);
            if (all) out.push_back({abi.intReg[i], kXmm0 + i, 0, 0, fp});
            else out.push_back({fp ? kXmm0 + i : abi.intReg[i], -1, 0, 0, fp});
        }
    } else {
        for (int i = 0; i < ints; ++i) out.push_back({abi.intReg[i]});
        for (int i = 0; i < vecs; ++i) out.push_back({kXmm0 + i, -1, 0, 0, true});
    }
    return out;
}

int Flow::argIndexOfSlot(i64 off) const {
    if (proto) {
        for (size_t i = 0; i < regs_.size(); ++i)
            if (regs_[i].loc < 0 && off >= regs_[i].off && off < regs_[i].off + std::max(regs_[i].w, ptr)) return (int)i;
        return -1;
    }
    const i64 first = abi.firstStack;
    if (off < first || off >= first + 32 * ptr || (off - first) % ptr) return -1;
    const size_t k = (size_t)((off - first) / ptr);
    return regArgs() + (k < stackArgNo_.size() ? stackArgNo_[k] : (int)k);
}

int Flow::argIndex(int v) const {
    if (V[v].k != DK::Entry) return -1;
    const int loc = V[v].loc;
    for (size_t i = 0; i < regs_.size(); ++i) if (loc == regs_[i].loc || loc == regs_[i].alt) return (int)i;
    auto it = slotArg_.find(loc);
    return it == slotArg_.end() ? -1 : it->second;
}

int Flow::ownArgs() const {
    if (proto) return (int)regs_.size();
    if (fn.stackArgs) return regArgs() + (fn.stackArgs <= stackArgNo_.size() ? stackArgNo_[fn.stackArgs - 1] + 1 : fn.stackArgs);
    if (!abi.shared) return regArgs();
    int n = 0;
    for (int i = 0; i < abi.ints; ++i) if (fn.argMask & abi.position(i)) n = i + 1;
    return n;
}

int Flow::freshVar(int loc) {
    V.emplace_back();
    V.back().loc = loc;
    return (int)V.size() - 1;
}

void Flow::buildSsa() {
    const int n = (int)B.size(), L = nLocs_, words = (L + 63) / 64;
    std::vector<std::vector<u64>> in(n), gen(n), kill(n);
    std::vector<std::vector<int>> defs(L);
    auto has = [](const std::vector<u64>& v, int i) { return v[i >> 6] >> (i & 63) & 1; };
    auto put = [](std::vector<u64>& v, int i) { v[i >> 6] |= 1ull << (i & 63); };
    for (int b : rpo) {
        in[b].assign(words, 0);
        gen[b].assign(words, 0);
        kill[b].assign(words, 0);
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            auto use = [&](const ExprPtr& e) {
                walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var && !has(kill[b], x->var)) put(gen[b], x->var); });
            };
            use(s->e);
            use(s->addr);
            if (s->def >= 0) put(kill[b], s->def);
            for (int c : s->clob) put(kill[b], c);
        }
        for (int i = 0; i < L; ++i) if (has(kill[b], i)) defs[i].push_back(b);
    }
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = rpo.size(); i-- > 0;) {
            int b = rpo[i];
            for (int w = 0; w < words; ++w) {
                u64 out = 0;
                for (int t : B[b].succ) out |= in[t][w];
                u64 v = gen[b][w] | (out & ~kill[b][w]);
                if (v != in[b][w]) { in[b][w] = v; changed = true; }
            }
        }
    }
    std::vector<std::vector<int>> df(n);
    for (int b : rpo) {
        if (B[b].pred.size() < 2) continue;
        for (int p : B[b].pred)
            for (int r = p; r != idom[b]; r = idom[r])
                if (df[r].empty() || df[r].back() != b) df[r].push_back(b);
    }
    std::vector<int> has2(n, -1), queued(n, -1);
    std::vector<std::vector<int>> phiLoc(n);
    for (int i = 0; i < L; ++i) {
        std::vector<int> todo = defs[i];
        for (int b : todo) queued[b] = i;
        while (!todo.empty()) {
            int b = todo.back();
            todo.pop_back();
            for (int d : df[b]) {
                if (has2[d] == i || !has(in[d], i)) continue;
                has2[d] = i;
                Phi p;
                p.args.assign(B[d].pred.size(), -1);
                B[d].phis.push_back(p);
                phiLoc[d].push_back(i);
                if (queued[d] != i) { queued[d] = i; todo.push_back(d); }
            }
        }
    }
    std::vector<std::vector<int>> cur(L), kids(n);
    std::vector<int> undef(L, -1);
    for (int b : rpo) if (b) kids[idom[b]].push_back(b);
    auto top = [&](int loc) {
        if (cur[loc].empty()) {
            int v = freshVar(loc);
            V[v].k = DK::Entry;
            V[v].blk = 0;
            cur[loc].push_back(v);
        }
        return cur[loc].back();
    };
    std::function<ExprPtr(const ExprPtr&)> ren = [&](const ExprPtr& e) -> ExprPtr {
        if (!e || e->k == EK::Const || e->k == EK::StackAddr) return e;
        auto r = std::make_shared<Expr>(*e);
        if (r->k == EK::Var) { r->var = top(e->var); return r; }
        r->tgt = ren(r->tgt);
        for (auto& a : r->a) a = ren(a);
        return r;
    };
    struct Frame { int b; size_t kid; std::vector<int> pushed; };
    std::vector<Frame> stack;
    auto enter = [&](int b) {
        Frame f{b, 0, {}};
        for (size_t i = 0; i < B[b].phis.size(); ++i) {
            int loc = phiLoc[b][i], v = freshVar(loc);
            V[v].k = DK::Phi;
            V[v].blk = b;
            V[v].phi = (int)i;
            B[b].phis[i].def = v;
            top(loc);
            cur[loc].push_back(v);
            f.pushed.push_back(loc);
        }
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            s->e = ren(s->e);
            s->addr = ren(s->addr);
            std::vector<int> clob;
            for (int c : s->clob) {
                int v;
                if (s->k == SK::Call && (x64 ? c == kXmm0 : (c >= kSt0 && c < kSt0 + 8) || c == kRdx)) {
                    v = freshVar(c);
                    V[v].st = s.get();
                    V[v].blk = b;
                    clob.push_back(v);
                } else {
                    if (undef[c] < 0) undef[c] = freshVar(c);
                    v = undef[c];
                }
                top(c);
                cur[c].push_back(v);
                f.pushed.push_back(c);
            }
            s->clob = std::move(clob);
            if (s->def >= 0) {
                int loc = s->def, v = freshVar(loc);
                V[v].k = DK::Stmt;
                V[v].blk = b;
                V[v].st = s.get();
                s->def = v;
                top(loc);
                cur[loc].push_back(v);
                f.pushed.push_back(loc);
            }
        }
        for (int t : B[b].succ)
            for (size_t j = 0; j < B[t].pred.size(); ++j)
                if (B[t].pred[j] == b)
                    for (size_t i = 0; i < B[t].phis.size(); ++i) B[t].phis[i].args[j] = top(phiLoc[t][i]);
        stack.push_back(std::move(f));
    };
    enter(0);
    while (!stack.empty()) {
        Frame& f = stack.back();
        if (f.kid < kids[f.b].size()) { enter(kids[f.b][f.kid++]); continue; }
        for (int loc : f.pushed) cur[loc].pop_back();
        stack.pop_back();
    }

    std::vector<ExprPtr> conds;
    std::function<void(const ExprPtr&)> grab = [&](const ExprPtr& e) {
        walk(e, [&](const ExprPtr& x) { if (x->k == EK::Cond && x->a[0]->k == EK::Var && V[x->a[0]->var].k == DK::Phi) conds.push_back(x); });
    };
    eachStmt([&](Stmt& s, int) { grab(s.e); grab(s.addr); });
    while (!conds.empty()) {
        ExprPtr c = conds.back();
        conds.pop_back();
        const int f = c->a[0]->var, b = V[f].blk;
        auto key = std::make_pair(f, (int)c->cc);
        auto it = condPhis_.find(key);
        if (it == condPhis_.end()) {
            int v = freshVar(kFlags);
            V[v].k = DK::Phi;
            V[v].blk = b;
            V[v].phi = (int)B[b].phis.size();
            it = condPhis_.emplace(key, v).first;
            Phi p;
            p.def = v;
            const std::vector<int> from = B[b].phis[V[f].phi].args;
            for (size_t j = 0; j < from.size(); ++j) {
                int x = freshVar(kFlags);
                auto s = assignStmt(x, mkCond(c->cc, mkVar(from[j], 1)), B[b].start);
                V[x].k = DK::Stmt;
                V[x].blk = B[b].pred[j];
                V[x].st = s.get();
                grab(s->e);
                auto& st = B[B[b].pred[j]].st;
                st.insert(!st.empty() && isTerm(*st.back()) ? st.end() - 1 : st.end(), std::move(s));
                p.args.push_back(x);
            }
            B[b].phis.push_back(p);
        }
        c->k = EK::Var;
        c->var = it->second;
        c->w = 1;
        c->a.clear();
    }
}

void Flow::indexStmts() {
    for (int b : rpo) {
        for (size_t i = 0; i < B[b].st.size(); ++i) {
            Stmt& s = *B[b].st[i];
            s.blk = b;
            s.idx = (int)i;
            if (s.def >= 0 && !s.dead) { V[s.def].blk = b; V[s.def].st = &s; }
        }
    }
}

void Flow::webs() {
    web_.resize(V.size());
    std::iota(web_.begin(), web_.end(), 0);
    std::function<int(int)> root = [&](int x) { while (web_[x] != x) x = web_[x] = web_[web_[x]]; return x; };
    for (int b : rpo)
        for (auto& p : B[b].phis) {
            if (p.dead) continue;
            for (int a : p.args) if (V[a].k != DK::Undef) web_[root(a)] = root(p.def);
        }
    webSize_.assign(V.size(), 0);
    for (size_t i = 0; i < V.size(); ++i) { web_[i] = root((int)i); ++webSize_[web_[i]]; }
}

template <class F> bool Flow::between(const Stmt* d, const Stmt* s, F&& ok) {
    auto span = [&](int b, int from, int to) {
        for (int i = from; i < to; ++i) {
            const Stmt& x = *B[b].st[i];
            if (!x.dead && !ok(x.def, &x)) return false;
        }
        return true;
    };
    auto phis = [&](int b) {
        for (auto& p : B[b].phis) if (!p.dead && !ok(p.def, nullptr)) return false;
        return true;
    };
    if (d->blk == s->blk && d->idx < s->idx) return span(d->blk, d->idx + 1, s->idx);
    if (!span(d->blk, d->idx + 1, (int)B[d->blk].st.size())) return false;
    if (!phis(s->blk) || !span(s->blk, 0, s->idx)) return false;
    if (stamp_.size() < B.size()) stamp_.assign(B.size(), 0);
    ++stampId_;
    std::vector<int> todo(B[s->blk].pred);
    int seen = 0;
    while (!todo.empty()) {
        int b = todo.back();
        todo.pop_back();
        if (b == d->blk || stamp_[b] == stampId_) continue;
        stamp_[b] = stampId_;
        if (++seen > 128) return false;
        if (!phis(b) || !span(b, b == s->blk ? s->idx : 0, (int)B[b].st.size())) return false;
        for (int p : B[b].pred) todo.push_back(p);
    }
    return true;
}

bool Flow::webSafe(const Stmt* d, const Stmt* s, int v) {
    if (v >= (int)web_.size() || webSize_[web_[v]] <= 1) return true;
    const int w = web_[v];
    return between(d, s, [&](int x, const Stmt*) { return x < 0 || x == v || x >= (int)web_.size() || web_[x] != w; });
}

ExprPtr Flow::phiValue(int v, int depth) const {
    const auto& p = B[V[v].blk].phis[V[v].phi];
    ExprPtr r;
    for (int a : p.args) {
        if (a == v) continue;
        ExprPtr x;
        if (V[a].k == DK::Stmt && V[a].st->k == SK::Assign &&
            (V[a].st->e->k == EK::Const || V[a].st->e->k == EK::StackAddr)) x = V[a].st->e;
        else if (V[a].k == DK::Phi && depth < 4) x = phiValue(a, depth + 1);
        if (!x) x = mkVar(a, ptr);
        if (r && !equal(r, x)) return nullptr;
        r = x;
    }
    return r && r->k != EK::Var ? r : nullptr;
}

ExprPtr Flow::prop(const ExprPtr& e, Stmt* at) {
    if (!e || e->k == EK::Const || e->k == EK::StackAddr) return e;
    if (e->k == EK::Var) {
        const SsaVar& x = V[e->var];
        if (x.k == DK::Phi && !(x.loc >= kXmm0 && x.loc < kFlags))
            if (ExprPtr r = phiValue(e->var)) return r->k == EK::StackAddr ? mkCast(r, e->w, false) : resize(r, e->soft ? r->w : e->w, e->fp);
        if (x.k != DK::Stmt || !x.st || x.st->k != SK::Assign || x.st == at) return e;
        const ExprPtr& r = x.st->e;
        if (r->k == EK::Const) return resize(r, e->soft ? r->w : e->w, e->soft ? r->fp : e->fp);
        if (r->k == EK::StackAddr) return e->w == ptr ? r : mkCast(r, e->w, false);
        if (r->k == EK::Var && r->var != e->var && webSafe(x.st, at, r->var)) {
            auto n = std::make_shared<Expr>(*r);
            if (e->soft) { n->soft = true; n->fp |= e->fp; return n; }
            if (e->w <= r->w) { n->w = e->w; n->fp = e->fp; return n; }
            return resize(n, e->w, e->fp);
        }
        return e;
    }
    if (e->k == EK::Cond) {
        const SsaVar& f = V[e->a[0]->var];
        if (f.k == DK::Stmt && f.st->k == SK::Assign && f.st->e->k == EK::Flags) return condOf(e->cc, *f.st->e);
        return mkIntrin("__undefined_flags", {}, 1);
    }
    auto r = std::make_shared<Expr>(*e);
    r->tgt = prop(r->tgt, at);
    for (size_t i = 0; i < r->a.size(); ++i) {
        ExprPtr n = prop(r->a[i], at);
        if (e->k == EK::Insert && i == 0 && n->k != EK::Const && n->k != EK::Var) continue;
        r->a[i] = n;
    }
    return r;
}

void Flow::propagate() {
    for (int b : rpo)
        for (size_t i = 0; i < B[b].st.size(); ++i) {
            Stmt& s = *B[b].st[i];
            if (s.dead) continue;
            s.e = simplify(prop(s.e, &s));
            s.addr = simplify(prop(s.addr, &s));
            if (s.k == SK::Store && s.addr->k == EK::StackAddr) {
                if (s.e->k == EK::Var && V[s.e->var].k == DK::Entry) {
                    const int l = V[s.e->var].loc;
                    if (l == kRbx || l == kRbp || l == kRsi || l == kRdi || (l >= kR12 && l <= kR15) ||
                        (l >= kXmm0 + 6 && l < kXmm0 + 16)) s.dead = true;
                }
                if (s.e->k == EK::Bin && s.e->op == Op::Xor && s.e->a[0]->k != EK::Const &&
                    (s.e->a[0]->k == EK::StackAddr || s.e->a[1]->k == EK::StackAddr)) s.dead = true;
            }
        }
}

void Flow::mergePhis() {
    bool any = false;
    for (int b : rpo) {
        auto& ph = B[b].phis;
        for (size_t i = 0; i < ph.size(); ++i)
            for (size_t j = i + 1; j < ph.size() && !ph[i].dead; ++j) {
                if (ph[j].dead || V[ph[i].def].loc >= kXmm0 || V[ph[j].def].loc == kFlags || (V[ph[j].def].loc >= kXmm0 && V[ph[j].def].loc < kFlags)) continue;
                bool same = true;
                for (size_t k = 0; same && k < ph[i].args.size(); ++k) {
                    ExprPtr x = origin(mkVar(ph[i].args[k], ptr)), y = origin(mkVar(ph[j].args[k], ptr));
                    const bool own = x->var == ph[i].def && y->var == ph[j].def;
                    same = own || (equal(x, y) && V[x->var].k != DK::Undef);
                }
                if (!same) continue;
                const int v = ph[j].def;
                auto s = assignStmt(v, mkVar(ph[i].def, ptr), B[b].start);
                V[v].k = DK::Stmt;
                V[v].st = s.get();
                ph[j].dead = true;
                B[b].st.insert(B[b].st.begin(), std::move(s));
                any = true;
            }
    }
    if (!any) return;
    indexStmts();
    webs();
    propagate();
}

std::vector<Flow::Span> Flow::reaching(const std::function<int(int)>& leaf) const {
    const size_t n = V.size();
    std::vector<Span> r(n);
    std::vector<int> first(n + 1, 0), work;
    std::vector<std::pair<int, bool>> to;
    auto edges = [&](auto&& f) {
        for (size_t v = 0; v < n; ++v) {
            const SsaVar& x = V[v];
            if (x.k == DK::Phi) { for (int a : B[x.blk].phis[x.phi].args) f(a, (int)v, false); }
            else if (x.k == DK::Stmt && x.st->k == SK::Assign && x.st->e->k == EK::Var) f(x.st->e->var, (int)v, true);
        }
    };
    edges([&](int a, int, bool) { ++first[a + 1]; });
    for (size_t i = 0; i < n; ++i) first[i + 1] += first[i];
    to.resize(first[n]);
    std::vector<int> at(first.begin(), first.end() - 1);
    edges([&](int a, int v, bool copy) { to[at[a]++] = {v, copy}; });

    std::vector<char> own(n, 0);
    for (size_t v = 0; v < n; ++v)
        if (const int g = leaf((int)v); g >= 0) { r[v] = {(signed char)g, (signed char)g}; own[v] = 1; work.push_back((int)v); }
    while (!work.empty()) {
        const int v = work.back();
        work.pop_back();
        for (int i = first[v]; i < first[v + 1]; ++i) {
            const auto [u, copy] = to[i];
            if (own[u]) continue;
            Span s = r[v];
            if (copy) s.lo = s.lo ? 2 : 0, s.hi = 2;
            s = {std::min(r[u].lo, s.lo), std::max(r[u].hi, s.hi)};
            if (s.lo != r[u].lo || s.hi != r[u].hi) { r[u] = s; work.push_back(u); }
        }
    }
    return r;
}

void Flow::findUndef() {
    undef_ = reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Undef) return 0;
        if (x.k == DK::Entry) { const int i = argIndex(v); return i < 0 || i >= ownArgs() ? 0 : 1; }
        return x.k == DK::Phi || (x.st->k == SK::Assign && x.st->e->k == EK::Var) ? -1 : 1;
    });
}

static int apiArgs(const std::string& full) {
    static const std::unordered_map<std::string, int> t = {
        {"GetTickCount", 0}, {"GetTickCount64", 0}, {"GetCurrentThreadId", 0}, {"GetCurrentProcessId", 0},
        {"GetCurrentThread", 0}, {"GetCurrentProcess", 0}, {"GetLastError", 0}, {"GetProcessHeap", 0},
        {"IsDebuggerPresent", 0}, {"GetCommandLineA", 0}, {"GetCommandLineW", 0}, {"TlsAlloc", 0},
        {"SwitchToThread", 0}, {"GetACP", 0}, {"GetOEMCP", 0}, {"GetEnvironmentStringsW", 0}, {"_errno", 0},
        {"GetForegroundWindow", 0}, {"GetDesktopWindow", 0}, {"WSAGetLastError", 0}, {"GetActiveWindow", 0},
        {"EnterCriticalSection", 1}, {"LeaveCriticalSection", 1}, {"TryEnterCriticalSection", 1},
        {"InitializeCriticalSection", 1}, {"DeleteCriticalSection", 1}, {"AcquireSRWLockExclusive", 1},
        {"ReleaseSRWLockExclusive", 1}, {"AcquireSRWLockShared", 1}, {"ReleaseSRWLockShared", 1},
        {"TryAcquireSRWLockExclusive", 1}, {"InitializeSRWLock", 1}, {"WakeConditionVariable", 1},
        {"WakeAllConditionVariable", 1}, {"SetLastError", 1}, {"Sleep", 1}, {"CloseHandle", 1}, {"FreeLibrary", 1},
        {"LoadLibraryA", 1}, {"LoadLibraryW", 1}, {"GetModuleHandleA", 1}, {"GetModuleHandleW", 1}, {"SetEvent", 1},
        {"ResetEvent", 1}, {"TlsGetValue", 1}, {"TlsFree", 1}, {"GlobalFree", 1}, {"GlobalLock", 1}, {"GlobalUnlock", 1},
        {"LocalFree", 1}, {"QueryPerformanceCounter", 1}, {"QueryPerformanceFrequency", 1}, {"GetStdHandle", 1},
        {"GetSystemTimeAsFileTime", 1}, {"GetSystemInfo", 1}, {"SetUnhandledExceptionFilter", 1}, {"free", 1},
        {"malloc", 1}, {"strlen", 1}, {"wcslen", 1}, {"OutputDebugStringA", 1}, {"OutputDebugStringW", 1},
        {"GetProcAddress", 2}, {"TlsSetValue", 2}, {"WaitForSingleObject", 2}, {"GlobalAlloc", 2}, {"realloc", 2},
        {"calloc", 2}, {"strcmp", 2}, {"strcpy", 2}, {"TerminateProcess", 2}, {"SleepEx", 2}, {"InitOnceBeginInitialize", 4},
        {"HeapFree", 3}, {"HeapAlloc", 3}, {"memcpy", 3}, {"memmove", 3}, {"memset", 3}, {"memcmp", 3}, {"memchr", 3},
        {"strncmp", 3}, {"VirtualFree", 3}, {"VirtualQuery", 3}, {"GetModuleFileNameA", 3}, {"GetModuleFileNameW", 3},
        {"SleepConditionVariableSRW", 4}, {"VirtualProtect", 4}, {"VirtualAlloc", 4}, {"HeapReAlloc", 4},
        {"MessageBoxA", 4}, {"MessageBoxW", 4}, {"CreateEventA", 4}, {"CreateEventW", 4}, {"CreateThread", 6},
        {"ReadFile", 5}, {"WriteFile", 5}, {"CreateFileA", 7}, {"CreateFileW", 7}};
    size_t p = full.find_last_of(".!");
    std::string name = p == std::string::npos ? full : full.substr(p + 1);
    if (name.rfind("__imp_", 0) == 0) name = name.substr(6);
    auto it = t.find(name);
    return it == t.end() ? -1 : it->second;
}

std::optional<std::string> Flow::formatKinds(const ExprPtr& fmt) const {
    if (fmt->k != EK::Const || !fmt->isAddr) return std::nullopt;
    auto s = prog.stringAt(fmt->imm, 1);
    if (!s) return std::nullopt;
    std::string out;
    const std::string& t = s->text;
    for (size_t i = 0; i + 1 < t.size(); ++i) {
        if (t[i] != '%') continue;
        if (t[++i] == '%') continue;
        bool big = false;
        for (; i < t.size() && (!std::isalpha((unsigned char)t[i]) || std::strchr("hlLqjzt", t[i])); ++i) {
            if (t[i] == '*') out += 'i';
            big |= t[i] == 'L';
        }
        out += i < t.size() && std::strchr("aAeEfFgG", t[i]) ? big ? 'x' : 'f' : 'i';
    }
    return out;
}

void Flow::sysvArgs(Stmt& s, const CallInfo& c, int b, const char* symbol) {
    auto& a = s.e->a;
    const std::vector<ExprPtr> vec = s.addr ? s.addr->a : std::vector<ExprPtr>{};
    s.addr = nullptr;
    const size_t regs = std::min<size_t>(abi.ints, a.size());
    std::vector<ExprPtr> ints(a.begin(), a.begin() + regs), stack(a.begin() + regs, a.end());
    a.clear();
    auto undef = [&](const ExprPtr& e) { return e->k == EK::Var && isUndef(e->var); };
    auto untouched = [&](const ExprPtr& e, int loc) { return e->k == EK::Var && V[e->var].k == DK::Entry && V[e->var].loc == loc; };
    auto meant = [&](const ExprPtr& e, int loc) {
        return e->k != EK::Var || (!undef(e) && V[e->var].loc != loc) || (!undef(e) && V[e->var].k == DK::Stmt && V[e->var].blk == b && V[e->var].st->k == SK::Assign && uses_[e->var].size() == 1);
    };

    std::optional<std::string> kinds;
    bool exact = true, more = false;
    if (symbol) {
        if (const auto k = analysis::signatureOf(symbol, prog.image()->format() == Format::MachO)) {
            kinds = k->kinds;
            more = k->variadic;
            if (k->member && !ints.empty() && !undef(ints[0])) kinds->insert(0, 1, 'i');
            exact = !k->member;
        }
    } else if (c.fixed >= 0) {
        kinds = std::string((size_t)c.fixed, 'i');
        more = true;
    }
    size_t i = 0, f = 0, k = 0;
    auto next = [&](char kind) -> ExprPtr {
        if (kind == 'i' && i < ints.size()) return ints[i++];
        if (kind == 'f' && f < vec.size()) return vec[f++];
        if (kind == 'x' || k >= stack.size()) return nullptr;
        return stack[k++];
    };
    if (kinds) {
        bool given = more && !kinds->empty() && kinds->back() == 'i';
        for (const char kind : *kinds) {
            ExprPtr e = next(kind);
            if (!e || (!exact && undef(e))) { given = false; break; }
            a.push_back(e);
        }
        if (!more) return;
        if (given)
            if (const auto values = formatKinds(a.back())) {
                for (const char kind : *values) if (ExprPtr e = next(kind)) a.push_back(e); else break;
                return;
            }
        while (i < ints.size() && meant(ints[i], abi.intReg[i])) a.push_back(ints[i++]);
        while (f < vec.size() && meant(vec[f], kXmm0 + (int)f)) a.push_back(vec[f++]);
        if (i == ints.size()) a.insert(a.end(), stack.begin() + (ptrdiff_t)k, stack.end());
        return;
    }
    while (i < ints.size() && !undef(ints[i]) && !(symbol && !s.w && untouched(ints[i], abi.intReg[i]))) a.push_back(ints[i++]);
    while (f < vec.size() && meant(vec[f], kXmm0 + (int)f)) a.push_back(vec[f++]);
    if (i == ints.size()) a.insert(a.end(), stack.begin(), stack.end());
}

void Flow::trimArgs() {
    collectUses();
    findUndef();
    eachStmt([&](Stmt& s, int b) {
        if (s.k != SK::Call || s.e->k != EK::Call) return;
        auto ci = calls_.find(&s);
        if (ci == calls_.end()) return;
        auto& a = s.e->a;
        auto undef = [&](const ExprPtr& e) { return e->k == EK::Var && isUndef(e->var); };
        if (ci->second.typed) return;
        if (!ci->second.known) {
            const ExprPtr& t = s.e->tgt;
            const char* import = nullptr;
            if (t && t->k == EK::Load && t->a[0]->k == EK::Const) import = prog.importName(t->a[0]->imm);
            if (!import && s.e->target)
                if (const auto* f = prog.function(s.e->target); f && f->thunk && !f->insns[0].hasTarget) {
                    disasm::Disassembler dis(prog.image()->bitness());
                    ZydisDecodedInstruction d;
                    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                    if (dis.reDecode(f->insns[0], d, o) && o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && o[0].mem.base == ZYDIS_REGISTER_RIP)
                        import = prog.importName(f->insns[0].address + d.length + (u64)o[0].mem.disp.value);
                }
            if (!import && abi.sysv && s.e->target && !prog.function(s.e->target)) import = prog.importName(s.e->target);
            int want = import ? apiArgs(import) : -1;
            const int fixed = ci->second.fixed;
            if (fixed > 0 && fixed <= (int)a.size())
                if (const auto v = formatKinds(a[fixed - 1])) want = fixed + (int)v->size();
            if (abi.sysv) sysvArgs(s, ci->second, b, import);
            else if (x64) {
                size_t n = std::min<size_t>(4, a.size());
                for (size_t i = 0; i < n; ++i) {
                    bool bad = undef(a[i]);
                    if ((import || (fixed >= 0 && (int)i >= fixed)) && a[i]->k == EK::Var && V[a[i]->var].k == DK::Entry &&
                        V[a[i]->var].loc == abi.intReg[i] && want < 0 && !s.w) bad = true;
                    const ExprPtr& x = s.addr->a[i];
                    const bool fp = x->k == EK::Var && V[x->var].k == DK::Stmt && !undef(x);
                    if (bad && fp) { a[i] = x; continue; }
                    if (bad) { a.resize(i); break; }
                }
                if (want >= 0 && (int)a.size() > want) a.resize(want);
                s.addr = nullptr;
            } else if (!a.empty()) {
                const bool ecx = !import && a[0]->k == EK::Var && V[a[0]->var].k == DK::Stmt && V[a[0]->var].blk == b &&
                                 uses_[a[0]->var].size() == 1;
                if (!ecx && a[0]->k == EK::Var) a.erase(a.begin()); else s.e->imm |= 2;
                if (want >= 0 && (int)a.size() > want) a.resize(want);
            }
        }
        while (!a.empty() && undef(a.back())) a.pop_back();
    });
}

std::vector<Flow::Span> Flow::floatGrades() const {
    return reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Entry) {
            const int i = argIndex(v);
            return x.loc >= kXmm0 && i >= 0 && i < ownArgs() && (proto || (fn.argMask & abi.bit(x.loc))) ? (x.loc == kXmm0 ? 1 : 2) : 0;
        }
        if (x.k == DK::Phi) return -1;
        if (x.k != DK::Stmt || x.st->k != SK::Assign) return 0;
        const ExprPtr& e = x.st->e;
        if (e->k == EK::Var) return -1;
        return e->k == EK::Const || (e->fp && e->w <= 8) ? 2 : 0;
    });
}

void Flow::findWideReturn() {
    if (x64 || floatRet_) return;
    if (proto) { wideRet_ = proto->retW == 8 && !proto->retFp; return; }
    collectUses();
    const auto grade = reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Phi) return -1;
        if (x.k != DK::Stmt || x.st->k != SK::Assign) return 0;
        bool other = false;
        for (Stmt* u : uses_[v])
            other |= u->k != SK::Ret && !(u->k == SK::Assign && u->e->k == EK::Flags && uses_[u->def].empty() && !phiUses_[u->def]);
        return other ? 1 : x.st->side ? 0 : 2;
    });
    bool all = true, some = false;
    eachStmt([&](Stmt& s, int) {
        if (s.k != SK::Ret) return;
        const int g = grade[s.addr->a[1]->var].top();
        all &= g > 0;
        some |= g == 2;
    });
    wideRet_ = all && some;
}

void Flow::decideReturn() {
    findUndef();
    const auto floats = floatGrades();
    const auto grade = reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Undef) return 0;
        if (x.loc != kRax && x.loc != kXmm0) return isUndef(v) && x.k != DK::Phi ? 0 : 2;
        if (x.k == DK::Entry) return 0;
        if (x.k == DK::Phi) return -1;
        if (x.st->k == SK::Call) return x.st->e->k == EK::Call ? 1 : 2;
        return x.st->e->k == EK::Var && isUndef(x.st->e->var) ? 0 : 2;
    });
    bool any = false, intOk = true, fpOk = true, strong = false, some = false, fpLater = false, fpOther = true, fpSet = false;
    eachStmt([&](Stmt& s, int b) {
        if (s.k != SK::Ret) return;
        any = true;
        int g = s.e->k == EK::Var ? grade[s.e->var].lo : 2;
        if (!g) intOk = false;
        if (g == 2) strong = true;
        some |= s.e->k != EK::Var || grade[s.e->var].hi > 0;
        if (!x64) return;
        const ExprPtr& f = s.addr;
        const int fg = f->k == EK::Var ? floats[f->var].top() : 2;
        if (!fg) fpOther = false;
        if (fg == 2) fpSet = true;
        bool scalar = f->k == EK::Const || (f->k == EK::Var && V[f->var].k != DK::Entry && grade[f->var].lo == 2);
        if (scalar && f->k == EK::Var && V[f->var].k == DK::Stmt) {
            const Stmt* d = V[f->var].st;
            scalar = d->e && (d->e->fp || d->e->k == EK::Const) && d->e->w <= 8;
            if (scalar && d->blk == b && (s.e->k != EK::Var || V[s.e->var].k != DK::Stmt || V[s.e->var].blk != b ||
                                         V[s.e->var].st->idx < d->idx)) fpLater = true;
        }
        if (scalar && fg == 2) {
            bool put = false, rax = false;
            for (size_t i = B[b].st.size() - 1; i-- > 0;) {
                const Stmt& p = *B[b].st[i];
                if (p.k == SK::Call && !p.dead) break;
                if (p.k != SK::Assign || p.def < 0) continue;
                put |= V[p.def].loc == kXmm0;
                rax |= V[p.def].loc == kRax;
            }
            fpLater |= put && !rax;
        }
        if (!scalar) fpOk = false;
    });
    returnsFp = any && fpOk && (!intOk || !strong || fpLater);
    if (any && x64 && !returnsFp && fpOther && fpSet && !intOk) returnsFp = true;
    if (!x64) returnsFp = floatRet_;
    returnsValue = any && (returnsFp || (some && !fn.emptyRax));
    if (proto && proto->retW <= 8) {
        returnsFp = any && proto->retFp;
        returnsValue = any && proto->retW;
    }
    eachStmt([&](Stmt& s, int) {
        if (s.k != SK::Ret) return;
        if (!x64) {
            const ExprPtr st = s.addr->a[0], hi = s.addr->a[1];
            s.addr = st->k == EK::Const && !st->fp ? nullptr : st;
            if (returnsValue && !returnsFp && wideRet_) {
                ExprPtr lo = clone(s.e);
                if (lo->k == EK::Var) lo->soft = false;
                s.e = mkIntrin("__PAIR64__", {hi, resize(lo, 4, false)}, 8);
            }
        }
        if (returnsFp && s.addr) s.e = s.addr;
        else if (!returnsValue) s.e = nullptr;
        s.addr = nullptr;
    });
}

void Flow::naturalWidths() {
    for (auto& v : V) v.natural = 0;
    auto real = [&](int v) { return V[v].loc >= kXmm0 && V[v].loc < kFlags; };
    eachStmt([&](Stmt& s, int) {
        auto see = [&](const ExprPtr& x) {
            if (x->k == EK::Var && x->fp && !x->soft && x->w <= 8 && V[x->var].k == DK::Entry && real(x->var))
                V[x->var].natural = std::max(V[x->var].natural, x->w);
        };
        walk(s.e, see);
        walk(s.addr, see);
    });
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : rpo) {
            auto up = [&](int v, int w) { if (V[v].natural < w) { V[v].natural = (u8)w; changed = true; } };
            for (auto& p : B[b].phis) if (!p.dead) for (int a : p.args) if (V[a].k != DK::Undef && !(V[a].k == DK::Entry && argIndex(a) < 0)) up(p.def, V[a].natural);
            for (auto& s : B[b].st) {
                if (s->dead || s->def < 0) continue;
                const ExprPtr& e = s->e;
                if (e->k == EK::Const && real(s->def)) continue;
                if (e->k == EK::Insert && e->imm == 0) up(s->def, e->a[1]->w);
                else if (e->k == EK::Var && s->k == SK::Assign && e->w >= ptr) up(s->def, std::max<int>(1, std::min<int>(V[e->var].natural, e->w)));
                else up(s->def, e->w);
            }
        }
        for (auto& v : V) if ((v.k == DK::Entry || v.k == DK::Undef) && !v.natural) { v.natural = (u8)(v.loc >= kXmm0 && v.loc < kFlags ? 8 : ptr); changed = true; }
    }
    for (auto& v : V) if (!v.natural) v.natural = (u8)(v.loc >= kXmm0 && v.loc < kFlags ? 8 : ptr);
}

ExprPtr Flow::fix(const ExprPtr& e, int d) {
    if (!e || e->k == EK::Const || e->k == EK::StackAddr) return e;
    if (e->k == EK::Var) {
        if (!e->soft) return e;
        auto r = std::make_shared<Expr>(*e);
        r->w = V[e->var].natural;
        return r;
    }
    if (e->k == EK::Insert && e->imm == 0 && d <= e->a[1]->w)
        return mkCast(fix(e->a[1], d), e->w, false);
    auto r = std::make_shared<Expr>(*e);
    r->tgt = fix(r->tgt, ptr);
    const bool low = (e->k == EK::Bin && !e->fp && (e->op == Op::Add || e->op == Op::Sub || e->op == Op::Mul || e->op == Op::And ||
                      e->op == Op::Or || e->op == Op::Xor)) || (e->k == EK::Un && e->uop != UOp::LNot);
    for (size_t i = 0; i < r->a.size(); ++i) {
        int need = r->a[i]->w;
        if (low || (e->k == EK::Bin && e->op == Op::Shl && i == 0)) need = d;
        if (e->k == EK::Cast && !e->fp && !e->a[0]->fp) need = std::min(need, d);
        r->a[i] = fix(r->a[i], need);
    }
    return r;
}

void Flow::demand() {
    naturalWidths();
    for (auto& v : V) v.demand = 0;
    std::vector<int> work;
    auto need = [&](int v, int d) { if (V[v].demand < d) { V[v].demand = (u8)d; work.push_back(v); } };
    std::function<void(const ExprPtr&, int)> visit = [&](const ExprPtr& e, int d) {
        if (!e) return;
        switch (e->k) {
            case EK::Const: case EK::StackAddr: return;
            case EK::Var: need(e->var, e->soft ? V[e->var].natural : std::min<int>(e->w, d)); return;
            case EK::Cast:
                visit(e->a[0], !e->fp && !e->a[0]->fp ? std::min<int>(e->a[0]->w, d) : e->a[0]->w);
                return;
            case EK::Insert:
                if (e->imm == 0) {
                    visit(e->a[1], std::min<int>(e->a[1]->w, d));
                    if (d > e->a[1]->w) visit(e->a[0], d);
                } else {
                    if (d > 1) visit(e->a[1], 1);
                    visit(e->a[0], d);
                }
                return;
            case EK::Un:
                visit(e->a[0], e->uop == UOp::LNot ? e->a[0]->w : d);
                return;
            case EK::Bin:
                if (!e->fp)
                    switch (e->op) {
                        case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor:
                            visit(e->a[0], d); visit(e->a[1], d); return;
                        case Op::Shl: visit(e->a[0], d); visit(e->a[1], e->a[1]->w); return;
                        default: break;
                    }
                break;
            default: break;
        }
        visit(e->tgt, ptr);
        for (auto& a : e->a) visit(a, a->w);
    };
    eachStmt([&](Stmt& s, int) {
        if (s.k == SK::Assign) { if (hasKind(s.e, EK::Call)) visit(s.e, s.e->w); return; }
        visit(s.addr, ptr);
        if (s.e) visit(s.e, s.e->w);
    });
    while (!work.empty()) {
        int v = work.back();
        work.pop_back();
        const SsaVar& x = V[v];
        if (x.k == DK::Phi) { for (int a : B[x.blk].phis[x.phi].args) need(a, x.demand); }
        else if (x.k == DK::Stmt && x.st->k == SK::Assign) visit(x.st->e, std::min<int>(x.demand, x.st->e->w));
    }
    std::vector<char> real(V.size(), 0);
    std::vector<int> todo;
    auto mark = [&](int v) { if (!real[v]) { real[v] = 1; todo.push_back(v); } };
    eachStmt([&](Stmt& s, int) {
        auto see = [&](const ExprPtr& x) { if (x->k == EK::Var && x->fp && x->w <= 8) mark(x->var); };
        walk(s.e, see);
        walk(s.addr, see);
    });
    while (!todo.empty()) {
        const SsaVar& x = V[todo.back()];
        todo.pop_back();
        if (x.k == DK::Phi) { for (int a : B[x.blk].phis[x.phi].args) mark(a); }
        else if (x.k == DK::Stmt && x.st->k == SK::Assign && x.st->e->k == EK::Var) mark(x.st->e->var);
    }
    std::vector<std::pair<int, Stmt*>> wide;
    for (int b : rpo) {
        for (auto& p : B[b].phis) if (!V[p.def].demand) p.dead = true;
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            if (s->k == SK::Assign) {
                const int d = V[s->def].demand;
                if (!d && !hasKind(s->e, EK::Call)) { s->dead = true; continue; }
                ExprPtr e = s->e;
                const int loc = V[s->def].loc;
                if ((d == 4 || d == 8) && loc >= kXmm0 && loc < kFlags && e->w > d) e = narrowLane(e, d, real[s->def]);
                if (d && d <= 8) {
                    while (e->k == EK::Insert && e->imm == 0 && d <= e->a[1]->w) e = e->a[1];
                    while (e->k == EK::Cast && !e->fp && !e->a[0]->fp && e->w > e->a[0]->w && d <= e->a[0]->w) e = e->a[0];
                }
                s->e = simplify(fix(e, d ? std::min<int>(d, e->w) : e->w));
                continue;
            }
            if (s->k == SK::Call && !s->clob.empty() && V[s->clob[0]].demand && (s->def < 0 || !V[s->def].demand)) {
                s->def = s->clob[0];
                s->clob.clear();
                V[s->def].k = DK::Stmt;
                s->e->fp = true;
                s->e->w = V[s->def].demand > 8 ? 8 : V[s->def].demand;
            }
            if (s->k == SK::Call && !x64 && s->clob.size() > 1 && s->def >= 0 && V[s->clob[1]].demand && V[s->clob[1]].k == DK::Undef) {
                s->e->w = 8;
                V[s->def].demand = 8;
                wide.push_back({b, s.get()});
                s->addr = simplify(fix(s->addr, ptr));
                s->e = simplify(fix(s->e, 8));
                continue;
            }
            if (s->k == SK::Call && s->def >= 0 && !V[s->def].demand) s->def = -1;
            s->addr = simplify(fix(s->addr, ptr));
            if (s->e) s->e = simplify(fix(s->e, s->e->w));
        }
    }
    for (auto& [b, call] : wide) {
        auto& st = B[b].st;
        auto it = std::find_if(st.begin(), st.end(), [&, c = call](const StmtPtr& x) { return x.get() == c; });
        const int hi = call->clob[1];
        auto s = assignStmt(hi, mkCast(mkBin(Op::Shr, mkVar(call->def, 8), mkConst(32, 1), 8), 4, false), call->ea);
        V[hi].k = DK::Stmt;
        V[hi].st = s.get();
        call->clob.clear();
        st.insert(it + 1, std::move(s));
    }
    if (!wide.empty()) indexStmts();
}

ExprPtr Flow::narrowLane(const ExprPtr& e, int w, bool fp) const {
    if (fp && e->k == EK::Intrin && e->a.size() == 2 && e->a[1]->k == EK::Load && e->a[1]->a[0]->k == EK::Const) {
        u64 m = 0;
        const bool ok = prog.image()->readBytes(e->a[1]->a[0]->imm, &m, w);
        const u64 top = 1ull << (w * 8 - 1);
        if (ok && m == top && (e->name == "_mm_xor_ps" || e->name == "_mm_xor_pd" || e->name == "_mm_xor_si128")) {
            ExprPtr r = mkUn(UOp::Neg, narrowLane(e->a[0], w, true), w);
            r->fp = true;
            return r;
        }
        if (ok && m == top - 1 && (e->name == "_mm_and_ps" || e->name == "_mm_and_pd" || e->name == "_mm_and_si128"))
            return mkIntrin(w == 4 ? "fabsf" : "fabs", {narrowLane(e->a[0], w, true)}, w, true);
    }
    return resize(e, w, fp);
}

ExprPtr Flow::look(const ExprPtr& e) const {
    ExprPtr x = e;
    for (int i = 0; i < 8 && x->k == EK::Var && !x->fp; ++i) {
        const SsaVar& v = V[x->var];
        if (v.k != DK::Stmt || !v.st || v.st->k != SK::Assign) break;
        const ExprPtr& d = v.st->e;
        if (d->fp || d->w < x->w || d->w > 8 || hasKind(d, EK::Call)) break;
        if (d->k == EK::Insert && !(d->imm == 0 && x->w <= d->a[1]->w)) break;
        lookedAt_.push_back(v.st);
        x = d->k == EK::Insert ? simplify(mkCast(d->a[1], x->w, false)) : d->w == x->w ? d : simplify(mkCast(d, x->w, false));
    }
    return x;
}
ExprPtr Flow::origin(const ExprPtr& e) const {
    ExprPtr x = e;
    for (int i = 0; i < 8 && x->k == EK::Var && !x->fp; ++i) {
        const SsaVar& v = V[x->var];
        if (v.k != DK::Stmt || !v.st || v.st->k != SK::Assign || v.st->e->k != EK::Var || v.st->e->fp || v.st->e->w < x->w) break;
        x = mkVar(v.st->e->var, x->w);
    }
    return x;
}

static bool shiftBy(const ExprPtr& e, Op op, u64& n) {
    if (e->k != EK::Bin || e->op != op || e->a[1]->k != EK::Const) return false;
    n = e->a[1]->imm;
    return true;
}

bool Flow::magic(const ExprPtr& in, Magic& g, int depth) const {
    if (depth > 4) return false;
    ExprPtr e = look(in);
    if (e->fp) return false;
    u64 n = 0;
    if (e->k == EK::Cast && e->w == 4 && e->a[0]->w == 8 && !e->a[0]->fp) {
        ExprPtr s = look(e->a[0]);
        const bool sar = shiftBy(s, Op::Sar, n);
        if ((!sar && !shiftBy(s, Op::Shr, n)) || n < 32 || n > 63) return false;
        ExprPtr p = look(s->a[0]);
        if (p->k != EK::Bin || p->op != Op::Mul || p->a[1]->k != EK::Const) return false;
        ExprPtr c = look(p->a[0]);
        if (c->k != EK::Cast || c->a[0]->fp || c->a[0]->w > 4) return false;
        g = Magic{};
        g.s = c->sgn;
        g.m = p->a[1]->imm;
        g.k = (int)n;
        g.x = c->a[0]->w == 4 ? c->a[0] : mkCast(c->a[0], 4, c->sgn);
        if (g.s) return (!sar ? n == 32 : true) && (i64)g.m == (i64)(i32)g.m;
        return !sar && g.m <= 0xFFFFFFFFull;
    }
    if (e->k == EK::Intrin && e->w == 8 && (e->name == "__umulh" || e->name == "__mulh")) {
        ExprPtr a = look(e->a[0]), b = look(e->a[1]);
        if (a->k != EK::Const && b->k != EK::Const) return false;
        g = Magic{};
        g.w = 8;
        g.k = 64;
        g.s = e->name == "__mulh";
        g.m = a->k == EK::Const ? a->imm : b->imm;
        g.x = a->k == EK::Const ? e->a[1] : e->a[0];
        return true;
    }
    if (e->k != EK::Bin || (e->w != 4 && e->w != 8)) return false;
    if (shiftBy(e, Op::Shr, n) || shiftBy(e, Op::Sar, n)) {
        if (!magic(e->a[0], g, depth + 1) || g.w != e->w || g.s != (e->op == Op::Sar)) return false;
        g.k += (int)n;
        return true;
    }
    if (e->op != Op::Add) return false;
    for (int i = 0; i < 2; ++i) {
        if (!magic(e->a[i], g, depth + 1) || g.w != e->w || g.plus || g.k != g.w * 8) continue;
        const ExprPtr& o = e->a[1 - i];
        if (g.s) {
            if (signedOf(g.m, 8) >= 0 && !(g.w == 4 && (i32)g.m < 0)) continue;
            if (!equal(origin(o), origin(g.x))) continue;
            g.plus = true;
            return true;
        }
        ExprPtr h = look(o);
        if (!shiftBy(h, Op::Shr, n) || n != 1) continue;
        ExprPtr d = look(h->a[0]);
        Magic t;
        if (d->k != EK::Bin || d->op != Op::Sub || !equal(origin(d->a[0]), origin(g.x))) continue;
        if (!magic(d->a[1], t, depth + 1) || t.m != g.m || t.k != g.k || t.s || t.plus || !equal(origin(t.x), origin(g.x))) continue;
        g.plus = true;
        g.k += 1;
        return true;
    }
    return false;
}

struct Wide { u64 hi, lo; };
static Wide mulWide(u64 a, u64 b) {
    const u64 al = (u32)a, ah = a >> 32, bl = (u32)b, bh = b >> 32;
    const u64 ll = al * bl, lh = al * bh, hl = ah * bl, mid = (ll >> 32) + (u32)lh + (u32)hl;
    return {ah * bh + (lh >> 32) + (hl >> 32) + (mid >> 32), mid << 32 | (u32)ll};
}
static Wide bitAt(int n) { return n >= 64 ? Wide{1ull << (n - 64), 0} : Wide{0, 1ull << n}; }
static Wide addWide(Wide a, Wide b) { Wide r{a.hi + b.hi, a.lo + b.lo}; if (r.lo < a.lo) ++r.hi; return r; }
static bool lessEq(Wide a, Wide b) { return a.hi < b.hi || (a.hi == b.hi && a.lo <= b.lo); }

static u64 divisorOf(u64 m, bool plus, int k, bool s, int w) {
    const int bits = w * 8;
    if (k < bits || k > 126) return 0;
    if (w == 4) m = (u32)m;
    if (s && (m >> (bits - 1) & 1) != (plus ? 1u : 0u)) return 0;
    const bool extra = plus && !s;
    const double total = (double)m + (extra ? std::ldexp(1.0, bits) : 0.0);
    if (total <= 0) return 0;
    const double est = std::ldexp(1.0, k) / total;
    if (est < 2.5 || est > 1e15) return 0;
    const Wide lo = bitAt(k), hi = addWide(lo, bitAt(k - bits + (s ? 1 : 0)));
    for (u64 d = (u64)est - 1; d <= (u64)est + 1; ++d) {
        Wide p = mulWide(m, d);
        if (extra) p = addWide(p, bits == 64 ? Wide{d, 0} : Wide{d >> 32, d << 32});
        if (lessEq(lo, p) && lessEq(p, hi) && !(s && p.hi == lo.hi && p.lo == lo.lo)) return d;
    }
    return 0;
}

bool Flow::multiple(const ExprPtr& in, ExprPtr& q, u64& c, int depth) const {
    if (depth > 6) return false;
    ExprPtr e = look(in);
    if (e->k == EK::Cast && !e->a[0]->fp && e->w < e->a[0]->w) e = look(e->a[0]);
    if (e->k == EK::Bin && (e->op == Op::UDiv || e->op == Op::SDiv) && e->a[1]->k == EK::Const) { q = e; c = 1; return true; }
    if (e->k == EK::Un && e->uop == UOp::Neg) { if (!multiple(e->a[0], q, c, depth + 1)) return false; c = 0 - c; return true; }
    if (e->k != EK::Bin) return false;
    u64 n = 0;
    if (e->op == Op::Mul && e->a[1]->k == EK::Const) { if (!multiple(e->a[0], q, c, depth + 1)) return false; c *= e->a[1]->imm; return true; }
    if (shiftBy(e, Op::Shl, n)) { if (!multiple(e->a[0], q, c, depth + 1)) return false; c <<= n & 63; return true; }
    if (e->op == Op::Add || e->op == Op::Sub) {
        ExprPtr r;
        u64 k = 0;
        if (!multiple(e->a[0], q, c, depth + 1) || !multiple(e->a[1], r, k, depth + 1) || !equal(q, r)) return false;
        c = e->op == Op::Add ? c + k : c - k;
        return true;
    }
    return false;
}

ExprPtr Flow::divide(const ExprPtr& e, int depth) {
    if (!e || e->k == EK::Const || e->k == EK::Var || e->k == EK::StackAddr || depth > 40) return e;
    auto keeps = [&](const ExprPtr& r) {
        std::vector<ExprPtr> old, fresh;
        walk(e, [&](const ExprPtr& x) { if (x->k == EK::Load) old.push_back(x); });
        walk(r, [&](const ExprPtr& x) {
            if (x->k == EK::Load && std::none_of(old.begin(), old.end(), [&](const ExprPtr& o) { return equal(o, x); })) fresh.push_back(x);
        });
        for (auto& l : fresh) for (const Stmt* d : lookedAt_) if (!canMove(d, at_, l)) return false;
        return true;
    };
    lookedAt_.clear();
    if (ExprPtr r = divideNode(e, false); r && keeps(r)) return divide(r, depth + 1);
    auto r = std::make_shared<Expr>(*e);
    r->tgt = divide(r->tgt, depth + 1);
    for (auto& a : r->a) a = divide(a, depth + 1);
    lookedAt_.clear();
    if (ExprPtr q = divideNode(r, true); q && keeps(q)) return q;
    return r;
}

ExprPtr Flow::divideNode(const ExprPtr& e, bool inner) {
    auto quotient = [&](const Magic& g, u64 d) {
        ExprPtr x = g.x;
        u64 n = 0;
        if (!g.s) {
            ExprPtr v = look(x);
            if (shiftBy(v, Op::Shr, n) && n < 32 && v->a[0]->k == EK::Var && (d << n) >> n == d && (g.w == 8 || d << n <= 0xFFFFFFFF)) { x = v->a[0]; d <<= n; }
        }
        return mkBin(g.s ? Op::SDiv : Op::UDiv, x, mkConst(d, g.w), g.w);
    };
    const bool whole = !e->fp && (e->w == 4 || e->w == 8);
    Magic g, t;
    u64 n = 0, d = 0;
    if (!inner && e->k == EK::Intrin && e->w == 8 && e->name == "__PAIR64__") return pair64(e->a[0], e->a[1]);
    if (!inner && e->fp && e->w == 8 && e->k == EK::Bin && e->op == Op::Add)
        for (int i = 0; i < 2; ++i) {
            ExprPtr c = e->a[i];
            const ExprPtr& l = e->a[1 - i];
            if (c->k == EK::Var && V[c->var].k == DK::Stmt && V[c->var].st->k == SK::Assign) c = V[c->var].st->e;
            if (c->k != EK::Cast || c->a[0]->fp || c->a[0]->w != 4 || l->k != EK::Load || l->a[0]->k != EK::Bin || l->a[0]->op != Op::Add || l->a[0]->a[1]->k != EK::Const) continue;
            ExprPtr ix = look(l->a[0]->a[0]);
            u64 by = 0, sh = 0;
            if (ix->k == EK::Bin && ix->op == Op::Mul && ix->a[1]->k == EK::Const) by = ix->a[1]->imm;
            else if (shiftBy(ix, Op::Shl, sh)) by = 1ull << (sh & 31);
            if (by != 8) continue;
            ExprPtr s = look(ix->a[0]);
            double v[2] = {};
            if (!shiftBy(s, Op::Shr, n) || n != 31 || !sameValue(s->a[0], c->a[0])) continue;
            if (!prog.image()->readBytes(l->a[0]->a[1]->imm, v, sizeof v) || v[0] != 0.0 || v[1] != 4294967296.0) continue;
            return mkCast(mkCast(c->a[0], 8, false), 8, true, true);
        }
    if (!inner && whole && e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub)) {
        std::vector<std::pair<ExprPtr, bool>> t0;
        std::function<void(const ExprPtr&, bool)> flat = [&](const ExprPtr& x, bool neg) {
            if (x->k == EK::Bin && (x->op == Op::Add || x->op == Op::Sub) && x->w == e->w && !x->fp) { flat(x->a[0], neg); flat(x->a[1], x->op == Op::Sub ? !neg : neg); }
            else t0.push_back({x, neg});
        };
        flat(e, false);
        if (t0.size() > 2 && t0.size() <= 12)
            for (size_t i = 0; i < t0.size(); ++i)
                for (size_t j = i + 1; j < t0.size(); ++j) {
                    if (t0[i].second || t0[j].second) continue;
                    ExprPtr q = divideNode(mkBin(Op::Add, t0[i].first, t0[j].first, e->w), false);
                    if (!q) continue;
                    t0[i].first = q;
                    t0.erase(t0.begin() + j);
                    size_t lead = 0;
                    while (t0[lead].second) ++lead;
                    ExprPtr r = t0[lead].first;
                    for (size_t k = 0; k < t0.size(); ++k) if (k != lead) r = mkBin(t0[k].second ? Op::Sub : Op::Add, r, t0[k].first, e->w);
                    return r;
                }
    }
    if (!inner && whole && e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub)) {
        for (int i = 0; i < (e->op == Op::Add ? 2 : 1); ++i) {
            if (!magic(e->a[i], g) || !g.s || g.w != e->w || !(d = divisorOf(g.m, g.plus, g.k, true, g.w))) continue;
            ExprPtr h = look(e->a[1 - i]);
            bool sign = false;
            if (e->op == Op::Sub) sign = shiftBy(h, Op::Sar, n) && n == (u64)e->w * 8 - 1 && equal(origin(h->a[0]), origin(g.x));
            else if (shiftBy(h, Op::Shr, n) && n == (u64)e->w * 8 - 1)
                sign = equal(origin(h->a[0]), origin(g.x)) ||
                       (magic(h->a[0], t) && t.s && t.m == g.m && t.plus == g.plus && equal(origin(t.x), origin(g.x)));
            else if (h->k == EK::Cast && h->w == 4 && h->a[0]->w == 8) {
                ExprPtr s = look(h->a[0]);
                sign = shiftBy(s, Op::Shr, n) && n == 63 && magic(mkCast(mkBin(Op::Shr, s->a[0], mkConst(32, 1), 8), 4, false), t) &&
                       t.s && t.m == g.m && !g.plus && equal(origin(t.x), origin(g.x));
            }
            if (sign) return quotient(g, d);
        }
    }
    if (!inner && whole && (e->k == EK::Bin || e->k == EK::Cast || e->k == EK::Intrin)) {
        if (magic(e, g) && !g.s && g.w == e->w && (d = divisorOf(g.m, g.plus, g.k, false, g.w))) return quotient(g, d);
        if (e->w == 8 && shiftBy(e, Op::Shr, n) && n >= 32 && magic(mkCast(e, 4, false), g) && !g.s && (d = divisorOf(g.m, g.plus, g.k, false, 4)))
            return mkCast(quotient(g, d), 8, false);
    }
    const ExprPtr& r = e;
    if (!inner || r->fp || r->k != EK::Bin || (r->op != Op::Add && r->op != Op::Sub)) return nullptr;

    for (int i = 0; i < (r->op == Op::Add ? 2 : 1); ++i) {
        ExprPtr q;
        u64 c = 0;
        const ExprPtr& x = r->a[i];
        if (!multiple(r->a[1 - i], q, c)) continue;
        const u64 by = q->a[1]->imm;
        if (((r->op == Op::Sub ? c - by : c + by) & maskOf(r->w)) || q->w < r->w) continue;
        ExprPtr full = q->a[0];
        if (!equal(origin(simplify(mkCast(origin(full), r->w, false))), origin(x))) continue;
        return mkCast(mkBin(q->op == Op::UDiv ? Op::UMod : Op::SMod, full, q->a[1], q->w), r->w, false);
    }
    if (r->op == Op::Sub && whole) {
        ExprPtr m = look(r->a[0]), s = look(r->a[1]);
        u64 mask = 0;
        ExprPtr x;
        if (s->k == EK::Bin && s->op == Op::And && s->a[1]->k == EK::Const) { ExprPtr h = look(s->a[0]); if (shiftBy(h, Op::Sar, n) && n == (u64)e->w * 8 - 1) { x = h->a[0]; mask = s->a[1]->imm; } }
        else if (shiftBy(s, Op::Shr, n)) { ExprPtr h = look(s->a[0]); u64 k = 0; if (shiftBy(h, Op::Sar, k) && k == (u64)e->w * 8 - 1) { x = h->a[0]; mask = maskOf(e->w) >> n; } }
        if (x && mask && !(mask & (mask + 1)) && m->k == EK::Bin && m->op == Op::And && m->a[1]->k == EK::Const && m->a[1]->imm == mask) {
            ExprPtr a = look(m->a[0]);
            if (a->k == EK::Bin && a->op == Op::Add)
                for (int i = 0; i < 2; ++i)
                    if (equal(origin(a->a[i]), origin(x)) && equal(look(a->a[1 - i]), s))
                        return mkBin(Op::SMod, x, mkConst(mask + 1, e->w), e->w);
        }
    }
    return nullptr;
}

ExprPtr Flow::pair64(const ExprPtr& hi, const ExprPtr& lo, int depth) {
    if (depth > 6) return nullptr;
    auto join = [&](const ExprPtr& h, const ExprPtr& l) {
        ExprPtr r = pair64(h, l, depth + 1);
        return r ? r : mkIntrin("__PAIR64__", {h, l}, 8);
    };
    auto wideOf = [](const ExprPtr& e) -> ExprPtr {
        u64 n = 0;
        return e->k == EK::Cast && e->w == 4 && shiftBy(e->a[0], Op::Shr, n) && n == 32 && e->a[0]->w == 8 ? e->a[0]->a[0] : nullptr;
    };
    ExprPtr h = look(hi), l = look(lo);
    u64 n = 0, k = 0;
    auto left = [&](const ExprPtr& in, ExprPtr& x) -> u64 {
        const ExprPtr e = look(in);
        u64 c = 0;
        if (shiftBy(e, Op::Shl, c)) { x = e->a[0]; return c; }
        if (e->k != EK::Bin || e->op != Op::Mul || e->a[1]->k != EK::Const || !e->a[1]->imm || (e->a[1]->imm & (e->a[1]->imm - 1))) return 0;
        x = e->a[0];
        while (!(e->a[1]->imm >> c & 1)) ++c;
        return c;
    };
    if (h->k == EK::Const && l->k == EK::Const) return mkConst(h->imm << 32 | l->imm, 8);
    if (h->k == EK::Const && !h->imm) return mkCast(lo, 8, false);
    if (shiftBy(h, Op::Sar, n) && n == 31 && sameValue(h->a[0], lo)) return mkCast(lo, 8, true);
    if (shiftBy(h, Op::Sar, n) && n == 31 && equal(look(h->a[0]), l)) return mkCast(lo, 8, true);
    if (ExprPtr m = wideOf(h)) {
        ExprPtr low = look(simplify(mkCast(m, 4, false)));
        if (equal(low, l) || (low->k == EK::Bin && l->k == EK::Bin && low->op == l->op && sameValue(low->a[0], l->a[0]) && sameValue(low->a[1], l->a[1]))) return m;
    }
    if (h->k == EK::Cast && shiftBy(h->a[0], Op::Shr, n) && n < 32 && h->a[0]->a[0]->k == EK::Intrin && h->a[0]->a[0]->name == "__PAIR64__" &&
        n) {
        ExprPtr x;
        const ExprPtr p = h->a[0]->a[0];
        if (left(l, x) == 32 - n && sameValue(p->a[1], x)) return mkBin(Op::Shl, join(p->a[0], x), mkConst(32 - n, 1), 8);
        if (l->k == EK::Bin && (l->op == Op::Or || l->op == Op::Add))
            for (int i = 0; i < 2; ++i)
                if (left(l->a[i], x) == 32 - n && sameValue(p->a[1], x))
                    return mkBin(l->op, mkBin(Op::Shl, join(p->a[0], x), mkConst(32 - n, 1), 8), mkCast(l->a[1 - i], 8, false), 8);
    }
    if (l->k == EK::Cast && shiftBy(l->a[0], Op::Shr, n) && n < 32 && l->a[0]->a[0]->k == EK::Intrin && l->a[0]->a[0]->name == "__PAIR64__" &&
        (shiftBy(h, Op::Shr, k) || shiftBy(h, Op::Sar, k)) && k == n && sameValue(l->a[0]->a[0]->a[0], h->a[0]))
        return mkBin(h->op, join(h->a[0], l->a[0]->a[0]->a[1]), mkConst(k, 1), 8);
    if (l->k != EK::Bin || l->w != 4) return nullptr;
    if ((l->op == Op::And || l->op == Op::Or || l->op == Op::Xor) && h->k == EK::Bin && h->op == l->op)
        return mkBin(l->op, join(h->a[0], l->a[0]), join(h->a[1], l->a[1]), 8);
    if (l->op != Op::Add && l->op != Op::Sub) return nullptr;

    std::vector<std::pair<ExprPtr, bool>> t;
    std::function<void(const ExprPtr&, bool)> flat = [&](const ExprPtr& x, bool neg) {
        if (x->k == EK::Bin && !x->fp && (x->op == Op::Add || x->op == Op::Sub)) { flat(x->a[0], neg); flat(x->a[1], x->op == Op::Sub ? !neg : neg); }
        else t.push_back({x, neg});
    };
    flat(h, false);
    for (size_t i = 0; i < t.size(); ++i) {
        ExprPtr c = t[i].first;
        if (c->k != EK::Cast) continue;
        c = c->a[0];
        ExprPtr p, q;
        if (!t[i].second && c->k == EK::Intrin && c->name == "__CFADD__") { p = c->a[0]; q = c->a[1]; }
        else if (t[i].second && c->k == EK::Bin && c->op == Op::Ult) { p = c->a[0]; q = c->a[1]; }
        else continue;
        const bool minus = t[i].second;
        ExprPtr sum = simplify(mkBin(minus ? Op::Sub : Op::Add, p, q, 4));
        if (!equal(sum, l) && !(sum->k == EK::Bin && l->k == EK::Bin && sum->op == l->op &&
                                ((sameValue(sum->a[0], l->a[0]) && sameValue(sum->a[1], l->a[1])) ||
                                 (sum->op == Op::Add && sameValue(sum->a[0], l->a[1]) && sameValue(sum->a[1], l->a[0]))))) continue;
        t.erase(t.begin() + i);
        ExprPtr c0, d0;
        for (auto& [x, neg] : t) {
            if (neg == minus && !d0 && (minus || c0)) d0 = x;
            else if (!neg && !c0) c0 = x;
            else return nullptr;
        }
        if (!c0) c0 = mkConst(0, 4);
        if (!d0) d0 = mkConst(0, 4);
        if (!minus && !pair64(c0, p, depth + 1) && pair64(c0, q, depth + 1)) std::swap(c0, d0);
        return mkBin(minus ? Op::Sub : Op::Add, join(c0, p), join(d0, q), 8);
    }
    return nullptr;
}

void Flow::recoverDivision() {
    for (int b : rpo)
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            at_ = s.get();
            if (s->e) s->e = simplify(divide(s->e));
            if (s->addr) s->addr = simplify(divide(s->addr));
        }
    for (int b : rpo)
        for (auto& p : B[b].phis) {
            if (p.dead || p.args.size() != 2) continue;
            for (int i = 0; i < 2; ++i) {
                const int v = p.args[i], u = p.args[1 - i];
                if (V[v].k != DK::Stmt || V[u].k != DK::Stmt || V[v].st->k != SK::Assign || V[u].st->k != SK::Assign) continue;
                const ExprPtr m = V[v].st->e;
                if (m->k != EK::Bin || m->op != Op::And || m->a[1]->k != EK::Const || m->a[0]->k != EK::Var || (m->w != 4 && m->w != 8)) continue;
                const u64 top = 1ull << (m->w * 8 - 1), low = m->a[1]->imm & ~top;
                if (!(m->a[1]->imm & top) || !low || (low & (low + 1))) continue;
                ExprPtr a = look(mkVar(u, m->w));
                if (a->k != EK::Bin || a->op != Op::Add || a->a[1]->k != EK::Const || a->a[1]->imm != 1) continue;
                ExprPtr o = look(a->a[0]);
                if (o->k != EK::Bin || o->op != Op::Or || o->a[1]->k != EK::Const || o->a[1]->imm != (~low & maskOf(m->w))) continue;
                ExprPtr c = look(o->a[0]);
                if (c->k != EK::Bin || c->op != Op::Add || c->a[1]->k != EK::Const || c->a[1]->imm != maskOf(m->w)) continue;
                if (c->a[0]->k != EK::Var || c->a[0]->var != v) continue;
                const int d = V[v].blk, t = V[u].blk;
                if (t == d || B[t].pred.size() != 1 || B[t].pred[0] != d || B[d].term != Block::T::Branch) continue;
                const ExprPtr& cond = B[d].st.back()->e;
                if (cond->k != EK::Bin || cond->a[0]->k != EK::Var || cond->a[0]->var != v || cond->a[1]->k != EK::Const || cond->a[1]->imm) continue;
                if (!(cond->op == Op::Slt && B[d].succ[0] == t) && !(cond->op == Op::Sge && B[d].succ[1] == t)) continue;
                auto s = assignStmt(p.def, mkBin(Op::SMod, m->a[0], mkConst(low + 1, m->w), m->w), B[b].start);
                V[p.def].k = DK::Stmt;
                V[p.def].st = s.get();
                p.dead = true;
                B[b].st.insert(B[b].st.begin(), std::move(s));
                break;
            }
        }
    indexStmts();
}

void Flow::collectUses() {
    uses_.assign(V.size(), {});
    phiUses_.assign(V.size(), 0);
    for (int b : rpo) {
        for (auto& p : B[b].phis) if (!p.dead) for (int a : p.args) ++phiUses_[a];
        for (auto& s : B[b].st) {
            if (s->dead) continue;
            auto add = [&](const ExprPtr& x) { if (x->k == EK::Var) uses_[x->var].push_back(s.get()); };
            walk(s->e, add);
            walk(s->addr, add);
        }
    }
}

bool Flow::mayAlias(const ExprPtr& a, int wa, const ExprPtr& b, int wb) const {
    auto split = [](const ExprPtr& e, ExprPtr& base, i64& off) {
        base = nullptr;
        off = 0;
        if (e->k == EK::StackAddr) { off = (i64)e->imm; return 1; }
        if (e->k == EK::Const) { off = (i64)e->imm; return 2; }
        if (e->k == EK::Bin && e->op == Op::Add && e->a[1]->k == EK::Const) {
            if (e->a[1]->isAddr) { base = e; return 4; }
            base = e->a[0];
            off = signedOf(e->a[1]->imm, e->w);
            return 3;
        }
        base = e;
        return 3;
    };
    ExprPtr ba, bb;
    i64 oa, ob;
    int ka = split(a, ba, oa), kb = split(b, bb, ob);
    auto apart = [&] { return oa + wa <= ob || ob + wb <= oa; };
    if (ka == kb && (ka == 1 || ka == 2)) return !apart();
    if ((ka == 1 && kb == 2) || (ka == 2 && kb == 1)) return false;
    if (ka == 1) return !hasKind(b, EK::StackAddr) ? escaped(oa) : true;
    if (kb == 1) return !hasKind(a, EK::StackAddr) ? escaped(ob) : true;
    if (ka == 3 && kb == 3 && equal(ba, bb)) return !apart();
    return true;
}

bool Flow::canMove(const Stmt* d, const Stmt* s, const ExprPtr& e) {
    std::vector<ExprPtr> loads;
    std::vector<int> vars;
    walk(e, [&](const ExprPtr& x) {
        if (x->k == EK::Load) loads.push_back(x);
        else if (x->k == EK::Var && x->var < (int)web_.size() && webSize_[web_[x->var]] > 1) vars.push_back(x->var);
    });
    if (loads.empty() && vars.empty()) return true;
    return between(d, s, [&](int def, const Stmt* x) {
        if (def >= 0 && def < (int)web_.size())
            for (int v : vars) if (def != v && web_[def] == web_[v]) return false;
        if (!x || loads.empty()) return true;
        if (x->k == SK::Call || x->k == SK::Asm || (x->e && hasKind(x->e, EK::Call))) {
            for (auto& l : loads) if (l->a[0]->k != EK::StackAddr || escaped((i64)l->a[0]->imm)) return false;
            return true;
        }
        if (x->k == SK::Store) for (auto& l : loads) if (mayAlias(x->addr, x->w, l->a[0], l->w)) return false;
        return true;
    });
}

void Flow::replaceVar(Stmt* s, int v, const ExprPtr& by) {
    std::function<ExprPtr(const ExprPtr&)> go = [&](const ExprPtr& e) -> ExprPtr {
        if (!e) return e;
        if (e->k == EK::Var) {
            if (e->var != v) return e;
            if (e->soft) { ExprPtr r = clone(by); if (r->k == EK::Var) r->soft = true; return r; }
            return resize(clone(by), e->w, e->fp);
        }
        if (e->a.empty() && !e->tgt) return e;
        auto r = std::make_shared<Expr>(*e);
        r->tgt = go(r->tgt);
        for (auto& a : r->a) a = go(a);
        return r;
    };
    s->e = simplify(go(s->e));
    s->addr = simplify(go(s->addr));
}

void Flow::inlineSingle() {
    indexStmts();
    webs();
    collectUses();
    for (int b : rpo)
        for (size_t i = 0; i < B[b].st.size(); ++i) {
            Stmt& d = *B[b].st[i];
            if (d.dead || d.def < 0 || phiUses_[d.def]) continue;
            auto& us = uses_[d.def];
            if (us.empty()) continue;
            const ExprPtr e = d.e;
            auto insertBase = [&](const Stmt* s) {
                return s->k == SK::Assign && s->e->k == EK::Insert && s->e->a[0]->k == EK::Var && s->e->a[0]->var == d.def;
            };
            if (hasKind(e, EK::Call)) {
                Stmt* s = us[0];
                if (us.size() != 1 || s->blk != b || insertBase(s)) continue;
                if (s->k != SK::Branch && s->k != SK::Ret && s->k != SK::Assign && s->k != SK::Store) continue;
                if (hasKind(s->e, EK::Load) || hasKind(s->e, EK::Call) || (s->addr && hasKind(s->addr, EK::Load))) continue;
                if (!between(&d, s, [&](int, const Stmt* x) {
                        return !x || (x->k == SK::Assign && !hasKind(x->e, EK::Load) && !hasKind(x->e, EK::Call));
                    })) continue;
                if (s->k == SK::Assign && s->e->k == EK::Var) {
                    if (s->e->w < e->w && !e->fp) { continue; }
                }
                replaceVar(s, d.def, e);
                d.dead = true;
                us.clear();
                walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var) std::replace(uses_[x->var].begin(), uses_[x->var].end(), &d, s); });
                continue;
            }
            const bool cheap = (e->k == EK::Bin && e->op == Op::Add && e->a[0]->k == EK::Var && e->a[1]->k == EK::Const) ||
                               (e->k == EK::Cast && e->a[0]->k == EK::Var);
            if (us.size() > 1 && !cheap) continue;
            if (us.size() == 1 && !cheap && nodeCount(e) > 60) continue;
            bool ok = true;
            for (Stmt* s : us) {
                if (insertBase(s) || (!cheap && !inLoop(b, loopOf[s->blk])) || !canMove(&d, s, e)) { ok = false; break; }
                if (us.size() == 1 && nodeCount(s->e) > 160) { ok = false; break; }
            }
            if (!ok) continue;
            std::vector<Stmt*> to = us;
            std::sort(to.begin(), to.end());
            to.erase(std::unique(to.begin(), to.end()), to.end());
            const size_t copies = us.size();
            for (Stmt* s : to) replaceVar(s, d.def, e);
            d.dead = true;
            walk(e, [&](const ExprPtr& x) {
                if (x->k != EK::Var) return;
                auto& u = uses_[x->var];
                auto it = std::find(u.begin(), u.end(), &d);
                if (it != u.end()) u.erase(it);
                for (size_t c = 0; c < std::min(copies, to.size()); ++c) u.push_back(to[c]);
                if (copies > to.size()) u.push_back(to[0]);
            });
            us.clear();
        }
}

int Flow::cls(int v) const { while (cls_[v] != v) v = cls_[v]; return v; }

void Flow::leaveSsa() {
    std::unordered_map<int, int> level;
    struct Copy { int pred, to, from; };
    std::vector<Copy> copies;
    const int home = returnsFp ? x64 ? kXmm0 : kSt0 : kRax;
    std::vector<int> handed;
    if (returnsValue)
        eachStmt([&](Stmt& s, int) {
            if (s.k == SK::Ret && s.e && s.e->k == EK::Var && V[s.e->var].loc == home && argIndex(s.e->var) < 0) handed.push_back(s.e->var);
        });

    for (int round = 0;; ++round) {
        indexStmts();
        copies.clear();
        cls_.resize(V.size());
        std::iota(cls_.begin(), cls_.end(), 0);

        auto real = [&](int v) { return V[v].k == DK::Stmt || V[v].k == DK::Phi || (V[v].k == DK::Entry && argIndex(v) >= 0); };
        std::vector<int> R, id(V.size(), -1);
        auto want = [&](int v) { if (id[v] < 0 && real(v)) { id[v] = (int)R.size(); R.push_back(v); } };
        for (int b : rpo) {
            for (auto& p : B[b].phis) if (!p.dead) { want(p.def); for (int a : p.args) want(a); }
            for (auto& s : B[b].st)
                if (!s->dead && s->k == SK::Assign && s->e->k == EK::Insert && s->e->a[0]->k == EK::Var) { want(s->def); want(s->e->a[0]->var); }
        }
        for (int v : handed) want(v);
        const int n = (int)B.size(), words = ((int)R.size() + 63) / 64;
        std::vector<std::vector<u64>> out(n);
        for (int b : rpo) out[b].assign(words, 0);
        std::unordered_map<u64, int> last;
        auto pos = [&](int v) { return V[v].k == DK::Stmt ? V[v].st->idx : V[v].k == DK::Phi ? -1 : -2; };
        auto liveOut = [&](int r, int b0) {
            std::vector<int> todo{b0};
            while (!todo.empty()) {
                int b = todo.back();
                todo.pop_back();
                if (out[b][r >> 6] >> (r & 63) & 1) continue;
                out[b][r >> 6] |= 1ull << (r & 63);
                if (V[R[r]].blk == b) continue;
                for (int p : B[b].pred) todo.push_back(p);
            }
        };
        for (int b : rpo) {
            for (auto& p : B[b].phis)
                if (!p.dead) for (size_t j = 0; j < p.args.size(); ++j) if (id[p.args[j]] >= 0) liveOut(id[p.args[j]], B[b].pred[j]);
            for (auto& s : B[b].st) {
                if (s->dead) continue;
                auto use = [&](const ExprPtr& x) {
                    if (x->k != EK::Var || id[x->var] < 0) return;
                    int r = id[x->var];
                    int& l = last.try_emplace((u64)r << 32 | (u32)b, -3).first->second;
                    l = std::max(l, s->idx);
                    if (!(V[x->var].blk == b && pos(x->var) < s->idx)) for (int p : B[b].pred) liveOut(r, p);
                };
                walk(s->e, use);
                walk(s->addr, use);
            }
        }
        auto after = [&](int v, int b, int idx) {
            int r = id[v];
            if (out[b][r >> 6] >> (r & 63) & 1) return true;
            auto it = last.find((u64)r << 32 | (u32)b);
            return it != last.end() && it->second > idx;
        };
        auto copyOf = [&](int a, int b) {
            return V[a].k == DK::Stmt && V[a].st->k == SK::Assign && V[a].st->e->k == EK::Var && V[a].st->e->var == b &&
                   V[a].st->e->w >= V[a].demand;
        };
        auto clash = [&](int a, int b) {
            if (V[a].k == DK::Entry && V[b].k == DK::Entry) return true;
            if ((V[a].loc >= kXmm0 && V[a].loc < kFlags) != (V[b].loc >= kXmm0 && V[b].loc < kFlags) &&
                V[a].loc < kFirstFree && V[b].loc < kFirstFree) return true;
            if (copyOf(a, b) || copyOf(b, a)) return false;
            if (V[b].blk == V[a].blk ? pos(b) < pos(a) : dominates(V[b].blk, V[a].blk)) std::swap(a, b);
            if (V[a].blk == V[b].blk || dominates(V[a].blk, V[b].blk)) return after(a, V[b].blk, pos(b)) ;
            return false;
        };
        std::unordered_map<int, std::vector<int>> members;
        auto group = [&](int c) -> std::vector<int>& { auto& m = members[c]; if (m.empty()) m.push_back(c); return m; };
        auto merge = [&](int a, int b) {
            a = cls(a);
            b = cls(b);
            if (a == b) return true;
            auto &ma = group(a), &mb = group(b);
            if (ma.size() * mb.size() > 40000) return false;
            for (int x : ma) for (int y : mb) if (clash(x, y)) return false;
            cls_[b] = a;
            ma.insert(ma.end(), mb.begin(), mb.end());
            members.erase(b);
            return true;
        };

        for (int b : rpo)
            for (auto& p : B[b].phis) {
                if (p.dead || (level.count(p.def) && level[p.def] == 2)) continue;
                for (int a : p.args) if (id[a] >= 0) merge(p.def, a);
            }
        for (int b : rpo)
            for (auto& s : B[b].st)
                if (!s->dead && s->k == SK::Assign && s->e->k == EK::Insert && s->e->a[0]->k == EK::Var &&
                    id[s->def] >= 0 && id[s->e->a[0]->var] >= 0) merge(s->def, s->e->a[0]->var);

        resultVar = -1;
        for (int v : handed) if (id[v] >= 0) { if (resultVar < 0) resultVar = v; else merge(resultVar, v); }
        if (resultVar >= 0) for (int v : handed) if (id[v] < 0) cls_[cls(v)] = cls(resultVar);

        struct Fix { int b; size_t phi; };
        std::vector<Fix> bad;
        for (int b : rpo)
            for (size_t i = 0; i < B[b].phis.size(); ++i) {
                Phi& p = B[b].phis[i];
                if (p.dead) continue;
                bool fail = false;
                for (size_t j = 0; j < p.args.size(); ++j) {
                    if (id[p.args[j]] < 0 || cls(p.args[j]) == cls(p.def)) continue;
                    const int pr = B[b].pred[j];
                    for (int m : group(cls(p.def))) {
                        const int r = id[m];
                        const auto& st = B[pr].st;
                        if (out[pr][r >> 6] >> (r & 63) & 1) fail = true;
                        if (!st.empty() && isTerm(*st.back()) && !st.back()->dead)
                            walk(st.back()->e, [&](const ExprPtr& x) { if (x->k == EK::Var && x->var == m) fail = true; });
                    }
                    copies.push_back({pr, p.def, p.args[j]});
                }
                if (fail) bad.push_back({b, i});
            }
        if (bad.empty()) break;
        for (auto& f : bad) {
            Phi& p = B[f.b].phis[f.phi];
            const int lv = level.count(p.def) ? level[p.def] : 0;
            if (lv) { level[p.def] = 2; continue; }
            const int x = p.def, y = freshVar(V[x].loc);
            const u8 w = V[x].demand;
            V[y] = V[x];
            V[y].k = DK::Phi;
            p.def = y;
            auto s = assignStmt(x, mkVar(y, w), B[f.b].start);
            V[x].k = DK::Stmt;
            V[x].st = s.get();
            B[f.b].st.insert(B[f.b].st.begin(), std::move(s));
            level[y] = round > 6 ? 2 : 1;
        }
    }

    for (auto& c : copies) {
        ExprPtr e = mkVar(c.from, V[c.to].demand);
        if (V[c.from].k == DK::Stmt && V[c.from].st->k == SK::Assign && V[c.from].st->e->k == EK::Const) e = V[c.from].st->e;
        auto& st = B[c.pred].st;
        auto s = assignStmt(c.to, e, st.empty() ? B[c.pred].start : st.back()->ea);
        st.insert(!st.empty() && isTerm(*st.back()) ? st.end() - 1 : st.end(), std::move(s));
    }
    for (int b : rpo) B[b].phis.clear();
}

bool Flow::dropDead() {
    std::unordered_map<i64, int> byte;
    std::set<i64> loose;
    bool raw = false;
    eachStmt([&](Stmt& s, int) {
        raw |= s.k == SK::Asm;
        std::function<void(const ExprPtr&)> scan = [&](const ExprPtr& e) {
            if (!e || (e->k == EK::Load && e->a[0]->k == EK::StackAddr)) return;
            if (e->k == EK::StackAddr) loose.insert((i64)e->imm);
            scan(e->tgt);
            for (auto& a : e->a) scan(a);
        };
        scan(s.e);
        if (s.k != SK::Store || s.addr->k != EK::StackAddr) scan(s.addr);
    });
    const auto hidden = [&](i64 at) {
        auto it = loose.upper_bound(at);
        return !escaped(at) && (it == loose.begin() || at - *std::prev(it) >= kEscapeSpan);
    };
    if (!raw)
        eachStmt([&](Stmt& s, int) {
            if (s.k == SK::Store && s.addr->k == EK::StackAddr && byte.size() < 8192)
                for (i64 at = (i64)s.addr->imm, i = 0; i < s.w; ++i)
                    if (hidden(at + i)) byte.try_emplace(at + i, (int)(V.size() + byte.size()));
        });

    const int n = (int)B.size(), words = ((int)(V.size() + byte.size()) + 63) / 64;
    std::vector<std::vector<u64>> in(n);
    for (int b : rpo) in[b].assign(words, 0);
    bool dropped = false;
    const auto pass = [&](int b, bool drop) {
        std::vector<u64> live(words, 0);
        const auto frame = [&](i64 at, int w) { for (int i = 0; i < w; ++i) if (auto it = byte.find(at + i); it != byte.end()) live[it->second >> 6] |= 1ull << (it->second & 63); };
        for (int t : B[b].succ) if (!in[t].empty()) for (int i = 0; i < words; ++i) live[i] |= in[t][i];
        for (size_t i = B[b].st.size(); i-- > 0;) {
            Stmt& s = *B[b].st[i];
            if (s.dead) continue;
            if (s.def >= 0) {
                const int c = cls(s.def);
                if (!(live[c >> 6] >> (c & 63) & 1)) {
                    if (s.k == SK::Assign && !hasKind(s.e, EK::Call)) { if (drop) s.dead = dropped = true; continue; }
                    if (s.k == SK::Call && drop) s.def = -1;
                }
                live[c >> 6] &= ~(1ull << (c & 63));
            }
            if (s.k == SK::Store && s.addr->k == EK::StackAddr && !byte.empty()) {
                bool all = true, any = false;
                for (int i = 0; i < s.w; ++i) {
                    auto it = byte.find((i64)s.addr->imm + i);
                    if (it == byte.end()) { all = false; continue; }
                    u64& w = live[it->second >> 6];
                    any |= w >> (it->second & 63) & 1;
                    w &= ~(1ull << (it->second & 63));
                }
                if (all && !any && !hasKind(s.e, EK::Call)) { if (drop) s.dead = dropped = true; continue; }
            }
            if (auto c = calls_.find(&s); c != calls_.end() && !c->second.known)
                for (i64 at : c->second.stored) frame(at, ptr);
            const auto use = [&](const ExprPtr& x) {
                if (x->k == EK::Var) { const int c = cls(x->var); live[c >> 6] |= 1ull << (c & 63); }
                if (x->k == EK::Load && x->a[0]->k == EK::StackAddr) frame((i64)x->a[0]->imm, x->w);
            };
            walk(s.e, use);
            walk(s.addr, use);
        }
        const bool grew = live != in[b];
        in[b] = std::move(live);
        return grew;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = rpo.size(); i-- > 0;) changed |= pass(rpo[i], false);
    }
    for (int b : rpo) pass(b, true);
    return dropped;
}

void Flow::dropUnused() {
    for (bool changed = true; changed;) {
        changed = dropDead();
        std::vector<int> n(V.size(), 0);
        eachStmt([&](Stmt& s, int) {
            auto use = [&](const ExprPtr& x) { if (x->k == EK::Var) ++n[cls(x->var)]; };
            if (s.k == SK::Assign && s.e->k == EK::Var && cls(s.e->var) == cls(s.def)) return;
            walk(s.e, use);
            walk(s.addr, use);
        });
        eachStmt([&](Stmt& s, int) {
            if (s.k == SK::Store && s.addr->k == EK::StackAddr && s.e->k == EK::Load && s.e->w == s.w && equal(s.e->a[0], s.addr)) { s.dead = true; changed = true; return; }
            if (s.def < 0) return;
            if (s.k == SK::Assign && s.e->k == EK::Var && cls(s.e->var) == cls(s.def)) { s.dead = true; changed = true; return; }
            if (n[cls(s.def)]) return;
            if (s.k == SK::Call) { s.def = -1; return; }
            if (!hasKind(s.e, EK::Call)) { s.dead = true; changed = true; return; }
            ExprPtr c;
            walk(s.e, [&](const ExprPtr& x) { if (x->k == EK::Call && !c) c = x; });
            s.k = SK::Call;
            s.e = c;
            s.def = -1;
        });
    }
}

void Flow::simplifyGraph() {
    using T = Block::T;
    for (auto& b : B) {
        auto& s = b.st;
        s.erase(std::remove_if(s.begin(), s.end(), [](const StmtPtr& x) { return x->dead; }), s.end());
    }
    for (auto& b : B) if (b.term == T::Branch && !b.st.empty()) b.st.back()->e = simplify(b.st.back()->e);
    auto unlink = [&](int from, int to) {
        auto& p = B[to].pred;
        auto it = std::find(p.begin(), p.end(), from);
        if (it != p.end()) p.erase(it);
    };
    auto redirect = [&](int from, int old, int to) {
        Block& f = B[from];
        for (int& s : f.succ) if (s == old) { s = to; unlink(from, old); B[to].pred.push_back(from); }
        for (auto& c : f.cases) if (c.second == old) c.second = to;
        if (f.other == old) f.other = to;
        if (f.term == T::Switch) {
            std::sort(f.succ.begin(), f.succ.end());
            for (size_t i = 1; i < f.succ.size();)
                if (f.succ[i] == f.succ[i - 1]) { unlink(from, f.succ[i]); f.succ.erase(f.succ.begin() + i); } else ++i;
        }
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (int b = 0; b < (int)B.size(); ++b) {
            Block& x = B[b];
            if (x.gone) continue;
            if (x.term == T::Branch && x.st.back()->e->k == EK::Const) {
                const int keep = x.succ[x.st.back()->e->imm ? 0 : 1], drop = x.succ[x.st.back()->e->imm ? 1 : 0];
                x.st.pop_back();
                x.term = T::Next;
                x.succ = {keep};
                unlink(b, drop);
                changed = true;
                std::vector<int> lost{drop};
                while (!lost.empty()) {
                    int d = lost.back();
                    lost.pop_back();
                    if (B[d].gone || d == 0 || !B[d].pred.empty()) continue;
                    for (int t : B[d].succ) { unlink(d, t); lost.push_back(t); }
                    B[d].succ.clear();
                    B[d].st.clear();
                    B[d].gone = true;
                }
            }
            if (x.gone) continue;
            if (x.term == T::Branch && x.succ[0] == x.succ[1]) {
                StmtPtr br = std::move(x.st.back());
                x.st.pop_back();
                ExprPtr c;
                walk(br->e, [&](const ExprPtr& e) { if (e->k == EK::Call && !c) c = e; });
                if (c) { auto s = stmt(SK::Call, br->ea); s->e = c; x.st.push_back(std::move(s)); }
                x.term = T::Next;
                unlink(b, x.succ[1]);
                x.succ.pop_back();
                changed = true;
            }
            if (x.term == T::Next && x.st.empty() && x.succ[0] != b && b != 0) {
                int s = x.succ[0];
                std::vector<int> preds = x.pred;
                for (int p : preds) redirect(p, b, s);
                unlink(b, s);
                x.succ.clear();
                x.gone = true;
                changed = true;
                continue;
            }
            if (x.term == T::Next) {
                int s = x.succ[0];
                if (s != b && s != 0 && B[s].pred.size() == 1) {
                    Block& y = B[s];
                    for (auto& st : y.st) x.st.push_back(std::move(st));
                    y.st.clear();
                    x.term = y.term;
                    x.succ = y.succ;
                    x.cases = std::move(y.cases);
                    x.other = y.other;
                    for (int t : x.succ) for (int& p : B[t].pred) if (p == s) p = b;
                    y.succ.clear();
                    y.pred.clear();
                    y.gone = true;
                    if (b == 0 || x.st.empty()) x.start = y.start;
                    changed = true;
                    continue;
                }
            }
            if (x.term != T::Branch) continue;
            for (int side = 0; side < 2; ++side) {
                int s = x.succ[side], o = x.succ[1 - side];
                Block& y = B[s];
                if (s == b || y.pred.size() != 1 || y.st.size() != 1) continue;
                Stmt& br = *x.st.back();
                if (y.term == T::Switch && side == 1 && y.other < 0) {
                    const ExprPtr& c = br.e;
                    const ExprPtr& ix = y.st[0]->e;
                    if (c->k != EK::Bin || c->op != Op::Ugt || c->a[1]->k != EK::Const) continue;
                    ExprPtr l = c->a[0], r = ix;
                    if (l->w != r->w) { l = simplify(resize(l, 4, false)); r = simplify(resize(r, 4, false)); }
                    if (!equal(l, r)) continue;
                    y.st[0]->ea = br.ea;
                    x.st.back() = std::move(y.st[0]);
                    y.st.clear();
                    x.term = T::Switch;
                    x.other = o;
                    x.cases = std::move(y.cases);
                    unlink(b, s);
                    unlink(b, o);
                    std::vector<int> to = y.succ;
                    if (std::find(to.begin(), to.end(), o) == to.end()) to.push_back(o);
                    for (int t : y.succ) unlink(s, t);
                    for (int t : to) B[t].pred.push_back(b);
                    x.succ = to;
                    y.succ.clear();
                    y.pred.clear();
                    y.gone = true;
                    changed = true;
                    break;
                }
                if (y.term != T::Branch) continue;
                const int yt = y.succ[0], yf = y.succ[1];
                if (yt != o && yf != o) continue;
                ExprPtr a = br.e, c = y.st[0]->e;
                if (nodeCount(a) + nodeCount(c) > 120) continue;
                int keep;
                if (side == 0) {
                    if (yf == o) keep = yt; else { c = negate(c); keep = yf; }
                    br.e = mkBin(Op::LAnd, a, c, 1);
                    x.succ = {keep, o};
                } else {
                    if (yt == o) keep = yf; else { c = negate(c); keep = yt; }
                    br.e = mkBin(Op::LOr, a, c, 1);
                    x.succ = {o, keep};
                }
                unlink(s, o);
                for (int& p : B[keep].pred) if (p == s) { p = b; break; }
                y.st.clear();
                y.succ.clear();
                y.pred.clear();
                y.gone = true;
                changed = true;
                break;
            }
        }
    }
}

}
