#include "decompiler/Flow.h"
#include "analysis/Signature.h"
#include "core/Names.h"
#include "core/Demangle.h"
#include "debug/CodeView.h"
#include <algorithm>
#include <bit>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstring>
#include <functional>
#include <numeric>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

static constexpr i64 kEscapeSpan = 0x200;

StmtPtr stmt(SK k, VA ea) {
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
static void absorb(Stmt& to, const Stmt& s) {
    if (to.from.size() > 64) return;
    to.from.push_back(s.ea);
    to.from.insert(to.from.end(), s.from.begin(), s.from.end());
}
static bool named(const Stmt& s, const char* name) { return s.e && s.e->k == EK::Intrin && s.e->name == name; }
bool isTry(const Stmt& s) { return s.k == SK::Branch && named(s, "__try"); }
bool isThrow(const Stmt& s) { return s.k == SK::Branch && named(s, "__throws"); }
bool isCaught(const Stmt& s) { return s.k != SK::Branch && named(s, "__caught"); }
static bool isResume(const Stmt& s) { return s.k == SK::Call && named(s, "__resume"); }
StmtPtr resumeStmt() {
    auto s = stmt(SK::Call, 0);
    s->e = mkIntrin("__resume", {}, 4);
    return s;
}
static bool isTerm(const Stmt& s) { return s.k == SK::Branch || s.k == SK::Switch || s.k == SK::Ret; }

Flow::Flow(const analysis::Program& p, const analysis::Function& f, const std::atomic<bool>* stop, bool unwinds, bool plain)
    : prog(p), fn(f), abi(analysis::abiOf(*p.image())), ptr(p.image()->is64() ? 8 : 4), x64(p.image()->is64()), proto(protoOf(p, f)), types(p), unwinds_(unwinds), plain_(plain), stop_(stop) {
    if (!proto && !x64) ownXmm_ = xmmTaken(fn);
    if (!proto) { regs_ = placesOf(fn, true); return; }
    for (const Param& q : proto->params) regs_.push_back({q.loc, -1, q.off, q.w, q.fp});
}

void Flow::run() {
    static constexpr void (Flow::*kSteps[])() = {
        &Flow::build, &Flow::computeGraph, &Flow::untangle, &Flow::floatResults, &Flow::hoistFlagLoads, &Flow::stackPass, &Flow::splitReturns,
        &Flow::buildSsa, &Flow::indexStmts, &Flow::findReads, &Flow::dropKept, &Flow::webs, &Flow::findWideReturn, &Flow::propagate,
        &Flow::mergePhis, &Flow::trimArgs, &Flow::decideReturn, &Flow::demand, &Flow::propagate,
        &Flow::recoverDivision, &Flow::demand, &Flow::inlineSingle, &Flow::lanes, &Flow::propagate, &Flow::demand,
        &Flow::recoverDivision, &Flow::demand, &Flow::inlineSingle, &Flow::joinCopies, &Flow::leaveSsa, &Flow::dropUnused,
        &Flow::simplifyGraph, &Flow::dropUnused, &Flow::dropThrows, &Flow::simplifyGraph, &Flow::findSwitches, &Flow::liftSets, &Flow::shape};
    for (const auto step : kSteps) { check(); (this->*step)(); }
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
    if (!x64 && !p && xmmTaken(*f)) real(std::min(laneTaken(*f, kXmm0), 8));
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

void Flow::jumpOut(int b, VA ea, VA to) {
    char text[40];
    std::snprintf(text, sizeof text, "JUMPOUT(0x%llX)", (unsigned long long)to);
    auto s = stmt(SK::Call, ea);
    s->e = mkIntrin(text, {}, 4);
    s->e->isAddr = true;
    s->noret = true;
    B[b].st.push_back(std::move(s));
    B[b].term = Block::T::Stop;
}

StmtPtr Flow::takeReg(int loc, VA ea) const {
    auto s = stmt(SK::Call, ea);
    s->e = mkIntrin(registerName(loc, 8), {}, loc < 16 ? 8 : 16);
    s->e->isAddr = true;
    s->def = loc;
    return s;
}

StmtPtr Flow::giveReg(int loc, VA ea) const {
    auto s = stmt(SK::Call, ea);
    s->e = mkIntrin("__set" + registerName(loc, 8), {mkVar(loc, loc < 16 ? 8 : 16)}, loc < 16 ? 8 : 16);
    return s;
}

void Flow::addCall(int b, StmtPtr call, u32 wanted) {
    const analysis::Function* f = x64 && call->k == SK::Call && call->e->k == EK::Call ? callee(*call->e) : nullptr;
    const VA ea = call->ea;
    const auto each = [&](u32 mask, const auto& what) { for (int r = 0; r < 32; ++r) if (mask >> r & 1) what(r); };
    if (f) each(f->inMask, [&](int loc) { B[b].st.push_back(giveReg(loc, ea)); });
    B[b].st.push_back(std::move(call));
    if (f) each(f->outMask & wanted, [&](int loc) { B[b].st.push_back(takeReg(loc, ea)); });
}

void Flow::build() {
    using T = Block::T;
    nLocs_ = kFirstFree + (int)fn.switches.size();
    Lifter lifter(prog, fn, [this] { return nLocs_++; });

    std::vector<char> live(fn.blocks.size(), 1);
    if (std::any_of(fn.insns.begin(), fn.insns.end(), [](const disasm::Instruction& i) { return i.way != 0; })) {
        std::vector<size_t> todo{fn.blockIndex(fn.entry)};
        for (size_t i = 0; i < live.size(); ++i) {
            live[i] = i == todo[0] || fn.blocks[i].preds.empty();
            if (live[i] && i != todo[0]) todo.push_back(i);
        }
        while (!todo.empty()) {
            const auto& b = fn.blocks[todo.back()];
            const auto& last = fn.insns[b.firstInsn + b.insnCount - 1];
            todo.pop_back();
            for (VA s : b.succs) {
                if (last.way && s != (last.alwaysJumps() ? last.target : b.end)) continue;
                if (const size_t i = fn.blockIndex(s); !std::exchange(live[i], 1)) todo.push_back(i);
            }
        }
    }

    std::unordered_map<VA, int> at;
    B.reserve(fn.blocks.size() + 16);
    newBlock(fn.entry);
    for (size_t i = 0; i < live.size(); ++i) if (live[i]) at[fn.blocks[i].start] = newBlock(fn.blocks[i].start);
    B[0].term = T::Next;
    entry_ = at.at(fn.entry);
    link(0, entry_);

    const std::vector<char>& all = live;
    const bool guarded = !x64 && prog.guardsOf(fn);
    std::vector<int> back;
    emit(fn, lifter, all, at, [&](int b, VA) {
        if (!guarded || B[b].st.empty()) return false;
        const Stmt& s = *B[b].st.back();
        const Stmt* from = &s;
        for (size_t k = B[b].st.size(); k-- > 0 && B[b].st.size() - k < 10 && from->def != kRax;) from = B[b].st[k].get();
        if (from->k != SK::Assign || from->def != kRax || from->e->k != EK::Const || !from->e->isAddr) return false;
        const auto to = at.find(from->e->imm);
        if (to == at.end()) return false;
        const int there = to->second;
        std::erase_if(B[b].st, [&](const StmtPtr& x) { return x.get() == from; });
        B[b].term = T::Next;
        back.push_back(b);
        link(b, there);
        return true;
    });
    if (guarded)
        for (int b = 1, n = (int)B.size(); b < n; ++b) {
            if (B[b].term != Block::T::Ret || B[b].pred.empty()) continue;
            bool sets = false;
            for (const auto& s : B[b].st) sets |= s->def == kRax || s->k == SK::Call;
            if (sets) continue;
            for (const int q : std::vector<int>(B[b].pred)) {
                VA to = 0;
                for (int p = q, hop = 0; hop < 8 && !to; ++hop) {
                    bool found = false;
                    for (size_t k = B[p].st.size(); k-- > 0 && !found;) {
                        const Stmt& s = *B[p].st[k];
                        found = s.def == kRax || std::find(s.clob.begin(), s.clob.end(), (int)kRax) != s.clob.end();
                        if (found && s.k == SK::Assign && s.e->k == EK::Const && s.e->isAddr) to = s.e->imm;
                    }
                    if (found || B[p].pred.size() != 1) break;
                    p = B[p].pred[0];
                }
                const auto it = to ? at.find(to) : at.end();
                if (it == at.end() || std::count(B[q].succ.begin(), B[q].succ.end(), b) != 1 || B[q].term == Block::T::Switch) continue;
                const int next = it->second, c = newBlock(B[b].start);
                for (const auto& s : B[b].st) {
                    if (s->k == SK::Ret) continue;
                    auto x = std::make_unique<Stmt>(*s);
                    x->e = clone(s->e);
                    x->addr = clone(s->addr);
                    B[c].st.push_back(std::move(x));
                }
                B[c].term = Block::T::Next;
                std::replace(B[q].succ.begin(), B[q].succ.end(), b, c);
                B[c].pred.push_back(q);
                B[b].pred.erase(std::find(B[b].pred.begin(), B[b].pred.end(), q));
                link(c, next);
                back.push_back(c);
            }
        }
    if (x64) for (int r = 0; r < 32; ++r) if (fn.inMask >> r & 1) B[0].st.push_back(takeReg(r, fn.entry));
    if (x64) findCompares(at);
    addTraps(at, back);
}

void Flow::findCompares(const std::unordered_map<VA, int>& at) {
    static constexpr ZydisMnemonic kFirst[] = {ZYDIS_MNEMONIC_MOVZX, ZYDIS_MNEMONIC_MOVZX, ZYDIS_MNEMONIC_SUB, ZYDIS_MNEMONIC_JNZ}, kThen[] = {ZYDIS_MNEMONIC_INC, ZYDIS_MNEMONIC_TEST, ZYDIS_MNEMONIC_JNZ};
    const auto same = [&](const analysis::BasicBlock& b, const auto& want) {
        if (b.insnCount != std::size(want)) return false;
        for (size_t i = 0; i < std::size(want); ++i) if (fn.insns[b.firstInsn + i].mnemonic != want[i]) return false;
        return true;
    };
    for (const auto& head : fn.blocks) {
        if (!same(head, kFirst)) continue;
        const auto* next = fn.block(head.end);
        if (!next || next->start != head.end || !same(*next, kThen) || fn.insns[next->firstInsn + 2].target != head.start || fn.insns[head.firstInsn + 3].target != next->end) continue;
        const auto h = at.find(head.start), n = at.find(next->start), o = at.find(next->end);
        if (h == at.end() || n == at.end() || o == at.end()) continue;
        const disasm::Disassembler dis(prog.image()->bitness());
        ZydisDecodedInstruction d[5];
        ZydisDecodedOperand x[5][ZYDIS_MAX_OPERAND_COUNT];
        bool ok = true;
        for (int i = 0; i < 5; ++i) ok = ok && dis.reDecode(fn.insns[i < 3 ? head.firstInsn + i : next->firstInsn + i - 3], d[i], x[i]);
        const auto number = [](ZydisRegister r) { return r == ZYDIS_REGISTER_NONE ? -1 : (int)ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r)); };
        const auto is = [&](const ZydisDecodedOperand& op, int r) { return op.type == ZYDIS_OPERAND_TYPE_REGISTER && number(op.reg.value) == r; };
        if (!ok || x[0][1].type != ZYDIS_OPERAND_TYPE_MEMORY || x[1][1].type != ZYDIS_OPERAND_TYPE_MEMORY || x[0][1].size != 8 || x[1][1].size != 8) continue;
        const auto &one = x[0][1].mem, &two = x[1][1].mem;
        const int a = number(x[0][0].reg.value), b = number(x[1][0].reg.value), p = number(one.base);
        if (p < 0 || one.index != ZYDIS_REGISTER_NONE || one.disp.value || two.disp.value || two.scale != 1 || a == b || a == p || b == p) continue;
        const int by = number(two.base) == p ? number(two.index) : number(two.index) == p ? number(two.base) : -1;
        if (by < 0 || by == a || by == b || !is(x[2][0], a) || !is(x[2][1], b) || !is(x[3][0], p) || !is(x[4][0], b) || !is(x[4][1], b)) continue;

        const int from = h->second, middle = n->second, out = o->second;
        if (B[middle].pred.size() != 1 || B[from].succ.size() != 2) continue;
        const auto live = [&](int loc) {
            std::vector<char> seen(B.size(), 0);
            std::vector<int> todo{out};
            seen[out] = 1;
            while (!todo.empty()) {
                const int k = todo.back();
                todo.pop_back();
                bool set = false;
                for (const auto& s : B[k].st) {
                    bool read = false;
                    for (const ExprPtr* e : {&s->e, &s->addr}) walk(*e, [&](const ExprPtr& q) { read |= q->k == EK::Var && q->var == loc; });
                    if (read) return true;
                    if (s->def == loc || std::find(s->clob.begin(), s->clob.end(), loc) != s->clob.end()) { set = true; break; }
                }
                if (!set) for (const int t : B[k].succ) if (t != from && !std::exchange(seen[t], 1)) todo.push_back(t);
            }
            return false;
        };
        if (live(p) || live(b) || live(kFlags)) continue;

        const VA ea = head.start;
        const int t = nLocs_++;
        auto call = stmt(SK::Call, ea);
        call->e = mkIntrin("strcmp", {mkVar(p, 8), mkBin(Op::Add, mkVar(p, 8), mkVar(by, 8), 8)}, 4);
        call->def = t;
        B[from].st.clear();
        B[from].st.push_back(std::move(call));
        B[from].st.push_back(assignStmt(a, mkCast(mkVar(t, 4), 8, false), ea));
        B[from].term = Block::T::Next;
        const auto drop = [&](int at, int who) { auto& q = B[at].pred; q.erase(std::remove(q.begin(), q.end(), who), q.end()); };
        drop(from, middle);
        drop(out, middle);
        drop(out, from);
        B[from].succ.clear();
        B[middle].succ.clear();
        B[middle].pred.clear();
        B[middle].st.clear();
        B[middle].term = Block::T::Stop;
        link(from, out);
    }
}

void Flow::findSwitches() {
    using T = Block::T;
    struct Test { int var = -1, w = 0; std::vector<i64> values; bool side = true; };
    const std::function<bool(const ExprPtr&, bool, Test&)> read = [&](const ExprPtr& e, bool eq, Test& t) {
        if (e->k == EK::Bin && e->op == (eq ? Op::LOr : Op::LAnd)) return read(e->a[0], eq, t) && read(e->a[1], eq, t);
        ExprPtr v;
        i64 value = 0;
        if (e->k == EK::Bin && e->op == (eq ? Op::Eq : Op::Ne) && e->a[1]->k == EK::Const && !e->a[1]->isAddr) { v = e->a[0]; value = signedOf(e->a[1]->imm, v->w); }
        else if (eq && e->k == EK::Un && e->uop == UOp::LNot) v = e->a[0];
        else if (!eq) v = e;
        if (!v || v->k != EK::Var || v->fp || v->w > 8) return false;
        if (t.var >= 0 && (cls(t.var) != cls(v->var) || t.w != v->w)) return false;
        t.var = v->var;
        t.w = v->w;
        t.values.push_back(value);
        return true;
    };
    const auto test = [&](int b) -> std::optional<Test> {
        if (B[b].gone || B[b].term != T::Branch || B[b].st.empty() || isTry(*B[b].st.back()) || isThrow(*B[b].st.back()) || B[b].succ[0] == B[b].succ[1]) return std::nullopt;
        for (const bool eq : {true, false}) if (Test t; read(B[b].st.back()->e, eq, t)) { t.side = eq; return t; }
        return std::nullopt;
    };
    struct Found { std::vector<int> chain; std::vector<std::pair<i64, int>> cases; int other; Test first; };
    std::vector<Found> all;
    std::vector<char> used(B.size(), 0);
    for (const int b : rpo) {
        if (used[b]) continue;
        auto t = test(b);
        if (!t) continue;
        Found f{{b}, {}, 0, *t};
        std::set<i64> seen;
        std::set<int> targets;
        int tests = 0;
        for (int at = b;;) {
            const int hit = B[at].succ[t->side ? 0 : 1];
            for (const i64 v : t->values) if (seen.insert(v).second) f.cases.push_back({v, hit});
            targets.insert(hit);
            ++tests;
            f.other = B[at].succ[t->side ? 1 : 0];
            if (B[f.other].pred.size() != 1 || B[f.other].st.size() != 1 || B[f.other].tries != B[b].tries || B[f.other].keep || used[f.other] || f.other == b) break;
            auto more = test(f.other);
            if (!more || cls(more->var) != cls(f.first.var) || more->w != f.first.w) break;
            t = std::move(more);
            at = f.other;
            f.chain.push_back(at);
        }
        std::erase_if(f.cases, [&](const auto& c) { return c.second == f.other; });
        targets.erase(f.other);
        if (f.cases.size() < 3 || tests < 2 || targets.size() < 2 || std::count(f.chain.begin(), f.chain.end(), f.other)) continue;
        for (const int c : f.chain) used[c] = 1;
        all.push_back(std::move(f));
    }
    if (all.empty()) return;
    computeGraph();
    for (Found& f : all) {
        const int b = f.chain[0], loop = loopOf[b];
        const auto inside = [&](int t) { return loop < 0 || inLoop(t, loop); };
        if (!inside(f.other) || std::any_of(f.cases.begin(), f.cases.end(), [&](const auto& c) { return !inside(c.second); })) continue;
        if (std::any_of(f.chain.begin() + 1, f.chain.end(), [&](int c) { return loopOf[c] != loop; })) continue;
        Stmt& last = *B[b].st.back();
        last.k = SK::Switch;
        last.e = mkVar(f.first.var, f.first.w);
        int uses = 0;
        const int own = cls(f.first.var);
        for (const auto& block : B) for (const auto& s : block.st) for (const ExprPtr* e : {&s->e, &s->addr}) walk(*e, [&](const ExprPtr& x) { uses += x->k == EK::Var && cls(x->var) == own; });
        for (size_t i = 1; i < f.chain.size(); ++i) {
            Block& c = B[f.chain[i]];
            walk(c.st.back()->e, [&](const ExprPtr& x) { uses -= x->k == EK::Var && cls(x->var) == own; });
            for (const int t : c.succ) std::erase(B[t].pred, f.chain[i]);
            c.succ.clear();
            c.pred.clear();
            c.st.clear();
            c.gone = true;
        }
        for (const int t : B[b].succ) std::erase(B[t].pred, b);
        B[b].term = T::Switch;
        B[b].cases = f.cases;
        B[b].other = f.other;
        std::set<int> to{f.other};
        for (const auto& [v, t] : f.cases) to.insert(t);
        B[b].succ.assign(to.begin(), to.end());
        for (const int t : B[b].succ) B[t].pred.push_back(b);
        if (auto& st = B[b].st; uses == 1 && st.size() > 1) {
            Stmt& set = *st[st.size() - 2];
            if (set.k == SK::Assign && set.def >= 0 && cls(set.def) == own && !set.e->fp && set.e->w == f.first.w && set.e->k != EK::Insert) {
                last.e = set.e;
                last.ea = std::min(last.ea, set.ea);
                st.erase(st.end() - 2);
            }
        }
    }
}

void Flow::emit(const analysis::Function& f, Lifter& lifter, const std::vector<char>& live, std::unordered_map<VA, int>& at, const std::function<bool(int, VA)>& leave) {
    using T = Block::T;
    auto ret = [&](int b, VA ea, ExprPtr st0 = nullptr) {
        if (x64 && f.entry == fn.entry) for (int r = 0; r < 32; ++r) if (fn.outMask >> r & 1) B[b].st.push_back(giveReg(r, ea));
        auto r = stmt(SK::Ret, ea);
        r->e = proto && proto->retW && !proto->retFp && proto->retW < ptr ? mkVar(kRax, proto->retW) : softVar(kRax, ptr);
        r->addr = x64 ? proto && proto->retFp ? mkVar(kXmm0, proto->retW, true) : softVar(kXmm0, 8, true) : mkIntrin("", {ownXmm_ ? mkVar(kXmm0, 8, true) : st0 ? st0 : mkConst(0, 4), mkVar(kRdx, 4)}, 4);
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
        addCall(b, std::move(s), fn.outMask);
        if (never) B[b].term = T::Stop; else ret(b, ea, softVar(kSt0, 8, true));
    };
    const auto garbage = [&](VA to) { return to && !prog.function(to) && !prog.functionContaining(to) && prog.image()->ptrFromVA(to) && prog.image()->isCodeSection(to); };
    auto dest = [&](int from, VA ea, VA target) {
        auto it = at.find(target);
        if (it != at.end()) { link(from, it->second); return; }
        int t = newBlock(ea);
        if (garbage(target)) jumpOut(t, ea, target); else tail(t, ea, target, nullptr);
        link(from, t);
    };

    for (size_t block = 0; block < live.size(); ++block) {
        if (!live[block]) continue;
        const auto& bb = f.blocks[block];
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
                else if (garbage(s->target)) jumpOut(cur, s->ea, s->target);
                else tail(cur, s->ea, s->target, s->e);
                done = true;
                break;
            }
            if (s->k == SK::Switch) {
                const auto* sw = f.switchAt(s->target);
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
            if (s->k == SK::Ret && leave && leave(cur, s->ea)) { done = true; break; }
            if (s->k == SK::Ret) { floatRet_ |= s->addr != nullptr || ownXmm_; ret(cur, s->ea, s->addr); done = true; break; }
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
                addCall(cur, std::move(s), ~0u);
                continue;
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

static u32 endOf(const Image& img, const analysis::Function& f) {
    VA end = f.entry;
    for (const auto& b : f.blocks) end = std::max(end, b.end);
    return (u32)img.vaToRVA(end);
}

const analysis::Guarded* Flow::guardsOf(const analysis::Function& f) {
    const analysis::Guarded* known = prog.guardsOf(f);
    if (!unwinds_) return known;
    auto [it, fresh] = guards_.try_emplace(f.entry);
    if (fresh) it->second = std::make_unique<analysis::Guarded>(analysis::withCleanups(*prog.image(), known, (u32)prog.image()->vaToRVA(f.entry), endOf(*prog.image(), f)));
    return it->second->tries.empty() ? known : it->second.get();
}

void Flow::addTraps(std::unordered_map<VA, int>& at, const std::vector<int>& back) {
    using T = Block::T;
    constexpr i64 kAside = 0x2008;
    const Image& img = *prog.image();
    const bool posix = img.isUnix(), old = !x64 && !posix;
    if (posix && !readPads(at)) return;
    static const analysis::Guarded kBlank;
    const analysis::Guarded* all = posix ? &kBlank : guardsOf(fn);
    if (!all) return;
    const auto place = [&](int b, StmtPtr s) { B[b].st.push_back(std::move(s)); };
    const auto plus = [&](int loc, i64 by) { return by ? mkBin(Op::Add, mkVar(loc, ptr), mkConst((u64)by, ptr), ptr) : mkVar(loc, ptr); };
    const auto shift = [](const ExprPtr& e, int loc) -> std::optional<i64> {
        if (e->k == EK::Var && e->var == loc) return 0;
        if (e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub) && e->a[0]->k == EK::Var && e->a[0]->var == loc && e->a[1]->k == EK::Const)
            return signedOf(e->a[1]->imm, e->w) * (e->op == Op::Add ? 1 : -1);
        return std::nullopt;
    };
    const auto framed4 = [&](const ExprPtr& a, i64 off) { const auto by = a ? shift(a, kRbp) : std::nullopt; return by && *by == off; };

    const i32 slot = all->state, own = slot + 4;
    std::optional<i64> level;
    if (old) {
        std::optional<i64> now;
        for (const auto& s : B[entry_].st) {
            if (s->k == SK::Store && now && (framed4(s->addr, slot - 12) || framed4(s->addr, slot - 20))) if (const auto by = shift(s->e, kRsp)) level = *now + *by;
            if (s->k == SK::Store && !level && now && framed4(s->addr, slot)) level = *now;
            if (s->k != SK::Assign) continue;
            if (s->def == kRbp) { const auto by = shift(s->e, kRsp); now = by ? std::optional<i64>(-*by) : std::nullopt; }
            else if (s->def == kRsp && now) { const auto by = shift(s->e, kRsp); now = by ? std::optional<i64>(*now + *by) : std::nullopt; }
        }
        for (const int b : back) {
            const size_t had = B[b].st.size();
            const VA ea = B[b].st.empty() ? B[b].start : B[b].st.back()->ea;
            std::erase_if(B[b].st, [](const StmtPtr& s) { return s->k == SK::Assign && s->def == kRbp && s->e->k == EK::Load; });
            if (own && B[b].st.size() != had) place(b, assignStmt(kRbp, plus(kRbp, own), ea));
            if (level) place(b, assignStmt(kRsp, plus(kRbp, *level - own), ea));
        }
    }

    std::function<void(const analysis::Guarded&, int, int)> collect = [&](const analysis::Guarded& in, int owner, int depth) {
        const auto ownerOf = [&](const analysis::Guard& g) {
            if ((!g.funclet && !g.destroys) || g.ranges.empty()) return -1;
            if (g.cleanup) for (const auto& r : g.ranges) if (const auto* o = prog.functionContaining(img.rvaToVA(r.first)); o && o->entry == img.rvaToVA(in.fn)) return -1;
            const analysis::Function* f = prog.functionContaining(img.rvaToVA(g.ranges[0].first));
            if (!f || f->entry == img.rvaToVA(in.fn)) return -1;
            for (size_t k = 0; k < in.tries.size(); ++k) if (&in.tries[k] != &g && in.tries[k].funclet && !in.tries[k].cleanup && img.rvaToVA(in.tries[k].handler) == f->entry) return (int)k;
            return -1;
        };
        for (size_t i = 0; i < in.tries.size() && traps.size() < 512 && depth < 8;) {
            size_t end = i + 1;
            while (end < in.tries.size() && in.tries[end].cpp && in.tries[i].cpp && in.tries[end].block == in.tries[i].block) ++end;
            if (ownerOf(in.tries[i]) != owner) { i = end; continue; }
            std::vector<std::pair<size_t, size_t>> kids;
            for (size_t k = i; k < end; ++k) {
                const analysis::Guard& g = in.tries[k];
                const analysis::Function* inner = g.funclet ? prog.function(img.rvaToVA(g.handler)) : nullptr;
                const size_t from = traps.size();
                if (g.funclet && !g.cleanup) collect(in, (int)k, depth + 1);
                if (const analysis::Guarded* more = inner && inner != &fn && (x64 || !g.cleanup) ? guardsOf(*inner) : nullptr; more && more != &in && !(more->info && more->info == in.info)) collect(*more, -1, depth + 1);
                kids.push_back({from, traps.size()});
            }
            for (size_t k = i; k < end; ++k) {
                for (size_t c = kids[k - i].first; c < kids[k - i].second; ++c) if (traps[c].parent < 0) traps[c].parent = (int)traps.size();
                traps.emplace_back().guard = &in.tries[k];
            }
            i = end;
        }
    };
    collect(*all, -1, 0);
    lift_ = all->frameReg == kRbp ? all->frameOff : 0;
    const int count = (int)traps.size();

    std::vector<std::vector<int>> around(count);
    if (posix) for (int g = 0; g < count; ++g) around[g] = traps[g].around;
    for (int g = posix ? 0 : count; g-- > 0;) {
        const analysis::Guard& in = *traps[g].guard;
        for (int k = g + 1; k < count; ++k) {
            const analysis::Guard& out = *traps[k].guard;
            if (traps[k].parent != traps[g].parent || (out.block == in.block && out.cpp)) continue;
            bool holds = !in.ranges.empty();
            for (const auto& r : in.ranges) {
                bool any = false;
                for (const auto& [from, to] : out.ranges) any |= r.first >= from && r.first < to;
                holds &= any;
            }
            if (holds) around[g].push_back(k);
        }
        if (traps[g].parent >= 0) for (const int k : around[traps[g].parent]) around[g].push_back(k);
        traps[g].around = around[g];
    }

    std::vector<int> within(B.size(), -1);
    std::vector<std::pair<int, int>> closers;
    for (const int b : back) closers.push_back({b, -2});
    for (const int b : padCloses_) closers.push_back({b, -2});
    for (const auto& [b, g] : padStops_) { within.resize(B.size(), -1); within[b] = g; }
    std::unordered_map<int, std::unordered_map<VA, int>> rooms;
    size_t copied = 0;
    for (int g0 = posix ? 0 : count; g0-- > 0;) {
        const analysis::Guard& g = *traps[g0].guard;
        const VA ea = img.rvaToVA(g.handler);
        const analysis::Function* inner = g.funclet ? prog.function(ea) : nullptr;
        if (g.destroys ? false : g.funclet ? !inner || !inner->switches.empty() || inner->insns.size() > 4000 : !at.count(ea)) continue;
        if (inner && (copied += inner->insns.size()) > 40000) continue;
        const int p = newBlock(g.destroys ? 0 : ea);
        within.resize(B.size(), g0);
        B[p].term = T::Next;
        if (!x64 && level) place(p, assignStmt(kRsp, plus(kRbp, *level), ea));
        if (!x64 && own) place(p, assignStmt(kRbp, plus(kRbp, own), ea));
        if (g.cleanup) {
            const size_t first = B.size();
            const VA from = g.destroys ? 0 : ea;
            if (x64) place(p, assignStmt(kRdx, all->frameReg >= 0 ? plus(all->frameReg, -(i64)all->frameOff) : mkVar(traps[g0].parent >= 0 ? kRbp : kRsp, ptr), from));
            if (x64 && !g.cpp) place(p, assignStmt(kRcx, mkIntrin("AbnormalTermination", {}, 4), from));
            place(p, assignStmt(kRsp, plus(kRsp, -kAside), from));
            B[p].apart = B[p].clean = true;
            traps[g0].handler = p;
            if (g.destroys) {
                ExprPtr self = plus(kRdx, g.object);
                if (g.pointed) self = mkLoad(self, ptr);
                place(p, assignStmt(kRcx, self, from));
                auto s = stmt(SK::Call, from);
                auto c = std::make_shared<Expr>();
                c->k = EK::Call;
                c->w = (u8)ptr;
                c->target = img.rvaToVA(g.destroys);
                for (int hop = 0; hop < 4 && !prog.function(c->target) && img.vaInImage(c->target, 5); ++hop) {
                    const u8* code = img.ptrFromVA(c->target);
                    if (*code != 0xE9 && *code != 0xEB) break;
                    i32 by = (i8)code[1];
                    if (*code == 0xE9) std::memcpy(&by, code + 1, 4);
                    c->target += (*code == 0xE9 ? 5 : 2) + (i64)by;
                }
                s->e = c;
                s->def = kRax;
                for (int r = 1; r < 32; ++r) if (abi.scratch >> r & 1) s->clob.push_back(r);
                s->clob.push_back(kFlags);
                prepareCall(*s);
                place(p, std::move(s));
                place(p, resumeStmt());
                B[p].term = T::Stop;
                B[p].resumes = true;
                traps[g0].ends.push_back(p);
                continue;
            }
            std::unordered_map<VA, int> inside;
            for (const auto& b : inner->blocks) inside[b.start] = newBlock(b.start);
            Lifter lifter(prog, *inner, [this] { return nLocs_++; });
            const bool floats = floatRet_;
            emit(*inner, lifter, std::vector<char>(inner->blocks.size(), 1), inside, {});
            floatRet_ = floats;
            for (size_t b = first; b < B.size(); ++b) {
                B[b].apart = B[b].clean = true;
                if (B[b].term != T::Ret) continue;
                if (!B[b].st.empty() && B[b].st.back()->k == SK::Ret) B[b].st.pop_back();
                place((int)b, resumeStmt());
                B[b].term = T::Stop;
                B[b].resumes = true;
                traps[g0].ends.push_back((int)b);
            }
            for (const auto& s : B[inside.at(inner->entry)].st) {
                const auto by = s->k == SK::Store && s->e->k == EK::Var && (s->e->var == kRdx || s->e->var == kRcx) ? shift(s->addr, kRsp) : std::nullopt;
                if (by && (*by == 16 || *by == 8)) s->dead = true;
                if (s->k != SK::Store) break;
            }
            if (x64) {
                u32 set = 0;
                for (size_t b = first; b < B.size(); ++b) for (const auto& s : B[b].st) if (s->k == SK::Assign && s->def >= 0 && s->def < 16) set |= 1u << s->def;
                set &= ~abi.scratch & ~(1u << kRsp) & 0xFFFF;
                u32 fresh = set;
                for (const auto& s : B[inside.at(inner->entry)].st) {
                    if (s->def >= 0 && s->def < 16) fresh &= ~(1u << s->def);
                    if (s->k == SK::Store && s->e->k == EK::Var && s->e->var < 16 && (fresh >> s->e->var & 1) && shift(s->addr, kRsp)) s->dead = true;
                }
                for (int r = 0; r < 16; ++r) {
                    if (!(set >> r & 1)) continue;
                    const int held = nLocs_++;
                    asides_.insert(held);
                    place(p, assignStmt(held, mkVar(r, 8), from));
                    for (size_t b = first; b < B.size(); ++b) if (B[b].resumes) B[b].st.insert(B[b].st.end() - 1, assignStmt(r, mkVar(held, 8), 0));
                }
            }
            within.resize(B.size(), g0);
            link(p, inside.at(inner->entry));
            continue;
        }
        if (!g.cpp) {
            place(p, assignStmt(kRax, mkIntrin("_exception_code", {}, 4), ea));
            link(p, at[ea]);
            traps[g0].handler = p;
            continue;
        }
        const int base = !x64 ? (int)kRbp : g.funclet ? (int)kRdx : (int)kRsp;
        if (g.funclet) place(p, assignStmt(kRdx, all->frameReg >= 0 ? plus(all->frameReg, -(i64)all->frameOff) : mkVar(traps[g0].parent >= 0 ? kRbp : kRsp, ptr), ea));
        if (g.object) {
            std::string kind;
            for (u32 r = g.type ? g.type + 2 * ptr : 0; r && img.ptrFromRVA(r) && *img.ptrFromRVA(r) && kind.size() < 512; ++r) kind += (char)*img.ptrFromRVA(r);
            const char c = kind.size() > 1 ? kind[1] : 0;
            const int w = (g.adjectives & 8) || c == 'P' || c == 'Q' ? ptr : c == 'D' || c == 'C' || c == 'E' ? 1 : c == 'F' || c == 'G' ? 2 : c == 'H' || c == 'I' || c == 'J' || c == 'K' || c == 'M' || c == 'W' ? 4 : c == 'N' || c == 'O' || c == '_' ? 8 : 0;
            auto s = stmt(w ? SK::Store : SK::Call, ea);
            if (w) { s->w = w; s->addr = plus(base, g.object); s->e = mkIntrin("__caught", {}, w, c == 'M' || c == 'N'); }
            else s->e = mkIntrin("__caught", {plus(base, g.object)}, ptr);
            place(p, std::move(s));
        }
        if (!g.funclet) {
            link(p, at[ea]);
            traps[g0].handler = p;
            continue;
        }
        place(p, assignStmt(kRsp, plus(kRsp, -kAside), ea));
        std::unordered_map<VA, int> inside;
        const size_t first = B.size();
        for (const auto& b : inner->blocks) inside[b.start] = newBlock(b.start);
        Lifter lifter(prog, *inner, [this] { return nLocs_++; });
        std::vector<std::pair<int, std::vector<std::pair<u64, int>>>> picks;
        emit(*inner, lifter, std::vector<char>(inner->blocks.size(), 1), inside, [&](int b, VA at2) {
            std::vector<std::pair<u64, int>> to;
            for (size_t i = 0; i < g.resume.size(); ++i)
            {
                const VA there = img.rvaToVA(g.resume[i]);
                const auto room = rooms.find(traps[g0].parent);
                const auto near = room != rooms.end() ? room->second.find(there) : at.end();
                const auto it = room != rooms.end() && near != room->second.end() ? near : at.find(there);
                if (it != at.end()) to.push_back({g.counted ? i : it->first, it->second});
            }
            if (all->frameReg == kRbp || traps[g0].parent >= 0)
                std::erase_if(B[b].st, [](const StmtPtr& s) { return s->k == SK::Assign && s->def == kRbp && s->e->k == EK::Load; });
            place(b, assignStmt(kRsp, plus(kRsp, kAside), at2));
            if (to.empty()) { B[b].term = T::Stop; return true; }
            B[b].term = T::Next;
            closers.push_back({b, g0});
            if (to.size() == 1) {
                std::erase_if(B[b].st, [](const StmtPtr& s) { return s->k == SK::Assign && s->def == kRax && s->e->k == EK::Const && s->e->isAddr; });
                link(b, to[0].second);
            }
            else picks.push_back({b, std::move(to)});
            return true;
        });
        const auto value = [&](int b) -> std::optional<u64> {
            for (int hop = 0; hop < 16; ++hop) {
                for (size_t k = B[b].st.size(); k-- > 0;) {
                    const Stmt& s = *B[b].st[k];
                    if (s.k == SK::Assign && s.def == kRax) return s.e->k == EK::Const ? std::optional<u64>(g.counted ? s.e->imm & 0xFFFFFFFF : s.e->imm) : std::nullopt;
                    if (s.def == kRax || std::find(s.clob.begin(), s.clob.end(), (int)kRax) != s.clob.end()) return std::nullopt;
                }
                if (B[b].pred.size() != 1) return std::nullopt;
                b = B[b].pred[0];
            }
            return std::nullopt;
        };
        for (auto& [b, to] : picks) {
            const auto aim = [&](u64 v) { for (const auto& [key, t] : to) if (key == v) return t; return to.back().second; };
            bool sets = false;
            for (const auto& s : B[b].st) sets |= s->def == kRax || s->k == SK::Call;
            if (const auto v = value(b)) { link(b, aim(*v)); continue; }
            if (!sets)
                for (const int q : std::vector<int>(B[b].pred)) {
                    const auto v = value(q);
                    if (!v || B[q].term == T::Switch || std::count(B[q].succ.begin(), B[q].succ.end(), b) != 1) continue;
                    const int n = newBlock(B[b].start);
                    for (const auto& s : B[b].st) {
                        auto c = std::make_unique<Stmt>(*s);
                        c->e = clone(s->e);
                        c->addr = clone(s->addr);
                        place(n, std::move(c));
                    }
                    std::replace(B[q].succ.begin(), B[q].succ.end(), b, n);
                    B[n].pred.push_back(q);
                    B[n].term = T::Next;
                    B[b].pred.erase(std::find(B[b].pred.begin(), B[b].pred.end(), q));
                    link(n, aim(*v));
                    closers.push_back({n, g0});
                }
            if (B[b].pred.empty() && b != inside.at(inner->entry)) { B[b].term = T::Stop; continue; }
            int cur = b;
            for (size_t i = 0; i + 1 < to.size(); ++i) {
                auto br = stmt(SK::Branch, B[b].st.back()->ea);
                br->e = mkBin(Op::Eq, mkVar(kRax, g.counted ? 4 : ptr), mkConst(to[i].first, g.counted ? 4 : ptr, !g.counted), 1);
                const VA ea2 = br->ea;
                place(cur, std::move(br));
                B[cur].term = T::Branch;
                const int next = newBlock(ea2);
                link(cur, to[i].second);
                link(cur, next);
                cur = next;
                closers.push_back({next, g0});
            }
            B[cur].term = T::Next;
            link(cur, to.back().second);
        }
        for (size_t b = first; b < B.size(); ++b) B[b].apart = true;
        for (const auto& s : B[inside.at(inner->entry)].st) {
            const auto by = s->k == SK::Store && s->e->k == EK::Var && s->e->var == kRdx ? shift(s->addr, kRsp) : std::nullopt;
            if (by && *by == 16) s->dead = true;
            if (s->k != SK::Store) break;
        }
        within.resize(B.size(), g0);
        B[p].apart = true;
        link(p, inside.at(inner->entry));
        traps[g0].handler = p;
        at.insert(inside.begin(), inside.end());
        rooms[g0] = std::move(inside);
    }

    struct Known { std::array<i32, 16> v{}; u32 on = 0; };
    const auto learn = [&](const Stmt& s, Known& k) {
        for (int c : s.clob) if (c < 16) k.on &= ~(1u << c);
        if (s.def < 0 || s.def >= 16) return;
        const Expr* e = s.k == SK::Assign ? s.e.get() : nullptr;
        if (e && e->k == EK::Const && !e->isAddr) { k.v[s.def] = (i32)e->imm; k.on |= 1u << s.def; }
        else if (e && e->k == EK::Var && e->var < 16 && k.on >> e->var & 1) { k.v[s.def] = k.v[e->var]; k.on |= 1u << s.def; }
        else if (e && e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub) && e->a[0]->k == EK::Var && e->a[0]->var < 16 && k.on >> e->a[0]->var & 1 && e->a[1]->k == EK::Const) {
            const u32 by = (u32)e->a[1]->imm, old = (u32)k.v[e->a[0]->var];
            k.v[s.def] = (i32)(e->op == Op::Add ? old + by : old - by);
            k.on |= 1u << s.def;
        }
        else k.on &= ~(1u << s.def);
    };
    const auto stateOf = [&](const Stmt& s, i32 now, const Known& k) {
        if (s.k != SK::Store || !framed4(s.addr, slot)) return now;
        const Expr& e = *s.e;
        if (e.k == EK::Var && e.var < 16 && k.on >> e.var & 1) return s.w == 1 ? (i32)((now & ~0xFF) | (k.v[e.var] & 0xFF)) : k.v[e.var];
        if (e.k == EK::Const) return s.w == 1 ? (i32)((now & ~0xFF) | (e.imm & 0xFF)) : (i32)e.imm;
        if (e.k == EK::Bin && e.op == Op::And && e.a[1]->k == EK::Const && !e.a[1]->imm) return 0;
        return -1;
    };
    int blocks = 0;
    std::vector<i32> state;
    std::vector<Known> regs;
    const auto follow = [&] {
        blocks = (int)B.size();
        state.assign(blocks, -1);
        regs.assign(old ? blocks : 0, {});
        if (!old) return;
        std::vector<char> seen(blocks, 0);
        std::vector<int> todo{0};
        seen[0] = 1;
        for (const Trap& t : traps) if (t.handler >= 0 && !std::exchange(seen[t.handler], 1)) { state[t.handler] = t.guard->within; todo.push_back(t.handler); }
        while (!todo.empty()) {
            const int b = todo.back();
            todo.pop_back();
            i32 now = state[b];
            Known k = regs[b];
            for (const auto& s : B[b].st) { now = stateOf(*s, now, k); learn(*s, k); }
            for (int t : B[b].succ) {
                if (!std::exchange(seen[t], 1)) { state[t] = now; regs[t] = k; todo.push_back(t); continue; }
                u32 on = regs[t].on & k.on;
                for (int r = 0; r < 16; ++r) if ((on >> r & 1) && regs[t].v[r] != k.v[r]) on &= ~(1u << r);
                if (on != regs[t].on) { regs[t].on = on; todo.push_back(t); }
            }
        }
    };
    follow();
    const auto setOf = [&](VA ea, i32 now, int home) {
        std::vector<int> in;
        const u32 rva = (u32)img.vaToRVA(ea);
        for (int g = 0; g < count; ++g) {
            if (traps[g].handler < 0) continue;
            bool hit = home >= 0 && std::find(around[home].begin(), around[home].end(), g) != around[home].end();
            for (const auto& [from, to] : traps[g].guard->ranges) hit |= rva >= from && rva < to;
            for (const auto& [low, high] : traps[g].guard->states) hit |= now >= low && now <= high;
            if (hit) in.push_back(g);
        }
        return in;
    };
    bool framed = old;
    for (const auto& s : B[entry_].st) if (s->k == SK::Assign && s->def == kRbp) walk(s->e, [&](const ExprPtr& e) { framed |= e->k == EK::Var && e->var == kRsp; });
    const auto stacked = [&](const ExprPtr& a) {
        const Expr* e = a.get();
        if (e->k == EK::Bin && e->op == Op::Add && e->a[1]->k == EK::Const) e = e->a[0].get();
        return e->k == EK::Var && (e->var == kRsp || (framed && e->var == kRbp));
    };
    const auto faulty = [&](const Stmt& s) {
        bool any = s.k == SK::Call || (s.k == SK::Store && !stacked(s.addr));
        const auto look = [&](const ExprPtr& e) { any |= e->k == EK::Load && !stacked(e->a[0]); };
        walk(s.e, look);
        walk(s.addr, look);
        return any;
    };
    struct Reach { int g; size_t from, to; };
    std::unordered_map<int, std::vector<Reach>> reach;
    std::set<const Stmt*> gone;
    const auto membersOf = [&](int b, size_t i, VA ea, i32 now) {
        std::vector<int> in = setOf(ea, now, within[b]);
        if (const auto it = reach.find(b); it != reach.end()) for (const Reach& r : it->second) if (i >= r.from && i <= r.to && std::find(in.begin(), in.end(), r.g) == in.end()) in.push_back(r.g);
        std::sort(in.begin(), in.end());
        return in;
    };
    if (unwinds_ && std::any_of(traps.begin(), traps.end(), [](const Trap& t) { return t.handler >= 0 && t.guard->cleanup && !t.guard->cpp; })) {
        within.resize(B.size(), -1);
        std::vector<std::vector<std::vector<int>>> sets(blocks);
        for (int b = 0; b < blocks; ++b) {
            i32 now = state[b];
            Known k = old ? regs[b] : Known{};
            for (const auto& s : B[b].st) { sets[b].push_back(setOf(s->ea, now, within[b])); if (old) { now = stateOf(*s, now, k); learn(*s, k); } }
        }
        const auto unwinder = [&](const Stmt& s) {
            const Expr& c = *s.e;
            const analysis::Function* f = c.target ? prog.function(c.target) : nullptr;
            const VA slot = f && f->thunk ? f->slot : c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const ? c.tgt->a[0]->imm : 0;
            const char* import = slot ? prog.importName(slot) : nullptr;
            return (import ? std::string(import) : c.target ? prog.nameForVA(c.target) : std::string()).find("_local_unwind") != std::string::npos;
        };
        struct Site { int b; size_t i; int g; };
        std::vector<Site> sites;
        for (int b = 0; b < blocks; ++b)
            for (size_t i = 0; i < B[b].st.size(); ++i) {
                const Stmt& s = *B[b].st[i];
                if (s.k != SK::Call || s.e->k != EK::Call) continue;
                bool leaves = unwinder(s);
                if (!leaves && x64 && s.e->target)
                    for (size_t k = i; k-- > 0;) {
                        const Stmt& w = *B[b].st[k];
                        if (w.k == SK::Call) break;
                        if (w.def != kRdx) continue;
                        leaves = w.k == SK::Assign && w.e->k == EK::Const && w.e->imm != fn.entry && std::any_of(fn.blocks.begin(), fn.blocks.end(), [&](const auto& x) { return w.e->imm >= x.start && w.e->imm < x.end; });
                        break;
                    }
                if (!s.e->target && !leaves) continue;
                for (int g = 0; g < count; ++g) {
                    const Trap& t = traps[g];
                    if (t.handler < 0 || !t.guard->cleanup || t.guard->cpp || within[b] == g) continue;
                    const analysis::Function* f = prog.function(img.rvaToVA(t.guard->handler));
                    bool mine = false;
                    if (leaves) mine = std::find(sets[b][i].begin(), sets[b][i].end(), g) != sets[b][i].end();
                    else for (const auto& x : f->blocks) mine |= s.e->target >= x.start && s.e->target < x.end;
                    if (mine) sites.push_back({b, i, leaves ? -1 - g : g});
                }
            }
        for (Site& site : sites) {
            if (site.g < 0) {
                Block& x = B[site.b];
                if (!x64) { gone.insert(x.st[site.i].get()); continue; }
                Stmt& leave = *x.st[site.i];
                if (leave.e->k != EK::Call) continue;
                const ExprPtr was = std::exchange(leave.e, mkIntrin("_local_unwind", {}, 0));
                for (size_t k = site.i; k-- > 0;) {
                    const Stmt& w = *x.st[k];
                    if (w.def != kRdx) continue;
                    const auto to = w.k == SK::Assign && w.e->k == EK::Const ? at.find(w.e->imm) : at.end();
                    if (to == at.end()) {
                        size_t next = site.i + 1;
                        while (next < x.st.size() && x.st[next]->ea != w.e->imm) ++next;
                        if (w.k != SK::Assign || w.e->k != EK::Const || next == x.st.size()) { leave.e = was; break; }
                        for (size_t j = site.i + 1; j < next; ++j) gone.insert(x.st[j].get());
                        break;
                    }
                    for (const int t : x.succ) if (const auto p = std::find(B[t].pred.begin(), B[t].pred.end(), site.b); p != B[t].pred.end()) B[t].pred.erase(p);
                    x.succ.clear();
                    x.cases.clear();
                    x.other = -1;
                    x.st.resize(site.i + 1);
                    sets[site.b].resize(site.i + 1);
                    x.term = T::Next;
                    link(site.b, to->second);
                    break;
                }
                continue;
            }
            if (site.i >= B[site.b].st.size()) continue;
            std::unordered_map<int, std::vector<Reach>> more;
            const std::function<bool(int, size_t, int)> climb = [&](int b, size_t i, int hops) {
                for (size_t k = i; k-- > 0;) {
                    if (std::find(sets[b][k].begin(), sets[b][k].end(), site.g) != sets[b][k].end()) { more[b].push_back({site.g, k + 1, i}); return true; }
                    if (faulty(*B[b].st[k]) && !stacked(B[b].st[k]->addr ? B[b].st[k]->addr : mkConst(0, 4))) return false;
                }
                more[b].push_back({site.g, 0, i});
                if (hops >= 6 || B[b].pred.empty()) return false;
                for (const int p : B[b].pred) {
                    if (B[p].st.empty() || !climb(p, B[p].st.size(), hops + 1)) return false;
                }
                return true;
            };
            if (!climb(site.b, site.i, 0)) continue;
            more[site.b].push_back({site.g, site.i, site.i});
            for (auto& [b, all] : more) reach[b].insert(reach[b].end(), all.begin(), all.end());
            gone.insert(B[site.b].st[site.i].get());
            Trap& t = traps[site.g];
            if (std::exchange(t.called, true)) continue;
            const int land = newBlock(B[site.b].st[site.i]->ea);
            Block &from = B[site.b], &to = B[land];
            to.apart = from.apart;
            to.joint = true;
            for (size_t k = site.i + 1; k < from.st.size(); ++k) to.st.push_back(std::move(from.st[k]));
            from.st.resize(site.i + 1);
            to.term = from.term;
            to.succ = std::move(from.succ);
            to.cases = std::move(from.cases);
            to.other = std::exchange(from.other, -1);
            from.succ.clear();
            from.cases.clear();
            from.term = T::Next;
            for (const int x : to.succ) std::replace(B[x].pred.begin(), B[x].pred.end(), site.b, land);
            within.resize(B.size(), within[site.b]);
            link(site.b, land);
            sets.push_back({sets[site.b].begin() + (ptrdiff_t)site.i + 1, sets[site.b].end()});
            for (Site& later : sites) if (later.b == site.b && later.i > site.i) { later.b = land; later.i -= site.i + 1; }
            for (const int e : t.ends) { B[e].term = T::Next; B[e].resumes = false; link(e, land); closers.push_back({e, site.g}); }
        }
        follow();
    }
    const auto lasting = [&](const Stmt& s) { return s.k == SK::Store || (s.k == SK::Assign && s.def >= 0 && s.def < 16 && s.def != kRsp && !(abi.scratch >> s.def & 1)); };

    closes_.assign(B.size(), -1);
    for (const auto& [b, g] : closers) closes_[b] = g;
    std::unordered_map<VA, char> calm;
    if (unwinds_)
        for (const Trap& t : traps) {
            if (!t.guard->cleanup || !t.guard->cpp) continue;
            if (t.guard->destroys) { calm[img.rvaToVA(t.guard->destroys)] = 1; if (t.handler >= 0) for (const auto& s : B[t.handler].st) if (s->k == SK::Call && s->e->target) calm[s->e->target] = 1; continue; }
            const analysis::Function* f = prog.function(img.rvaToVA(t.guard->handler));
            if (!f) continue;
            for (const auto& in : f->insns) if ((in.isCall() || in.isUncondJump()) && in.hasTarget && !f->block(in.target)) calm[in.target] = 1;
        }
    const std::function<bool(VA, int)> quiet = [&](VA target, int depth) {
        const analysis::Function* f = prog.function(target);
        if (!f || f->thunk || depth > 3 || f->insns.size() > 4000) return false;
        if (const auto it = calm.find(target); it != calm.end()) return it->second == 1;
        if (unwinds_ && analysis::neverThrows(img, (u32)img.vaToRVA(target), endOf(img, *f))) { calm[target] = 1; return true; }
        calm[target] = 2;
        for (const auto& in : f->insns) {
            const bool leaves = in.isCall() || (in.isUncondJump() && !(in.hasTarget && f->block(in.target)) && !f->switchAt(in.address));
            if (leaves && !(in.hasTarget && quiet(in.target, depth + 1))) return false;
        }
        calm[target] = 1;
        return true;
    };
    const auto hushed = [&](VA ea) {
        if (!posix || !ea) return false;
        const u32 rva = (u32)img.vaToRVA(ea);
        auto it = std::upper_bound(covered_.begin(), covered_.end(), std::pair<u32, u32>(rva, ~0u));
        for (int k = 0; k < 4 && it != covered_.begin(); ++k) if (rva < (--it)->second) return false;
        return true;
    };
    const auto calling = [&](const Stmt& s) { return isResume(s) || (s.k == SK::Call && s.e->k == EK::Call && !hushed(s.ea) && !(s.e->target && quiet(s.e->target, 0))); };
    std::vector<std::vector<int>> holds(B.size());
    std::vector<char> calls(B.size(), 0), faults(B.size(), 0);
    within.resize(B.size(), -1);
    std::vector<std::map<int, size_t>> lastThrow(unwinds_ ? blocks : 0);
    std::vector<std::set<int>> throwsOn(unwinds_ ? blocks : 0);
    if (unwinds_) {
        std::vector<std::set<int>> tail(blocks), through(blocks);
        std::vector<std::pair<int, int>> todo;
        for (int b = 0; b < blocks; ++b) {
            i32 now = state[b];
            Known k = old ? regs[b] : Known{};
            VA before = 0;
            i32 last = now;
            std::vector<int> in;
            if (B[b].st.empty()) in = membersOf(b, 0, B[b].start, now);
            for (const int g : in) if (traps[g].guard->cleanup) { tail[b].insert(g); through[b].insert(g); }
            for (size_t i = 0; i < B[b].st.size(); ++i) {
                const Stmt& s = *B[b].st[i];
                if (!i || s.ea != before || now != last || reach.count(b)) {
                    in = membersOf(b, i, s.ea, now);
                    std::set<int> has;
                    for (const int g : in) if (traps[g].guard->cleanup) has.insert(g);
                    if (!i) through[b] = has; else std::erase_if(through[b], [&](int g) { return !has.count(g); });
                    tail[b] = std::move(has);
                }
                before = s.ea;
                last = now;
                if (!in.empty() && faulty(s) && !named(s, "__writefsdword")) {
                    const bool call = calling(s);
                    for (const int g : in) if (traps[g].guard->cleanup && (call || !traps[g].guard->cpp)) { lastThrow[b][g] = i; if (through[b].erase(g)) todo.push_back({b, g}); }
                }
                if (old) { now = stateOf(s, now, k); learn(s, k); }
            }
        }
        while (!todo.empty()) {
            const auto [b, g] = todo.back();
            todo.pop_back();
            for (const int p : B[b].pred) if (tail[p].count(g) && throwsOn[p].insert(g).second && through[p].count(g)) todo.push_back({p, g});
        }
    }
    for (int b = 0; b < blocks; ++b) {
        if (B[b].st.empty()) { holds[b] = membersOf(b, 0, B[b].start, state[b]); if (unwinds_) std::erase_if(holds[b], [&](int g) { return traps[g].guard->cleanup && !throwsOn[b].count(g); }); continue; }
        std::vector<StmtPtr> list = std::move(B[b].st);
        const T term = B[b].term;
        const std::vector<int> succ = std::move(B[b].succ);
        auto cases = std::move(B[b].cases);
        const int other = B[b].other;
        const bool apart = B[b].apart;
        B[b].st.clear();
        B[b].succ.clear();
        B[b].cases.clear();
        B[b].term = T::Next;
        int cur = b;
        i32 now = state[b];
        Known k = old ? regs[b] : Known{};
        std::vector<int> set;
        bool dirty = true;
        const auto split = [&](VA ea) {
            const int n = newBlock(ea);
            B[n].term = T::Next;
            B[n].apart = apart;
            B[n].clean = B[b].clean;
            B[n].closes = B[b].closes;
            within.resize(B.size(), -1);
            within[n] = within[b];
            holds.resize(B.size());
            calls.resize(B.size(), 0);
            faults.resize(B.size(), 0);
            link(cur, n);
            return n;
        };
        VA before = 0;
        i32 last = now;
        std::vector<int> in, wide;
        for (size_t i = 0; i < list.size(); ++i) {
            const Stmt& s = *list[i];
            if (!i || s.ea != before || now != last || reach.count(b)) in = wide = membersOf(b, i, s.ea, now);
            before = s.ea;
            last = now;
            if (unwinds_) {
                in = wide;
                std::erase_if(in, [&](int g) {
                    if (!traps[g].guard->cleanup || throwsOn[b].count(g)) return false;
                    const auto it = lastThrow[b].find(g);
                    return it == lastThrow[b].end() || i > it->second;
                });
            }
            bool cookie = false;
            if (s.k == SK::Call && s.e->k == EK::Call && s.e->target)
                for (size_t n = B[cur].st.size(), k = n; k-- > 0 && k + 5 > n;) {
                    const Stmt& w = *B[cur].st[k];
                    if (w.k != SK::Assign || w.def != kRcx) continue;
                    const Expr& x = *w.e;
                    cookie = x.k == EK::Bin && x.op == Op::Xor && ((x.a[0]->k == EK::Var && (x.a[0]->var == kRsp || x.a[0]->var == kRbp)) || (x.a[1]->k == EK::Var && (x.a[1]->var == kRsp || x.a[1]->var == kRbp)));
                    break;
                }
            if (cookie) in = set;
            const bool changes = in != set || (!i && B[b].start == s.ea);
            if (in != set && !B[cur].st.empty()) { cur = split(s.ea); dirty = true; }
            if (changes && !in.empty()) {
                bool first = old && i > 0;
                for (const int g : in) for (const auto& [from, to] : traps[g].guard->ranges) first |= from == (u32)img.vaToRVA(s.ea);
                if (first) { starts_.resize(B.size(), 0); starts_[cur] = 1; }
            }
            holds[cur] = set = in;
            const bool call = isResume(s) || (s.k == SK::Call && s.e->k == EK::Call && !cookie && !hushed(s.ea) && !(s.e->target && quiet(s.e->target, 0))), fault = !cookie && faulty(s);
            if (call) calls[cur] = 1;
            if (fault) faults[cur] = 1;
            if (!set.empty() && dirty && fault) {
                bool any = false;
                for (const int g : set) {
                    if (traps[g].guard->cpp && !call) continue;
                    auto br = stmt(SK::Branch, s.ea);
                    br->e = mkIntrin("__throws", {}, 1);
                    B[cur].st.push_back(std::move(br));
                    B[cur].term = T::Branch;
                    if (call) calls[cur] = 1;
                    faults[cur] = 1;
                    B[cur].resumes = isResume(s);
                    const int n = split(s.ea);
                    link(cur, traps[g].handler);
                    holds[n] = set;
                    calls[n] = call;
                    faults[n] = fault;
                    cur = n;
                    any = true;
                    if (traps[g].guard->cleanup) break;
                }
                if (any) dirty = false;
            }
            dirty |= lasting(s);
            if (old) { now = stateOf(s, now, k); learn(s, k); }
            if (gone.count(&s)) continue;
            B[cur].st.push_back(std::move(list[i]));
        }
        B[cur].term = term;
        B[cur].cases = std::move(cases);
        B[cur].other = other;
        B[cur].succ = succ;
        if (cur != b) {
            for (int t : succ) for (int& p : B[t].pred) if (p == b) { p = cur; break; }
            closes_.resize(B.size(), -1);
            std::swap(closes_[b], closes_[cur]);
        }
    }

    if (old) {
        bool read = false;
        for (size_t b = 0; b < B.size(); ++b)
            for (auto& s : B[b].st) {
                if (s->k == SK::Store && framed4(s->addr, slot)) s->dead = true;
                if (s->k == SK::Store && shift(s->e, kRsp) && (framed4(s->addr, slot - 20) || framed4(s->addr, slot - 12))) s->dead = true;
                if (named(*s, "__writefsdword") && s->e->a[0]->k == EK::Const && !s->e->a[0]->imm) s->dead = true;
                if (s->k == SK::Assign && s->def == kRsp && s->e->k == EK::Load && (framed4(s->e->a[0], slot - 20) || framed4(s->e->a[0], slot - 12) || framed4(s->e->a[0], slot - 20 - own) || framed4(s->e->a[0], slot - 12 - own))) s->dead = true;
                if (s->k == SK::Store && (u32)img.vaToRVA(s->ea) == all->anchor) s->dead = true;
                if (s->k == SK::Store && (framed4(s->addr, slot - 4) || framed4(s->addr, slot - 8)) && (s->e->k == EK::Const || (s->e->k == EK::Var && read))) s->dead = true;
                if (s->k == SK::Assign && named(*s, "__readfsdword") && s->e->a[0]->k == EK::Const && !s->e->a[0]->imm) read = true;
            }
        std::optional<i64> depth = 0;
        std::unordered_map<int, int> links;
        std::vector<std::pair<i64, Stmt*>> slots;
        std::optional<i64> frame;
        for (int b = entry_, hop = 0; hop < 64 && b >= 0; ++hop) {
            for (auto& s : B[b].st) {
                if (s->k == SK::Assign && s->def == kRsp) { const auto by = shift(s->e, kRsp); depth = depth && by ? std::optional<i64>(*depth + *by) : std::nullopt; }
                else if (s->k == SK::Assign && s->def == kRbp) { if (const auto by = shift(s->e, kRsp); by && depth) frame = *depth + *by; }
                else if (s->k == SK::Store && depth) if (const auto by = shift(s->addr, kRsp)) slots.push_back({*depth + *by, s.get()});
                if (s->k == SK::Call && s->e->k == EK::Call) hop = 64;
            }
            b = B[b].term == T::Next && B[b].succ.size() == 1 ? B[b].succ[0] : -1;
        }
        if (frame)
            for (auto& [where, s] : slots) {
                const i64 rel = where - *frame - slot;
                if (rel <= 0 && rel >= -12 && !(rel & 3) && (s->e->k == EK::Const || (s->e->k == EK::Var && s->e->var == kRax) || (s->e->k == EK::Load) || s->e->k == EK::Intrin)) s->dead = true;
            }
    }
    if (posix || (unwinds_ && std::any_of(traps.begin(), traps.end(), [](const Trap& t) { return t.handler >= 0 && t.guard->cleanup; }))) {
        for (auto& b : B) { b.pred.clear(); b.gone = false; }
        for (int b = 0; b < (int)B.size(); ++b) for (int t : B[b].succ) B[t].pred.push_back(b);
        computeGraph();
        const int n = (int)B.size();
        holds.resize(n);
        calls.resize(n, 0);
        faults.resize(n, 0);
        const auto has = [&](int b, int g) { return std::find(holds[b].begin(), holds[b].end(), g) != holds[b].end(); };
        const auto thrown = [&](int b) { return B[b].term == T::Branch && !B[b].st.empty() && isThrow(*B[b].st.back()); };
        const auto ways = [&](int b) { return std::vector<int>(B[b].succ.begin(), thrown(b) ? B[b].succ.begin() + 1 : B[b].succ.end()); };
        for (int b = 0; b < (int)within.size(); ++b) if (const int g = within[b]; g >= 0 && traps[g].guard->cleanup) traps[g].body.push_back(b);
        for (Trap& t : traps) if (std::find(t.body.begin(), t.body.end(), t.handler) == t.body.end()) t.body.assign(t.handler >= 0 ? 1 : 0, t.handler);
        std::vector<std::vector<int>> outer(count);
        for (int k = 0; k < count; ++k) {
            if (!old) { outer[k] = around[k]; continue; }
            const analysis::Guard& in = *traps[k].guard;
            for (int g = k + 1; g < count; ++g) {
                const analysis::Guard& out = *traps[g].guard;
                if (traps[g].parent != traps[k].parent || (out.block == in.block && out.cpp) || in.states.empty()) continue;
                if (std::all_of(in.states.begin(), in.states.end(), [&](const auto& s) { return std::any_of(out.states.begin(), out.states.end(), [&](const auto& w) { return s.first >= w.first && s.second <= w.second; }); })) outer[k].push_back(g);
            }
            if (traps[k].parent >= 0) for (const int g : outer[traps[k].parent]) outer[k].push_back(g);
        }
        splitCleanups(holds, calls, faults, outer);
        std::vector<char> entry(B.size(), 0);
        for (const Trap& t : traps) if (t.handler >= 0) entry[t.handler] = 1;
        std::vector<std::vector<int>> grown(traps.size());
        for (int g = 0; g < (int)traps.size(); ++g) {
            const Trap& t = traps[g];
            if (t.handler < 0 || !t.guard->cleanup) continue;
            const auto& loud = t.guard->cpp ? calls : faults;
            for (int k = 0; k < g; ++k)
                if (std::find(outer[k].begin(), outer[k].end(), g) != outer[k].end())
                    for (const int b : grown[k]) if (!has(b, g) && !loud[b]) holds[b].push_back(g);
            std::vector<char> in(B.size(), 0);
            for (int b : rpo) in[b] = has(b, g);
            std::vector<int> open, taken;
            const auto leave = [&](int b) { for (const int s : ways(b)) if (!in[s] && std::find(open.begin(), open.end(), s) == open.end()) open.push_back(s); };
            for (int b : rpo) if (in[b]) leave(b);
            while (open.size() > 1 && taken.size() < 32) {
                std::sort(open.begin(), open.end(), [&](int p, int q) { return B[p].succ.empty() != B[q].succ.empty() ? B[p].succ.empty() : rpoIdx[p] < rpoIdx[q]; });
                const auto it = std::find_if(open.begin(), open.end(), [&](int b) {
                    if (entry[b] || B[b].joint || loud[b] || thrown(b)) return false;
                    for (const int k : holds[b]) if (std::find(outer[k].begin(), outer[k].end(), g) == outer[k].end() && std::find(outer[g].begin(), outer[g].end(), k) == outer[g].end()) return false;
                    return std::all_of(B[b].pred.begin(), B[b].pred.end(), [&](int p) { return in[p] || rpoIdx[p] < 0; });
                });
                if (it == open.end()) break;
                const int b = *it;
                open.erase(it);
                in[b] = 1;
                taken.push_back(b);
                leave(b);
            }
            if (open.size() > 1) continue;
            for (const int b : taken) {
                holds[b].push_back(g);
                for (const int k : outer[g]) if (!traps[k].guard->cleanup && !has(b, k)) holds[b].push_back(k);
            }
            grown[g] = std::move(taken);
        }
        for (int b = 0; b < (int)B.size(); ++b) {
            if (calls[b]) continue;
            std::erase_if(holds[b], [&](int g) {
                if (traps[g].guard->cleanup || !traps[g].guard->cpp) return false;
                return std::any_of(outer[g].begin(), outer[g].end(), [&](int k) { return traps[k].handler >= 0 && traps[k].guard->cleanup && !has(b, k); });
            });
            std::sort(holds[b].begin(), holds[b].end());
        }
    }
    placeGates(holds, calls, faults);
    if (unwinds_) for (Block& b : B) std::erase_if(b.st, [](const StmtPtr& s) { return isResume(*s); });
}

std::unordered_map<int, int> Flow::copyBlocks(const std::vector<int>& list) {
    std::unordered_map<int, int> to;
    for (const int b : list) to[b] = newBlock(B[b].start);
    const auto there = [&](int s) { const auto it = to.find(s); return it == to.end() ? s : it->second; };
    for (const int b : list) {
        const int x = to[b];
        for (const auto& s : B[b].st) {
            auto one = std::make_unique<Stmt>(*s);
            one->e = clone(s->e);
            one->addr = clone(s->addr);
            B[x].st.push_back(std::move(one));
        }
        B[x].term = B[b].term;
        B[x].apart = B[b].apart;
        B[x].joint = B[b].joint;
        B[x].clean = B[b].clean;
        B[x].resumes = B[b].resumes;
        B[x].keep = B[b].keep;
        B[x].other = B[b].other < 0 ? -1 : there(B[b].other);
        for (const auto& [v, s] : B[b].cases) B[x].cases.push_back({v, there(s)});
        for (const int s : std::vector<int>(B[b].succ)) link(x, there(s));
    }
    return to;
}

void Flow::splitCleanups(std::vector<std::vector<int>>& holds, std::vector<char>& calls, std::vector<char>& faults, std::vector<std::vector<int>>& outer) {
    using T = Block::T;
    const int count = (int)traps.size();
    const auto has = [&](int b, int g) { return std::find(holds[b].begin(), holds[b].end(), g) != holds[b].end(); };
    const auto apart = [&](const ExprPtr& e, int base) -> std::optional<i64> {
        if (e->k != EK::Bin || (e->op != Op::Add && e->op != Op::Sub) || e->a[0]->k != EK::Var || e->a[0]->var != base || e->a[1]->k != EK::Const) return std::nullopt;
        return signedOf(e->a[1]->imm, e->w) * (e->op == Op::Add ? 1 : -1);
    };
    const auto placesOfObject = [&](int g) {
        std::vector<i64> places;
        if (traps[g].guard->destroys && !traps[g].guard->pointed) places.push_back(traps[g].guard->object);
        for (const int b : traps[g].body) for (const auto& s : B[b].st) if (s->k == SK::Assign && s->def == (abi.intReg[0] == kRdi ? kRdi : kRcx)) if (const auto at = apart(s->e, abi.intReg[0] == kRdi ? kRsp : x64 ? kRdx : kRbp)) places.push_back(*at);
        return places;
    };
    const auto touched = [&](int b, const std::vector<i64>& places) {
        bool any = false;
        for (const auto& s : B[b].st) {
            if (s->k != SK::Assign || !s->e) continue;
            const auto low = x64 ? apart(s->e, kRsp) : std::nullopt;
            const auto high = apart(s->e, kRbp);
            any |= low && std::find(places.begin(), places.end(), *low) != places.end();
            any |= high && std::find(places.begin(), places.end(), *high + (x64 ? lift_ : 0)) != places.end();
        }
        return any;
    };
    const auto thrown = [&](int b) { return B[b].term == T::Branch && !B[b].st.empty() && isThrow(*B[b].st.back()); };
    for (int g = 0; g < count; ++g) {
        if (traps[g].handler < 0 || !traps[g].guard->cleanup || !traps[g].guard->cpp) continue;
        int doors = 0;
        for (int b : rpo) if (has(b, g)) doors += std::any_of(B[b].pred.begin(), B[b].pred.end(), [&](int p) { return rpoIdx[p] >= 0 && !has(p, g) && !(thrown(p) && B[p].succ[1] == b); });
        if (doors < 2) continue;
        const std::vector<i64> places = placesOfObject(g);
        for (int b : rpo) if (has(b, g) && !calls[b] && touched(b, places)) std::erase_if(holds[b], [&](int k) { return k == g || std::find(outer[k].begin(), outer[k].end(), g) != outer[k].end(); });
    }
    std::vector<std::vector<int>> family(count), kin(count);
    const auto beside = [&](int a, int b) { return !traps[a].what.empty() && !traps[b].what.empty() && traps[a].guard->block == traps[b].guard->block; };
    for (int g = 0; g < count; ++g) {
        kin[g].push_back(g);
        if (g && beside(g - 1, g)) continue;
        std::vector<int> team{g};
        while (team.back() + 1 < count && beside(g, team.back() + 1)) { team.push_back(team.back() + 1); kin[team.back()].push_back(team.back()); }
        family[g] = team;
        if (traps[g].handler < 0 || (!traps[g].guard->cleanup && traps[g].what.empty()) || traps[g].called) continue;
        if (std::any_of(traps.begin(), traps.end(), [&](const Trap& t) { return t.parent == g; })) continue;
        const int n = (int)B.size();
        const bool cpp = traps[g].guard->cpp;
        const auto& loud = cpp ? calls : faults;
        if (!cpp)
            for (size_t k = 0; k < outer.size(); ++k) {
                if (k == (size_t)g || std::find(outer[k].begin(), outer[k].end(), g) == outer[k].end()) continue;
                for (int b : rpo) if (has(b, (int)k) && !has(b, g) && !loud[b]) holds[b].push_back(g);
            }
        const std::vector<int> own = traps[g].body;
        std::vector<int> part(n, -1), todo;
        std::vector<std::vector<int>> near(n);
        for (int b : rpo) if (has(b, g)) for (int s : B[b].succ) if (rpoIdx[s] >= 0 && has(s, g)) { near[b].push_back(s); near[s].push_back(b); }
        int parts = 0;
        for (int b : rpo) {
            if (!has(b, g) || part[b] >= 0) continue;
            part[b] = parts;
            todo.push_back(b);
            while (!todo.empty()) {
                const int x = todo.back();
                todo.pop_back();
                for (int s : near[x]) if (part[s] < 0) { part[s] = parts; todo.push_back(s); }
            }
            ++parts;
        }
        if (parts > 0 && parts <= 64) {
            const std::vector<i64> places = placesOfObject(g);
            std::vector<int> group((size_t)parts);
            for (int c = 0; c < parts; ++c) group[(size_t)c] = c;
            const auto free = [&](int b) {
                if (!b || loud[b] || B[b].joint || B[b].term == T::Ret || (cpp && touched(b, places))) return false;
                const bool opens = b == rpo[0] || (B[rpo[0]].succ.size() == 1 && B[rpo[0]].succ[0] == b);
                if ((x64 || opens) && std::any_of(B[b].st.begin(), B[b].st.end(), [](const StmtPtr& s) { return s->k == SK::Assign && (s->def == kRsp || (s->def == kRbp && ((s->e->k == EK::Load && s->e->a[0]->k == EK::Var && s->e->a[0]->var == kRsp) || hasKind(s->e, EK::Var) && [&] { bool any = false; walk(s->e, [&](const ExprPtr& e) { any |= e->k == EK::Var && e->var == kRsp; }); return any; }()))); })) return false;
                for (const int k : holds[b]) if (std::find(outer[(size_t)k].begin(), outer[(size_t)k].end(), g) == outer[(size_t)k].end() && std::find(outer[g].begin(), outer[g].end(), k) == outer[g].end()) return false;
                for (size_t k = 0; k < traps.size(); ++k) if (traps[k].handler == b && std::find(outer[k].begin(), outer[k].end(), g) == outer[k].end()) return false;
                return true;
            };
            const std::function<bool(std::vector<int>)> join = [&](std::vector<int> all) {
                int top = -1;
                std::vector<char> in(n, 0), path(n, 0);
                for (int b : rpo) {
                    if (part[b] < 0 || std::find(all.begin(), all.end(), group[(size_t)part[b]]) == all.end()) continue;
                    in[b] = 1;
                    if (top < 0) { top = b; continue; }
                    for (int x = b; x != top;) { while (rpoIdx[x] > rpoIdx[top]) x = idom[x]; while (rpoIdx[top] > rpoIdx[x]) top = idom[top]; }
                }
                std::vector<int> todo, added;
                const auto back = [&](int b) { if (b != top) for (const int p : B[b].pred) if (rpoIdx[p] >= 0 && !in[p] && p != top && !std::exchange(path[p], 1)) todo.push_back(p); };
                for (int b : rpo) if (in[b]) back(b);
                while (!todo.empty()) {
                    const int b = todo.back();
                    todo.pop_back();
                    if (part[b] >= 0) { all.push_back(group[(size_t)part[b]]); return join(std::move(all)); }
                    if (!free(b)) return false;
                    added.push_back(b);
                    back(b);
                }
                if (!in[top]) {
                    if (part[top] >= 0) { all.push_back(group[(size_t)part[top]]); return join(std::move(all)); }
                    if (free(top)) added.push_back(top);
                    else {
                        bool fine = B[top].term != T::Ret;
                        if (!cpp && !B[top].st.empty() && isTerm(*B[top].st.back())) walk(B[top].st.back()->e, [&](const ExprPtr& e) { fine &= e->k != EK::Load && e->k != EK::Call; });
                        if (!fine) return false;
                    }
                }
                for (const int b : added) {
                    part[b] = all[0];
                    for (const int m : team) holds[b].push_back(m);
                    for (const int k : outer[g]) if (!has(b, k)) holds[b].push_back(k);
                }
                for (int& x : group) if (std::find(all.begin(), all.end(), x) != all.end()) x = all[0];
                return true;
            };
            for (int c = 1; c < parts; ++c) for (int d = 0; d < c; ++d) if (group[(size_t)d] != group[(size_t)c] && join({group[(size_t)d], group[(size_t)c]})) break;
            for (int c = 0; c < parts; ++c) {
                if (group[(size_t)c] != c) continue;
                std::vector<char> in(n, 0), lead(n, 0);
                for (int b : rpo) in[b] = part[b] >= 0 && group[(size_t)part[b]] == c;
                const auto outside = [&](int b) { return std::any_of(B[b].pred.begin(), B[b].pred.end(), [&](int p) { return rpoIdx[p] >= 0 && !in[p] && !(thrown(p) && B[p].succ[1] == b); }); };
                int doors = 0;
                for (int b : rpo) if (in[b]) doors += outside(b);
                if (doors < 2 || join({c})) continue;
                for (int b : rpo) if (in[b]) lead[b] = outside(b);
                std::vector<int> owner(n, -1);
                for (bool changed = true; changed;) {
                    changed = false;
                    for (int b : rpo) {
                        if (!in[b]) continue;
                        int own = lead[b] ? b : -1;
                        if (own < 0) for (const int p : B[b].pred) if (rpoIdx[p] >= 0 && rpoIdx[p] < rpoIdx[b]) own = own < 0 || own == owner[p] ? owner[p] : b;
                        owner[b] = own < 0 ? b : own;
                    }
                    for (int b : rpo) {
                        if (!in[b] || lead[b]) continue;
                        if (owner[b] == b || std::any_of(B[b].pred.begin(), B[b].pred.end(), [&](int p) { return rpoIdx[p] >= 0 && owner[p] != owner[b]; })) { lead[b] = 1; changed = true; }
                    }
                }
                if (std::any_of(traps.begin(), traps.end(), [&](const Trap& t) { return t.handler >= 0 && in[t.handler] && lead[t.handler]; })) continue;
                std::unordered_map<int, int> name;
                for (int b : rpo) {
                    if (!in[b]) continue;
                    const auto [it, fresh] = name.try_emplace(owner[b], (int)group.size());
                    if (fresh) group.push_back((int)group.size());
                    part[b] = it->second;
                }
            }
            std::vector<char> loudly(group.size(), 0);
            for (int b : rpo) if (part[b] >= 0 && loud[b]) loudly[(size_t)group[(size_t)part[b]]] = 1;
            for (int b : rpo) if (part[b] >= 0 && !loudly[(size_t)group[(size_t)part[b]]]) { part[b] = -1; for (const int m : team) std::erase(holds[b], m); }
            parts = (int)group.size();
            std::vector<int> number((size_t)parts, -1);
            int left = 0;
            for (int c = 0; c < parts; ++c) if (!loudly[(size_t)group[(size_t)c]]) continue; else if (number[(size_t)group[(size_t)c]] < 0) number[(size_t)group[(size_t)c]] = left++;
            for (int& c : part) if (c >= 0) c = number[(size_t)group[(size_t)c]];
            parts = left;
        }
        if (parts < 2 || parts > 64 || own.size() * (size_t)parts > 1024) continue;
        for (int c = 1; c < parts; ++c) for (const int m : team) {
            std::unordered_map<int, int> to = copyBlocks(traps[m].body);
            holds.resize(B.size());
            calls.resize(B.size(), 0);
            faults.resize(B.size(), 0);
            closes_.resize(B.size(), -1);
            starts_.resize(B.size(), 0);
            for (const auto& [b, x] : to) {
                holds[x] = holds[b];
                calls[x] = calls[b];
                faults[x] = faults[b];
                closes_[x] = closes_[b];
                starts_[x] = starts_[b];
            }
            const int id = (int)traps.size();
            Trap copy = traps[m];
            copy.handler = to[traps[m].handler];
            for (int& b : copy.body) b = to[b];
            if (!copy.guard->cleanup) {
                auto& spare = padGuards_.emplace_back(std::make_unique<analysis::Guard>(*copy.guard));
                spare->block = 1000000 + (u32)(id - (m - g));
                copy.guard = spare.get();
            }
            traps.push_back(std::move(copy));
            outer.push_back(outer[m]);
            family[g].push_back(id);
            kin[m].push_back(id);
            for (int b = 0; b < n; ++b) {
                if (part[b] != c) continue;
                std::replace(holds[b].begin(), holds[b].end(), m, id);
                if (B[b].term == T::Branch && !B[b].st.empty() && isThrow(*B[b].st.back()) && B[b].succ[1] == traps[m].handler) B[b].succ[1] = traps[(size_t)id].handler;
            }
        }
        for (auto& b : B) b.pred.clear();
        for (int b = 0; b < (int)B.size(); ++b) for (int t : B[b].succ) B[t].pred.push_back(b);
        computeGraph();
    }
    if ((int)traps.size() == count) return;
    std::vector<int> order, place(traps.size());
    for (const auto& f : family) order.insert(order.end(), f.begin(), f.end());
    for (size_t i = 0; i < order.size(); ++i) place[(size_t)order[i]] = (int)i;
    std::vector<std::vector<int>> held(traps.size());
    for (int b : rpo) for (const int g : holds[b]) held[(size_t)g].push_back(b);
    const auto settle = [&](int k, std::vector<int>& out) {
        for (int& g : out) {
            if (g < 0 || g >= count) continue;
            for (const int f : kin[g]) if (std::any_of(held[(size_t)k].begin(), held[(size_t)k].end(), [&](int b) { return has(b, f); })) { g = f; break; }
        }
        for (int& g : out) g = place[(size_t)g];
    };
    std::vector<Trap> sorted;
    std::vector<std::vector<int>> wider;
    for (const int k : order) {
        settle(k, traps[(size_t)k].around);
        settle(k, outer[(size_t)k]);
        if (traps[(size_t)k].parent >= 0) traps[(size_t)k].parent = place[(size_t)traps[(size_t)k].parent];
        sorted.push_back(std::move(traps[(size_t)k]));
        wider.push_back(std::move(outer[(size_t)k]));
    }
    traps = std::move(sorted);
    outer = std::move(wider);
    for (auto& h : holds) { for (int& g : h) g = place[(size_t)g]; std::sort(h.begin(), h.end()); }
    for (int& c : closes_) if (c >= 0) c = place[(size_t)c];
}

void Flow::placeGates(std::vector<std::vector<int>>& holds, std::vector<char>& calls, std::vector<char>& faults) {
    using T = Block::T;
    const auto has = [&](int b, int g) { return b < (int)holds.size() && std::find(holds[b].begin(), holds[b].end(), g) != holds[b].end(); };
    const auto graph = [&] {
        for (auto& b : B) { b.pred.clear(); b.gone = false; }
        for (int b = 0; b < (int)B.size(); ++b) for (int t : B[b].succ) B[t].pred.push_back(b);
        computeGraph();
    };
    const auto thrown = [&](int b) { return B[b].term == T::Branch && !B[b].st.empty() && isThrow(*B[b].st.back()); };
    bool stale = true;
    for (int pass = traps.size() > 1 ? 0 : 1; pass < 2; ++pass)
    for (int hi = (int)traps.size(); hi > 0;) {
        check();
        const Trap& last = traps[hi - 1];
        int lo = hi - 1;
        while (lo > 0 && last.guard->cpp && !last.guard->cleanup && traps[lo - 1].guard->cpp && traps[lo - 1].parent == last.parent && traps[lo - 1].guard->block == last.guard->block) --lo;
        std::vector<int> set;
        for (int k = lo; k < hi; ++k) if (traps[k].handler >= 0) set.push_back(k);
        const bool cpp = last.guard->cpp;
        hi = lo;
        if (set.empty()) continue;
        const auto throws = [&](int b) { return b < (int)calls.size() && (cpp ? calls[b] : faults[b]); };
        if (pass || stale) graph();
        stale = false;
        const int n = (int)B.size();
        holds.resize(n);
        std::vector<char> in(n, 0);
        bool any = false;
        for (int b : rpo) if (has(b, set[0])) in[b] = 1, any |= throws(b);
        const auto cut = [&](bool all) {
            for (int b = 0; b < n; ++b) {
                Block& x = B[b];
                if ((!all && in[b]) || x.term != T::Branch || x.st.empty() || !isThrow(*x.st.back())) continue;
                const int to = x.succ[1];
                if (std::none_of(set.begin(), set.end(), [&](int g) { return traps[g].handler == to; })) continue;
                x.st.pop_back();
                x.succ.pop_back();
                x.term = T::Next;
                stale = true;
                auto& p = B[to].pred;
                if (const auto it = std::find(p.begin(), p.end(), b); it != p.end()) p.erase(it);
            }
        };
        if (!any) { cut(true); continue; }
        const auto entries = [&] {
            std::vector<int> to;
            for (int b : rpo) {
                if (!in[b]) continue;
                for (int p : B[b].pred) if (rpoIdx[p] >= 0 && !in[p] && !(thrown(p) && B[p].succ[1] == b)) { to.push_back(b); break; }
            }
            return to;
        };
        std::vector<int> into = entries();
        bool cored = false;
        if (into.size() > 1 && cpp && !last.guard->cleanup && last.what.empty()) {
            std::vector<char> seen(n, 0), after(n, 0), normal(n, 0), core(n, 0);
            std::vector<int> todo;
            std::vector<int> wide = set;
            for (int k : traps[set[0]].around) if (traps[k].handler >= 0 && traps[k].guard->cpp) wide.push_back(k);
            const auto mine = [&](int b) { return b < (int)closes_.size() && (closes_[b] == -2 || std::find(wide.begin(), wide.end(), closes_[b]) != wide.end()); };
            for (int g : wide) if (!std::exchange(seen[traps[g].handler], 1)) todo.push_back(traps[g].handler);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                for (int t : B[b].succ) { if (mine(b)) after[t] = 1; else if (!std::exchange(seen[t], 1)) todo.push_back(t); }
            }
            normal[0] = 1;
            todo.push_back(0);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                for (int t : B[b].succ) {
                    bool caught = false;
                    for (int g : set) caught |= t == traps[g].handler;
                    if (!caught && !std::exchange(normal[t], 1)) todo.push_back(t);
                }
            }
            std::vector<int> open;
            for (int b : into) {
                bool plain = false;
                for (int p : B[b].pred) plain |= rpoIdx[p] >= 0 && !in[p] && normal[p];
                if (plain) open.push_back(b);
            }
            starts_.resize(n, 0);
            const bool begins = std::any_of(open.begin(), open.end(), [&](int b) { return starts_[b]; });
            std::vector<char> later = after;
            for (int b = 0; b < n; ++b) if (after[b]) todo.push_back(b);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                if (std::find(open.begin(), open.end(), b) != open.end() && (starts_[b] || !begins)) continue;
                for (size_t i = 0; i < (thrown(b) ? 1 : B[b].succ.size()); ++i) if (const int t = B[b].succ[i]; !dominates(t, b) && !std::exchange(later[t], 1)) todo.push_back(t);
            }
            const auto keep = [&](const std::vector<char>& drop) {
                if (std::any_of(open.begin(), open.end(), [&](int b) { return !drop[b]; })) std::erase_if(open, [&](int b) { return drop[b]; });
            };
            keep(later);
            if (open.size() > 1 && begins) {
                std::vector<char> held(n, 0), beyond(n, 0);
                for (int b : open) if (starts_[b] && !std::exchange(held[b], 1)) todo.push_back(b);
                while (!todo.empty()) {
                    const int b = todo.back();
                    todo.pop_back();
                    for (int t : B[b].succ) if (in[t] && !after[t] && !std::exchange(held[t], 1)) todo.push_back(t);
                }
                std::vector<std::vector<int>> edges(n);
                for (int b = 0; b < n; ++b) edges[b] = B[b].succ;
                for (int b = 0; b < n; ++b) {
                    if (!thrown(b) || held[b] || std::none_of(set.begin(), set.end(), [&](int g) { return traps[g].handler == B[b].succ[1]; })) continue;
                    B[b].succ.pop_back();
                }
                graph();
                int within = -1;
                for (int e : open) {
                    if (!starts_[e] || rpoIdx[e] < 0) continue;
                    for (int b = 0; b < n; ++b) {
                        if (rpoIdx[b] < 0 || b >= (int)closes_.size() || closes_[b] == -1 || (closes_[b] >= 0 && std::find(set.begin(), set.end(), closes_[b]) == set.end()) || (closes_[b] == -2 && !seen[b])) continue;
                        for (int q : B[b].succ)
                            for (int l = loopOf[e]; l >= 0; l = loops[l].parent) if (inLoop(q, l)) { if (within < 0 || loops[l].depth > loops[within].depth) within = l; break; }
                    }
                }
                for (int b : open) beyond[b] = within >= 0 && !starts_[b] && !inLoop(b, within);
                for (int b = 0; b < n; ++b) B[b].succ = std::move(edges[b]);
                graph();
                keep(beyond);
            }
            std::vector<char> lead(n, 0);
            for (int b : open) if ((starts_[b] || !begins) && !std::exchange(lead[b], 1)) todo.push_back(b);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                if (throws(b)) continue;
                for (int t : B[b].succ) if (in[t] && !after[t] && !std::exchange(lead[t], 1)) todo.push_back(t);
            }
            for (int b = 0; b < n; ++b) if (after[b]) todo.push_back(b);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                for (size_t i = 0; i < (thrown(b) ? 1 : B[b].succ.size()); ++i) if (const int t = B[b].succ[i]; !lead[t] && !dominates(t, b) && !std::exchange(after[t], 1)) todo.push_back(t);
            }
            for (int b : open) if (!std::exchange(core[b], 1)) todo.push_back(b);
            bool hot = false;
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                hot |= throws(b);
                for (int t : B[b].succ) if (in[t] && !after[t] && !std::exchange(core[t], 1)) todo.push_back(t);
            }
            if (hot) { in = std::move(core); into = entries(); cored = true; }
        }
        if (into.size() > 1 && !cored) {
            std::vector<char> seen(n, 0);
            std::vector<int> todo;
            for (int g : set) if (!std::exchange(seen[traps[g].handler], 1)) todo.push_back(traps[g].handler);
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                if (in[b] && throws(b)) continue;
                in[b] = 0;
                for (size_t i = 0; i < (thrown(b) ? 1 : B[b].succ.size()); ++i) if (const int t = B[b].succ[i]; !std::exchange(seen[t], 1)) todo.push_back(t);
            }
            into = entries();
        }
        if (into.size() > 1) {
            std::vector<char> near(n, 0);
            std::vector<int> todo;
            for (const bool forward : {true, false}) {
                std::vector<char> seen(n, 0);
                for (int b = 0; b < n; ++b) if (in[b] && throws(b)) { seen[b] = near[b] = 1; todo.push_back(b); }
                while (!todo.empty()) {
                    const int b = todo.back();
                    todo.pop_back();
                    for (int t : forward ? B[b].succ : B[b].pred) if (rpoIdx[t] >= 0 && in[t] && !std::exchange(seen[t], 1)) { near[t] = 1; todo.push_back(t); }
                }
            }
            for (int b = 0; b < n; ++b) if (!near[b]) in[b] = 0;
            std::vector<char> leads(n, 0);
            for (int b = 0; b < n; ++b) if (in[b] && throws(b)) { leads[b] = 1; todo.push_back(b); }
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                for (int t : B[b].pred) if (rpoIdx[t] >= 0 && in[t] && !std::exchange(leads[t], 1)) todo.push_back(t);
            }
            for (bool changed = true; changed;) {
                changed = false;
                into = entries();
                if (into.size() > 1) for (int b : into) if (!leads[b]) { in[b] = 0; changed = true; }
            }
        }
        if (into.empty()) { cut(true); continue; }
        const auto settle = [&] {
            for (int b = 0; b < n; ++b) {
                std::erase_if(holds[b], [&](int g) { return std::find(set.begin(), set.end(), g) != set.end(); });
                if (in[b]) holds[b].insert(holds[b].end(), set.begin(), set.end());
            }
            cut(false);
        };
        if (!pass) { settle(); continue; }
        std::vector<int> outer;
        for (int k : holds[into[0]]) if (k > set.back()) outer.push_back(k);
        std::vector<int> inner = outer;
        inner.insert(inner.begin(), set.begin(), set.end());
        std::sort(inner.begin(), inner.end());

        std::map<int, int> caught;
        const auto handlerOf = [&](int g) { const auto it = caught.find(g); return it == caught.end() ? traps[g].handler : it->second; };
        const auto gateOf = [&](int to) {
            int gate = -1, before = -1;
            std::vector<int> now = outer;
            const auto make = [&] {
                const int b = newBlock(B[to].start);
                holds.resize(B.size());
                holds[b] = now;
                B[b].apart = B[to].apart;
                return b;
            };
            for (size_t k = set.size(); k-- > 0;) {
                const int b = make();
                auto br = stmt(SK::Branch, B[to].start);
                br->e = mkIntrin("__try", {}, 1);
                br->target = (VA)set[k];
                B[b].st.push_back(std::move(br));
                B[b].term = T::Branch;
                if (before >= 0) { link(before, b); link(before, handlerOf(set[k + 1])); }
                else gate = b;
                before = b;
                now.push_back(set[k]);
            }
            const int body = make();
            B[body].term = T::Next;
            B[body].keep = true;
            link(before, body);
            link(before, handlerOf(set[0]));
            return std::pair{gate, body};
        };
        const auto before = [&](int to) {
            std::vector<int> stay, move;
            for (const int p : B[to].pred) (p < (int)in.size() && in[p] && (p >= n || rpoIdx[p] >= 0) ? stay : move).push_back(p);
            const auto [gate, body] = gateOf(to);
            for (const int p : move) {
                for (int& s : B[p].succ) if (s == to) s = gate;
                for (auto& c : B[p].cases) if (c.second == to) c.second = gate;
                if (B[p].other == to) B[p].other = gate;
                B[gate].pred.push_back(p);
            }
            B[to].pred = std::move(stay);
            link(body, to);
        };

        int top = into[0];
        for (size_t i = 1; i < into.size(); ++i) {
            int b = into[i];
            while (top != b) { while (rpoIdx[b] > rpoIdx[top]) b = idom[b]; while (rpoIdx[top] > rpoIdx[b]) top = idom[top]; }
        }
        const auto between = [&](int top, std::vector<char>& path) {
            path.assign(n, 0);
            std::vector<int> todo;
            bool fine = top != 0 && B[top].term != T::Ret;
            const auto back = [&](int b) { if (b != top) for (const int p : B[b].pred) if (rpoIdx[p] >= 0 && !in[p] && p != top && !(thrown(p) && B[p].succ[1] == b) && !std::exchange(path[p], 1)) todo.push_back(p); };
            for (int b : rpo) if (in[b]) back(b);
            while (fine && !todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                fine = b != 0 && (cpp || !throws(b));
                for (int g : set) fine &= b != traps[g].handler;
                if (throws(b)) for (int k : holds[b]) {
                    const auto& mine = traps[set[0]].around;
                    const auto& its = traps[k].around;
                    fine &= std::find(mine.begin(), mine.end(), k) != mine.end() || std::find(its.begin(), its.end(), set[0]) != its.end();
                }
                back(b);
            }
            return fine;
        };
        int hoisted = top;
        for (int l = loopOf[top]; l >= 0; l = loops[l].parent) {
            if (in[top] && loops[l].header == top && std::none_of(B[top].pred.begin(), B[top].pred.end(), [&](int p) { return rpoIdx[p] >= 0 && !in[p] && inLoop(p, l); })) continue;
            bool leaves = false;
            for (int b : rpo) leaves |= in[b] && throws(b) && !inLoop(b, l) && (!B[b].clean || B[top].clean);
            if (leaves) hoisted = idom[loops[l].header];
        }
        if (into.size() > 1 || hoisted != top) {
            std::vector<char> path;
            bool fine = hoisted != top && between(hoisted, path);
            if (fine) top = hoisted; else fine = into.size() > 1 && between(top, path);
            if (fine) {
                for (int b = 0; b < n; ++b) if (path[b]) in[b] = 1;
                settle();
                if (in[top]) { before(top); continue; }
                const int rest = newBlock(B[top].start);
                holds.resize(B.size());
                B[rest].apart = B[top].apart;
                if (!B[top].st.empty() && isTerm(*B[top].st.back())) { B[rest].st.push_back(std::move(B[top].st.back())); B[top].st.pop_back(); }
                B[rest].term = B[top].term;
                B[rest].succ = std::move(B[top].succ);
                B[rest].cases = std::move(B[top].cases);
                B[rest].other = B[top].other;
                B[top].succ.clear();
                B[top].cases.clear();
                B[top].other = -1;
                B[top].term = T::Next;
                for (int t : B[rest].succ) std::replace(B[t].pred.begin(), B[t].pred.end(), top, rest);
                holds[rest] = inner;
                const auto [gate, body] = gateOf(rest);
                link(top, gate);
                link(body, rest);
                continue;
            }
        }
        settle();
        for (size_t i = 1; i < into.size(); ++i) {
            const auto from = [&](int e) {
                std::vector<char> seen(n, 0);
                std::vector<int> todo{e};
                seen[e] = 1;
                while (!todo.empty()) {
                    const int b = todo.back();
                    todo.pop_back();
                    for (int t : B[b].succ) if (t < n && in[t] && !std::exchange(seen[t], 1)) todo.push_back(t);
                }
                return seen;
            };
            std::vector<char> own = from(into[i]);
            std::vector<char> other(n, 0);
            for (size_t k = 0; k < into.size(); ++k) if (k != i && into[k] < n) { const auto more = from(into[k]); for (int b = 0; b < n; ++b) other[b] |= more[b]; }
            std::vector<int> shared;
            size_t weight = 0;
            bool simple = true;
            for (int b = 0; b < n; ++b) {
                if (!own[b] || !other[b]) continue;
                shared.push_back(b);
                weight += B[b].st.size() + 1;
                for (const Trap& t : traps) simple &= t.handler != b;
                for (int k : holds[b]) simple &= std::find(set.begin(), set.end(), k) != set.end() || std::find(traps[set[0]].around.begin(), traps[set[0]].around.end(), k) != traps[set[0]].around.end();
            }
            if (!shared.empty() && simple && weight < 200) {
                std::unordered_map<int, int> copy;
                for (int b : shared) copy[b] = newBlock(B[b].start);
                const int all = (int)B.size();
                in.resize(all, 1);
                own.resize(all, 1);
                other.resize(all, 0);
                holds.resize(all);
                calls.resize(all, 0);
                faults.resize(all, 0);
                closes_.resize(all, -1);
                starts_.resize(all, 0);
                const auto to = [&](int t) { const auto it = copy.find(t); return it == copy.end() ? t : it->second; };
                for (int b : shared) {
                    const int c = copy[b];
                    for (const auto& st : B[b].st) {
                        auto x = std::make_unique<Stmt>(*st);
                        x->e = clone(st->e);
                        x->addr = clone(st->addr);
                        B[c].st.push_back(std::move(x));
                    }
                    B[c].term = B[b].term;
                    B[c].apart = B[b].apart;
                    B[c].cases = B[b].cases;
                    for (auto& k : B[c].cases) k.second = to(k.second);
                    B[c].other = B[b].other < 0 ? -1 : to(B[b].other);
                    holds[c] = holds[b];
                    calls[c] = calls[b];
                    faults[c] = faults[b];
                    closes_[c] = closes_[b];
                    starts_[c] = starts_[b];
                    for (int t : std::vector<int>(B[b].succ)) link(c, to(t));
                }
                const auto turn = [&](int p, int b) {
                    for (int& t : B[p].succ) if (t == b) { t = copy[b]; B[t].pred.push_back(p); B[b].pred.erase(std::find(B[b].pred.begin(), B[b].pred.end(), p)); }
                    for (auto& k : B[p].cases) if (k.second == b) k.second = copy[b];
                    if (B[p].other == b) B[p].other = copy[b];
                };
                for (int b : shared)
                    for (int p : std::vector<int>(B[b].pred))
                        if (p < n && ((own[p] && !other[p]) || (b == into[i] && !in[p]))) if (std::find(B[p].succ.begin(), B[p].succ.end(), b) != B[p].succ.end()) turn(p, b);
                into[i] = to(into[i]);
            }
            for (const int g : set) {
                const int old = traps[g].handler;
                const std::unordered_map<int, int> made = copyBlocks(traps[g].body.empty() ? std::vector<int>{old} : traps[g].body);
                const int fresh = made.at(old);
                holds.resize(B.size());
                for (const auto& [b, x] : made) holds[x] = holds[b];
                for (int b = 0; b < (int)own.size(); ++b) {
                    if (!own[b] || other[b] || B[b].term != T::Branch || B[b].succ[1] != old || !isThrow(*B[b].st.back())) continue;
                    B[b].succ[1] = fresh;
                    auto& p = B[old].pred;
                    if (const auto it = std::find(p.begin(), p.end(), b); it != p.end()) p.erase(it);
                    B[fresh].pred.push_back(b);
                }
                caught[g] = fresh;
            }
            before(into[i]);
        }
        caught.clear();
        before(into[0]);
    }
    graph();
    holds.resize(B.size());
    for (size_t b = 0; b < B.size(); ++b) { std::sort(holds[b].begin(), holds[b].end()); B[b].tries = std::move(holds[b]); }
}

void Flow::dropThrows() {
    for (int b = 0; b < (int)B.size(); ++b) {
        Block& x = B[b];
        if (x.gone || x.term != Block::T::Branch || x.st.empty() || !isThrow(*x.st.back())) continue;
        const int to = x.succ[1];
        x.st.pop_back();
        x.term = Block::T::Next;
        x.succ.pop_back();
        auto& p = B[to].pred;
        if (const auto it = std::find(p.begin(), p.end(), b); it != p.end()) p.erase(it);
    }
}

void Flow::liftSets() {
    if (padGuards_.empty() || !unwinds_) return;
    const auto isGate = [&](int b) { return !B[b].gone && B[b].term == Block::T::Branch && !B[b].st.empty() && isTry(*B[b].st.back()); };
    const auto reads = [&](const Stmt& s, int c) {
        bool any = false;
        const auto look = [&](const ExprPtr& e) { any |= e->k == EK::Var && cls(e->var) == c; };
        walk(s.e, look);
        walk(s.addr, look);
        return any;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (int g = 0; g < (int)B.size(); ++g) {
            if (!isGate(g)) continue;
            const int trap = (int)B[g].st.back()->target, handler = B[g].succ[1];
            if (!traps[(size_t)trap].guard->cleanup || B[handler].pred.size() != 1 || !B[handler].succ.empty()) continue;
            auto& own = B[handler].st;
            if (own.empty() || std::any_of(own.begin(), own.end(), [&](const StmtPtr& s) { return !s->dead && (s->k != SK::Assign || s->def < 0 || s->e->k != EK::Const); })) continue;
            bool fine = true;
            for (const auto& s : own) {
                if (s->dead) continue;
                const int c = cls(s->def);
                std::vector<char> seen(B.size(), 0);
                std::vector<int> todo{B[g].succ[0]};
                seen[(size_t)todo[0]] = 1;
                while (!todo.empty() && fine) {
                    const int b = todo.back();
                    todo.pop_back();
                    const bool inside = std::find(B[b].tries.begin(), B[b].tries.end(), trap) != B[b].tries.end();
                    bool set = false;
                    for (const auto& x : B[b].st) {
                        if (x->dead) continue;
                        if (reads(*x, c)) { fine = false; break; }
                        if (x->def >= 0 && cls(x->def) == c) { set = true; fine &= !inside; break; }
                    }
                    if (set) continue;
                    for (const int t : B[b].succ) if (!std::exchange(seen[(size_t)t], 1)) todo.push_back(t);
                }
            }
            if (!fine) continue;
            for (auto& s : own) if (!s->dead) B[g].st.insert(B[g].st.end() - 1, std::move(s));
            own.clear();
            changed = true;
        }
    }
}

void Flow::shape() {
    computeGraph();
    if (traps.empty()) return;
    const auto has = [&](int b, int g) { return std::find(B[b].tries.begin(), B[b].tries.end(), g) != B[b].tries.end(); };
    std::vector<std::vector<int>> more(B.size());
    bool any = false;
    for (int b : rpo) {
        if (B[b].term != Block::T::Branch || !isTry(*B[b].st.back())) continue;
        const int g = (int)B[b].st.back()->target, handler = B[b].succ[1];
        const auto add = [&](int from, int to) { if (std::find(more[from].begin(), more[from].end(), to) == more[from].end()) { more[from].push_back(to); any = true; } };
        std::vector<char> seen(B.size(), 0);
        std::vector<int> todo{B[b].succ[0]};
        seen[todo[0]] = 1;
        while (!todo.empty()) {
            const int r = todo.back();
            todo.pop_back();
            add(r, handler);
            for (int t : B[r].succ) {
                if (!has(t, g)) { if (t != handler && !(B[r].term == Block::T::Branch && t == B[r].succ[1] && isTry(*B[r].st.back()))) add(b, t); }
                else if (dominates(b, t) && !std::exchange(seen[t], 1)) todo.push_back(t);
            }
        }
    }
    if (!any) return;
    ghosts_ = std::move(more);
    computeGraph();
    for (int b : rpo) {
        if (B[b].term != Block::T::Branch || !isTry(*B[b].st.back()) || loopOf[b] < 0) continue;
        const int p = B[b].succ[1];
        const Trap& own = traps[(size_t)B[b].st.back()->target];
        if (own.guard->cleanup || !own.what.empty()) {
            if (inLoop(p, loopOf[b]) || (!own.what.empty() && B[p].pred.size() != 1)) continue;
            std::vector<int> todo{p};
            const int was = loopOf[p];
            for (size_t i = 0; i < todo.size(); ++i) {
                const int x = todo[i];
                if (loopOf[x] != was || !dominates(p, x)) continue;
                for (int l = loopOf[b]; l >= 0 && l != was; l = loops[l].parent) loops[l].body.push_back(x);
                loopOf[x] = loopOf[b];
                if (!own.what.empty() && B[x].closes) continue;
                for (const int t : B[x].succ) if (std::find(todo.begin(), todo.end(), t) == todo.end()) todo.push_back(t);
            }
            continue;
        }
        if (B[p].pred.size() != 1 || inLoop(p, loopOf[b]) || B[p].term != Block::T::Next || std::none_of(B[p].st.begin(), B[p].st.end(), [](const StmtPtr& s) { return named(*s, "__caught"); })) continue;
        for (int l = loopOf[b]; l >= 0 && l != loopOf[p]; l = loops[l].parent) loops[l].body.push_back(p);
        loopOf[p] = loopOf[b];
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
        const size_t real = B[b].succ.size();
        if (i < real + (ghosts_.empty() ? 0 : ghosts_[b].size())) {
            int s = i < real ? B[b].succ[i] : ghosts_[b][i - real];
            ++i;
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

    std::vector<std::vector<int>> from(ghosts_.empty() ? 0 : n);
    for (int b = 0; b < (int)from.size(); ++b) if (seen[b]) for (int t : ghosts_[b]) from[t].push_back(b);
    idom[0] = 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : rpo) {
            if (b == 0) continue;
            int d = -1;
            const auto meet = [&](int p) {
                if (idom[p] < 0) return;
                if (d < 0) { d = p; return; }
                int x = p, y = d;
                while (x != y) {
                    while (rpoIdx[x] > rpoIdx[y]) x = idom[x];
                    while (rpoIdx[y] > rpoIdx[x]) y = idom[y];
                }
                d = x;
            };
            for (int p : B[b].pred) meet(p);
            if (!from.empty()) for (int p : from[b]) meet(p);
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
        std::vector<int> into = B[h].pred;
        if (!from.empty()) into.insert(into.end(), from[h].begin(), from[h].end());
        for (int p : into) {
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
                if (!from.empty()) for (int q : from[b]) todo.push_back(q);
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

static int scalarWidth(const Expr& e, int loc, int seen) {
    if (e.k == EK::Var) return e.var == loc && !e.soft && !e.tied ? std::min<int>(seen, e.w) : 0;
    int w = 0;
    const auto take = [&](const ExprPtr& x, int as) {
        if (!x) return;
        const int n = scalarWidth(*x, loc, as);
        if (n && (!w || n < w)) w = n;
    };
    take(e.tgt, 16);
    for (const auto& x : e.a) take(x, e.k == EK::Cast && x->w == 16 ? e.w : x->w);
    return w;
}

int Flow::floatTaken(const Stmt& s, int before) const {
    const Expr& c = *s.e;
    const VA at = c.target ? c.target : c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const ? c.tgt->a[0]->imm : 0;
    const analysis::Function* f = callee(c);
    if (f)
        if (const auto p = protoOf(prog, *f)) {
            for (const Param& q : p->params) if (q.loc == kXmm0) return q.w;
            if (!p->variadic) return 0;
        }
    const analysis::Function* thunk = c.target ? prog.function(c.target) : nullptr;
    const char* import = prog.importName(thunk && thunk->thunk && thunk->slot ? thunk->slot : at);
    if (abi.sysv) {
        if (const auto k = import ? analysis::signatureOf(import, prog.image()->format()) : std::nullopt; k && !k->variadic)
            return k->kinds.find('f') == std::string::npos ? 0 : prog.returnKind(at) == 'f' ? 4 : 8;
        for (int i = before; i-- > 0;) {
            const Stmt& p = *B[s.blk].st[i];
            if (p.k == SK::Call) break;
            if (p.def != kRax) continue;
            const Expr* v = p.e->k == EK::Insert ? p.e->a[1].get() : p.e.get();
            if (v->k == EK::Const && (v->imm & 0xFF) && (v->imm & 0xFF) <= 8) return 8;
            break;
        }
    }
    if (!f || import || f->fixedArgs >= 0) return 0;
    const auto places = placesOf(*f, false);
    if (std::none_of(places.begin(), places.end(), [](const Place& q) { return q.loc == kXmm0; })) return 0;
    return laneTaken(*f, kXmm0);
}

int Flow::laneTaken(const analysis::Function& f, int loc) const {
    const auto [it, fresh] = lanes_.try_emplace({f.entry, loc}, 16);
    if (!fresh) return it->second;
    disasm::Disassembler dis(prog.image()->bitness());
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    int reg = loc;
    for (size_t i = 0; i < f.insns.size() && i < 64; ++i) {
        const auto& in = f.insns[i];
        if (!dis.reDecode(in, d, o)) break;
        const ZydisRegister r = static_cast<ZydisRegister>(ZYDIS_REGISTER_XMM0 + (reg - kXmm0));
        for (int k = 0; k < d.operand_count_visible; ++k) {
            if (o[k].type != ZYDIS_OPERAND_TYPE_REGISTER || o[k].reg.value != r || !(o[k].actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
            switch (d.mnemonic) {
                case ZYDIS_MNEMONIC_CVTPS2PD: case ZYDIS_MNEMONIC_UNPCKLPS: return it->second = 4;
                case ZYDIS_MNEMONIC_CVTPD2PS: case ZYDIS_MNEMONIC_UNPCKLPD: case ZYDIS_MNEMONIC_MOVDDUP: return it->second = 8;
                case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_ANDPD:
                    if (o[1].type == ZYDIS_OPERAND_TYPE_MEMORY && o[1].mem.base == ZYDIS_REGISTER_RIP)
                        if (const int w = prog.image()->signLane(in.address + in.length + (u64)o[1].mem.disp.value, d.mnemonic == ZYDIS_MNEMONIC_XORPS || d.mnemonic == ZYDIS_MNEMONIC_XORPD)) return it->second = w;
                    return 16;
                case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVUPS:
                    if (o[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return 16;
                    reg = kXmm0 + (int)(o[0].reg.value - ZYDIS_REGISTER_XMM0);
                    k = ZYDIS_MAX_OPERAND_COUNT;
                    continue;
                default: break;
            }
            return it->second = o[k].element_count == 1 || o[k].element_size * 2 > o[k].size ? o[k].element_size / 8 : 16;
        }
        if (in.isCall() && !(x64 && !abi.sysv && reg >= kXmm0 + 6)) break;
    }
    return 16;
}

void Flow::floatResults() {
    if (!x64) return;
    struct Live { u8 vec = 0, rax = 0; };
    std::vector<Live> in(B.size());
    std::unordered_map<Stmt*, int> found, gives;
    const auto given = [&](Stmt& s) {
        const auto [it, fresh] = gives.try_emplace(&s, 0);
        if (const analysis::Function* f = fresh ? callee(*s.e) : nullptr) {
            const auto p = protoOf(prog, *f);
            it->second = !p ? f->floatRet : p->retFp ? p->retW : 0;
        }
        return it->second;
    };
    for (size_t b = 0; b < B.size(); ++b) for (auto& s : B[b].st) s->blk = (int)b;
    const auto better = [](int a, int b) { return a && b ? std::min(a, b) : a | b; };
    std::array<int, 16> used{};
    const auto usedAs = [&](int loc) {
        int& w = used[(size_t)(loc - kXmm0)];
        if (w) return w;
        w = 16;
        for (const auto& to : B) for (const auto& x : to.st) for (const ExprPtr* y : {&x->e, &x->addr})
            if (*y) if (const int n = scalarWidth(**y, loc, (*y)->w); n && n < w) w = n;
        return w;
    };
    const auto pass = [&](int b) {
        Live l;
        for (const int t : B[b].succ) { l.vec = (u8)better(l.vec, in[t].vec); l.rax |= in[t].rax; }
        for (int i = (int)B[b].st.size(); i-- > 0;) {
            Stmt& s = *B[b].st[i];
            const bool call = s.k == SK::Call && s.e && s.e->k == EK::Call;
            const auto hits = [&](int loc) { return s.def == loc || std::find(s.clob.begin(), s.clob.end(), loc) != s.clob.end(); };
            if (hits(kXmm0)) {
                if (call && !s.noret && (s.def == kRax || s.def < 0)) {
                    const int own = l.rax && s.def == kRax ? 0 : given(s), w = l.rax && s.def == kRax ? 0 : own ? own : l.vec;
                    if (w && w < 16) found[&s] = w; else found.erase(&s);
                }
                l.vec = 0;
            }
            if (hits(kRax)) l.rax = 0;
            for (const ExprPtr* e : {&s.e, &s.addr}) {
                if (!*e) continue;
                int w = scalarWidth(**e, kXmm0, (*e)->w);
                if (w == 16 && s.k == SK::Assign && s.def > kXmm0 && s.def < kXmm0 + 16) w = usedAs(s.def);
                l.vec = (u8)better(l.vec, w);
                l.rax |= scalarWidth(**e, kRax, 8) != 0;
            }
            if (call) l.vec = (u8)better(l.vec, floatTaken(s, i));
        }
        const bool changed = l.vec != in[b].vec || l.rax != in[b].rax;
        in[b] = l;
        return changed;
    };
    for (bool again = true; again;) {
        again = false;
        for (size_t i = rpo.size(); i-- > 0;) again |= pass(rpo[i]);
    }
    for (const auto& [s, w] : found) {
        const bool rax = s->def == kRax;
        s->def = kXmm0;
        s->clob.erase(std::remove(s->clob.begin(), s->clob.end(), (int)kXmm0), s->clob.end());
        if (rax) s->clob.push_back(kRax);
        s->e->fp = true;
        s->e->w = (u8)w;
    }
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

static int apiArgs(const std::string& full);

const analysis::Function* Flow::callee(const Expr& call) const {
    const analysis::Function* f = call.target ? prog.function(call.target) : nullptr;
    for (int hop = 0; f && f->thunk && hop < 4; ++hop)
        f = f->jump().hasTarget ? prog.function(f->jump().target) : nullptr;
    return f;
}

void Flow::transfer(int b, State& s, bool rewrite) {
    auto& st = B[b].st;
    int pushes = 0, own = 0;
    std::set<i64> near;
    u32 written = 0;
    std::set<i64> stored;
    std::map<i64, i64> given;
    RegState raxBefore;
    int lastCall = -1;
    if (!carry_.empty() && !x64 && (traps.empty() || (B[b].pred.size() > 1 && !B[b].apart))) {
        bool all = !B[b].pred.empty();
        for (const int p : B[b].pred) all &= carry_[p].done;
        if (all) {
            pushes = INT_MAX;
            stored = carry_[B[b].pred[0]].stored;
            for (const int p : B[b].pred) {
                pushes = std::min(pushes, carry_[p].pushes);
                std::erase_if(stored, [&](i64 at) { return !carry_[p].stored.count(at); });
            }
        }
    } else if (!carry_.empty() && B[b].pred.size() == 1) {
        const Block& p = B[B[b].pred[0]];
        if (p.term == Block::T::Next || (p.term == Block::T::Branch && (isThrow(*p.st.back()) || isTry(*p.st.back())))) {
            pushes = carry_[B[b].pred[0]].pushes;
            stored = carry_[B[b].pred[0]].stored;
            given = carry_[B[b].pred[0]].given;
        }
    }
    if (!carry_.empty() && !x64 && B[b].pred.size() == 1)
        if (const Block& p = B[B[b].pred[0]]; p.term == Block::T::Next || (p.term == Block::T::Branch && !p.st.empty() && (isThrow(*p.st.back()) || isTry(*p.st.back())))) {
            own = carry_[B[b].pred[0]].own;
            near = carry_[B[b].pred[0]].near;
        }
    for (size_t i = 0; i < st.size(); ++i) {
        Stmt& x = *st[i];
        if (x.dead) continue;
        ExprPtr raw = x.e;
        ExprPtr e = onStack(x.e, s), a = onStack(x.addr, s);
        if (rewrite) { x.e = e; x.addr = a; }
        if (x.k == SK::Assign && x.def < 16) {
            RegState n{3, 0};
            if (!x64 && x.def == kRsp && e->k == EK::Load && e->w == ptr && e->a[0]->k == EK::StackAddr)
                if (const auto it = parked_.find((i64)e->a[0]->imm); it != parked_.end() && it->second) n = {1, *it->second};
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
            if (rewrite && !B[b].apart && x.def == kRsp && n.k == 1 && (x64 || (b == entry_ && lastCall < 0))) minSp = std::min(minSp, n.v);
            if (rewrite && !B[b].apart && x.def == kRbp && n.k == 1 && !hasFrame) { hasFrame = true; frameOff = n.v; }
            if (x.pops && s[kRsp].k == 1) {
                pushes = std::max(0, pushes - x.pops);
                own = std::max(0, own - x.pops);
                for (int k = 0; k < x.pops; ++k) { const i64 at = s[kRsp].v + 4 * k; stored.erase(at); near.erase(at); given.erase(at); }
            }
            if (!x64 && x.def == kRsp && !x.pops && n.k == 1 && s[kRsp].k == 1 && n.v > s[kRsp].v && pushes != INT_MAX) {
                const int up = static_cast<int>(std::min<i64>((n.v - s[kRsp].v) / 4, INT_MAX));
                pushes = std::max(0, pushes - up);
                own = std::max(0, own - up);
                stored.erase(stored.begin(), stored.lower_bound(n.v));
                near.erase(near.begin(), near.lower_bound(n.v));
                given.erase(given.begin(), given.lower_bound(n.v));
            }
            s[x.def] = n;
            written |= 1u << x.def;
        } else if (x.k == SK::Store && a->k == EK::StackAddr) {
            if (!x64 && !rewrite) {
                const std::optional<i64> at = e->k == EK::StackAddr && raw->k == EK::Var && raw->var == kRsp ? std::optional<i64>((i64)e->imm) : std::nullopt;
                if (const auto [it, fresh] = parked_.try_emplace((i64)a->imm, at); !fresh && it->second != at) it->second.reset();
            }
            stored.insert((i64)a->imm);
            for (int k = 0; !x64 && k < x.w; k += 4) {
                stored.insert((i64)a->imm + k);
                near.insert((i64)a->imm + k);
            }
            if (e->k == EK::StackAddr) given[(i64)a->imm] = (i64)e->imm; else given.erase((i64)a->imm);
            const bool push = i && st[i - 1]->k == SK::Assign && st[i - 1]->def == kRsp && s[kRsp].k == 1 && (i64)a->imm == s[kRsp].v;
            const bool saves = raw->k == EK::Var && b == entry_ && raw->var < 16 && !(written >> raw->var & 1) &&
                               (raw->var == kRbx || raw->var == kRbp || raw->var == kRsi || raw->var == kRdi);
            const bool keeps = raw->k == EK::Var && raw->var < 16 && s[raw->var].k == 4;
            if (push && !saves && !keeps) { ++pushes; ++own; }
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
                    if (f->retPop) ci.stack = f->retPop / 4;
                    if (!f->retPop && fix > 0) ci.stack = std::max(ci.stack, std::min<int>((int)fix / 4, pushes));
                    if (prog.image()->isUnix() && f->stackArgs && s[kRsp].k == 1) while (ci.stack > f->stackArgs && !stored.count(s[kRsp].v + 4 * (ci.stack - 1))) --ci.stack;
                    if (f->noreturn && !ci.stack && s[kRsp].k == 1) while (ci.stack < (own ? own : 16) && near.count(s[kRsp].v + 4 * ci.stack)) ++ci.stack;
                    pops = f->retPop;
                }
            } else if (!x64) {
                ci.stack = fix > 0 ? std::min<int>((int)fix / 4, pushes) : pushes;
                pops = fix > 0 || ci.fixed >= 0 || prog.image()->isUnix() ? 0 : pushes * 4;
                if (prog.image()->isUnix() && s[kRsp].k == 1) {
                    int laid = 0;
                    while (laid < 16 && stored.count(s[kRsp].v + 4 * laid)) ++laid;
                    if (laid > pushes || !pushes) ci.stack = std::max(ci.stack, laid);
                }
                if (const auto* to = traps.empty() || !x.e->target ? nullptr : prog.function(x.e->target); to && to->thunk && to->slot) {
                    const char* import = prog.importName(to->slot);
                    const int want = import ? apiArgs(import) : -1;
                    bool given = want > pushes;
                    for (int k = 0; k < want; ++k) given &= stored.count(s[kRsp].v + 4 * k) != 0;
                    if (given) { ci.stack = want; pops = 0; }
                }
                if (rewrite) x.e->imm = pops ? 1 : 0;
            }
            if (!ci.known) for (int k = 0; k < abi.ints; ++k) ci.args.push_back({abi.intReg[k]});
            if (rewrite) {
                for (const Place& q : ci.args)
                    if (q.loc >= 0 && q.loc < 16 && s[q.loc].k == 1) { taken_.insert(s[q.loc].v); if (ci.known) bare_.insert(s[q.loc].v); }
                ci.stored = stored;
                if (!x64 && !x.w && s[kRsp].k == 1) takeStores(b, i, ci);
                if (!x64 && !x.w && s[kRsp].k != 1) takePushes(b, i, ci, fix > 0 ? static_cast<int>(fix) / 4 : f && ci.known ? std::max<int>(ci.stack, f->retPop / 4) : 16);
                calls_[&x] = ci;
            }
            raxBefore = s[kRax];
            lastCall = (int)i;
            if (x.def == kRax) s[kRax] = {3, 0};
            for (int c : x.clob) if (c < 16) s[c] = {3, 0};
            if (s[kRsp].k == 1 && !x.w) s[kRsp].v += pops;
            pushes = own = 0;
            near.clear();
            stored.clear();
            given.clear();
        } else {
            for (int c : x.clob) if (c < 16) s[c] = {3, 0};
            if (x.k == SK::Call && x.def >= 0 && x.def < 16) s[x.def] = {3, 0};
        }
    }
    if (!carry_.empty()) carry_[b] = {pushes, own, std::move(near), std::move(stored), std::move(given), true};
}

static bool isZeroAt(const std::vector<std::unique_ptr<Stmt>>& st, size_t at, const ExprPtr& e) {
    if (e->k == EK::Const) return !e->imm && !e->isAddr;
    if (e->k != EK::Var) return false;
    while (at-- > 0) {
        const Stmt& s = *st[at];
        if (s.dead) continue;
        if (std::find(s.clob.begin(), s.clob.end(), e->var) != s.clob.end()) return false;
        if (s.def == e->var) return s.k == SK::Assign && s.e->k == EK::Const && !s.e->imm && !s.e->isAddr;
    }
    return false;
}

void Flow::takePushes(int b, size_t call, CallInfo& c, int most) {
    c.loose = true;
    c.stack = 0;
    i64 at = 0;
    const auto offset = [&](const ExprPtr& e) -> std::optional<i64> {
        if (e->k == EK::Var && e->var == kRsp) return 0;
        if (e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub) && e->a[0]->k == EK::Var && e->a[0]->var == kRsp && e->a[1]->k == EK::Const) return e->op == Op::Add ? signedOf(e->a[1]->imm, 4) : -signedOf(e->a[1]->imm, 4);
        return std::nullopt;
    };
    std::set<i64> closed;
    size_t i = call;
    for (int hops = 0;;) {
        if (!i) {
            if (B[b].pred.size() != 1 || ++hops > 8 || B[B[b].pred[0]].term != Block::T::Next) break;
            b = B[b].pred[0];
            i = B[b].st.size();
            continue;
        }
        Stmt& s = *B[b].st[--i];
        if (s.dead) continue;
        if (s.k == SK::Call && s.e->k == EK::Call) break;
        if (s.k == SK::Assign && s.def == kRsp) {
            const auto by = offset(s.e);
            if (!by) break;
            at -= *by;
            continue;
        }
        const auto to = s.k == SK::Store ? offset(s.addr) : std::nullopt;
        if (!to) continue;
        const i64 off = at + *to;
        if (off < 0 || off & 3 || off / 4 + s.w / 4 > most || (s.w != 4 && s.w != 8) || s.e->w != s.w || !closed.insert(off).second || (s.w == 8 && !closed.insert(off + 4).second)) continue;
        const int loc = nLocs_++;
        c.given[static_cast<int>(off / 4)] = {loc, -1, 0, s.w, s.e->fp};
        s.k = SK::Assign;
        s.def = loc;
        s.addr = nullptr;
    }
    for (auto own = c.given.find(0); own != c.given.end(); own = c.given.find(c.stack)) c.stack += own->second.w / 4;
}

int Flow::headOf(int b, i64 from) const {
    const auto& pred = B[b].pred;
    if (pred.size() != 2) return -1;
    const auto side = [&](int p, int head) {
        if (p == head) return true;
        if (B[p].pred.size() != 1 || B[p].pred[0] != head || B[p].succ.size() != 1) return false;
        return std::all_of(B[p].st.begin(), B[p].st.end(), [&](const StmtPtr& s) {
            return s->dead || (s->k == SK::Assign && s->def != kRsp) || (s->k == SK::Store && s->addr->k == EK::StackAddr && (i64)s->addr->imm + s->w <= from);
        });
    };
    for (const int head : {pred[0], pred[1], B[pred[0]].pred.size() == 1 ? B[pred[0]].pred[0] : -1})
        if (head >= 0 && head != b && B[head].term == Block::T::Branch && B[head].succ.size() == 2 && side(pred[0], head) && side(pred[1], head)) return head;
    return -1;
}

void Flow::takeStores(int b, size_t call, CallInfo& c) {
    const i64 end = c.sp + 4 * c.stack;
    std::set<i64> closed;
    size_t i = call;
    for (int hops = 0;;) {
        if (!i) {
            if (++hops > 16) break;
            if (const int head = headOf(b, c.sp); head >= 0) {
                b = head;
                i = B[b].st.size();
                continue;
            }
            if (B[b].pred.size() != 1) break;
            const Block& p = B[B[b].pred[0]];
            if (p.term != Block::T::Next && !(p.term == Block::T::Branch && !p.st.empty() && (isThrow(*p.st.back()) || isTry(*p.st.back())))) break;
            b = B[b].pred[0];
            i = p.st.size();
            continue;
        }
        auto& st = B[b].st;
        Stmt& s = *st[--i];
        if (s.dead) continue;
        if (s.k == SK::Call && s.e->k == EK::Call) break;
        bool whole = true;
        for (const ExprPtr* e : {&s.e, &s.addr})
            walk(*e, [&](const ExprPtr& x) {
                if (x->k != EK::Load || x->a[0]->k != EK::StackAddr) return;
                const i64 at = (i64)x->a[0]->imm;
                for (i64 k = at & ~3ll; k < at + x->w; k += 4) closed.insert(k);
            });
        if (s.k != SK::Store || s.addr->k != EK::StackAddr) continue;
        const i64 at = (i64)s.addr->imm;
        if (at + s.w <= c.sp || at >= end) continue;
        const bool zeros = s.w == 16 && isZeroAt(st, i, s.e);
        whole = !((at - c.sp) & 3) && (s.w == 4 || s.w == 8 || s.w == 16) && at >= c.sp && at + s.w <= end && s.e->w == s.w;
        for (i64 k = at & ~3ll; k < at + s.w; k += 4) whole &= !closed.count(k);
        for (i64 k = at & ~3ll; k < at + s.w; k += 4) closed.insert(k);
        if (!whole) continue;
        const int loc = nLocs_++;
        if (zeros) {
            for (int k = 0; k < 4; ++k) c.given[(int)((at - c.sp) / 4) + k] = {loc, -1, 0, 4, false};
            s.e = mkConst(0, 4);
            s.w = 4;
        } else c.given[(int)((at - c.sp) / 4)] = {loc, -1, 0, s.w, s.e->fp};
        s.k = SK::Assign;
        s.def = loc;
        s.addr = nullptr;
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

    const bool loose = !x64 && prog.image()->isUnix();
    if (!traps.empty() || !x64) carry_.resize(n);
    std::vector<State> in(n);
    std::vector<char> seen(n, 0), weak(n, 0);
    for (auto& r : in[0]) r = {3, 0};
    in[0][kRsp] = {1, 0};
    if (loose) for (const int r : {kRbx, kRbp, kRsi, kRdi}) in[0][r] = {4, r};
    seen[0] = 1;
    bool changed = true;
    for (int round = 0; changed && round < 40; ++round) {
        changed = false;
        for (int b : rpo) {
            if (!seen[b]) continue;
            State s = in[b];
            transfer(b, s, false);
            const bool soft = (B[b].resumes && B[b].apart) || weak[b];
            for (int t : B[b].succ) {
                if (!seen[t]) { in[t] = s; seen[t] = 1; weak[t] = soft; changed = true; continue; }
                if (soft && !weak[t]) continue;
                if (!soft && std::exchange(weak[t], 0)) { in[t] = s; changed = true; continue; }
                for (int r = 0; r < 16; ++r) {
                    RegState& d = in[t][r];
                    if ((d.k == s[r].k && d.v == s[r].v) || r == kRsp) continue;
                    if (d.k != 3) { d = {3, 0}; changed = true; }
                }
            }
        }
    }
    for (int b : rpo) {
        State s = in[b];
        transfer(b, s, true);
        for (int t : B[b].succ)
            for (int r = (B[b].resumes && B[b].apart) || weak[b] ? 16 : 0; r < 16; ++r)
                if (r != kRsp && s[r].k == 1 && in[t][r].k != 1 && live[t] >> r & 1) taken_.insert(s[r].v);
    }
    collectSlots();
    toSlots();
    attachArgs();
    joinHalves();
}

bool Flow::escaped(i64 off) const {
    if (off < lent_) return true;
    auto it = taken_.upper_bound(off);
    if (it == taken_.begin()) return false;
    --it;
    return off - *it < kEscapeSpan && (off < 0) == (*it < 0);
}

bool Flow::saved(int loc) const { return loc >= 0 && loc < 32 && loc != kRsp && !(abi.scratch >> loc & 1); }

std::set<i64> Flow::savedSlots() {
    std::map<i64, int> regs;
    std::set<i64> bad, out;
    const auto same = [&](i64 off, int loc) { if (const auto [it, fresh] = regs.try_emplace(off, loc); !fresh && it->second != loc) bad.insert(off); };
    const auto place = [&](const ExprPtr& e) { return e && e->k == EK::Load && e->w == ptr && e->a[0]->k == EK::StackAddr; };
    eachStmt([&](Stmt& s, int) {
        const bool store = s.k == SK::Store && s.addr->k == EK::StackAddr;
        if (store && s.w == ptr && s.e->k == EK::Var && s.e->var < 16 && s.e->w == ptr && saved(s.e->var)) { same((i64)s.addr->imm, s.e->var); out.insert((i64)s.addr->imm); return; }
        if (s.k == SK::Assign && s.def < 16 && saved(s.def) && place(s.e)) { same((i64)s.e->a[0]->imm, s.def); return; }
        if (store) bad.insert((i64)s.addr->imm);
        for (const ExprPtr* e : {&s.e, &s.addr}) walk(*e, [&](const ExprPtr& x) { if (x->k == EK::Load && x->a[0]->k == EK::StackAddr) bad.insert((i64)x->a[0]->imm); });
    });
    std::erase_if(regs, [&](const auto& r) { return bad.count(r.first) || taken_.count(r.first) || !out.count(r.first); });
    std::vector<u32> in(B.size());
    for (bool again = true; again && !regs.empty();) {
        again = false;
        std::fill(in.begin(), in.end(), ~0u);
        std::set<i64> lost;
        for (bool changed = true; changed;) {
            changed = false;
            for (const int b : rpo) {
                u32 own = ~0u;
                for (const int p : B[b].pred) own &= in[p];
                for (const auto& s : B[b].st) {
                    if (s->dead) continue;
                    if (s->k == SK::Store && s->addr->k == EK::StackAddr)
                        if (const auto it = regs.find((i64)s->addr->imm); it != regs.end() && !(own >> it->second & 1)) lost.insert(it->first);
                    if (s->def >= 0 && s->def < 16) {
                        const auto it = place(s->e) ? regs.find((i64)s->e->a[0]->imm) : regs.end();
                        if (it != regs.end() && it->second == s->def) own |= 1u << s->def; else own &= ~(1u << s->def);
                    }
                    for (const int c : s->clob) if (c < 16) own &= ~(1u << c);
                }
                if (own != in[b]) { in[b] = own; changed = true; }
            }
        }
        for (const i64 off : lost) again |= regs.erase(off) != 0;
    }
    std::erase_if(out, [&](i64 off) { return !regs.count(off); });
    return out;
}

void Flow::collectSlots() {
    std::map<i64, int> least;
    auto note = [&](i64 off, int w) {
        Slot& s = slots[off];
        s.off = off;
        s.w = std::max(s.w, w);
        int& low = least.try_emplace(off, w).first->second;
        low = std::min(low, w);
    };
    bool flags = false;
    std::function<void(const ExprPtr&)> scan = [&](const ExprPtr& e) {
        if (!e) return;
        if (e->k == EK::Load && e->a[0]->k == EK::StackAddr) {
            note((i64)e->a[0]->imm, e->w);
            loaded_[(i64)e->a[0]->imm] = true;
            if (e->fp && e->w == 8) realSlots_.insert((i64)e->a[0]->imm);
            return;
        }
        if (e->k == EK::StackAddr && flags) return;
        if (e->k == EK::StackAddr) { taken_.insert((i64)e->imm); bare_.insert((i64)e->imm); return; }
        if (e->k == EK::Bin && e->op == Op::Add && e->a[0]->k == EK::StackAddr && e->a[1]->k != EK::Const) {
            taken_.insert((i64)e->a[0]->imm);
            indexed_.insert((i64)e->a[0]->imm);
            scan(e->a[1]);
            return;
        }
        scan(e->tgt);
        for (auto& a : e->a) scan(a);
    };
    eachStmt([&](Stmt& s, int) {
        if (s.k == SK::Assign && (s.def < 16 || asides_.count(s.def)) && s.e->k == EK::StackAddr) return;
        flags = s.k == SK::Assign && s.def == kFlags;
        if (s.k == SK::Store && s.addr->k == EK::StackAddr) {
            note((i64)s.addr->imm, s.w);
            if (s.e->fp && s.w == 8) realSlots_.insert((i64)s.addr->imm);
        } else scan(s.addr);
        scan(s.e);
    });
    for (const auto& [call, c] : calls_) {
        for (int k = 0; !x64 && c.known && !c.typed && !c.loose && !call->w && k < c.stack; ++k) {
            const i64 off = c.sp + ptr * k;
            const auto lent = taken_.upper_bound(off);
            if (c.given.count(k) || c.stored.count(off) || lent == taken_.begin() || *std::prev(lent) < c.sp) continue;
            note(off, ptr);
        }
        if (!call->w || !c.known) continue;
        const auto pass = [&](i64 off) {
            const auto after = slots.upper_bound(off);
            const bool covered = after != slots.begin() && std::prev(after)->first + std::max(std::prev(after)->second.w, 1) > off;
            if (off >= abi.firstStack && !covered && argIndexOfSlot(off) >= 0) note(off, ptr);
        };
        if (c.typed) { for (const Place& q : c.args) if (q.loc < 0) for (int i = 0; i < q.w; i += ptr) pass(c.sp + q.off + i); }
        else for (int k = 0; k < c.stack; ++k) pass(c.sp + abi.firstStack + ptr * k);
    }
    std::map<i64, i64> filled;
    std::set<i64> wiped;
    for (int b : rpo) {
        const auto& st = B[b].st;
        for (size_t i = 0; i < st.size(); ++i) {
            const Stmt& s = *st[i];
            if (!s.dead && s.k == SK::Store && s.w == 16 && s.addr->k == EK::StackAddr && isZeroAt(st, i, s.e)) wiped.insert((i64)s.addr->imm);
            if (s.dead || s.k != SK::Call || s.e->k != EK::Intrin || s.e->a.size() != 3 || s.e->a[0]->k != EK::StackAddr) continue;
            const std::string& n = s.e->name;
            const int each = n == "memset32" ? 4 : n == "memset64" ? 8 : n == "memset16" ? 2 : n == "memset" ? 1 : 0;
            if (!each) continue;
            ExprPtr count = s.e->a[2];
            for (size_t k = i; count->k == EK::Var && k-- > 0;) {
                if (std::find(st[k]->clob.begin(), st[k]->clob.end(), count->var) != st[k]->clob.end()) break;
                if (st[k]->dead || st[k]->def != count->var) continue;
                if (st[k]->k == SK::Assign) count = simplify(clone(st[k]->e));
                break;
            }
            if (count->k == EK::Const && count->imm && count->imm < 0x100000) { i64& size = filled[(i64)s.e->a[0]->imm]; size = std::max(size, (i64)count->imm * each); }
        }
    }
    std::vector<i64> parts;
    for (const auto& [off, s] : slots) {
        if (off < abi.firstStack || !((off - abi.firstStack) % ptr) || s.w >= ptr) continue;
        const i64 whole = off - (off - abi.firstStack) % ptr;
        const auto own = slots.find(whole);
        if (off + s.w > whole + ptr || (own != slots.end() && whole + own->second.w > off) || argIndexOfSlot(whole) < 0) continue;
        const auto before = slots.lower_bound(whole);
        if (before == slots.begin() || std::prev(before)->first + std::prev(before)->second.w <= whole) parts.push_back(whole);
    }
    for (const i64 off : parts) note(off, ptr);
    if (x64 && hasFrame && taken_.count(frameOff) && std::any_of(traps.begin(), traps.end(), [](const Trap& t) { return t.handler >= 0 && t.guard->cleanup && !t.guard->cpp; })) lent_ = frameOff;
    const std::set<i64> kept = savedSlots();
    for (i64 t : taken_) { Slot& s = slots[t]; s.off = t; s.taken = true; }
    for (auto it = slots.begin(); it != slots.end(); ++it) {
        if (it->first >= 0 || !indexed_.count(it->first)) continue;
        i64 end = it->first + std::max(it->second.w, 1);
        if (const auto f = filled.find(it->first); f != filled.end()) end = std::max(end, it->first + f->second);
        bool grown = false;
        for (auto nx = std::next(it); nx != slots.end() && nx->first < 0;) {
            const bool inside = nx->first < end, only = !nx->second.taken && nx->second.w && !loaded_.count(nx->first);
            const bool twin = nx->first == end && !nx->second.taken && nx->second.w == 16 && wiped.count(nx->first) && wiped.count(nx->first - 16);
            if (!inside && !twin && (nx->first != end || !only)) break;
            end = std::max(end, nx->first + std::max(nx->second.w, 1));
            grown = true;
            nx = slots.erase(nx);
        }
        if (grown) it->second.w = 0;
    }
    for (auto it = slots.begin(); it != slots.end(); ++it) {
        Slot& s = it->second;
        s.local = s.w > 0 && s.w <= 16 && !(s.w & (s.w - 1)) && (!escaped(s.off) || kept.count(s.off));
    }
    std::set<i64> passed;
    for (const auto& [call, c] : calls_) for (int k = 0; !x64 && !c.typed && !c.loose && k < c.stack; ++k) if (!c.given.count(k)) passed.insert(c.sp + (call->w ? ptr : 0) - ptr + abi.firstStack + ptr * k);
    for (auto it = slots.begin(); it != slots.end(); ++it) {
        auto nx = std::next(it);
        if (it->second.w > ptr)
            for (auto in = nx; in != slots.end() && in->first < it->first + it->second.w; ++in) if (passed.count(in->first)) it->second.local = in->second.local = false;
        if (nx == slots.end() || it->second.off + it->second.w <= nx->second.off) continue;
        const auto after = std::next(nx);
        if (it->second.local && nx->second.local && it->second.w == 8 && nx->first == it->first + 4 && least[nx->first] == 4 && nx->second.w == 4 && least[it->first] >= 4 &&
            (after == slots.end() || after->first >= it->first + 8) && (x64 || argIndexOfSlot(it->first) < 0)) {
            halves_.insert(it->first);
            it = nx;
            continue;
        }
        it->second.local = nx->second.local = false;
    }
    for (auto it = slots.begin(); it != slots.end();) {
        auto nx = std::next(it);
        if (nx != slots.end() && !nx->second.taken && it->second.w > nx->second.w &&
            nx->first + nx->second.w <= it->first + it->second.w && !passed.count(nx->first)) { slots.erase(nx); continue; }
        it = nx;
    }
    if (!x64)
        for (int k = 0, no = 0; k < 40; ++k, ++no) {
            stackArgNo_.push_back(no);
            auto it = slots.find(4 + 4 * k);
            if (it != slots.end() && it->second.w == 8) { stackArgNo_.push_back(no); wideArgs_[no] = realSlots_.count(it->first) != 0; ++k; }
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
    const auto upper = [&](i64 at) -> const Slot* {
        const auto it = halves_.count(at - 4) ? slots.find(at - 4) : slots.end();
        return it != slots.end() && it->second.local ? &it->second : nullptr;
    };
    std::function<ExprPtr(const ExprPtr&)> go = [&](const ExprPtr& e) -> ExprPtr {
        if (!e) return e;
        if (e->k == EK::Load && e->a[0]->k == EK::StackAddr) {
            if (const Slot* s = upper((i64)e->a[0]->imm)) return resize(mkCast(mkBin(Op::Shr, mkVar(s->loc, 8), mkConst(32, 1), 8), 4, false), e->w, e->fp);
            auto it = slots.find((i64)e->a[0]->imm);
            if (it != slots.end() && it->second.local) { ExprPtr v = mkVar(it->second.loc, e->w, e->fp); v->plain = e->plain; return v; }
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
        const Slot* const above = upper((i64)s.addr->imm);
        auto it = slots.find((i64)s.addr->imm);
        if (!above && (it == slots.end() || !it->second.local)) return;
        const Slot& sl = above ? *above : it->second;
        s.k = SK::Assign;
        s.def = sl.loc;
        s.addr = nullptr;
        if (s.w < sl.w) {
            auto ins = std::make_shared<Expr>();
            ins->k = EK::Insert;
            ins->w = (u8)sl.w;
            ins->imm = above ? 4 : 0;
            ins->a = {mkVar(sl.loc, sl.w), s.e};
            s.e = ins;
        }
    });
}

void Flow::joinHalves() {
    std::map<int, i64> wide;
    for (const i64 at : halves_) if (const auto it = slots.find(at); it != slots.end() && it->second.local) wide[it->second.loc] = at;
    if (wide.empty()) return;
    for (const int b : rpo) {
        std::map<int, Stmt*> half;
        for (const auto& s : B[b].st) {
            if (s->dead) continue;
            const bool part = s->k == SK::Assign && wide.count(s->def) && s->e->k == EK::Insert && s->e->a[0]->k == EK::Var && s->e->a[0]->var == s->def && s->e->a[1]->w == 4;
            const auto use = [&](const ExprPtr& e) { walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var) half.erase(x->var); }); };
            use(part ? s->e->a[1] : s->e);
            use(s->addr);
            if (s->k == SK::Call && !traps.empty()) half.clear();
            if (!part) { half.erase(s->def); continue; }
            const auto it = half.find(s->def);
            if (it == half.end() || it->second->e->imm == s->e->imm) { half[s->def] = s.get(); continue; }
            Stmt& first = *it->second;
            const int loc = nLocs_++;
            const ExprPtr held = mkVar(loc, 4), own = resize(s->e->a[1], 4, false), other = resize(first.e->a[1], 4, false);
            first.def = loc;
            first.e = other;
            first.w = 0;
            s->e = mkIntrin("__PAIR64__", {s->e->imm ? own : held, s->e->imm ? held : own}, 8);
            half.erase(it);
        }
    }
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
        if (!c.known && !x64) { if (abi.ints == 2) a.push_back(softVar(kRcx, 4)); }
        else {
            const analysis::Function* to = c.known ? callee(*s.e) : nullptr;
            for (const Place& q : c.args) {
                const int w = q.fp && to ? std::min(laneTaken(*to, q.loc), x64 ? 16 : 8) : 16;
                a.push_back(!q.fp ? softVar(q.loc, ptr) : w < 16 ? mkVar(q.loc, w, true) : softVar(q.loc, 16, true));
            }
        }
        if (!c.known && x64) {
            std::vector<ExprPtr> vec;
            for (int i = 0; i < abi.vecs; ++i) vec.push_back(softVar(kXmm0 + i, 16, true));
            s.addr = mkIntrin("", std::move(vec), 4);
        }
        for (int k = 0;; ++k) {
            if (const auto own = c.given.find(k); own != c.given.end() && k < c.stack) {
                a.push_back(softVar(own->second.loc, own->second.w, own->second.fp));
                k += std::max(own->second.w / ptr, 1) - 1;
                continue;
            }
            if (c.loose) break;
            const i64 off = entrySp + abi.firstStack + ptr * k;
            if (c.known || !x64 ? k >= c.stack : !c.stored.count(off) || loaded_.count(off) || taken_.count(off)) break;
            auto it = slots.find(off);
            if (it == slots.end() || !it->second.w) {
                bool later = false;
                for (int n = k + 1; c.known && x64 && n < c.stack && !later; ++n) { const auto next = slots.find(entrySp + abi.firstStack + ptr * n); later = next != slots.end() && next->second.w; }
                if (!later) break;
                a.push_back(mkVar(nLocs_++, 4));
                continue;
            }
            a.push_back(it->second.local ? softVar(it->second.loc, it->second.w) : mkLoad(mkStack(off, ptr), it->second.w));
            if (!x64) k += std::max(it->second.w / ptr, 1) - 1;
        }
    });
}

void Flow::splitReturns() {
    bool any = false;
    for (int b : rpo) {
        if (B[b].term != Block::T::Ret || B[b].joint || B[b].pred.size() < 2 || B[b].pred.size() > 16) continue;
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
            B[n].tries = B[b].tries;
            B[n].apart = B[b].apart;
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
        for (int i = 0, n = xmmTaken(f); i < n; ++i) out.push_back({kXmm0 + i, -1, 0, 0, true});
    } else if (abi.shared) {
        const int n = all || f.stackArgs ? abi.ints : std::max(ints, vecs);
        for (int i = 0; i < n; ++i) {
            const bool fp = (f.argMask >> (8 + i) & 1) && !(f.argMask >> i & 1);
            if (all) out.push_back({abi.intReg[i], kXmm0 + i, 0, 0, fp});
            else out.push_back({fp ? kXmm0 + i : abi.intReg[i], -1, 0, 0, fp});
        }
    } else {
        if (f.stackArgs && vecs < abi.vecs) ints = abi.ints;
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
    for (size_t i = 0; i < regs_.size(); ++i) {
        if (loc != regs_[i].loc && loc != regs_[i].alt) continue;
        if (!proto && regs_[i].alt >= 0) {
            const bool whole = fn.argMask & abi.bit(regs_[i].loc), real = fn.argMask & abi.bit(regs_[i].alt);
            if (whole != real && (loc == regs_[i].loc) != whole) return -1;
        }
        return (int)i;
    }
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
    static constexpr size_t kMostPhis = sizeof(void*) == 8 ? 4000000 : 800000, kMostBytes = sizeof(void*) == 8 ? 3ull << 30 : 400u << 20;
    const int n = (int)B.size(), L = nLocs_, words = (L + 63) / 64;
    if ((u64)n * words * 24 > kMostBytes) throw TooBig{};
    size_t phis = 0;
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
        if (!(i & 255)) check();
        std::vector<int> todo = defs[i];
        for (int b : todo) queued[b] = i;
        while (!todo.empty()) {
            int b = todo.back();
            todo.pop_back();
            for (int d : df[b]) {
                if (has2[d] == i || !has(in[d], i)) continue;
                has2[d] = i;
                if (++phis > kMostPhis) throw TooBig{};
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
        if (cur[loc].back() < 0) { const int v = freshVar(loc); cur[loc].back() = v; }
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
                int v = -1;
                if (s->k == SK::Call && (x64 ? c == kXmm0 : (c >= kSt0 && c < kSt0 + 8) || c == kRdx)) {
                    v = freshVar(c);
                    V[v].st = s.get();
                    V[v].blk = b;
                    clob.push_back(v);
                }
                if (cur[c].empty()) top(c);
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
                    for (size_t i = 0; i < B[t].phis.size(); ++i) {
                        const int loc = phiLoc[t][i];
                        if (!cur[loc].empty() && cur[loc].back() < 0) {
                            if (undef[loc] < 0) undef[loc] = freshVar(loc);
                            B[t].phis[i].args[j] = undef[loc];
                        } else B[t].phis[i].args[j] = top(loc);
                    }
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

void Flow::dropKept() {
    if (!fn.outMask || !fn.inMask) return;
    std::map<std::string, int> set;
    std::map<std::string, std::vector<Stmt*>> last;
    for (const int b : rpo)
        for (size_t i = 0; i < B[b].st.size(); ++i) {
            Stmt& s = *B[b].st[i];
            if (s.dead || s.k != SK::Call || s.e->k != EK::Intrin) continue;
            if (s.e->isAddr) { ++set[s.e->name]; continue; }
            if (s.e->name.compare(0, 6, "__set_") != 0) continue;
            size_t k = i + 1;
            while (k < B[b].st.size() && B[b].st[k]->k == SK::Call && B[b].st[k]->e->k == EK::Intrin && B[b].st[k]->e->name.compare(0, 6, "__set_") == 0) ++k;
            if (k < B[b].st.size() && B[b].st[k]->k == SK::Ret) last[s.e->name.substr(5)].push_back(&s); else ++set[s.e->name.substr(5)];
        }
    for (auto& [name, all] : last) {
        if (set[name] != 1) continue;
        for (Stmt* s : all) {
            const ExprPtr& v = s->e->a[0];
            if (v->k != EK::Var || V[v->var].k != DK::Stmt) continue;
            const Stmt& d = *V[v->var].st;
            if (d.k == SK::Call && d.e->k == EK::Intrin && d.e->isAddr && d.e->name == name) s->dead = true;
        }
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
            (V[a].st->e->k == EK::Const || V[a].st->e->k == EK::StackAddr || (V[a].st->e->k == EK::Var && V[a].st->e->w == ptr && V[V[a].st->e->var].k == DK::Entry && saved(V[V[a].st->e->var].loc)))) x = V[a].st->e;
        else if (V[a].k == DK::Phi && depth < 4) x = phiValue(a, depth + 1);
        if (!x) x = mkVar(a, ptr);
        if (r && !equal(r, x)) return nullptr;
        r = x;
    }
    return r && (r->k != EK::Var || (V[r->var].k == DK::Entry && saved(V[r->var].loc))) ? r : nullptr;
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
        if (r->k == EK::Var && r->var != e->var && ((V[r->var].k == DK::Entry && saved(V[r->var].loc)) || webSafe(x.st, at, r->var))) {
            auto n = std::make_shared<Expr>(*r);
            if (e->soft) { n->soft = true; n->fp |= e->fp; if (n->w > 8 && e->w <= 8) n->w = e->w; return n; }
            if (e->w <= r->w) { n->w = e->w; n->fp = e->fp; n->plain &= e->fp; return n; }
            return resize(n, e->w, e->fp);
        }
        return e;
    }
    if (e->k == EK::Cond) {
        const SsaVar& f = V[e->a[0]->var];
        if (f.k == DK::Stmt && f.st->k == SK::Assign && f.st->e->k == EK::Flags) return condOf(e->cc, *f.st->e, testedEqual_.count(e->a[0]->var));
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
        for (const auto& s : B[b].st)
            for (const ExprPtr& e : {s->e, s->addr})
                walk(e, [&](const ExprPtr& x) { if (x->k == EK::Cond && (x->cc == CC::Z || x->cc == CC::NZ) && x->a[0]->k == EK::Var) testedEqual_.insert(x->a[0]->var); });
    for (int b : rpo)
        for (size_t i = 0; i < B[b].st.size(); ++i) {
            Stmt& s = *B[b].st[i];
            if (s.dead) continue;
            s.e = simplify(prop(s.e, &s));
            s.addr = simplify(prop(s.addr, &s));
            if (s.k == SK::Store && s.addr->k == EK::StackAddr) {
                if (s.e->k == EK::Var && V[s.e->var].k == DK::Entry) {
                    if (saved(V[s.e->var].loc)) s.dead = true;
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
            if (x.k == DK::Phi) {
                const Block& in = B[x.blk];
                const auto& args = in.phis[x.phi].args;
                const auto gate = [&](size_t j) { const Block& p = B[in.pred[j]]; return p.term == Block::T::Branch && p.succ[1] == x.blk && isTry(*p.st.back()); };
                bool plain = traps.empty();
                size_t gates = 0;
                if (!plain) for (size_t j = 0; j < args.size(); ++j) gates += gate(j);
                plain |= !gates || gates == args.size();
                for (size_t j = 0; j < args.size(); ++j) if (plain || !gate(j)) f(args[j], (int)v, false);
            }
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

static bool isCanary(const ExprPtr& e) {
    if (!e || e->k != EK::Bin || (e->op != Op::Sub && e->op != Op::Xor)) return false;
    for (const ExprPtr& a : e->a)
        if (a->k == EK::Intrin && a->a.size() == 1 && a->a[0]->k == EK::Const &&
            ((a->name == "__readfsqword" && a->a[0]->imm == 0x28) || (a->name == "__readgsdword" && a->a[0]->imm == 0x14))) return true;
    return false;
}

void Flow::findUndef() {
    undef_ = reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Undef) return !x64 && x.loc >= kSt0 && x.loc < kFlags ? 1 : 0;
        if (x.k == DK::Entry) { const int i = argIndex(v); return i < 0 || i >= ownArgs() ? 0 : 1; }
        if (x.k == DK::Phi && !traps.empty() && (x.loc >= 32 || !(abi.scratch >> x.loc & 1))) {
            const Block& in = B[x.blk];
            const auto& args = in.phis[x.phi].args;
            bool thrown = false, given = false;
            for (size_t j = 0; j < args.size(); ++j) {
                const Block& p = B[in.pred[j]];
                if (p.term != Block::T::Branch || p.succ[1] != x.blk || !isThrow(*p.st.back())) continue;
                thrown = true;
                const SsaVar& a = V[args[j]];
                given |= a.k == DK::Stmt || a.k == DK::Phi;
            }
            if (thrown && given) return 1;
        }
        if (x.k == DK::Stmt && x.loc == kRax && isCanary(x.st->e)) return 0;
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
        {"GetProcAddress", 2}, {"_CxxThrowException", 2}, {"TlsSetValue", 2}, {"WaitForSingleObject", 2}, {"GlobalAlloc", 2}, {"realloc", 2},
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

ExprPtr Flow::scalar(const ExprPtr& e, int w) {
    if (w > 8 || e->k != EK::Var || e->w <= w) return e;
    return mkVar(e->var, w, true);
}

bool Flow::returnsSingle(const Expr& c) const {
    const VA at = c.target ? c.target : c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const ? c.tgt->a[0]->imm : 0;
    return at && prog.returnKind(at) == 'f';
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
        if (const auto k = analysis::signatureOf(symbol, prog.image()->format())) {
            kinds = k->kinds;
            more = k->variadic;
            if (k->member && !ints.empty() && !undef(ints[0])) kinds->insert(0, 1, 'i');
            exact = !k->member;
        }
    } else if (c.fixed >= 0) {
        kinds = std::string((size_t)c.fixed, 'i');
        more = true;
    }
    const int lane = kinds && symbol ? returnsSingle(*s.e) ? 4 : 8 : 16;
    size_t i = 0, f = 0, k = 0;
    auto next = [&](char kind) -> ExprPtr {
        if (kind == 'i' && i < ints.size()) return ints[i++];
        if (kind == 'f' && f < vec.size()) return scalar(vec[f++], lane);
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
        auto undef = [&](const ExprPtr& e) {
            if (e->k != EK::Var || !isUndef(e->var)) return false;
            const int loc = V[e->var].loc;
            return padGuards_.empty() || (loc < 32 && (abi.scratch >> loc & 1)) || !undef_[(size_t)e->var].hi;
        };
        if (ci->second.typed) return;
        if (!ci->second.known) {
            const ExprPtr& t = s.e->tgt;
            const char* import = nullptr;
            if (t && t->k == EK::Load && t->a[0]->k == EK::Const) import = prog.importName(t->a[0]->imm);
            if (!import && s.e->target)
                if (const auto* f = prog.function(s.e->target); f && f->thunk && !f->jump().hasTarget) {
                    if (!x64) import = prog.importName(f->slot);
                    disasm::Disassembler dis(prog.image()->bitness());
                    ZydisDecodedInstruction d;
                    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                    if (!import && dis.reDecode(f->jump(), d, o) && o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && o[0].mem.base == ZYDIS_REGISTER_RIP)
                        import = prog.importName(f->jump().address + d.length + (u64)o[0].mem.disp.value);
                }
            if (!import && abi.sysv && s.e->target && !prog.function(s.e->target)) import = prog.importName(s.e->target);
            int want = import ? apiArgs(import) : -1;
            const int fixed = ci->second.fixed;
            if (const auto k = !x64 && import ? analysis::signatureOf(import, prog.image()->format()) : std::nullopt; k && !k->member) {
                want = (int)k->kinds.size();
                if (k->variadic) {
                    const auto v = want && want < (int)a.size() ? formatKinds(a[want]) : std::nullopt;
                    want = v ? want + (int)v->size() : -1;
                }
            }
            if (fixed > 0 && fixed <= (int)a.size())
                if (const auto v = formatKinds(a[fixed - 1])) want = fixed + (int)v->size();
            if (abi.sysv) sysvArgs(s, ci->second, b, import);
            else if (x64) {
                size_t n = std::min<size_t>(4, a.size());
                const VA at = s.e->target ? s.e->target : t && t->k == EK::Load && t->a[0]->k == EK::Const ? t->a[0]->imm : 0;
                for (size_t i = 0; i < n; ++i) {
                    bool bad = undef(a[i]);
                    if ((import || (fixed >= 0 && (int)i >= fixed)) && a[i]->k == EK::Var && V[a[i]->var].k == DK::Entry &&
                        V[a[i]->var].loc == abi.intReg[i] && want < 0 && !s.w) bad = true;
                    const ExprPtr& x = s.addr->a[i];
                    const bool fp = x->k == EK::Var && V[x->var].k == DK::Stmt && !undef(x);
                    if (bad && fp) { a[i] = scalar(x, import && prog.returnKind(at) == 'f' ? 4 : import && prog.returnKind(at) == 'd' ? 8 : 16); continue; }
                    if (bad) { a.resize(i); break; }
                }
                if (want >= 0 && (int)a.size() > want) a.resize(want);
                s.addr = nullptr;
            } else if (abi.ints != 2) {
                if (want >= 0 && (int)a.size() > want) a.resize(want);
            } else if (!a.empty()) {
                const bool ecx = !import && a[0]->k == EK::Var && V[a[0]->var].k == DK::Stmt && V[a[0]->var].blk == b &&
                                 uses_[a[0]->var].size() == 1;
                if ((!ecx && a[0]->k == EK::Var) || (import && !std::strchr(import, '?'))) a.erase(a.begin()); else s.e->imm |= 2;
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
        if (prog.image()->isUnix()) {
            u64 sum = 0;
            const Expr* e = x.st->e.get();
            for (int hop = 0; hop < 3 && e->k == EK::Bin && e->op == Op::Add && e->a[0]->k == EK::Var && e->a[1]->k == EK::Const && V[e->a[0]->var].k == DK::Stmt && V[e->a[0]->var].st->k == SK::Assign; ++hop) {
                sum += e->a[1]->imm;
                e = V[e->a[0]->var].st->e.get();
            }
            if (e->k == EK::Const && prog.image()->vaInImage((u32)(sum + e->imm))) return 0;
        }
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

void Flow::findReads() {
    given_.clear();
    if (!x64) return;
    std::vector<int> todo;
    const auto mark = [&](const ExprPtr& x) { if (x->k == EK::Var && !std::exchange(V[x->var].read, true)) todo.push_back(x->var); };
    for (int b : rpo)
        for (const auto& s : B[b].st) {
            if (s->dead) continue;
            if (s->k == SK::Ret) {
                const auto at = [](const ExprPtr& x) { return x && x->k == EK::Var ? x->var : -1; };
                given_[s.get()] = {at(s->e), at(s->addr)};
                continue;
            }
            if (s->k == SK::Assign && s->def >= 0 && V[s->def].loc == kFlags) continue;
            walk(s->e, mark);
            walk(s->addr, mark);
        }
    while (!todo.empty()) {
        const SsaVar& x = V[todo.back()];
        todo.pop_back();
        if (x.k == DK::Phi) { for (const int a : B[x.blk].phis[x.phi].args) if (!std::exchange(V[a].read, true)) todo.push_back(a); }
        else if (x.k == DK::Stmt && x.loc == kFlags) walk(x.st->e, mark);
    }
}

int Flow::lastSet(const Stmt& ret) const {
    std::vector<char> seen(B.size(), 0);
    std::vector<std::pair<int, size_t>> todo{{ret.blk, B[ret.blk].st.size()}};
    int way = 0;
    while (!todo.empty()) {
        const auto [b, end] = todo.back();
        todo.pop_back();
        int found = 0;
        for (size_t i = end; i-- > 0 && !found;) {
            const Stmt& s = *B[b].st[i];
            if (s.k == SK::Ret || s.def < 0) { if (s.k == SK::Call) return 0; continue; }
            const int loc = V[s.def].loc;
            if (s.k == SK::Call && loc != kRax && loc != kXmm0) return 0;
            if (loc != kRax && loc != kXmm0) continue;
            if (s.k == SK::Assign && (s.popped || (s.e->k == EK::Var && isUndef(s.e->var)))) continue;
            found = loc == kXmm0 ? 1 : -1;
        }
        if (found && way && found != way) return 0;
        if (found) { way = found; continue; }
        if (B[b].pred.empty()) return 0;
        for (const int p : B[b].pred) if (!std::exchange(seen[p], 1)) todo.push_back({p, B[p].st.size()});
    }
    return way;
}

std::vector<char> Flow::neededFor(int loc) const {
    std::vector<char> need(V.size(), 0);
    std::vector<int> todo;
    const auto mark = [&](const ExprPtr& x) { if (x->k == EK::Var && !need[x->var]) { need[x->var] = 1; todo.push_back(x->var); } };
    for (int b : rpo)
        for (const auto& s : B[b].st) {
            if (s->dead || (s->k == SK::Assign && !s->side && !hasKind(s->e, EK::Call))) continue;
            if (s->k != SK::Ret || loc == kRax) walk(s->e, mark);
            if (s->k != SK::Ret || loc == kXmm0) walk(s->addr, mark);
        }
    while (!todo.empty()) {
        const SsaVar& x = V[todo.back()];
        todo.pop_back();
        if (x.k == DK::Phi) { for (const int a : B[x.blk].phis[x.phi].args) if (!need[a]) { need[a] = 1; todo.push_back(a); } }
        else if (x.k == DK::Stmt && x.st->k == SK::Assign) { walk(x.st->e, mark); walk(x.st->addr, mark); }
    }
    return need;
}

std::optional<u64> Flow::laneBits(const ExprPtr& e, int w, int depth) const {
    if (depth > 6) return std::nullopt;
    if (e->k == EK::Const) return e->isAddr ? std::nullopt : std::optional<u64>(e->imm & maskOf(w));
    if (e->k == EK::Load && e->w >= w && e->a[0]->k == EK::Const) {
        const Section* sec = prog.image()->sectionForVA(e->a[0]->imm);
        u64 v = 0;
        return sec && !sec->writable && prog.image()->readBytes(e->a[0]->imm, &v, w) ? std::optional<u64>(v) : std::nullopt;
    }
    if (e->k == EK::Var) return V[e->var].k == DK::Stmt && V[e->var].st->k == SK::Assign ? laneBits(V[e->var].st->e, w, depth + 1) : std::nullopt;
    if (e->k == EK::Cast && !e->fp && !e->a[0]->fp && e->a[0]->w >= w) return laneBits(e->a[0], w, depth + 1);
    if (e->k == EK::Insert && !e->imm && e->a[1]->w >= w) return laneBits(e->a[1], w, depth + 1);
    if (e->k == EK::Intrin && e->a.size() == 1 && (e->name == "_mm_set_ss" || e->name == "_mm_set_sd") && e->a[0]->w >= w) return laneBits(e->a[0], w, depth + 1);
    if (e->k == EK::Intrin && e->a.size() == 2 && ((e->name == "_mm_move_ss" && w == 4) || e->name == "_mm_move_sd")) return laneBits(e->a[1], w, depth + 1);
    return std::nullopt;
}

int Flow::floatLane(const ExprPtr& e, int depth) const {
    if (depth > 6) return 0;
    if (e->k == EK::Var) return V[e->var].k == DK::Stmt && V[e->var].st->k == SK::Assign ? floatLane(V[e->var].st->e, depth + 1) : e->fp && e->w <= 8 ? e->w : 0;
    if (e->k == EK::Insert && e->imm == 0) return floatLane(e->a[1], depth + 1);
    if (e->fp && e->w <= 8) return e->w;
    if (e->k != EK::Intrin) return 0;
    const auto ends = [&](const char* s) { return e->name.size() > 3 && e->name.compare(e->name.size() - 3, 3, s) == 0; };
    if (e->name.rfind("_mm_cvt", 0) == 0) return ends("_ps") || ends("_ss") ? 4 : ends("_pd") || ends("_sd") ? 8 : 0;
    const bool flips = e->name.rfind("_mm_xor_", 0) == 0, keeps = e->name.rfind("_mm_and_", 0) == 0, sets = e->name.rfind("_mm_or_", 0) == 0;
    if ((flips || keeps || sets) && e->a.size() == 2) {
        int w = 0;
        for (const auto& a : e->a) if (a->k != EK::Load && !laneBits(a, 4)) w = std::max(w, floatLane(a, depth + 1));
        if (w) return w;
        for (const auto& a : e->a) {
            if (const auto m = laneBits(a, 8); m && *m == (keeps ? ~0ull >> 1 : 1ull << 63)) return 8;
            if (const auto m = laneBits(a, 4); m && *m == (keeps ? 0x7FFFFFFFull : 0x80000000ull)) return 4;
        }
    }
    return ends("_ps") || ends("_ss") ? 4 : ends("_pd") || ends("_sd") ? 8 : 0;
}

void Flow::decideReturn() {
    findUndef();
    int lane = 0;
    bool forFloat = false, forInt = false, copied = false, moved = false, onlyFloat = false, onlyInt = false;
    if (x64 && !proto) {
        const auto needInt = neededFor(kRax), needFloat = neededFor(kXmm0);
        std::vector<char> seen(V.size(), 0);
        std::vector<int> todo;
        const auto add = [&](int v) { if (!seen[v]) { seen[v] = 1; todo.push_back(v); } };
        const auto each = [&](bool real, const auto& f) {
            std::fill(seen.begin(), seen.end(), 0);
            eachStmt([&](Stmt& s, int) { if (s.k == SK::Ret) { const ExprPtr& e = real ? s.addr : s.e; if (e && e->k == EK::Var) add(e->var); else if (e && !real) forInt = true; } });
            while (!todo.empty()) {
                const int v = todo.back();
                todo.pop_back();
                if (V[v].k != DK::Phi && V[v].k != DK::Undef && V[v].loc != (real ? kXmm0 : kRax)) (real ? moved : copied) = true;
                if (V[v].k == DK::Phi) { for (const int a : B[V[v].blk].phis[V[v].phi].args) add(a); }
                else if (V[v].k == DK::Stmt && V[v].st->k == SK::Assign && V[v].st->e->k == EK::Var) add(V[v].st->e->var);
                else if (V[v].k == DK::Stmt) f(v, *V[v].st);
            }
        };
        each(true, [&](int v, Stmt& s) {
            if (needInt[v]) return;
            int w = s.k == SK::Call ? s.e->k == EK::Call && s.e->fp && s.e->w <= 8 ? s.e->w : 0 : floatLane(s.e);
            if (!w && s.k == SK::Assign && s.e->k != EK::Const && (s.e->w == 4 || s.e->w == 8)) w = s.e->w;
            if (w) { forFloat = true; lane = std::max(lane, w); }
        });
        each(false, [&](int v, Stmt& s) { forInt |= s.k == SK::Assign && !s.popped && !needFloat[v] && !isCanary(s.e); });
        for (const bool real : {true, false}) {
            std::fill(seen.begin(), seen.end(), 0);
            for (const auto& [s, v] : given_) if (const int at = real ? v.second : v.first; at >= 0) add(at);
            while (!todo.empty()) {
                const int v = todo.back();
                todo.pop_back();
                if (V[v].k == DK::Phi) { if (V[v].read) continue; for (const int a : B[V[v].blk].phis[V[v].phi].args) add(a); continue; }
                if (V[v].k != DK::Stmt || V[v].read || V[v].loc != (real ? kXmm0 : kRax)) continue;
                const Stmt& s = *V[v].st;
                if (s.k == SK::Call) { onlyFloat |= real && s.e->k == EK::Call && s.e->fp && s.e->w <= 8; continue; }
                if (s.k != SK::Assign || s.popped || (s.e->k == EK::Var && isUndef(s.e->var)) || isCanary(s.e)) continue;
                if (!real) { onlyInt = true; continue; }
                const int w = s.e->k == EK::Const ? 0 : floatLane(s.e);
                lane = std::max(lane, w ? w : s.e->k != EK::Const && s.e->w <= 8 ? s.e->w : 0);
                onlyFloat |= w || s.e->w <= 8 || s.e->k == EK::Const;
            }
        }
    }
    const auto floats = floatGrades();
    const auto grade = reaching([&](int v) {
        const SsaVar& x = V[v];
        if (x.k == DK::Undef) return 0;
        if (x.loc != kRax && x.loc != kXmm0) return isUndef(v) && x.k != DK::Phi ? 0 : 2;
        if (x.k == DK::Entry) return 0;
        if (x.k == DK::Phi) return -1;
        if (x.st->k == SK::Call) return x.st->e->k == EK::Call ? 1 : 2;
        if (x.loc == kRax && isCanary(x.st->e)) return 0;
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
    if (any && x64 && !proto && !(forFloat && forInt)) returnsFp = forFloat || (moved && !forInt && !copied);
    if (any && x64 && !proto) {
        if (onlyFloat != onlyInt) returnsFp = onlyFloat;
        else if (onlyFloat || ((forFloat || moved) && forInt)) {
            int way = 0;
            bool one = true;
            eachStmt([&](Stmt& s, int b) { if (s.k == SK::Ret) { s.blk = b; const int w = lastSet(s); one &= !w || !way || w == way; if (w) way = w; } });
            if (one && way) returnsFp = way > 0;
        }
    }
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
        if (returnsFp && s.addr) {
            s.e = s.addr;
            if (lane && s.e->k == EK::Var) s.e = mkVar(s.e->var, lane, true);
            else if (s.e->k == EK::Const) s.e = resize(s.e, lane ? lane : 8, true);
        }
        else if (!returnsValue) s.e = nullptr;
        else if (s.e->k == EK::Var && s.e->soft && V[s.e->var].loc >= kXmm0 && V[s.e->var].loc < kFlags) { s.e = clone(s.e); s.e->soft = false; }
        s.addr = nullptr;
    });
}

static bool partOf(const ExprPtr& e, int var) {
    if (e->w != 1 || e->k != EK::Bin || e->a[1]->k != EK::Const) return false;
    const Expr* x = e->a[0].get();
    while (x->k == EK::Cast && !x->fp) x = x->a[0].get();
    if (x->k != EK::Var || x->var != var) return false;
    const u8 c = static_cast<u8>(e->a[1]->imm);
    return e->op == Op::And ? c < 0x80 && std::popcount(c) >= 6 : (e->op == Op::Or || e->op == Op::Xor) && c >= 0x80;
}

void Flow::naturalWidths() {
    collectUses();
    for (auto& v : V) v.natural = 0;
    auto real = [&](int v) { return V[v].loc >= kXmm0 && V[v].loc < kFlags; };
    std::vector<u8> taken(V.size(), 0);
    std::vector<char> split(V.size(), 0);
    eachStmt([&](Stmt& s, int) {
        auto see = [&](const ExprPtr& x) { if (x->k == EK::Var && !x->fp && !x->soft && x->w <= ptr) split[x->var] = 1; };
        walk(s.e, see);
        walk(s.addr, see);
    });
    eachStmt([&](Stmt& s, int) {
        auto see = [&](const ExprPtr& x) {
            if (x->k != EK::Var || !x->fp || x->w > 8) return;
            if (!real(x->var)) {
                if (V[x->var].k == DK::Entry && x->w > ptr && !split[x->var]) V[x->var].natural = x->w;
                return;
            }
            if (x->soft) return;
            taken[x->var] = std::max(taken[x->var], x->w);
            if (V[x->var].k == DK::Entry) V[x->var].natural = std::max(V[x->var].natural, x->w);
        };
        walk(s.e, see);
        walk(s.addr, see);
    });
    for (bool changed = true; changed;) {
        changed = false;
        const auto pass = [&](int from, int to) { if (real(from) && real(to) && taken[from] < taken[to]) { taken[from] = taken[to]; changed = true; } };
        for (int b : rpo) {
            for (auto& s : B[b].st) if (!s->dead && s->k == SK::Assign && s->def >= 0 && s->e->k == EK::Var) pass(s->e->var, s->def);
            for (auto& p : B[b].phis) if (!p.dead) for (int a : p.args) pass(a, p.def);
        }
    }
    for (size_t v = 0; v < V.size(); ++v) if (V[v].k == DK::Entry && !V[v].natural && real((int)v)) V[v].natural = taken[v];
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : rpo) {
            auto up = [&](int v, int w) { if (V[v].natural < w) { V[v].natural = (u8)w; changed = true; } };
            for (auto& p : B[b].phis) if (!p.dead) for (int a : p.args) if (V[a].k != DK::Undef && !(V[a].k == DK::Entry && argIndex(a) < 0)) up(p.def, V[a].natural);
            for (auto& s : B[b].st) {
                if (s->dead || s->def < 0) continue;
                const ExprPtr& e = s->e;
                if (e->k == EK::Const && real(s->def)) continue;
                if (e->k == EK::Insert && e->imm == 0) {
                    up(s->def, e->a[1]->w);
                    if (const ExprPtr& in = e->a[0]; in->k == EK::Var && partOf(e->a[1], in->var) && (V[in->var].k == DK::Entry ? argIndex(in->var) >= 0 : V[in->var].k == DK::Stmt && V[in->var].st->k == SK::Assign && V[in->var].st->e->k != EK::Const && !(V[in->var].st->e->k == EK::Insert && V[in->var].st->e->imm)) &&
                        !phiUses_[in->var] && std::all_of(uses_[in->var].begin(), uses_[in->var].end(), [&](const Stmt* u) { return u == s.get() || (u->k == SK::Assign && u->def >= 0 && uses_[u->def].empty() && !phiUses_[u->def] && !u->side); })) up(s->def, V[in->var].natural);
                }
                else if (e->k == EK::Insert && e->imm == 1 && e->a[1]->w == 1 && e->a[0]->k == EK::Var) up(s->def, std::max<int>(1, V[e->a[0]->var].natural));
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
        if (e->w <= 8 && V[e->var].natural > 8 && V[e->var].loc >= kXmm0 && V[e->var].loc != kFlags) { r->soft = false; return r; }
        r->w = V[e->var].natural;
        return r;
    }
    if (e->k == EK::Insert && e->imm == 0 && d <= e->a[1]->w)
        return mkCast(fix(e->a[1], d), e->w, false);
    if (e->k == EK::Insert && e->imm && d <= (int)e->imm) return fix(e->a[0], d);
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
            case EK::Var: need(e->var, e->soft && !(e->w <= 8 && V[e->var].natural > 8) ? V[e->var].natural : std::min<int>(e->w, d)); return;
            case EK::Cast:
                visit(e->a[0], !e->fp && !e->a[0]->fp ? std::min<int>(e->a[0]->w, d) : e->a[0]->w);
                return;
            case EK::Insert:
                if (e->imm == 0) {
                    visit(e->a[1], std::min<int>(e->a[1]->w, d));
                    if (d > e->a[1]->w) visit(e->a[0], d);
                } else {
                    if (d > (int)e->imm) visit(e->a[1], std::min<int>(e->a[1]->w, d - (int)e->imm));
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
                at_ = s.get();
                if ((d == 4 || d == 8) && loc >= kXmm0 && loc < kFlags && e->w > d) e = narrowLane(e, d, real[s->def]);
                if (d && d <= 8) {
                    while (e->k == EK::Insert && (e->imm == 0 ? d <= e->a[1]->w : d <= (int)e->imm)) e = e->a[e->imm == 0];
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
            if (s->k == SK::Call && !x64 && s->e->k == EK::Call && (s->def < 0 || !V[s->def].demand)) {
                const auto xmm = std::find_if(s->clob.begin(), s->clob.end(), [&](int c) { return V[c].loc == kXmm0 && V[c].k == DK::Undef && V[c].demand; });
                if (xmm != s->clob.end()) {
                    s->def = *xmm;
                    s->clob.clear();
                    V[s->def].k = DK::Stmt;
                    V[s->def].st = s.get();
                    s->e->fp = true;
                    s->e->w = V[s->def].demand > 8 ? 8 : V[s->def].demand;
                }
            }
            if (s->k == SK::Call && !x64 && s->clob.size() > 1 && s->def >= 0 && V[s->clob[1]].demand && V[s->clob[1]].k == DK::Undef) {
                s->e->w = 8;
                V[s->def].demand = 8;
                wide.push_back({b, s.get()});
                s->addr = simplify(fix(s->addr, ptr));
                s->e = simplify(fix(s->e, 8));
                continue;
            }
            if (s->k == SK::Call && s->def >= 0 && !V[s->def].demand) {
                s->def = -1;
                if (s->e->k == EK::Intrin && s->e->isAddr) { s->dead = true; continue; }
            }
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

int Flow::xmmTaken(const analysis::Function& f) const {
    if (x64 || f.thunk || f.blocks.empty()) return 0;
    const auto [it, fresh] = takes_.try_emplace(f.entry, 0);
    if (!fresh) return it->second;
    disasm::Disassembler dis(prog.image()->bitness());
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    std::vector<std::pair<size_t, u32>> todo{{f.blockIndex(f.entry), 0}};
    std::vector<char> seen(f.blocks.size(), 0);
    int most = 0;
    for (size_t n = 0; n < todo.size() && n < 12; ++n) {
        auto [b, written] = todo[n];
        if (b == analysis::Function::kNoBlock || std::exchange(seen[b], 1)) continue;
        const auto& x = f.blocks[b];
        bool over = false;
        for (u32 i = 0; i < x.insnCount && !over; ++i) {
            const auto& in = f.insns[x.firstInsn + i];
            if (in.isCall() || !dis.reDecode(in, d, o)) { over = true; break; }
            const auto vec = [&](int k) { return k < d.operand_count_visible && o[k].type == ZYDIS_OPERAND_TYPE_REGISTER && o[k].reg.value >= ZYDIS_REGISTER_XMM0 && o[k].reg.value <= ZYDIS_REGISTER_XMM7 ? (int)(o[k].reg.value - ZYDIS_REGISTER_XMM0) : -1; };
            const bool same = vec(0) >= 0 && vec(0) == vec(1);
            bool fills = same && (d.mnemonic == ZYDIS_MNEMONIC_XORPS || d.mnemonic == ZYDIS_MNEMONIC_XORPD || d.mnemonic == ZYDIS_MNEMONIC_PXOR || d.mnemonic == ZYDIS_MNEMONIC_PCMPEQD || d.mnemonic == ZYDIS_MNEMONIC_PCMPEQB || d.mnemonic == ZYDIS_MNEMONIC_PCMPEQW);
            switch (d.mnemonic) {
                case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_CVTSD2SS:
                case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_ROUNDSD: case ZYDIS_MNEMONIC_ROUNDSS: case ZYDIS_MNEMONIC_MOVLPD: case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_MOVHPD: case ZYDIS_MNEMONIC_MOVHPS:
                case ZYDIS_MNEMONIC_PINSRW: case ZYDIS_MNEMONIC_PINSRD:
                    if (vec(0) >= 0) { if (!same && vec(1) >= 0 && !(written >> vec(1) & 1)) most = std::max(most, vec(1) + 1); fills = true; }
                    break;
                default: break;
            }
            for (int k = 0; k < d.operand_count_visible && !fills; ++k)
                if (const int r = vec(k); r >= 0 && (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_READ) && !(written >> r & 1)) most = std::max(most, r + 1);
            for (int k = 0; k < d.operand_count_visible; ++k) if (const int r = vec(k); r >= 0 && (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) written |= 1u << r;
        }
        if (!over) for (const VA s : x.succs) todo.push_back({f.blockIndex(s), written});
    }
    return it->second = most > 4 ? 0 : most;
}

ExprPtr Flow::whenSet(const ExprPtr& m, int w) const {
    const Stmt* made = m->k == EK::Var && V[m->var].k == DK::Stmt && V[m->var].st->k == SK::Assign ? V[m->var].st : nullptr;
    const ExprPtr& c = made ? made->e : m;
    if (c->k != EK::Intrin || c->a.size() != 2 || c->name.rfind("_mm_cmp", 0) != 0 || (made && (!at_ || !const_cast<Flow*>(this)->canMove(made, at_, c)))) return nullptr;
    const std::string how = c->name.substr(7, c->name.size() - 10), kind = c->name.substr(c->name.size() - 2);
    if (w == 4 ? kind != "ss" && kind != "ps" : kind != "sd" && kind != "pd") return nullptr;
    const ExprPtr x = narrowLane(c->a[0], w, true), y = narrowLane(c->a[1], w, true);
    const auto cmp = [&](Op op) { return mkBin(op, x, y, 1); };
    const auto no = [](ExprPtr q) { return mkUn(UOp::LNot, std::move(q), 1); };
    const ExprPtr mixed = how != "unord" && how != "ord" ? nullptr : equal(x, y) ? cmp(Op::Ne) : mkIntrin("isunordered", {x, y}, 1);
    return how == "eq" ? cmp(Op::Eq) : how == "lt" ? cmp(Op::Slt) : how == "le" ? cmp(Op::Sle) : how == "neq" ? cmp(Op::Ne) : how == "nlt" ? no(cmp(Op::Slt)) : how == "nle" ? no(cmp(Op::Sle))
         : how == "unord" ? mixed : how == "ord" ? equal(x, y) ? cmp(Op::Eq) : no(mixed) : nullptr;
}

ExprPtr Flow::selectOf(const ExprPtr& e, int w) const {
    if (e->name != "_mm_or_ps" && e->name != "_mm_or_pd" && e->name != "_mm_or_si128") return nullptr;
    const auto starts = [](const ExprPtr& x, const char* s) { return x->k == EK::Intrin && x->a.size() == 2 && x->name.rfind(s, 0) == 0; };
    for (int i = 0; i < 2; ++i) {
        const ExprPtr &n = e->a[i], &a = e->a[1 - i];
        if (!starts(n, "_mm_andnot_") || !starts(a, "_mm_and_")) continue;
        const ExprPtr& m = n->a[0];
        const int side = equal(m, a->a[0]) ? 0 : equal(m, a->a[1]) ? 1 : -1;
        if (side < 0) continue;
        ExprPtr when = whenSet(m, w);
        if (!when) continue;
        auto r = std::make_shared<Expr>();
        r->k = EK::Select;
        r->w = (u8)w;
        r->fp = true;
        r->a = {std::move(when), narrowLane(a->a[1 - side], w, true), narrowLane(n->a[1], w, true)};
        return r;
    }
    return nullptr;
}

ExprPtr Flow::narrowLane(const ExprPtr& e, int w, bool fp) const {
    if (fp && e->k == EK::Intrin && e->a.size() == 2) {
        if (ExprPtr s = selectOf(e, w)) return s;
        const bool out = e->name.rfind("_mm_andnot_", 0) == 0, in = e->name.rfind("_mm_and_", 0) == 0;
        for (int i = 0; i < (out ? 1 : in ? 2 : 0); ++i)
            if (const ExprPtr when = whenSet(e->a[i], w)) {
                auto r = std::make_shared<Expr>();
                const ExprPtr zero = resize(mkConst(0, w), w, true), x = narrowLane(e->a[1 - i], w, true);
                r->k = EK::Select;
                r->w = (u8)w;
                r->fp = true;
                r->a = {when, out ? zero : x, out ? x : zero};
                return r;
            }
        const bool flips = e->name == "_mm_xor_ps" || e->name == "_mm_xor_pd" || e->name == "_mm_xor_si128", keeps = e->name == "_mm_and_ps" || e->name == "_mm_and_pd" || e->name == "_mm_and_si128",
                   sets = e->name == "_mm_or_ps" || e->name == "_mm_or_pd" || e->name == "_mm_or_si128";
        const u64 top = 1ull << (w * 8 - 1);
        const auto minus = [&](ExprPtr x) { ExprPtr r = mkUn(UOp::Neg, std::move(x), w); r->fp = true; return r; };
        const auto size = [&](ExprPtr x) { return mkIntrin(w == 4 ? "fabsf" : "fabs", {std::move(x)}, w, true); };
        if (flips || keeps || sets)
            for (int i = 1; i >= 0; --i) {
                const auto m = laneBits(e->a[i], w);
                if (!m || *m != (keeps ? top - 1 : top)) continue;
                const ExprPtr x = narrowLane(e->a[1 - i], w, true);
                return flips ? minus(x) : keeps ? size(x) : minus(size(x));
            }
    }
    return resize(e, w, fp);
}

void Flow::lanes() {
    const std::function<ExprPtr(const ExprPtr&)> go = [&](const ExprPtr& e) -> ExprPtr {
        if (!e || (e->a.empty() && !e->tgt)) return e;
        const int w = e->k != EK::Intrin || e->a.size() != 1 || e->a[0]->k != EK::Intrin || e->a[0]->a.size() != 2 ? 0 : e->name == "_mm_cvtss_f32" ? 4 : e->name == "_mm_cvtsd_f64" ? 8 : 0;
        const bool logic = w && (e->a[0]->name.rfind("_mm_or_", 0) == 0 || e->a[0]->name.rfind("_mm_and_", 0) == 0 || e->a[0]->name.rfind("_mm_xor_", 0) == 0);
        ExprPtr x = logic ? narrowLane(e->a[0], w, true) : e;
        if (logic && x->k == EK::Intrin && x->name == e->name) x = e;
        auto r = std::make_shared<Expr>(*x);
        r->tgt = go(r->tgt);
        for (auto& a : r->a) a = go(a);
        return r;
    };
    indexStmts();
    webs();
    eachStmt([&](Stmt& s, int) {
        if (s.dead) return;
        at_ = &s;
        s.e = simplify(go(s.e));
        s.addr = simplify(go(s.addr));
    });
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

static int split(const ExprPtr& e, ExprPtr& base, i64& off) {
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
}

bool Flow::mayAlias(const ExprPtr& a, int wa, const ExprPtr& b, int wb) const {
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
    if (const int once = onceIn(e)) {
        const auto stops = [&](const ExprPtr& x) { return x && (hasKind(x, EK::Call) || (once > 1 && onceIn(x) > 1)); };
        if (stops(s->e) || stops(s->addr) || !between(d, s, [&](int, const Stmt* x) {
                return !x || !(x->k == SK::Asm || (x->k == SK::Call && x->e->once != 1) || stops(x->e) || stops(x->addr));
            })) return false;
    }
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
            if (e->fp && e->w <= 8 && by->w > 8) { at_ = s; return narrowLane(clone(by), e->w, true); }
            if (e->soft && e->w <= 8 && by->w > 8) return resize(clone(by), e->w, false);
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
            if (d.dead || d.def < 0 || phiUses_[d.def] || isCaught(d)) continue;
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
                if (hasKind(s->e, EK::Load) || hasKind(s->e, EK::Call) || onceIn(s->e) || (s->addr && (hasKind(s->addr, EK::Load) || onceIn(s->addr)))) continue;
                if (!between(&d, s, [&](int, const Stmt* x) {
                        return !x || (x->k == SK::Assign && !hasKind(x->e, EK::Load) && !hasKind(x->e, EK::Call) && !onceIn(x->e));
                    })) continue;
                if (s->k == SK::Assign && s->e->k == EK::Var) {
                    if (s->e->w < e->w && !e->fp) { continue; }
                }
                replaceVar(s, d.def, e);
                absorb(*s, d);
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
                const int nodes = nodeCount(s->e) + (s->addr ? nodeCount(s->addr) : 0);
                if (nodes > (us.size() == 1 ? 160 : 600)) { ok = false; break; }
            }
            if (!ok) continue;
            std::vector<Stmt*> to = us;
            std::sort(to.begin(), to.end());
            to.erase(std::unique(to.begin(), to.end()), to.end());
            const size_t copies = us.size();
            for (Stmt* s : to) { replaceVar(s, d.def, e); absorb(*s, d); }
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

bool Flow::constantAt(const ExprPtr& addr) const {
    if (addr->k != EK::Const || !addr->isAddr) return false;
    const Section* s = prog.image()->sectionForVA(addr->imm);
    return s && !s->writable;
}

std::optional<u64> Flow::valueOnPath(int v, int w, int blk) const {
    for (int t = blk, hops = 0; idom[t] >= 0 && idom[t] != t && hops < 64; t = idom[t], ++hops) {
        const int d = idom[t];
        if (B[t].pred.size() != 1 || B[t].pred[0] != d || B[d].term != Block::T::Branch || B[d].st.empty() || B[d].succ[0] == B[d].succ[1]) continue;
        const ExprPtr& e = B[d].st.back()->e;
        if (!e || e->k != EK::Bin || (e->op != Op::Eq && e->op != Op::Ne) || (e->op == Op::Eq) != (B[d].succ[0] == t)) continue;
        if (e->a[1]->k != EK::Const || e->a[1]->isAddr || e->a[0]->fp || e->a[0]->w < w) continue;
        if (e->a[0]->k == EK::Var && e->a[0]->var == v) return e->a[1]->imm;
        if (V[v].k == DK::Stmt && V[v].st->k == SK::Assign && !hasKind(e->a[0], EK::Load) && !hasKind(e->a[0], EK::Call) && equal(e->a[0], V[v].st->e)) return e->a[1]->imm;
    }
    return std::nullopt;
}

bool Flow::bytesOf(const ExprPtr& e, int w, u8* out, VA& from, int blk, int depth) const {
    if (w > 16 || e->w < w || depth > 6) return false;
    switch (e->k) {
        case EK::Const:
            if (e->isAddr || (w > 8 && e->imm)) return false;
            for (int i = 0; i < w; ++i) out[i] = i < 8 ? (u8)(e->imm >> 8 * i) : 0;
            return true;
        case EK::Load: {
            if (!constantAt(e->a[0]) || !prog.image()->readBytes(e->a[0]->imm, out, (size_t)w)) return false;
            if (w == 4 && !x64) {
                u32 v = 0;
                std::memcpy(&v, out, 4);
                if (v && prog.image()->absToVA(prog.image()->vaToRVA(e->a[0]->imm), v, 4)) return false;
            }
            from = e->a[0]->imm;
            return true;
        }
        case EK::Var: {
            const SsaVar& v = V[e->var];
            if (e->soft) return false;
            if (const auto known = w <= 8 ? valueOnPath(e->var, w, blk) : std::nullopt) {
                std::memcpy(out, &*known, (size_t)w);
                return true;
            }
            return v.k == DK::Stmt && v.st->k == SK::Assign && !v.st->dead && bytesOf(v.st->e, w, out, from, blk, depth + 1);
        }
        case EK::Cast: {
            const ExprPtr& x = e->a[0];
            if (e->fp || x->fp) return false;
            if (x->w >= w) return bytesOf(x, w, out, from, blk, depth + 1);
            if (!bytesOf(x, x->w, out, from, blk, depth + 1)) return false;
            for (int i = x->w; i < w; ++i) out[i] = e->sgn && out[x->w - 1] & 0x80 ? 0xFF : 0;
            return true;
        }
        default: return false;
    }
}

void Flow::joinCopies() {
    std::function<bool(const ExprPtr&, int)> given = [&](const ExprPtr& e, int depth) {
        if (e->k == EK::Bin && e->op == Op::Add) return given(e->a[0], depth) && e->a[1]->k == EK::Const;
        if (e->k != EK::Var || depth > 6) return false;
        const SsaVar& v = V[e->var];
        return v.k == DK::Entry || (v.k == DK::Stmt && v.st->k == SK::Assign && given(v.st->e, depth + 1));
    };
    const auto meets = [&](const ExprPtr& a, int wa, const ExprPtr& b, int wb) {
        const auto own = [](const ExprPtr& e) { return e->k == EK::StackAddr && (i64)e->imm < 0; };
        if ((own(a) && given(b, 0)) || (own(b) && given(a, 0))) return false;
        return mayAlias(a, wa, b, wb);
    };
    const auto touches = [&](const Stmt& x, const ExprPtr& addr, int w) {
        bool hit = x.k == SK::Store && meets(x.addr, x.w, addr, w);
        const auto look = [&](const ExprPtr& e) {
            if (e->k == EK::Load) hit |= !constantAt(e->a[0]) && meets(e->a[0], e->w, addr, w);
            if (e->k == EK::Intrin && e->name == "__ldtbyte") hit = true;
        };
        walk(x.e, look);
        walk(x.addr, look);
        return hit;
    };
    for (const int b : rpo) {
        std::vector<Pieces> open, done;
        const auto& st = B[b].st;
        const auto close = [&](Pieces& g) { if (g.all.size()) done.push_back(std::move(g)); g.all.clear(); };
        for (int i = 0; i < (int)st.size(); ++i) {
            const Stmt& s = *st[i];
            if (s.dead) continue;
            if (s.k == SK::Call || s.k == SK::Asm || (s.e && hasKind(s.e, EK::Call)) || (s.addr && hasKind(s.addr, EK::Call))) {
                for (Pieces& g : open) close(g);
                open.clear();
                continue;
            }
            if (s.k != SK::Store) continue;
            Piece p;
            ExprPtr base;
            const int kind = split(s.addr, base, p.off);
            if (kind == 4 || (kind == 1 && !escaped(p.off)) || (kind == 2 && !s.addr->isAddr) || (base && hasKind(base, EK::Load))) continue;
            if (!bytesOf(s.e, s.w, p.b, p.from, b)) continue;
            p.idx = i;
            p.w = s.w;
            auto g = std::find_if(open.begin(), open.end(), [&](const Pieces& x) { return x.kind == kind && (!base || equal(x.base, base)); });
            if (g != open.end()) {
                bool ok = i - g->all[0].idx < 400;
                size_t own = 1;
                for (int k = g->all[0].idx + 1; ok && k < i; ++k) {
                    if (own < g->all.size() && g->all[own].idx == k) { ++own; continue; }
                    ok = st[k]->dead || !touches(*st[k], s.addr, s.w);
                }
                if (!ok) { close(*g); g->kind = kind; g->base = base; }
            } else {
                if (open.size() >= 16) { close(open[0]); open.erase(open.begin()); }
                open.push_back({kind, base, {}});
                g = std::prev(open.end());
            }
            g->all.push_back(p);
        }
        for (Pieces& g : open) close(g);
        for (Pieces& g : done) joinPieces(b, g);
    }
}

static bool isText(u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n' || c == '\r'; }

void Flow::joinPieces(int b, Pieces& g) {
    auto& st = B[b].st;
    std::vector<Piece*> by, aside;
    for (Piece& p : g.all) {
        const auto zero = [](const Piece& x) { return std::all_of(x.b, x.b + x.w, [](u8 v) { return !v; }); };
        bool under = false, clear = zero(p), beside = false;
        for (const Piece& q : g.all) {
            if (&q == &p || q.off > p.off + p.w || p.off > q.off + q.w) continue;
            beside |= !zero(q);
            if (q.off == p.off + p.w || p.off == q.off + q.w) continue;
            clear &= q.idx > p.idx && q.off >= p.off && q.off + q.w <= p.off + p.w;
            under = true;
        }
        if (!under || !clear || !beside) { by.push_back(&p); continue; }
        u32 left = (1u << p.w) - 1;
        for (const Piece& q : g.all) if (q.idx > p.idx) for (int i = 0; i < q.w; ++i) if (q.off + i >= p.off && q.off + i < p.off + p.w) left &= ~(1u << (q.off + i - p.off));
        if (left) aside.push_back(&p); else st[p.idx]->dead = true;
    }
    std::stable_sort(by.begin(), by.end(), [](const Piece* x, const Piece* y) { return x->off < y->off; });
    const int base = g.all[0].idx;
    std::vector<int> busy{0};
    for (int i = base; g.kind == 1 && i <= g.all.back().idx; ++i) busy.push_back(busy.back() + (!st[i]->dead && st[i]->k != SK::Assign));
    for (size_t from = 0, to; from < by.size(); from = to) {
        i64 end = by[from]->off + by[from]->w;
        std::vector<size_t> cut{from};
        for (to = from + 1; to < by.size() && by[to]->off <= end; ++to) {
            if (by[to]->off == end) cut.push_back(to);
            end = std::max(end, by[to]->off + by[to]->w);
        }
        cut.push_back(to);
        const i64 start = by[from]->off;
        std::vector<u8> bytes((size_t)(end - start));
        std::vector<Piece*> run(by.begin() + from, by.begin() + to);
        std::sort(run.begin(), run.end(), [](const Piece* x, const Piece* y) { return x->idx < y->idx; });
        for (const Piece* p : run) std::memcpy(bytes.data() + (p->off - start), p->b, (size_t)p->w);
        const auto edge = [&](size_t c) { return c + 1 < cut.size() ? by[cut[c]]->off - start : end - start; };
        const auto join = [&](size_t c, size_t d, const char* name, ExprPtr what, bool sized) {
            const i64 at = start + edge(c), n = edge(d) - edge(c);
            std::vector<Piece*> own(by.begin() + cut[c], by.begin() + cut[d]);
            const Piece* first = *std::min_element(own.begin(), own.end(), [](const Piece* x, const Piece* y) { return x->idx < y->idx; });
            for (const Piece* x : aside)
                for (i64 i = std::max(at, x->off); x->idx > first->idx && i < std::min(at + n, x->off + x->w); ++i) if (bytes[(size_t)(i - start)]) return;
            Stmt& s = *st[first->idx];
            for (const Piece* p : own) if (p != first) { absorb(s, *st[p->idx]); st[p->idx]->dead = true; }
            const ExprPtr dest = g.kind == 1 ? mkStack(at, ptr) : g.kind == 2 ? mkConst((u64)at, ptr, true) : at ? mkBin(Op::Add, g.base, mkConst((u64)at, ptr), ptr) : g.base;
            s.k = SK::Call;
            s.e = mkIntrin(name, {dest, std::move(what)}, ptr);
            if (sized) s.e->a.push_back(mkConst((u64)n, 4));
            s.addr = nullptr;
            s.w = 0;
            if (g.kind != 1) return;
            const auto o = objects.lower_bound(at + n);
            if (o != objects.begin() && std::prev(o)->first + (i64)std::prev(o)->second.size > at) return;
            slots.erase(slots.upper_bound(at), slots.lower_bound(at + n));
            const auto slot = slots.find(at);
            if (slot == slots.end()) return;
            slot->second.w = 0;
            slot->second.taken = true;
            slot->second.text = *name == 's';
        };
        for (size_t c = 0; c + 1 < cut.size();) {
            const u8* p = bytes.data() + edge(c);
            const i64 room = end - start - edge(c);
            const auto upTo = [&](i64 n) { size_t d = c; while (d + 1 < cut.size() && edge(d + 1) - edge(c) <= n) ++d; return d; };
            i64 n = 0;
            while (n < room && isText(p[n])) ++n;
            i64 wide = 0;
            while (wide + 1 < room && isText(p[wide]) && !p[wide + 1]) wide += 2;
            const auto literal = [&](i64 size, bool w) {
                std::string s;
                for (i64 i = 0; i < size; i += w ? 2 : 1) s += (char)p[i];
                s = (w ? "L\"" : "\"") + analysis::escapeC(s) + "\"";
                const VA at = by[cut[c]]->from;
                const bool whole = at && std::all_of(by.begin() + cut[c], by.begin() + cut[upTo(size + 2)], [&](const Piece* x) { return !x->from || x->from - at == (u64)(x->off - by[cut[c]]->off); });
                ExprPtr e = mkIntrin(whole ? markName(prog.image()->vaToRVA(at), s) : s, {}, ptr);
                e->isAddr = true;
                return e;
            };
            size_t d = upTo(n + 1);
            if (n && n < room && !p[n] && edge(d) - edge(c) == n + 1 && (n >= 7 || (cut[d] - cut[c] > 1 && n > 1)) && (!edge(c) || n >= 6 || edge(d) == end - start)) { join(c, d, "strcpy", literal(n, false), false); c = d; continue; }
            d = upTo(wide + 2);
            if (wide >= 6 && wide + 1 < room && !p[wide] && !p[wide + 1] && edge(d) - edge(c) == wide + 2) { join(c, d, "wcscpy", literal(wide, true), false); c = d; continue; }
            d = upTo(n);
            if (cut[d] - cut[c] > 1 && ((!c && d + 1 == cut.size()) || edge(d) - edge(c) >= 12)) { join(c, d, "qmemcpy", literal(edge(d) - edge(c), false), true); c = d; continue; }
            d = upTo(wide);
            if (wide >= 6 && cut[d] - cut[c] > 1 && !((edge(d) - edge(c)) & 1)) { join(c, d, "qmemcpy", literal(edge(d) - edge(c), true), true); c = d; continue; }
            if (g.kind == 1) {
                const i64 at = start + edge(c);
                int lo = INT_MAX, hi = -1, big = 0, own = 0;
                for (d = c; d + 1 < cut.size(); ++d) {
                    int first = lo, last = hi, wide = 0, inside = 0;
                    bool zero = true;
                    for (size_t i = cut[d]; i < cut[d + 1]; ++i) {
                        const Piece* x = by[i];
                        zero &= std::all_of(x->b, x->b + x->w, [](u8 v) { return !v; });
                        first = std::min(first, x->idx);
                        last = std::max(last, x->idx);
                        wide += x->w >= 16;
                        inside += x->off > at;
                    }
                    if (!zero || busy[last - base + 1] - busy[first - base] != (int)(cut[d + 1] - cut[c])) break;
                    lo = first;
                    hi = last;
                    big += wide;
                    own += inside;
                }
                if (big >= 2) {
                    if (spots_.empty())
                        eachStmt([&](Stmt& x, int) {
                            const auto spot = [&](const ExprPtr& e) { if (e->k == EK::StackAddr) ++spots_[(i64)e->imm]; };
                            walk(x.e, spot);
                            walk(x.addr, spot);
                        });
                    for (auto it = spots_.upper_bound(at); it != spots_.end() && it->first < start + edge(d); ++it) own -= it->second;
                    if (!own) { join(c, d, "memset", mkConst(0, 4), true); c = d; continue; }
                }
            }
            ++c;
        }
    }
}

int Flow::cls(int v) const { while (cls_[v] != v) v = cls_[v]; return v; }

void Flow::leaveSsa() {
    std::unordered_map<int, int> level;
    struct Copy { int pred, to, from; };
    std::vector<Copy> copies;
    const int home = returnsFp ? returnsXmm() ? kXmm0 : kSt0 : kRax;
    std::vector<int> handed;
    if (returnsValue)
        eachStmt([&](Stmt& s, int) {
            if (s.k == SK::Ret && s.e && s.e->k == EK::Var && V[s.e->var].loc == home && argIndex(s.e->var) < 0) handed.push_back(s.e->var);
        });

    for (int round = 0;; ++round) {
        check();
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
        const int n = (int)B.size();
        std::vector<std::vector<int>> starts(R.size());
        std::vector<std::vector<std::pair<int, int>>> last(R.size());
        auto pos = [&](int v) { return V[v].k == DK::Stmt ? V[v].st->idx : V[v].k == DK::Phi ? -1 : -2; };
        const auto liveOut = [&](int r, int b) { if (starts[r].empty() || starts[r].back() != b) starts[r].push_back(b); };
        for (int b : rpo) {
            for (auto& p : B[b].phis)
                if (!p.dead) for (size_t j = 0; j < p.args.size(); ++j) if (id[p.args[j]] >= 0) liveOut(id[p.args[j]], B[b].pred[j]);
            for (auto& s : B[b].st) {
                if (s->dead) continue;
                auto use = [&](const ExprPtr& x) {
                    if (x->k != EK::Var || id[x->var] < 0) return;
                    int r = id[x->var];
                    if (last[r].empty() || last[r].back().first != b) last[r].push_back({b, -3});
                    int& l = last[r].back().second;
                    l = std::max(l, s->idx);
                    if (!(V[x->var].blk == b && pos(x->var) < s->idx)) for (int p : B[b].pred) liveOut(r, p);
                };
                walk(s->e, use);
                walk(s->addr, use);
            }
        }
        std::vector<int> stamp(n, -1), todo;
        for (int r = 0; r < (int)R.size(); ++r) {
            todo.swap(starts[r]);
            starts[r].clear();
            while (!todo.empty()) {
                const int b = todo.back();
                todo.pop_back();
                if (std::exchange(stamp[b], r) == r) continue;
                starts[r].push_back(b);
                if (V[R[r]].blk != b) todo.insert(todo.end(), B[b].pred.begin(), B[b].pred.end());
            }
            std::sort(starts[r].begin(), starts[r].end());
            starts[r].shrink_to_fit();
        }
        const auto& lives = starts;
        const auto liveAt = [&](int r, int b) { return std::binary_search(lives[r].begin(), lives[r].end(), b); };
        auto after = [&](int v, int b, int idx) {
            int r = id[v];
            if (liveAt(r, b)) return true;
            for (const auto& [block, at] : last[r]) if (block == b) return at > idx;
            return false;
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
        struct Reach { std::vector<u64> live, defs; int kinds = 0; };
        std::unordered_map<int, Reach> reaches;
        std::vector<std::vector<int>> livesIn, madeIn;
        const auto set = [](std::vector<u64>& bits, int b) { bits[b >> 6] |= 1ull << (b & 63); };
        const auto has = [](const std::vector<u64>& bits, int b) { return (bits[b >> 6] >> (b & 63) & 1) != 0; };
        const auto extend = [&](Reach& r, const std::vector<int>& m) {
            r.live.resize((n + 63) / 64, 0);
            r.defs.resize((n + 63) / 64, 0);
            for (int v : m) {
                for (int b : lives[id[v]]) set(r.live, b);
                for (const auto& l : last[id[v]]) set(r.live, l.first);
                set(r.defs, V[v].blk);
                r.kinds |= (V[v].k == DK::Entry ? 1 : 0) | (V[v].loc >= kFirstFree ? 0 : V[v].loc >= kXmm0 && V[v].loc < kFlags ? 2 : 4);
            }
        };
        std::unordered_map<int, std::vector<int>> members;
        auto group = [&](int c) -> std::vector<int>& { auto& m = members[c]; if (m.empty()) m.push_back(c); return m; };
        auto merge = [&](int a, int b) {
            const auto root = [&](int v) { while (cls_[v] != v) v = cls_[v] = cls_[cls_[v]]; return v; };
            a = root(a);
            b = root(b);
            if (a == b) return true;
            auto &ma = group(a), &mb = group(b);
            if (ma.size() * mb.size() > 40000) return false;
            if (ma.size() * mb.size() <= 64) {
                for (int x : ma) for (int y : mb) if (clash(x, y)) return false;
            } else {
                if (livesIn.empty()) {
                    livesIn.resize(n);
                    madeIn.resize(n);
                    for (int r = 0; r < (int)R.size(); ++r) {
                        for (int k : lives[r]) livesIn[k].push_back(R[r]);
                        for (const auto& l : last[r]) livesIn[l.first].push_back(R[r]);
                        madeIn[V[R[r]].blk].push_back(R[r]);
                    }
                }
                const bool swap = ma.size() < mb.size();
                const int  big = swap ? b : a;
                const auto [it, fresh] = reaches.try_emplace(big);
                Reach& g = it->second;
                if (fresh) extend(g, swap ? mb : ma);
                Reach s;
                for (int y : swap ? ma : mb) s.kinds |= (V[y].k == DK::Entry ? 1 : 0) | (V[y].loc >= kFirstFree ? 0 : V[y].loc >= kXmm0 && V[y].loc < kFlags ? 2 : 4);
                if ((s.kinds & g.kinds & 1) || ((s.kinds & 2) && (g.kinds & 4)) || ((s.kinds & 4) && (g.kinds & 2))) return false;
                for (int y : swap ? ma : mb) {
                    if (has(g.live, V[y].blk)) for (int x : livesIn[V[y].blk]) if (root(x) == big && clash(x, y)) return false;
                    const auto made = [&](int k) {
                        if (has(g.defs, k)) for (int x : madeIn[k]) if (root(x) == big && clash(x, y)) return true;
                        return false;
                    };
                    for (int k : lives[id[y]]) if (made(k)) return false;
                    for (const auto& l : last[id[y]]) if (made(l.first)) return false;
                }
            }
            if (const auto ra = reaches.find(a), rb = reaches.find(b); ra != reaches.end() || rb != reaches.end()) {
                Reach r = std::move(ra != reaches.end() ? ra->second : rb->second);
                extend(r, ra != reaches.end() ? mb : ma);
                reaches.erase(b);
                reaches[a] = std::move(r);
            }
            cls_[b] = a;
            ma.insert(ma.end(), mb.begin(), mb.end());
            members.erase(b);
            return true;
        };

        for (int b : rpo) {
            check();
            for (auto& p : B[b].phis) {
                if (p.dead || (level.count(p.def) && level[p.def] == 2)) continue;
                for (int a : p.args) if (id[a] >= 0) merge(p.def, a);
            }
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
                        if (liveAt(r, pr)) fail = true;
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

    for (size_t v = 0; v < cls_.size(); ++v) cls_[v] = cls((int)v);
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
                    if (hidden(at + i)) byte.try_emplace(at + i, 0);
        });

    std::vector<int> bit(V.size(), -1);
    int bits = (int)byte.size();
    {
        int i = 0;
        for (auto& [at, k] : byte) k = i++;
        const auto need = [&](int v) { if (int& k = bit[cls(v)]; k < 0) k = bits++; };
        eachStmt([&](Stmt& s, int) {
            const auto use = [&](const ExprPtr& x) { if (x->k == EK::Var) need(x->var); };
            if (s.def >= 0) need(s.def);
            walk(s.e, use);
            walk(s.addr, use);
        });
    }
    const int n = (int)B.size(), words = (bits + 63) / 64;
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
                const int c = bit[cls(s.def)];
                if (!(live[c >> 6] >> (c & 63) & 1)) {
                    if (s.k == SK::Assign && !hasKind(s.e, EK::Call)) { if (drop) s.dead = dropped = true; continue; }
                    if (s.k == SK::Call && drop) s.def = -1;
                    if (s.def < 0 && s.e->k == EK::Intrin && s.e->isAddr) { s.dead = dropped = true; continue; }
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
                if (x->k == EK::Var) { const int c = bit[cls(x->var)]; live[c >> 6] |= 1ull << (c & 63); }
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
    for (auto& b : B)
        for (auto& s : b.st)
            if (!s->dead && s->k == SK::Call && s->e->k == EK::Intrin && s->e->name.compare(0, 6, "__set_") == 0)
                if (const Expr& v = *s->e->a[0]; v.k == EK::Intrin && v.isAddr && s->e->name.compare(5, std::string::npos, v.name) == 0) s->dead = true;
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
            if (s.k == SK::Call) { s.def = -1; if (s.e->k == EK::Intrin && s.e->isAddr) s.dead = changed = true; return; }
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
            if (x.term == T::Next && x.st.empty() && x.succ[0] != b && b != 0 && !x.keep) {
                int s = x.succ[0];
                std::vector<int> preds = x.pred;
                B[s].joint |= x.joint;
                for (int p : preds) redirect(p, b, s);
                unlink(b, s);
                x.succ.clear();
                x.gone = true;
                changed = true;
                continue;
            }
            if (x.term == T::Next && std::none_of(x.st.begin(), x.st.end(), [](const StmtPtr& s) { return named(*s, "__caught"); })) {
                int s = x.succ[0];
                if (s != b && s != 0 && B[s].pred.size() == 1 && B[s].tries == x.tries) {
                    Block& y = B[s];
                    for (auto& st : y.st) x.st.push_back(std::move(st));
                    y.st.clear();
                    x.joint |= y.joint;
                    x.closes |= y.closes;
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
            if (x.term != T::Branch || isTry(*x.st.back()) || isThrow(*x.st.back())) continue;
            for (int side = 0; side < 2; ++side) {
                int s = x.succ[side], o = x.succ[1 - side];
                Block& y = B[s];
                if (s == b || y.pred.size() != 1 || y.st.size() != 1 || y.tries != x.tries) continue;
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
                if (y.term != T::Branch || isTry(*y.st[0]) || isThrow(*y.st[0])) continue;
                const int yt = y.succ[0], yf = y.succ[1];
                if (yt != o && yf != o) continue;
                ExprPtr a = br.e, c = y.st[0]->e;
                if (nodeCount(a) + nodeCount(c) > 120) continue;
                absorb(br, *y.st[0]);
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
