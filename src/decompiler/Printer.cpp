#include "decompiler/Printer.h"
#include "analysis/TypeNames.h"
#include "core/Demangle.h"
#include "core/Names.h"
#include "disasm/Disassembler.h"
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <utility>
#include <functional>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

using NK = Node::K;

static std::string fmt(const char* f, unsigned long long v) {
    char b[64];
    std::snprintf(b, sizeof b, f, v);
    return b;
}

std::string Printer::intName(int w, bool uns) {
    switch (w) {
        case 1:  return uns ? "unsigned __int8" : "char";
        case 2:  return uns ? "unsigned __int16" : "__int16";
        case 4:  return uns ? "unsigned int" : "int";
        case 8:  return uns ? "unsigned __int64" : "__int64";
        case 16: return "__int128";
        case 32: return "__m256i";
        default: return "_BYTE";
    }
}
std::string Printer::memName(int w, Hint h, bool fp) {
    if (fp) return w == 4 ? "float" : w == 8 ? "double" : "__m128";
    if (h == kSigned && w <= 8) return intName(w, false);
    if (h == kWiden && w <= 8) return intName(w, true);
    switch (w) {
        case 1: return "_BYTE"; case 2: return "_WORD"; case 4: return "_DWORD"; case 8: return "_QWORD";
        case 16: return "_OWORD"; default: return "__m256i";
    }
}
std::string Printer::typeName(const CType& t) const {
    if (t.ty) return types_.spell(t.ty);
    if (t.ptr()) {
        if (t.elemFp) return t.elem == 4 ? "float *" : "double *";
        return (t.elem == 1 ? "char" : t.elem == 2 ? "_WORD" : t.elem == 4 ? "int" : t.elem == 8 ? "__int64" : "_OWORD") + std::string(" *");
    }
    if (!t.w) return "void";
    if (t.w == 16 && t.vec) return t.vec == 's' ? "__m128" : t.vec == 'd' ? "__m128d" : "__m128i";
    if (t.fp) return t.w == 4 ? "float" : t.w == 8 ? "double" : "__m128";
    return intName(t.w, t.uns);
}
std::string Printer::locName(int loc, int w) const {
    static const char* q[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"};
    static const char* d[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    static const char* s[] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};
    static const char* b[] = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"};
    if (loc < 8) return w == 1 ? b[loc] : w == 2 ? s[loc] : w == 4 ? d[loc] : q[loc];
    if (loc < 16) return "r" + std::to_string(loc) + (w == 1 ? "b" : w == 2 ? "w" : w == 4 ? "d" : "");
    if (!f_.x64 && loc >= kSt0 && loc < kSt0 + 8) return "st" + std::to_string(7 - (loc - kSt0));
    if (loc < kFlags) return "xmm" + std::to_string(loc - kXmm0) + (w == 4 ? "_4" : w == 8 ? "_8" : "");
    return "";
}
static std::string signedHex(i64 v) { return (v < 0 ? "-" : "+") + fmt("%llX", (unsigned long long)(v < 0 ? -v : v)) + "h"; }
std::string Printer::stackNote(i64 off) const {
    const bool x64 = f_.x64;
    std::string s = "[" + std::string(x64 ? "rsp" : "esp") + signedHex(off - f_.minSp) + "] [" + (x64 ? "rbp" : "ebp");
    return s + signedHex(f_.hasFrame ? off - f_.frameOff : off) + "]";
}

static char vectorKind(const std::string& fn, bool result) {
    auto ends = [&](const char* s) { const size_t n = std::strlen(s); return fn.size() > n && fn.compare(fn.size() - n, n, s) == 0; };
    if (!result && fn.compare(0, 7, "_mm_cvt") == 0) {
        if (fn.compare(7, 5, "epi32") == 0 || fn.compare(7, 5, "si128") == 0) return 'i';
        return fn.compare(7, 2, "pd") == 0 || fn.compare(7, 2, "sd") == 0 ? 'd' : 's';
    }
    return ends("_ps") || ends("_ss") ? 's' : ends("_pd") || ends("_sd") ? 'd' : 'i';
}

static bool lanesAt(const std::string& fn, int i) {
    const auto starts = [&](const char* s) { return fn.rfind(s, 4) == 4; };
    if (starts("set") || starts("cvtsi32_") || starts("cvtsi64_") || starts("load")) return false;
    if (i == 0) return true;
    static const char* const kPlain[] = {"slli_", "srli_", "srai_", "shuffle_epi32", "shufflelo_", "shufflehi_", "insert_", "extract_", "round_", "aeskeygen", "movemask", "sqrt_", "cvt", "rsqrt_", "rcp_"};
    if (i > 1) return false;
    for (const char* p : kPlain) if (starts(p)) return fn == "_mm_insert_ps";
    return true;
}

bool Printer::readOnly(const ExprPtr& e) const {
    if (e->k != EK::Load || e->a[0]->k != EK::Const || !e->a[0]->isAddr || !e->fp || e->w > 8) return false;
    const Section* s = f_.prog.image()->sectionForVA(e->a[0]->imm);
    return s && !s->writable;
}

bool Printer::lettersAt(const ExprPtr& e) const {
    u8 b[8];
    if (e->k != EK::Load || e->w != 8 || e->a[0]->k != EK::Const || !f_.prog.image()->readBytes(e->a[0]->imm, b, 8)) return false;
    return std::all_of(b, b + 8, [](u8 c) { return c >= 0x20 && c < 0x7F; });
}

void Printer::findCopies() {
    std::unordered_map<int, int> up;
    std::unordered_map<int, bool> real;
    const std::function<int(int)> top = [&](int c) { const auto it = up.find(c); return it == up.end() || it->second == c ? c : it->second = top(it->second); };
    const auto general = [&](int c) { return f_.V[c].loc < kXmm0; };
    const auto whole = [&](const ExprPtr& e) {
        if (!e || (e->w != 4 && e->w != 8)) return false;
        if (e->k == EK::Const) return e->fp && !e->imm;
        return e->fp && e->plain && !e->soft && (e->k == EK::Var || (e->k == EK::Load && (!readOnly(e) || lettersAt(e))));
    };
    const auto used = [&](const ExprPtr& e) { walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var && (x->fp || x->w > 8)) real[f_.cls(x->var)] = true; }); };
    for (size_t v = 0; v < f_.V.size(); ++v) if (f_.V[v].k == DK::Entry || f_.V[v].demand > 8) real[f_.cls((int)v)] = true;
    for (int b : f_.rpo)
        for (const auto& s : f_.B[b].st) {
            if (s->dead) continue;
            const int c = s->def >= 0 ? f_.cls(s->def) : -1;
            if (s->k == SK::Store) used(s->addr);
            if (s->k == SK::Store && whole(s->e)) continue;
            if (s->k == SK::Assign && s->e->k == EK::Var && (whole(s->e) || !s->e->fp)) {
                const int from = f_.cls(s->e->var);
                if (general(c) || general(from)) { if (general(c) != general(from)) real[general(c) ? from : c] = true; continue; }
                up.try_emplace(c, c);
                up.try_emplace(from, from);
                up[top(c)] = top(from);
                continue;
            }
            if (s->k == SK::Assign && whole(s->e)) { if (general(c)) real[c] = true; continue; }
            if (c >= 0) real[c] = true;
            used(s->e);
            if (s->k != SK::Store) used(s->addr);
        }
    std::unordered_map<int, bool> math;
    for (const auto& [c, on] : real) if (on) math[top(c)] = true;
    std::unordered_map<int, int> group;
    for (int b : f_.rpo)
        for (const auto& s : f_.B[b].st) {
            if (!s->dead && s->k == SK::Store && s->e->k == EK::Load && !s->e->fp && (s->w == 4 || s->w == 8) && s->e->w == s->w) {
                s->e = std::make_shared<Expr>(*s->e);
                moved_.push_back({s.get(), -2});
                continue;
            }
            if (s->dead || (s->k != SK::Store && s->k != SK::Assign) || !whole(s->e) || (s->k == SK::Store && s->e->k == EK::Const)) continue;
            const int c = s->k == SK::Assign ? f_.cls(s->def) : s->e->k == EK::Var ? f_.cls(s->e->var) : -1;
            Moved m{s.get()};
            if (c >= 0) {
                const int t = top(c);
                if (math.count(t)) continue;
                const auto [it, fresh] = group.try_emplace(t, (int)groups_.size());
                if (fresh) groups_.emplace_back();
                m.group = it->second;
                groups_[m.group].push_back(c);
                if (s->e->k == EK::Var) groups_[m.group].push_back(f_.cls(s->e->var));
            }
            s->e = std::make_shared<Expr>(*s->e);
            s->e->fp = false;
            s->e->plain = true;
            moved_.push_back(m);
        }
}

bool Printer::floatAt(const ExprPtr& addr, int w) const {
    if (types_.any()) if (const CType t = typedQuick(mkLoad(addr, w, true)); t.fp && t.w == w) return true;
    if (addr->k == EK::StackAddr) {
        const auto s = f_.slots.find((i64)addr->imm);
        const auto n = slotNames_.find((i64)addr->imm);
        return s != f_.slots.end() && n != slotNames_.end() && !n->second.array && n->second.t.fp && n->second.t.w == w;
    }
    const ExprPtr& base = addr->k == EK::Bin && addr->op == Op::Add ? addr->a[0] : addr;
    if (base->k != EK::Var && base->k != EK::Load) return false;
    const CType t = quick(base);
    return t.ptr() && t.elemFp && t.elem == w;
}

void Printer::settleCopies(const std::vector<int>& cls) {
    std::vector<char> on(groups_.size(), 0);
    for (int round = 0; round < 6; ++round) {
        bool changed = false;
        for (const Moved& m : moved_) {
            const Expr& e = *m.st->e;
            const bool to = m.st->k == SK::Store && floatAt(m.st->addr, m.st->w), from = e.k == EK::Load && floatAt(e.a[0], e.w);
            const bool fp = m.group == -2 ? to && from : to || from;
            if (m.group < 0) { changed |= m.st->e->fp != fp; m.st->e->fp = fp; continue; }
            if (!fp || std::exchange(on[(size_t)m.group], 1)) continue;
            for (int c : groups_[(size_t)m.group]) ++facts_[c].fpDef;
            changed = true;
        }
        for (const Moved& m : moved_) if (m.group >= 0) m.st->e->fp = on[(size_t)m.group] != 0;
        if (!changed) break;
        settleTypes(cls);
    }
}

void Printer::study() {
    auto var = [&](int v) -> Facts& { return facts_[f_.cls(v)]; };
    auto vector = [](Facts& f, const std::string& fn, bool result) {
        const char k = vectorKind(fn, result);
        ++(k == 's' ? f.vecPs : k == 'd' ? f.vecPd : f.vecInt);
    };
    auto field = [&](const ExprPtr& a) {
        if (a->k == EK::Bin && a->op == Op::Add && a->a[0]->k == EK::Var) var(a->a[0]->var).base = true;
    };
    auto touch = [&](const ExprPtr& a, int w, bool fp, bool write) {
        const Expr* b = a.get();
        i64 off = 0;
        if (b->k == EK::Bin && b->op == Op::Add && b->a[1]->k == EK::Const && !b->a[1]->isAddr) { off = signedOf(b->a[1]->imm, b->w); b = b->a[0].get(); }
        const bool slot = b->k == EK::Load && b->a[0]->k == EK::StackAddr;
        if (b->w != f_.ptr || (!slot && b->k != EK::Var)) return;
        Field& f = fields_[{slot, slot ? (i64)b->a[0]->imm : f_.cls(b->var)}][{off, w}];
        f.offset = off;
        f.size = w;
        f.fp |= fp;
        ++(write ? f.writes : f.reads);
    };
    std::function<void(const ExprPtr&)> look = [&](const ExprPtr& e) {
        if (!e) return;
        if (e->k == EK::Var) {
            Facts& f = var(e->var);
            f.w = std::max<int>(f.w, e->w);
            if (e->fp && e->w == f_.V[e->var].demand) ++f.fpSame;
            if (e->fp) ++f.fpUse; else if (!e->soft && !e->plain && e->w >= 4) ++f.intUse;
            return;
        }
        auto through = [&](const ExprPtr& a, int w, bool fp, bool plain = false) {
            Facts* f = nullptr;
            if (a->k == EK::Var && a->w == f_.ptr) f = &var(a->var);
            if (a->k == EK::Load && a->a[0]->k == EK::StackAddr && a->w == f_.ptr) f = &slotFacts_[(i64)a->a[0]->imm];
            if (f) { ++f->deref[w]; if (fp) ++f->derefFp; if (plain && !fp) ++f->derefPlain; }
            field(a);
        };
        if (e->k == EK::Load) {
            through(e->a[0], e->w, e->fp, e->plain);
            touch(e->a[0], e->w, e->fp, false);
            if (e->a[0]->k == EK::StackAddr) {
                Facts& f = slotFacts_[(i64)e->a[0]->imm];
                f.w = std::max<int>(f.w, e->w);
                if (e->fp) ++f.fpUse; else if (e->w >= 4 && !e->plain) ++f.intUse;
                return;
            }
        }
        auto vote = [&](const ExprPtr& x, bool uns) {
            Facts* f = x->k == EK::Var ? &var(x->var)
                     : x->k == EK::Load && x->a[0]->k == EK::StackAddr ? &slotFacts_[(i64)x->a[0]->imm] : nullptr;
            if (f) ++(uns ? f->uns : f->sgn);
        };
        if (e->k == EK::Bin && !e->a[0]->fp) switch (e->op) {
            case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge: vote(e->a[0], true); vote(e->a[1], true); break;
            case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge: vote(e->a[0], false); vote(e->a[1], false); break;
            case Op::UDiv: case Op::UMod: vote(e->a[0], true); vote(e->a[1], true); break;
            case Op::SDiv: case Op::SMod: vote(e->a[0], false); vote(e->a[1], false); break;
            case Op::Shr: vote(e->a[0], true); break;
            case Op::Sar: vote(e->a[0], false); break;
            default: break;
        }
        if (e->k == EK::Cast && !e->fp && !e->a[0]->fp && e->w > e->a[0]->w) vote(e->a[0], !e->sgn);
        if (e->k == EK::Cast && e->fp && !e->a[0]->fp) vote(e->a[0], false);
        look(e->tgt);
        for (auto& a : e->a) look(a);
        if (e->k == EK::Call && e->target)
            if (const Proto* p = prototype(*e))
                for (size_t i = 0, k = 0; i < p->params.size() && k < e->a.size(); ++i, ++k) {
                    const Param& q = p->params[i];
                    if (q.loc < 0 && q.w > 8 && !q.byRef) { k += (size_t)(q.w + f_.ptr - 1) / (size_t)f_.ptr - 1; continue; }
                    const Ty t = q.byRef ? types_.pointerTo({q.type}) : Ty{q.type};
                    const ExprPtr& a = e->a[k];
                    if (a->w != f_.ptr || !types_.isUdt(types_.pointee(t))) continue;
                    if (a->k == EK::Var) var(a->var).passed.push_back(t);
                    else if (a->k == EK::Load && a->a[0]->k == EK::StackAddr) slotFacts_[(i64)a->a[0]->imm].passed.push_back(t);
                }
        if (e->k == EK::Intrin && e->a.size() > 1 && e->a[1]->isAddr && e->a[1]->k == EK::Intrin) through(e->a[0], e->name == "wcscpy" ? 2 : 1, false);
        if (e->k == EK::Intrin && e->name.compare(0, 4, "_mm_") == 0)
            for (auto& a : e->a) if (a->k == EK::Var && a->w == 16) vector(var(a->var), e->name, false);
    };
    std::set<int> general;
    for (size_t v = 0; v < f_.V.size(); ++v)
        if (const SsaVar& x = f_.V[v]; x.k == DK::Entry && x.demand && x.loc < kXmm0) general.insert(f_.argIndex((int)v));
    for (size_t v = 0; v < f_.V.size(); ++v)
        if (const SsaVar& x = f_.V[v]; x.k == DK::Entry && (x.demand == 4 || x.demand == 8) && f_.argIndex((int)v) >= 0) {
            Facts& f = var((int)v);
            f.given = true;
            if (f_.x64 && x.loc >= kXmm0 && x.loc < kSt0 && !general.count(f_.argIndex((int)v))) ++f.fpDef;
        }
    for (int b : f_.rpo)
        for (auto& s : f_.B[b].st) {
            look(s->e);
            if (s->k == SK::Store) {
                if (s->addr->k == EK::StackAddr) {
                    Facts& f = slotFacts_[(i64)s->addr->imm];
                    f.w = std::max(f.w, s->w);
                    f.from.push_back(s->e);
                    if (s->e->fp && ((s->e->k != EK::Load && s->e->k != EK::Var) || readOnly(s->e))) ++f.fpDef;
                } else {
                    Facts* f = s->addr->k == EK::Var ? &var(s->addr->var) : nullptr;
                    if (s->addr->k == EK::Load && s->addr->a[0]->k == EK::StackAddr) f = &slotFacts_[(i64)s->addr->a[0]->imm];
                    if (f) { ++f->deref[s->w]; if (s->e->fp) ++f->derefFp; else if (s->e->plain) ++f->derefPlain; }
                    field(s->addr);
                    touch(s->addr, s->w, s->e->fp, true);
                    look(s->addr);
                }
            }
            if (s->def < 0) continue;
            Facts& f = var(s->def);
            const int d = f_.V[s->def].demand;
            f.w = std::max(f.w, d ? d : 1);
            if (s->e->fp) ++f.fpDef;
            if (s->e->k == EK::Intrin && s->e->w == 16 && s->e->name.compare(0, 4, "_mm_") == 0) vector(f, s->e->name, true);
            if (s->k == SK::Assign || (types_.any() && s->e->k == EK::Call)) f.from.push_back(s->e);
        }
}

CType Printer::typeFrom(const Facts& f, const std::function<CType(const ExprPtr&)>& of) const {
    CType t;
    t.w = f.w ? f.w : 4;
    if (t.w > 8 || (t.w & (t.w - 1))) {
        t.w = t.w <= 8 ? 8 : t.w;
        t.fp = f.fpDef || f.fpUse;
        if (f.vecPs || f.vecPd || f.vecInt) t.vec = f.vecInt >= f.vecPs && f.vecInt >= f.vecPd ? 'i' : f.vecPs >= f.vecPd ? 's' : 'd';
        return t;
    }
    if (types_.any() && !f.real()) {
        CType p;
        bool all = !f.from.empty();
        for (auto& e : f.from) {
            const CType q = of(e);
            if (q.w == t.w && q.ty && q.ptr() && !(p.ty && p.ptr())) p = q;
            const Types::Kind k = types_.kind(q.ty);
            if (q.w == t.w && q.ty && (k == Types::Kind::Enum || k == Types::Kind::Bool)) { if (!p.ty) p = q; else all &= types_.same(p.ty, q.ty); }
            else if (e->k != EK::Const || e->isAddr) all = false;
        }
        if (!p.ty && t.w == f_.ptr && !f.passed.empty()) {
            const Ty a = f.passed[0];
            if (std::all_of(f.passed.begin(), f.passed.end(), [&](Ty b) { return types_.same(a, b); })) return ctype(a);
        }
        if (p.ty && (p.ptr() || all)) return p;
    }
    if (f.real() && t.w >= 4) { t.fp = true; return t; }
    if (!f.intUse && t.w >= 4 && !f.from.empty() && std::all_of(f.from.begin(), f.from.end(), [&](const ExprPtr& e) {
            return (e->k == EK::Var || (e->k == EK::Load && e->a[0]->k == EK::StackAddr)) && e->w == t.w && of(e).fp; })) { t.fp = true; return t; }
    if (t.w == f_.ptr) {
        if (!f.deref.empty()) {
            int best = 0, n = 0;
            for (auto& [w, c] : f.deref) if (c > n) { best = w; n = c; }
            t.elem = best;
            t.elemFp = f.derefFp && (best == 4 || best == 8) && f.derefFp * 2 >= n - f.derefPlain;
            return t;
        }
        if (!f.base)
            for (auto& e : f.from) {
                CType p = of(e);
                if (p.ptr() && p.elem > 0) { t.elem = p.elem; t.elemFp = p.elemFp; return t; }
            }
    }
    t.uns = f.uns > f.sgn;
    return t;
}

CType Printer::quick(const ExprPtr& e) const {
    CType t;
    t.w = e->w;
    t.fp = e->fp;
    if (e->k == EK::Var) { auto it = names_.find(f_.cls(e->var)); if (it != names_.end() && e->w == it->second.t.w) return it->second.t; }
    if (types_.any()) {
        const bool add = e->k == EK::Bin && e->op == Op::Add && e->w == f_.ptr && !e->fp;
        if (e->k == EK::Load || add || e->k == EK::StackAddr || (e->k == EK::Const && e->isAddr)) if (const CType q = typedQuick(e); q.w == e->w) return q;
        if (e->k == EK::Call)
            if (const Proto* p = prototype(*e); p && p->ret) {
                const CType q = ctype(p->retRef ? types_.pointerTo({p->ret}) : Ty{p->ret});
                if (q.w == e->w && q.fp == e->fp && !types_.isUdt(q.ty)) return q;
            }
        if (e->k == EK::Const && e->isAddr && e->w == f_.ptr && f_.prog.image()->vaInImage(e->imm))
            if (const auto* fn = types_.debug()->functionAt((u32)f_.prog.image()->vaToRVA(e->imm)); fn && fn->type) return ctype({fn->type, 1});
    }
    if (e->k == EK::StackAddr) {
        auto it = f_.slots.find((i64)e->imm);
        t.elem = it != f_.slots.end() && it->second.w && it->second.w <= 8 ? it->second.w : 1;
    }
    if (e->k == EK::Load && e->a[0]->k == EK::StackAddr) {
        auto it = slotNames_.find((i64)e->a[0]->imm);
        if (it != slotNames_.end() && e->w == it->second.t.w) return it->second.t;
    }
    if (e->k == EK::Const && e->isAddr && e->w == f_.ptr && (f_.prog.stringAt(e->imm) || f_.prog.shortStringAt(e->imm))) t.elem = 1;
    if (e->k == EK::Bin && (e->op == Op::Add || e->op == Op::Sub) && e->w == f_.ptr) {
        CType a = quick(e->a[0]), b = quick(e->a[1]);
        if (a.ptr() && !b.ptr()) return a;
        if (b.ptr() && !a.ptr() && e->op == Op::Add) return b;
    }
    return t;
}

void Printer::seen(const ExprPtr& e) {
    walk(e, [&](const ExprPtr& x) {
        if (x->k == EK::Var) {
            int c = f_.cls(x->var);
            if (firstSeen_.try_emplace(c, (int)order_.size()).second) order_.push_back(c);
        } else if (x->k == EK::StackAddr) {
            i64 off = (i64)x->imm;
            if (auto it = f_.rebased.find(off); it != f_.rebased.end()) off = it->second;
            if (const Slot* s = f_.slotAt(off)) off = s->off;
            slotNames_[off].used = true;
        }
    });
}

void Printer::number(const Seq& s) {
    auto stmt = [&](const Stmt* x) {
        if (!x) return;
        if (x->def >= 0) {
            int c = f_.cls(x->def);
            if (firstSeen_.try_emplace(c, (int)order_.size()).second) order_.push_back(c);
        }
        seen(x->e);
        seen(x->addr);
    };
    for (auto& n : s) {
        if (n->k == NK::Stmt) stmt(n->st);
        if (n->k == NK::For) {
            static const char* kNames[] = {"i", "j", "k", "m", "n", "ii", "jj", "kk", "mm", "nn"};
            stmt(n->init);
            const int c = f_.cls(n->init->def);
            if (!loopNames_.count(c) && loopNames_.size() < 10) loopNames_[c] = kNames[loopNames_.size()];
        }
        if (n->cond && n->k != NK::DoWhile) seen(n->cond);
        number(n->body);
        number(n->other);
        for (auto& c : n->cases) number(c.body);
        if (n->k == NK::For) stmt(n->st);
        if (n->cond && n->k == NK::DoWhile) seen(n->cond);
    }
}

std::vector<Field> Printer::fields() const {
    std::vector<std::pair<int, std::vector<Field>>> by;
    for (auto& [key, at] : fields_) {
        const Name* n = nullptr;
        if (key.first) { if (auto it = slotNames_.find(key.second); it != slotNames_.end()) n = &it->second; }
        else if (auto it = names_.find((int)key.second); it != names_.end()) n = &it->second;
        if (!n || !n->used || n->s.empty() || (at.size() == 1 && !at.begin()->second.offset)) continue;
        std::vector<Field> f;
        for (auto& [k, x] : at) { f.push_back(x); f.back().var = n->s; }
        by.push_back({n->arg >= 0 ? n->arg : 1000 + n->order, std::move(f)});
    }
    std::stable_sort(by.begin(), by.end(), [](auto& a, auto& b) { return a.first < b.first; });
    std::vector<Field> out;
    for (auto& [o, f] : by) out.insert(out.end(), f.begin(), f.end());
    return out;
}

void Printer::settleTypes(const std::vector<int>& cls) {
    auto reset = [&](Name& n) {
        if (n.t.ptr() && !tweaks_.plain.empty() && (tweaks_.plain.count(n.key) || (!n.s.empty() && tweaks_.plain.count(n.s)))) n.t = CType{n.t.w};
    };
    for (int round = 0; round < 4; ++round) {
        for (int c : cls) {
            Name& n = names_[c];
            if (!n.fixed) n.t = typeFrom(facts_[c], [&](const ExprPtr& e) { return quick(e); });
            reset(n);
        }
        for (auto& [off, n] : slotNames_) {
            auto it = f_.slots.find(off);
            const Slot* s = it == f_.slots.end() ? nullptr : &it->second;
            i64 end = off < 0 ? 0 : off + f_.ptr;
            if (it != f_.slots.end() && std::next(it) != f_.slots.end()) end = std::min(end, std::next(it)->first);
            const i64 room = std::max<i64>(1, end - off);
            if (n.fixed) {
                reset(n);
            } else if (s && s->w) {
                Facts f = slotFacts_[off];
                f.w = s->w;
                n.t = typeFrom(f, [&](const ExprPtr& e) { return quick(e); });
                reset(n);
            } else if (room == 1 || (!(s && s->text) && (room == 2 || room == 4 || room == 8))) {
                n.t = CType{(int)room};
            } else {
                n.t = CType{1};
                n.array = (int)room;
                n.text = s && s->text;
            }
            if (s && s->taken) n.note = " BYREF";
        }
    }
}

std::string Printer::argName(int i) const { return i < (int)argNames_.size() ? argNames_[i] : ownArgName(i); }

std::string Printer::ownArgName(int i) const {
    if (f_.proto && i < (int)f_.proto->params.size() && !f_.proto->params[i].name.empty()) return f_.proto->params[i].name;
    return "a" + std::to_string(i + 1);
}

void Printer::nameAll() {
    std::unordered_map<int, int> argOf, stackOf;
    std::vector<int> cls = order_;
    for (size_t v = 0; v < f_.V.size(); ++v) {
        const int c = f_.cls((int)v), a = f_.argIndex((int)v);
        if (a >= 0 && f_.V[v].demand) argOf[c] = a;
    }
    std::map<int, i64> slotOfLoc;
    for (auto& [off, s] : f_.slots) if (s.loc >= 0) slotOfLoc[s.loc] = off;

    auto known = [&](Name& n, Ty t, const std::string& name) {
        n.t = ctype(t);
        n.fixed = true;
        n.s = name;
    };
    std::set<std::string> taken;
    if (f_.proto)
        for (int c : cls)
            if (auto it = argOf.find(c); it != argOf.end() && it->second < (int)f_.proto->params.size()) {
                const Param& q = f_.proto->params[it->second];
                const Ty t = q.byRef ? types_.pointerTo({q.type}) : Ty{q.type};
                if (types_.scalar(t) || types_.isUdt(t)) known(names_[c], t, "");
            }
    if (f_.proto)
        for (auto& [off, n] : slotNames_)
            if (const int i = f_.argIndexOfSlot(off); i >= 0 && i < (int)f_.proto->params.size()) {
                const Param& q = f_.proto->params[i];
                const Ty t = q.byRef ? types_.pointerTo({q.type}) : Ty{q.type};
                if (q.off == off && types_.scalar(t)) known(n, t, "");
            }
    for (auto& [off, o] : f_.objects) {
        if (o.whole) { if (auto it = slotNames_.find(off); it != slotNames_.end()) known(it->second, o.type, o.name); continue; }
        for (int c : cls)
            if (auto it = slotOfLoc.find(f_.V[c].loc); it != slotOfLoc.end() && it->second == off && facts_[c].w <= (int)o.size && !argOf.count(c) &&
                                                       (types_.kind(o.type) == Types::Kind::Float) == (facts_[c].fpDef || (facts_[c].fpUse && !facts_[c].intUse))) known(names_[c], o.type, o.name);
        if (auto it = slotNames_.find(off); it != slotNames_.end())
            if (auto s = f_.slots.find(off); s != f_.slots.end() && (!s->second.w || s->second.w == (int)o.size)) known(it->second, o.type, o.name);
    }

    nArgs_ = f_.ownArgs();
    for (int c : cls) if (argOf.count(c)) nArgs_ = std::max(nArgs_, argOf[c] + 1);
    if (!f_.proto && f_.fn.fixedArgs < 0)
        for (const auto& [off, s] : f_.slots)
            if (const int i = off >= f_.abi.firstStack && s.taken ? f_.argIndexOfSlot(off) : -1; i >= nArgs_ && i < nArgs_ + 8) nArgs_ = i + 1;
    int next = nArgs_ + 1;
    for (int i = 0; i < nArgs_; ++i) taken.insert(argName(i));

    if (!f_.proto)
        for (const auto& [c, i] : argOf)
            if (i >= f_.regArgs() && f_.wideArgs().count(i - f_.regArgs()) && facts_[c].w < 8) facts_[c].w = 8;

    setKeys(cls, argOf);
    settleTypes(cls);
    settleCopies(cls);

    std::vector<std::pair<i64, int>> onStack;
    std::set<i64> objects;
    for (int b : f_.rpo) for (const auto& x : f_.B[b].st) if (!x->dead && throws(*x) && x->e->a[0]->k == EK::StackAddr) objects.insert((i64)x->e->a[0]->imm);
    std::set<int> thrown;
    if (!f_.traps.empty()) for (int b : f_.rpo) for (const auto& x : f_.B[b].st) if (x->def >= 0 && isCaught(*x)) thrown.insert(f_.cls(x->def));
    for (int c : cls) {
        Name& n = names_[c];
        n.used = true;
        const int loc = f_.V[c].loc;
        if (argOf.count(c)) { n.arg = argOf[c]; n.s = argName(n.arg); continue; }
        if (slotOfLoc.count(loc)) { onStack.push_back({slotOfLoc[loc], c}); continue; }
        n.order = next;
        n.s = "v" + std::to_string(next++);
        if (auto it = loopNames_.find(c); it != loopNames_.end() && taken.insert(it->second).second) n.s = it->second;
        else if (f_.resultVar >= 0 && c == f_.cls(f_.resultVar) && taken.insert("result").second) n.s = "result";
        n.note = locName(loc, n.t.w);
        if (n.note.empty() && thrown.count(c)) n.note = locName(kRax, n.t.w);
    }
    for (auto& [off, n] : slotNames_) if (n.used) onStack.push_back({off, -1});
    std::stable_sort(onStack.begin(), onStack.end(), [](auto& a, auto& b) { return a.first < b.first; });
    for (auto& [off, c] : onStack) {
        Name& n = c < 0 ? slotNames_[off] : names_[c];
        const std::string own = n.fixed ? n.s : c < 0 && objects.count(off) ? "pExceptionObject" : "";
        n.order = next;
        n.s = "v" + std::to_string(next++);
        if (!own.empty() && own.find_first_of("<$ ") == std::string::npos) {
            n.s = own;
            for (int k = 1; !taken.insert(n.s).second; ++k) n.s = own + "_" + std::to_string(k);
        } else if (c >= 0) if (auto it = loopNames_.find(c); it != loopNames_.end() && taken.insert(it->second).second) n.s = it->second;
        const int a = f_.argIndexOfSlot(off);
        if (c < 0 && a >= 0 && a < nArgs_) { n.s = argName(a); n.arg = a; }
        n.note = stackNote(off) + n.note;
    }
    if (!tweaks_.plain.empty()) { settleTypes(cls); settleCopies(cls); }
    applyNames();
}

void Printer::setKeys(const std::vector<int>& cls, const std::unordered_map<int, int>& argOf) {
    std::unordered_map<int, VA> set;
    for (int b : f_.rpo)
        for (const auto& s : f_.B[b].st)
            if (!s->dead && s->def >= 0 && s->ea) {
                VA& at = set.try_emplace(f_.cls(s->def), s->ea).first->second;
                at = std::min(at, s->ea);
            }
    std::set<std::string> taken;
    for (int c : cls) {
        if (auto it = argOf.find(c); it != argOf.end()) { names_[c].key = "arg:" + std::to_string(it->second); continue; }
        const auto at = set.find(c);
        const std::string key = "var:" + std::to_string(f_.V[c].loc) + ":" + (at == set.end() ? "0" : fmt("%llX", (unsigned long long)f_.prog.image()->vaToRVA(at->second)));
        std::string& own = names_[c].key = key;
        for (int k = 2; !taken.insert(own).second; ++k) own = key + "#" + std::to_string(k);
    }
    for (auto& [off, n] : slotNames_) {
        const int a = f_.argIndexOfSlot(off);
        n.key = a >= 0 && a < nArgs_ ? "arg:" + std::to_string(a) : "stk:" + std::to_string(off);
    }
}

void Printer::applyNames() {
    std::unordered_map<std::string, size_t> at;
    std::vector<std::pair<int, Name*>> all;
    for (int i = 0; i < nArgs_; ++i) {
        const std::string own = ownArgName(i);
        at["arg:" + std::to_string(i)] = vars_.size();
        vars_.push_back({"arg:" + std::to_string(i), own, own, ""});
    }
    for (auto& [c, n] : names_) if (n.used && !n.s.empty()) all.push_back({n.order, &n});
    for (auto& [off, n] : slotNames_) if (n.used && !n.s.empty()) all.push_back({n.order, &n});
    std::sort(all.begin(), all.end(), [](auto& a, auto& b) { return a.first < b.first; });
    for (auto& [order, n] : all) {
        const auto [it, fresh] = at.try_emplace(n->key, vars_.size());
        if (fresh) vars_.push_back({n->key, n->s, n->s, n->note.substr(0, n->note.find(" BYREF"))});
        vars_[it->second].pointer |= n->t.ptr() && !n->array;
    }
    std::set<std::string> given, own;
    for (Variable& v : vars_) {
        own.insert(v.own);
        const auto it = tweaks_.names.find(v.key);
        if (it != tweaks_.names.end() && validVariable(it->second) && given.insert(it->second).second) v.shown = it->second;
    }
    if (given.empty()) return;
    for (Variable& v : vars_)
        if (v.shown == v.own && given.count(v.own) && (!tweaks_.names.count(v.key) || tweaks_.names.at(v.key) != v.own))
            for (int k = 1; given.count(v.shown) || own.count(v.shown); ++k) v.shown = v.own + "_" + std::to_string(k);
    for (auto& [order, n] : all) n->s = vars_[at.at(n->key)].shown;
    for (int i = 0; i < nArgs_; ++i) argNames_.push_back(vars_[i].shown);
}

std::vector<Variable> Printer::variables() const {
    std::vector<Variable> out = vars_;
    const std::vector<Arg> a = args();
    for (size_t i = 0; i < a.size() && i < out.size(); ++i) out[i].where = a[i].where;
    return out;
}

Printer::Text Printer::cast(Text x, const std::string& type, CType t) const {
    const std::string p = "(" + type + ")";
    if (x.prec == 15 && x.s.compare(0, p.size(), p) == 0) { x.t = t; return x; }
    if (x.prec == 12 && t.w == f_.ptr && !t.ptr() && !t.fp && x.s.compare(0, 8, "(char *)") == 0 && x.s.find(" *)", 8) == std::string::npos) return {p + x.s.substr(8), 12, t, false};
    return {p + paren(x, 15), 15, t, false};
}

static std::string numText(u64 v, int w, bool bits, bool uns) {
    const i64 s = signedOf(v, w);
    v &= maskOf(w);
    auto hex = [&] {
        std::string r = fmt("0x%llX", v);
        if (w == 8 && v > 0x7FFFFFFF) r += v >> 63 ? "uLL" : "LL";
        return r;
    };
    if (bits) return v < 10 ? std::to_string(v) : hex();
    if (s < 0) {
        if (uns) return w <= 2 ? std::to_string(v) : hex();
        return s > -0x100000 ? std::to_string(s) : hex();
    }
    const bool round = v > 0xFFFF && ((v & 0xFF) == 0 || (v & (v + 1)) == 0 || (v >> 32 && (v & 0xFFFF) == 0));
    if (round) return hex();
    if (v >> 32 && v % 1000000) return hex();
    std::string r = std::to_string(v);
    if (w == 8 && v > 0x7FFFFFFF) r += "LL";
    return r;
}

static std::string realText(double d, bool single) {
    if (std::isnan(d)) return "NAN";
    if (std::isinf(d)) return d < 0 ? "-INFINITY" : "INFINITY";
    char b[64];
    for (int p = 6; p <= 17; ++p) {
        std::snprintf(b, sizeof b, "%.*g", p, d);
        if (single ? std::strtof(b, nullptr) == (float)d : std::strtod(b, nullptr) == d) break;
    }
    std::string s = b;
    if (s.find_first_of(".en") == std::string::npos) s += ".0";
    return s;
}

static std::string realBits(u64 v, int w) {
    if (w == 4) { float f; u32 x = (u32)v; std::memcpy(&f, &x, 4); return realText(f, true); }
    double d;
    std::memcpy(&d, &v, 8);
    return realText(d, false);
}

static std::optional<double> realOf(const Image& img, const ExprPtr& e) {
    u64 v = e->imm;
    if (e->k == EK::Load ? e->a[0]->k != EK::Const || !img.readBytes(e->a[0]->imm, &v, e->w) : e->k != EK::Const) return std::nullopt;
    if (e->w == 8) return std::bit_cast<double>(v);
    return std::bit_cast<float>((u32)v);
}

static bool unnamed(const std::string& marked) {
    const std::string s = unmarked(marked);
    for (const char* k : {"byte_", "word_", "dword_", "qword_", "xmmword_"}) if (s.compare(0, std::strlen(k), k) == 0) return true;
    return false;
}

CType Printer::wholeType(ExprPtr e) const {
    while (e->k == EK::Cast && !e->fp && !e->a[0]->fp) e = e->a[0];
    if (e->k == EK::Var) { const auto it = names_.find(f_.cls(e->var)); return it != names_.end() ? it->second.t : CType{8}; }
    if (e->k != EK::Load || e->a[0]->k != EK::StackAddr) return CType{8, false, true};
    const Slot* s = f_.slotAt((i64)e->a[0]->imm);
    const auto it = s ? slotNames_.find(s->off) : slotNames_.end();
    return it != slotNames_.end() ? it->second.t : CType{8};
}

Printer::Text Printer::single(const ExprPtr& e, Text x) const {
    return e->fp && e->w == 4 && (e->k == EK::Bin || e->k == EK::Un) && !x.lit ? cast(x, "float", CType{4, true}) : x;
}

Printer::Text Printer::address(const ExprPtr& e) {
    const auto& p = f_.prog;
    CType t;
    t.w = f_.ptr;
    if (p.isFunctionStart(e->imm) || p.isCodeByte(e->imm)) {
        if (types_.any())
            if (const auto* f = types_.debug()->functionAt((u32)p.image()->vaToRVA(e->imm)); f && f->type) t = ctype({f->type, 1});
        if (!p.isFunctionStart(e->imm)) { t.elem = t.ptr() ? t.elem : 1; return {"&" + ref(e->imm), 15, t}; }
        return {ref(e->imm), 16, t};
    }
    const std::string own = f_.prog.nameForVA(e->imm);
    const bool table = own.find("::`vftable'") != std::string::npos || own.compare(0, 12, "`vtable for'") == 0;
    const auto* rtti = p.image()->vaInImage(e->imm) ? p.rttiAt((u32)p.image()->vaToRVA(e->imm)) : nullptr;
    if ((rtti && rtti->start && !table) || own.compare(0, 14, "`typeinfo for'") == 0 || own.compare(0, 5, "OBJC_") == 0 || own == "__stack_chk_guard") { t.elem = f_.ptr; return {"&" + ref(e->imm), 15, t}; }
    if (!table) if (auto x = typedAddress(e, {})) return *x;
    if (table) {
        t.elem = f_.ptr;
        std::string n = ref(e->imm);
        if (const size_t at = n.find("{for `"), end = n.rfind("'}"); at != std::string::npos && end != std::string::npos && end > at) n.erase(at, end + 2 - at);
        return {"&" + n, 15, t};
    }
    if (const auto* made = p.madeStringAt(e->imm); made && p.image()->rvaToVA(made->first) != e->imm) {
        const VA start = p.image()->rvaToVA(made->first);
        const u64 by = e->imm - start, step = made->second.wide ? 2 : 1;
        const auto s = p.stringAt(start);
        t.elem = by % step ? 1 : (int)step;
        const std::string text = markName(made->first, (s->wide ? "L\"" : "\"") + analysis::escapeC(s->text) + "\"");
        return {by % step ? "((char *)" + text + " + " + std::to_string(by) + ")" : "&" + text + "[" + std::to_string(by / step) + "]", 15, t};
    }
    if (auto s = p.stringAt(e->imm)) {
        t.elem = s->wide ? 2 : 1;
        return {markName(p.image()->vaToRVA(e->imm), (s->wide ? "L\"" : "\"") + analysis::escapeC(s->text) + "\""), 16, t};
    }
    if (const auto s = e->imm == raw_ ? std::nullopt : p.shortStringAt(e->imm)) {
        t.elem = 1;
        return {markName(p.image()->vaToRVA(e->imm), "\"" + analysis::escapeC(s->text) + "\""), 16, t};
    }
    const int w = p.dataWidth(e->imm);
    if (w && w <= 16) { t.elem = w; if (p.image()->sizeAt(e->imm) > 8 && p.image()->sizeAt(e->imm) > (u32)w && !unnamed(ref(e->imm))) return {ref(e->imm), 16, t}; return {"&" + ref(e->imm), 15, t}; }
    t.elem = f_.x64 && e->imm % 8 == 0 ? 8 : 1;
    std::string n = ref(e->imm);
    if (n.compare(0, 3, "unk") == 0) { t.elem = 1; return {"&" + n, 15, t}; }
    if (n.compare(0, 5, "dword") == 0) t.elem = 4;
    if (n.compare(0, 4, "off_") == 0) { t.elem = f_.ptr; return {"&" + n, 15, t}; }
    if (!unnamed(n)) return {n, 16, t};
    if (const auto it = tables_.find(e->imm); it != tables_.end()) { t.elem = it->second; return {ref(e->imm, it->second), 16, t}; }
    single_.insert(e->imm);
    return {"&" + n, 15, t};
}

Printer::Text Printer::constant(const ExprPtr& e, Hint h, bool bits) {
    if (e->isAddr && e->w == f_.ptr) return address(e);
    CType t;
    t.w = e->w;
    if (e->fp && e->w <= 8) { t.fp = true; return {realBits(e->imm, e->w), 16, t, true}; }
    std::string s = numText(e->imm, e->w > 8 ? 8 : e->w, bits, h == kUnsigned);
    t.uns = e->w >= 4 && s[0] == '0' && s.size() > 1 && signedOf(e->imm, e->w) < 0;
    return {s, s[0] == '-' ? 15 : 16, t, true};
}

Printer::Text Printer::var(const ExprPtr& e, Hint h, int trunc) {
    const Name& n = names_[f_.cls(e->var)];
    if (types_.isUdt(n.t.ty)) {
        const Types::Want want{e->w, e->fp, {}};
        const auto p = types_.parts(n.t.ty, 0, {}, want, {});
        if (const Types::Part* x = types_.exact(p, want, 0)) if (const CType t = ctype(x->type); t.fp == e->fp) return {n.s + x->path, 16, t};
        const std::string low = p.back().path.empty() ? n.s : n.s + p.back().path;
        if (!e->fp && types_.scalar(p.back().type) && types_.size(p.back().type) > (u64)e->w) return {piece(low, (int)types_.size(p.back().type), 0, e->w, h), 16, CType{e->w, false, true}};
        return {"*(" + memName(e->w, h, e->fp) + " *)&" + low, 15, CType{e->w, e->fp, !e->fp}};
    }
    const char vec = n.t.vec ? n.t.vec : n.t.w == 16 && n.t.fp && !n.t.ty ? 's' : 0;
    if (n.t.w == 16 && vec && e->fp && (!e->soft || !n.t.vec) && (e->w == 4 || e->w == 8)) {
        const char k = e->w == 4 ? 's' : 'd';
        const std::string x = vec == k ? n.s : std::string("_mm_cast") + (vec == 's' ? "ps" : vec == 'd' ? "pd" : "si128") + (k == 's' ? "_ps(" : "_pd(") + n.s + ")";
        return {(k == 's' ? "_mm_cvtss_f32(" : "_mm_cvtsd_f64(") + x + ")", 16, CType{e->w, true}};
    }
    if (n.t.fp && !e->fp && !e->soft && !e->plain && n.t.w == e->w && e->w <= 8) return {bitsOf(n.s, e->w), e->w == 4 ? 16 : 15, CType{e->w, false, true}};
    if (e->fp && n.t.fp && !e->soft && e->w == 4 && n.t.w == 8) return {"*(float *)&" + n.s, 15, CType{4, true}};
    if (e->fp && !n.t.fp && !n.t.vec && !e->soft && n.t.w == e->w && e->w <= 8) return {"*(" + memName(e->w, kAny, true) + " *)&" + n.s, 15, CType{e->w, true}};
    if (n.t.w == e->w || e->soft || (e->fp && n.t.fp)) return {n.s, 16, n.t};
    if (e->fp && !n.t.fp && e->w == 4 && n.t.w == 8) return {"COERCE_FLOAT(LODWORD(" + n.s + "))", 16, CType{4, true}};
    if (e->w < n.t.w) {
        if (n.t.fp && !e->fp && n.t.w == 8) {
            const Text low{(e->w == 4 ? "LODWORD(" : e->w == 2 ? "LOWORD(" : "LOBYTE(") + n.s + ")", 16, CType{e->w, false, true}};
            return h == kSigned ? cast(low, intName(e->w, false), CType{e->w}) : low;
        }
        if (trunc && !n.t.vec && !n.t.ptr() && !n.t.fp) return {n.s, 16, n.t};
        if (n.t.w > 8) return {(e->w == 8 ? "LOQWORD(" : e->w == 4 ? "LODWORD(" : e->w == 2 ? "LOWORD(" : "LOBYTE(") + n.s + ")", 16, CType{e->w, e->fp, !e->fp}};
        return cast({n.s, 16, n.t}, intName(e->w, h != kSigned), CType{e->w, false, h != kSigned});
    }
    if (n.t.uns || n.t.fp) return {n.s, 16, n.t};
    return cast({n.s, 16, n.t}, intName(n.t.w, true), CType{n.t.w, false, true});
}

Printer::Text Printer::stackRef(i64 off) {
    if (auto x = typedAddress(mkStack(off, f_.ptr), {})) return *x;
    const Slot* s = f_.slotAt(off);
    CType t;
    t.w = f_.ptr;
    t.elem = 1;
    if (!s) return {"(char *)&retaddr" + std::string(off < 0 ? " - " : " + ") + std::to_string(off < 0 ? -off : off), 12, t};
    const Name& n = slotNames_[s->off];
    const i64 d = off - s->off;
    if (n.array) return d ? Text{"&" + n.s + "[" + std::to_string(d) + "]", 15, t} : Text{n.s, 16, t};
    if (!d && n.t.ty) return {"&" + n.s, 15, ctype(types_.pointerTo(n.t.ty))};
    if (!d) { t.elem = n.t.w; t.elemFp = n.t.fp; return {"&" + n.s, 15, t}; }
    return {"(char *)&" + n.s + " + " + std::to_string(d), 12, t};
}

static void terms(const ExprPtr& e, std::vector<ExprPtr>& out) {
    if (e->k == EK::Bin && e->op == Op::Add && !e->fp) { terms(e->a[0], out); terms(e->a[1], out); }
    else out.push_back(e);
}
static ExprPtr sum(const std::vector<ExprPtr>& t, int w) {
    ExprPtr r;
    for (auto& x : t) r = r ? mkBin(Op::Add, r, x, w) : x;
    return r;
}
static ExprPtr scaleDown(const ExprPtr& e, int size) {
    if (size <= 1) return size == 1 ? e : nullptr;
    std::vector<ExprPtr> t, out;
    terms(e, t);
    for (auto& x : t) {
        if (x->k == EK::Const && !x->isAddr && signedOf(x->imm, x->w) % size == 0)
            out.push_back(mkConst((u64)(signedOf(x->imm, x->w) / size), x->w));
        else if (x->k == EK::Bin && x->op == Op::Mul && x->a[1]->k == EK::Const && x->a[1]->imm % size == 0) {
            u64 m = x->a[1]->imm / size;
            out.push_back(m == 1 ? x->a[0] : mkBin(Op::Mul, x->a[0], mkConst(m, x->w), x->w));
        } else if (x->k == EK::Bin && x->op == Op::Shl && x->a[1]->k == EK::Const && (1ull << x->a[1]->imm) % size == 0) {
            u64 m = (1ull << x->a[1]->imm) / size;
            out.push_back(m == 1 ? x->a[0] : mkBin(Op::Mul, x->a[0], mkConst(m, x->w), x->w));
        } else return nullptr;
    }
    return sum(out, e->w);
}

void Printer::rebase(std::vector<ExprPtr>& t) const {
    for (size_t i = 0; i < t.size(); ++i) {
        if (t[i]->k != EK::StackAddr) continue;
        auto it = f_.rebased.find((i64)t[i]->imm);
        if (it == f_.rebased.end()) continue;
        t[i] = mkStack(it->second, f_.ptr);
        t.push_back(mkConst((u64)(it->first - it->second), f_.ptr));
        return;
    }
}

Printer::Text Printer::load(const ExprPtr& addr, int w, bool fp, Hint h) {
    if (auto x = typedLoad(addr, w, fp)) return *x;
    CType t;
    t.w = w;
    t.fp = fp;
    t.uns = h != kSigned;
    const auto& p = f_.prog;
    auto part = [&](const std::string& n, int full, i64 d) -> std::string {
        if (d == 0 && w < full) return (w == 8 ? "LOQWORD(" : w == 4 ? "LODWORD(" : w == 2 ? "LOWORD(" : "LOBYTE(") + n + ")";
        if (d > 0 && d % w == 0 && d + w == full && (w > 1 || full > 1)) return (w == 8 ? "HIQWORD(" : w == 4 ? "HIDWORD(" : w == 2 ? "HIWORD(" : "HIBYTE(") + n + ")";
        if (d > 0 && d % w == 0 && d + w < full && w <= 4) return (w == 4 ? "DWORD" : w == 2 ? "WORD" : "BYTE") + std::to_string(d / w) + "(" + n + ")";
        return "";
    };
    if (addr->k == EK::StackAddr) {
        const i64 off = (i64)addr->imm;
        const Slot* s = f_.slotAt(off);
        if (s) {
            const Name& n = slotNames_[s->off];
            if (!n.array) {
                if (s->off == off && n.t.w == w && (n.t.fp == fp || w > 8)) return {n.s, 16, n.t};
                if (s->off == off && n.t.w == w && n.t.fp && w == 4) return {"LODWORD(" + n.s + ")", 16, CType{w, false, true}};
                if (s->off == off && n.t.w == w) return {"*(" + memName(w, h, fp) + " *)&" + n.s, 15, t};
                std::string q = part(n.s, n.t.w, off - s->off);
                if (!q.empty() && !fp) return {q, 16, CType{w, false, true}};
            } else if (w == 1) {
                return {n.s + "[" + std::to_string(off - s->off) + "]", 16, CType{1, false, true}};
            }
        }
        Text a = stackRef(off);
        return {"*(" + memName(w, h, fp) + " *)" + paren(a, 15), 15, t};
    }
    if (addr->k == EK::Const) {
        if (!addr->isAddr && p.image()->imageBase() >= 0x10000 && p.image()->sectionForVA(addr->imm)) return load(mkConst(addr->imm, f_.ptr, true), w, fp, h);
        if (!addr->isAddr && !fp && w <= 8) return {"MEMORY[" + (addr->imm < 10 ? std::to_string(addr->imm) : fmt("0x%llX", addr->imm)) + "]", 16, CType{w}};
        if (!addr->isAddr) return {"*(" + memName(w, h, fp) + " *)" + constant(addr, kAny).s, 15, t};
        if (p.isFunctionStart(addr->imm) || p.isCodeByte(addr->imm)) return {"*(" + memName(w, h, fp) + " *)" + address(addr).s, 15, t};
        const Section* sec = p.image()->sectionForVA(addr->imm);
        if (fp && w <= 8 && sec && !sec->writable) {
            u64 v = 0;
            if (p.image()->readBytes(addr->imm, &v, w)) return {realBits(v, w), 16, t, true};
        }
        if (p.madeStringAt(addr->imm) && !p.image()->symbolForVA(addr->imm)) return {"*(" + memName(w, h, fp) + " *)" + paren(address(addr), 15), 15, t};
        const std::string n = ref(addr->imm, w);
        if (const char* text = p.hasName(addr->imm) ? nullptr : p.image()->symbolForVA(addr->imm); text && std::strncmp(text, "??_C@", 5) == 0)
            return {p.marked(addr->imm, (w == 16 ? "xmmword_" : w == 8 ? "qword_" : w == 4 ? "dword_" : w == 2 ? "word_" : "byte_") + fmt("%llX", addr->imm)), 16, CType{w, fp}};
        const int full = p.dataWidth(addr->imm);
        if (const char* sym = p.image()->symbolForVA(addr->imm); sym && ((!fp && (full == w || !full)) || w > 8) && !(w > 8 && p.image()->sizeAt(addr->imm) && p.image()->sizeAt(addr->imm) != (u32)w)) return {std::strncmp(sym, "??_7", 4) == 0 ? n + "[0]" : n, 16, CType{w, fp}};
        if ((full == w || !full) && !fp) {
            single_.insert(addr->imm);
            return {tables_.count(addr->imm) ? n + "[0]" : n, 16, CType{w}};
        }
        std::string q = full && !fp ? part(n, full, 0) : "";
        if (!q.empty()) return {q, 16, CType{w, false, true}};
        return {"*(" + memName(w, h, fp) + " *)&" + n, 15, t};
    }

    std::vector<ExprPtr> t0;
    terms(addr, t0);
    rebase(t0);
    for (size_t i = 0; i < t0.size(); ++i) {
        const ExprPtr& b = t0[i];
        std::string base;
        int elem = 0;
        bool elemFp = false;
        if ((b->k == EK::Var || b->k == EK::Load) && b->w == f_.ptr) {
            CType q = quick(b);
            if (!q.ptr()) continue;
            elem = q.elem > 0 ? q.elem : 3;
            elemFp = q.elemFp;
            base = paren(expr(b), 16);
        } else if (b->k == EK::StackAddr) {
            Text a = stackRef((i64)b->imm);
            const Slot* s = f_.slotAt((i64)b->imm);
            if (s && slotNames_[s->off].array && s->off == (i64)b->imm) { elem = 1; base = a.s; }
            else if (a.t.elem == w && a.s[0] == '&') { base = a.s.substr(1); elem = 0; }
        } else if (b->k == EK::Const && b->isAddr && t0.size() > 1) {
            const int dw = p.dataWidth(b->imm);
            if (!p.stringAt(b->imm) && !p.madeStringAt(b->imm) && (dw == w || (dw == 0 && !p.image()->symbolForVA(b->imm))) && !fp) { base = ref(b->imm, w); elem = w; }
        }
        if (base.empty()) continue;
        std::vector<ExprPtr> rest = t0;
        rest.erase(rest.begin() + i);
        CType et{w, fp, w == 2 && !fp && h == kSigned && b->k != EK::Const, 0, false};
        if (rest.empty()) {
            if (elem == w && elemFp == fp) return {"*" + base, 15, et};
            return {"*(" + memName(w, h, fp) + " *)" + base, 15, t};
        }
        ExprPtr ix = sum(rest, f_.ptr);
        if (elem == w && elemFp == fp) if (ExprPtr n = scaleDown(ix, w)) {
            if (b->k == EK::Const) tables_.try_emplace(b->imm, w);
            return {base + "[" + expr(n).s + "]", 16, et};
        }
        if (elem && ix->k == EK::Const) {
            if (ExprPtr n = scaleDown(ix, w)) {
                const i64 k = signedOf(n->imm, n->w);
                return {"*((" + memName(w, h, fp) + " *)" + base + (k < 0 ? " - " : " + ") + std::to_string(k < 0 ? -k : k) + ")", 15, t};
            }
        }
        if (elem == 1 && b->k != EK::Const) return {"*(" + memName(w, h, fp) + " *)&" + base + "[" + expr(ix).s + "]", 15, t};
        break;
    }
    Text a = expr(addr);
    const std::string q8 = "*(" + memName(f_.ptr, kAny, false) + " *)";
    if (addr->k == EK::Load && a.s.compare(0, q8.size(), q8) == 0)
        return {"**(" + memName(w, h, fp) + " **)" + a.s.substr(q8.size()), 15, t};
    if (a.t.ptr() && a.t.elem == w && a.t.elemFp == fp && a.prec >= 15 && a.s[0] != '(') {
        if (a.s[0] == '&') return {a.s.substr(1), 16, CType{w, fp}};
        return {"*" + a.s, 15, CType{w, fp}};
    }
    return {"*(" + memName(w, h, fp) + " *)" + paren(a, 15), 15, t};
}

Printer::Text Printer::castExpr(const ExprPtr& e, Hint h, int trunc) {
    const ExprPtr& x = e->a[0];
    if (e->fp) {
        if (x->fp && e->w > x->w) {
            Text a = single(x, expr(x));
            if (a.lit) if (const auto v = realOf(*f_.prog.image(), x)) a.s = realText(*v, false);
            a.t.w = e->w;
            a.small = !a.lit;
            return a;
        }
        Text a = expr(x, e->sgn || x->fp ? kSigned : kUnsigned);
        if (!x->fp && !e->sgn) {
            if (!a.t.uns || a.t.w != x->w) a = cast(a, intName(x->w, true), CType{x->w, false, true});
        } else if (!x->fp && a.t.uns && a.t.w >= 4 && !(x->k == EK::Cast && !x->sgn && x->w > x->a[0]->w && a.t.w < 8)) a = cast(a, intName(x->w, false), CType{x->w});
        return cast(a, e->w == 4 ? "float" : "double", CType{e->w, true});
    }
    if (x->fp) return cast(single(x, expr(x)), intName(e->w, !e->sgn), CType{e->w, false, !e->sgn});
    if (e->w < x->w) {
        const auto real = [&](const ExprPtr& v) { return e->w == 4 && v->k == EK::Var && v->w == 8 && !v->fp && !v->soft && names_[f_.cls(v->var)].t.fp && names_[f_.cls(v->var)].t.w == 8; };
        if (real(x)) return {"LODWORD(" + names_[f_.cls(x->var)].s + ")", 16, CType{4, false, true}};
        if (x->k == EK::Bin && x->op == Op::Shr && x->a[1]->k == EK::Const && x->w == 8 && e->w == 4 && x->a[1]->imm == 32)
{
            const ExprPtr& v = x->a[0];
            if (real(v)) return {"HIDWORD(" + names_[f_.cls(v->var)].s + ")", 16, CType{4, false, true}};
            Text a = expr(v);
            if ((v->k == EK::Var && a.t.w == 8 && a.prec == 16) || v->k == EK::Load) return {"HIDWORD(" + a.s + ")", 16, CType{4, false, true}};
        }
        if (trunc) return expr(x, h, trunc);
        Text a = expr(x);
        return cast(a, intName(e->w, h != kSigned), CType{e->w, false, h != kSigned});
    }
    if (isBool(x)) { Text a = expr(x); a.t = CType{4}; return a; }
    if (x->w < 4 && x->k == EK::Cast && x->a[0]->fp) return expr(x);
    if (trunc && trunc <= x->w) return expr(x, h, trunc);
    Text a = expr(x, e->sgn ? kSigned : kWiden);
    if (a.lit) return a;
    if (a.t.ptr() || a.t.w != x->w || a.t.uns == e->sgn) a = cast(a, intName(x->w, !e->sgn), CType{x->w, false, !e->sgn});
    return a;
}

Printer::Text Printer::pointerAdd(const ExprPtr& e, bool& done) {
    done = false;
    if (e->w != f_.ptr) return {};
    if (auto x = typedAddress(e, {})) { done = true; return *x; }
    std::vector<ExprPtr> t;
    terms(e, t);
    rebase(t);
    for (size_t i = 0; i < t.size(); ++i) {
        const ExprPtr& b = t[i];
        Text p;
        if (b->k == EK::Var || b->k == EK::StackAddr || (b->k == EK::Load && quick(b).ptr()) || (b->k == EK::Const && b->isAddr)) p = expr(b);
        const bool code = b->k == EK::Const && b->isAddr && (f_.prog.isFunctionStart(b->imm) || f_.prog.isCodeByte(b->imm));
        if (!p.t.ptr() && !code) continue;
        if (code) p = {"(char *)" + p.s, 15, CType{f_.ptr, false, false, 0, 1}};
        else if (b->k == EK::Const && p.prec == 16 && !isQuoted(p.s) && !f_.prog.dataWidth(b->imm) && f_.prog.image()->symbolForVA(b->imm)) p = {"(char *)" + p.s, 15, CType{f_.ptr, false, false, 0, 1}};
        std::vector<ExprPtr> rest = t;
        rest.erase(rest.begin() + i);
        ExprPtr ix = sum(rest, f_.ptr);
        done = true;
        CType rt = p.t;
        ExprPtr n = p.t.stride() ? scaleDown(ix, (int)std::min<u64>(p.t.stride(), 1 << 30)) : nullptr;
        if (!n) {
            if (p.t.elem != 1) p = cast(p, "char *", CType{f_.ptr, false, false, 0, 1});
            rt = p.t;
            n = ix;
        }
        if (n->k == EK::Const) {
            const i64 k = signedOf(n->imm, n->w);
            return {paren(p, 12) + (k < 0 ? " - " : " + ") + std::to_string(k < 0 ? -k : k), 12, rt};
        }
        Text by = expr(n);
        if (by.t.ptr()) by = cast(by, intName(f_.ptr, false), CType{f_.ptr});
        if (p.prec == 16) return {"&" + p.s + "[" + by.s + "]", 15, rt};
        if (b->k == EK::Const && p.prec == 15 && p.s[0] == '&' && unnamed(p.s.substr(1))) { tables_.try_emplace(b->imm, std::max(1, p.t.elem)); return {p.s + "[" + by.s + "]", 15, rt}; }
        return {paren(p, 12) + " + " + paren(by, 13), 12, rt};
    }
    return {};
}

static bool onlyProduct(const ExprPtr& e) {
    if (e->k == EK::Cast && !e->fp) return onlyProduct(e->a[0]);
    if (e->k != EK::Bin) return true;
    if (e->op == Op::Shl) return onlyProduct(e->a[0]);
    return e->op == Op::Mul && onlyProduct(e->a[0]) && onlyProduct(e->a[1]);
}

static const char* opText(Op op) {
    switch (op) {
        case Op::Add: return "+"; case Op::Sub: return "-"; case Op::Mul: return "*";
        case Op::UDiv: case Op::SDiv: return "/"; case Op::UMod: case Op::SMod: return "%";
        case Op::And: return "&"; case Op::Or: return "|"; case Op::Xor: return "^";
        case Op::Shl: return "<<"; case Op::Shr: case Op::Sar: return ">>";
        case Op::Eq: return "=="; case Op::Ne: return "!=";
        case Op::Slt: case Op::Ult: return "<"; case Op::Sle: case Op::Ule: return "<=";
        case Op::Sgt: case Op::Ugt: return ">"; case Op::Sge: case Op::Uge: return ">=";
        case Op::LAnd: return "&&"; case Op::LOr: return "||";
        default: return "?";
    }
}
static int opPrec(Op op) {
    switch (op) {
        case Op::Mul: case Op::UDiv: case Op::SDiv: case Op::UMod: case Op::SMod: return 13;
        case Op::Add: case Op::Sub: return 12;
        case Op::Shl: case Op::Shr: case Op::Sar: return 11;
        case Op::Eq: case Op::Ne: return 9;
        case Op::And: return 8; case Op::Xor: return 7; case Op::Or: return 6;
        case Op::LAnd: return 5; case Op::LOr: return 4;
        default: return 10;
    }
}

Printer::Text Printer::truth(const ExprPtr& e) {
    if (e->k == EK::Bin && isCompare(e->op)) return compare(e, true);
    return expr(e);
}

Printer::Text Printer::compare(const ExprPtr& e, bool asCond) {
    const ExprPtr &a = e->a[0], &b = e->a[1];
    const bool eq = e->op == Op::Eq || e->op == Op::Ne;
    const bool uns = e->op >= Op::Ult && e->op <= Op::Uge;
    CType bt{4};
    if (eq && b->k == EK::Const && b->imm == 0 && !a->fp) {
        const bool simple = a->k == EK::Var || a->k == EK::Load || a->k == EK::Call || a->k == EK::Intrin || a->k == EK::Cast;
        Text x = expr(a);
        if (asCond && simple && e->op == Op::Eq) return {"!" + paren(x, 15), 15, bt};
        if (asCond && simple) { x.t = bt; return x; }
        if (!asCond && x.t.ptr()) return {paren(x, 9) + (e->op == Op::Eq ? " == " : " != ") + "nullptr", 9, bt};
    }
    if (types_.any() && !a->fp && b->k == EK::Const && !b->isAddr) {
        const Text x = expr(a);
        if (const std::string n = enumText(x.t.ty, b); !n.empty() && x.t.w == a->w) return {paren(x, opPrec(e->op)) + " " + opText(e->op) + " " + n, opPrec(e->op), bt};
    }
    const int w = a->w;
    if (w < 4 && !a->fp && !b->fp) {
        auto clean = [&](const Text& q, bool u) { return q.t.w == w && q.t.uns == u; };
        const bool lit = b->k == EK::Const && !b->isAddr;
        Text x = expr(a, uns ? kUnsigned : eq ? kAny : kSigned);
        bool u = uns;
        if (eq) {
            const Text s = expr(a, kSigned);
            if (clean(s, false) && (lit || clean(expr(b, kSigned), false))) x = s;
            u = !clean(x, false);
        }
        auto side = [&](Text q) { return clean(q, u) ? q : cast(q, intName(w, u), CType{w, false, u}); };
        x = side(x);
        const bool bits = lit && a->k == EK::Bin && a->op == Op::And;
        Text y = lit ? (bits && u ? constant(b, kUnsigned, true) : constant(b, u ? kUnsigned : kAny)) : side(expr(b, u ? kUnsigned : kSigned));
        const int p = opPrec(e->op);
        if (bits && x.prec < 14) { x.s = "(" + x.s + ")"; x.prec = 16; }
        return {paren(x, p) + " " + opText(e->op) + " " + paren(y, p + 1), p, bt};
    }
    Hint h = a->fp ? kAny : uns ? kUnsigned : eq ? kAny : kSigned;
    Text x = single(a, expr(a, h)), y;
    if (b->k == EK::Const && !b->isAddr && !b->fp) y = constant(b, uns ? kUnsigned : kAny, uns);
    else y = single(b, expr(b, h));
    if (!a->fp && !b->fp) {
        if (x.t.ptr() != y.t.ptr() && !(y.lit && y.s == "0") && !(x.lit && x.s == "0")) {
            Text& p = x.t.ptr() ? x : y;
            p = cast(p, intName(f_.ptr, uns), CType{f_.ptr, false, uns});
        } else if (x.t.ptr() && y.t.ptr() && !same(x.t, y.t)) {
            y = cast(y, typeName(x.t), x.t);
        }
        if (!x.t.ptr() && !y.t.ptr()) {
            auto force = [&](Text& t, bool u) { t = cast(t, intName(w, u), CType{w, false, u}); };
            if (uns) {
                if (!(x.t.uns && x.t.w >= w) && !(y.t.uns && y.t.w >= w)) force(x.lit ? y : x, true);
            } else if (!eq) {
                if (x.t.uns) force(x, false);
                if (y.t.uns) force(y, false);
            } else if (w == 8 && x.t.w < 8 && !x.lit && (y.lit ? x.t.uns && y.s[0] == '-' : y.t.w < 8 && (x.t.uns && x.t.w == 4) != (y.t.uns && y.t.w == 4))) {
                force(x, x.t.uns);
            }
        }
    }
    const int p = opPrec(e->op);
    return {paren(x, p) + " " + opText(e->op) + " " + paren(y, p + 1), p, bt};
}

Printer::Text Printer::binary(const ExprPtr& e, Hint h, int trunc) {
    const ExprPtr &a = e->a[0], &b = e->a[1];
    const int w = e->w;
    CType t{w, e->fp};
    if (e->op == Op::LAnd || e->op == Op::LOr) {
        const int p = opPrec(e->op);
        Text x = truth(a), y = truth(b);
        auto side = [&](const Text& q) { return q.prec == (p == 4 ? 5 : 4) || q.prec < p ? "(" + q.s + ")" : q.s; };
        std::string l = p == 4 && x.prec == 5 ? x.s : side(x), r = p == 4 && y.prec == 5 ? y.s : side(y);
        return {l + " " + opText(e->op) + " " + r, p, CType{4}};
    }
    if (isCompare(e->op)) return compare(e, false);
    if (e->op == Op::Rol || e->op == Op::Ror)
        return {std::string(e->op == Op::Rol ? "__ROL" : "__ROR") + std::to_string(w) + "__(" + expr(a).s + ", " + expr(b).s + ")", 16, CType{w, false, true}};
    if (e->op == Op::Shr && w == 8 && trunc == 4 && b->k == EK::Const && b->imm == 32 && (a->k == EK::Load || a->k == EK::Var)) return expr(mkCast(e, 4, false), h);
    if (!e->fp && e->op == Op::Add) {
        bool done;
        Text r = pointerAdd(e, done);
        if (done) return r;
    }
    const bool low = e->op == Op::Add || e->op == Op::Sub || e->op == Op::Mul || e->op == Op::And || e->op == Op::Or || e->op == Op::Xor || e->op == Op::Shl;
    const bool bits = e->op == Op::And || e->op == Op::Or || e->op == Op::Xor;
    const Hint want = e->op == Op::Shr || e->op == Op::UDiv || e->op == Op::UMod ? kUnsigned
                    : e->op == Op::Sar || e->op == Op::SDiv || e->op == Op::SMod ? kSigned : kAny;
    const bool masked = !e->fp && e->op == Op::And && w < 4 && b->k == EK::Const;
    const int tr = masked ? w : low && trunc && !e->fp && (e->op != Op::Shl || b->k == EK::Const) ? std::min(trunc, w) : 0;
    const bool shift = e->op == Op::Shl || e->op == Op::Shr || e->op == Op::Sar;
    Text x = a->k == EK::Const && !e->fp ? constant(a, want, bits) : single(a, expr(a, want, tr));
    std::string op = opText(e->op);
    Text y;
    if (e->op == Op::Add && !e->fp && b->k == EK::Const && !b->isAddr && signedOf(b->imm, b->w) < 0 && signedOf(b->imm, b->w) != signedOf(1ull << (b->w * 8 - 1), b->w)) {
        op = "-";
        y = constant(mkConst((u64)-signedOf(b->imm, b->w), b->w), kAny);
    } else if (e->op == Op::Add && !e->fp && w >= 4 && b->k == EK::Bin && b->op == Op::Mul && b->w == w && b->a[1]->k == EK::Const && !b->a[1]->isAddr &&
               signedOf(b->a[1]->imm, w) < 0 && signedOf(b->a[1]->imm, w) != signedOf(1ull << (w * 8 - 1), w) && b->a[0]->k != EK::Const) {
        op = "-";
        y = expr(mkBin(Op::Mul, b->a[0], mkConst((u64)-signedOf(b->a[1]->imm, w) & maskOf(w), w), w), kAny, tr);
    } else {
        y = b->k == EK::Const && !e->fp ? constant(b, want == kAny ? kAny : want, bits) : single(b, expr(b, shift ? kAny : want, shift ? 1 : tr));
    }
    if (e->fp && w == 8 && x.small && y.small) x = cast(x, "double", CType{8, true});
    if (!e->fp) {
        if (e->op == Op::Sub && x.t.ptr() && y.t.ptr()) {
            if (x.t.elem != 1) x = cast(x, "char *", CType{f_.ptr, false, false, 0, 1});
            if (y.t.elem != 1) y = cast(y, "char *", CType{f_.ptr, false, false, 0, 1});
            return {paren(x, 12) + " - " + paren(y, 13), 12, t};
        }
        if (e->op == Op::Sub && x.t.ptr() && x.t.elem == 1 && !y.t.ptr()) return {paren(x, 12) + " - " + paren(y, 13), 12, x.t};
        if (x.t.ptr()) x = cast(x, intName(f_.ptr, want == kUnsigned), CType{f_.ptr, false, want == kUnsigned});
        if (y.t.ptr()) y = cast(y, intName(f_.ptr, want == kUnsigned), CType{f_.ptr, false, want == kUnsigned});
        auto force = [&](Text& q, bool u) { q = cast(q, intName(w, u), CType{w, false, u}); };
        if (want == kUnsigned && !x.lit && (!x.t.uns || x.t.w != w) && !(y.t.uns && y.t.w == w && !shift)) force(x, true);
        const bool narrow = w < 4;
        if (want == kSigned && (x.t.uns || (!x.lit && narrow && x.t.w != w))) force(x, false);
        if (want == kSigned && !shift && (y.t.uns || (!y.lit && narrow && y.t.w != w))) force(y, false);
        if (want == kUnsigned && narrow && !shift && !y.lit && !(y.t.uns && y.t.w == w)) force(y, true);
        if (w == 8 && (!tr || tr > 4)) {
            if (shift) { if (x.t.w < 8 && !x.lit) force(x, x.t.uns); else if (x.lit && x.s.back() != 'L') x.s += "LL"; }
            else if (x.t.w < 8 && !x.lit && y.lit) { if (y.s.back() != 'L') y.s += "LL"; }
            else if (y.t.w < 8 && !y.lit && x.lit) { if (x.s.back() != 'L') x.s += "LL"; }
            else if (x.t.w < 8 && y.t.w < 8 && !x.lit && !y.lit) force(x, x.t.uns);
        }
        t.uns = want == kUnsigned || (w >= 4 && ((x.t.uns && x.t.w == w) || (y.t.uns && y.t.w == w && !shift)));
        if (w < 4) {
            auto clean = [&](const Text& q, const ExprPtr& c, bool u) {
                if (q.lit && c->k == EK::Const) return u || c->imm <= maskOf(w) >> 1;
                return q.t.w == w && q.t.uns == u;
            };
            if (masked) t = CType{w, false, true};
            else if (e->op == Op::And && (clean(x, a, true) || clean(y, b, true)) && !x.lit) t = CType{w, false, true};
            else if (bits && clean(x, a, true) && clean(y, b, true)) t = CType{w, false, true};
            else if (bits && clean(x, a, false) && clean(y, b, false)) t = CType{w, false, false};
            else if (want == kUnsigned || want == kSigned) t = CType{w, false, want == kUnsigned};
            else t = CType{4};
        } else if (tr) t.w = std::max(t.w, 4);
    }
    if (e->op == Op::Shl && y.lit && b->k == EK::Const && b->imm && b->imm <= 5 && !x.lit) {
        Text m{std::to_string(1ull << b->imm), 16, CType{w}, true};
        return {m.s + (w == 8 && x.t.w < 8 ? "LL" : "") + " * " + paren(x, 14), 13, t, false, CType{w == 8 && x.t.w < 8 ? 8 : 4}};
    }
    const int p = opPrec(e->op);
    const bool flip = e->op == Op::Mul && y.lit && !x.lit && !e->fp;
    if (flip) std::swap(x, y);
    if (bits || shift) {
        auto group = [&](Text& q) { if (q.prec < 14 && q.prec != p) { q.s = "(" + q.s + ")"; q.prec = 16; } };
        group(x);
        group(y);
    }
    const bool assoc = !e->fp && (e->op == Op::Add || (e->op == Op::Mul && onlyProduct(flip ? a : b)) || bits);
    const auto typeOf = [](const Text& q) { return q.lit ? CType{q.s.back() == 'L' ? 8 : 4} : q.t; };
    const CType left = typeOf(x);
    const auto regroups = [&] {
        if (w != 8 || (tr && tr <= 4)) return false;
        const auto uns = [](const CType& c) { return c.uns && c.w == 4; };
        if (y.t.w < 8) return !bits || uns(y.t);
        if (left.w >= 8 || y.first.w >= 8) return false;
        return !bits || !y.first.w || uns(left) != uns(y.first);
    };
    const CType first = x.prec != p ? left : left.w < 8 ? CType{} : x.first;
    return {paren(x, p) + " " + op + " " + paren(y, assoc && op != "-" && y.prec == p && !regroups() ? p : p + 1), p, t, false, first};
}

static const char* pointerKinds(const std::string& name) {
    static const std::unordered_map<std::string, const char*> kKinds = {
        {"memset", "v"}, {"memmove", "vV"}, {"memcpy", "vV"}, {"qmemcpy", "vV"}, {"memcmp", "VV"}, {"memchr", "V"}, {"_memicmp", "VV"}, {"memcpy_s", "v.V"}, {"memmove_s", "v.V"},
        {"strcpy", "cC"}, {"strncpy", "cC"}, {"strcat", "cC"}, {"strncat", "cC"}, {"strcpy_s", "c.C"}, {"strncpy_s", "c.C"}, {"strcat_s", "c.C"}, {"strncat_s", "c.C"},
        {"strlen", "C"}, {"strnlen", "C"}, {"strcmp", "CC"}, {"strncmp", "CC"}, {"strchr", "C"}, {"strrchr", "C"}, {"strstr", "CC"}, {"strpbrk", "CC"}, {"strspn", "CC"}, {"strcspn", "CC"},
        {"strtok", "cC"}, {"strtok_s", "cC"}, {"_stricmp", "CC"}, {"_strnicmp", "CC"},
        {"wcscpy", "wW"}, {"wcsncpy", "wW"}, {"wcscat", "wW"}, {"wcscpy_s", "w.W"}, {"wcscat_s", "w.W"}, {"wcsncpy_s", "w.W"}, {"wmemset", "w"},
        {"wcslen", "W"}, {"wcsnlen", "W"}, {"wcscmp", "WW"}, {"wcsncmp", "WW"}, {"wcschr", "W"}, {"wcsrchr", "W"}, {"wcsstr", "WW"}, {"wcspbrk", "WW"}, {"wcsspn", "WW"}, {"wcscspn", "WW"},
        {"printf", "F"}, {"fprintf", ".F"}, {"sprintf", "cF"}, {"snprintf", "c.F"}, {"dprintf", ".F"}, {"syslog", ".F"}, {"sprintf_s", "c.F"}, {"_snprintf", "c.F"}, {"printf_s", "F"}, {"fprintf_s", ".F"},
        {"__printf_chk", ".F"}, {"__fprintf_chk", "..F"}, {"__sprintf_chk", "c..F"}, {"__snprintf_chk", "c...F"}, {"__dprintf_chk", "..F"}, {"__syslog_chk", "..F"},
        {"vprintf", "C"}, {"vfprintf", ".C"}, {"vsprintf", "cC"}, {"vsnprintf", "c.C"}, {"scanf", "C"}, {"sscanf", "CC"}, {"fscanf", ".C"},
        {"puts", "C"}, {"fputs", "C"}, {"perror", "C"}, {"fopen", "CC"}, {"fopen64", "CC"}, {"freopen", "CC"}, {"fdopen", ".C"}, {"popen", "CC"}, {"fopen_s", ".CC"}, {"getenv", "C"}, {"secure_getenv", "C"}, {"setenv", "CC"},
        {"putenv", "c"}, {"unsetenv", "C"}, {"atoi", "C"}, {"atol", "C"}, {"atoll", "C"}, {"atof", "C"}, {"strtol", "C"}, {"strtoul", "C"}, {"strtoll", "C"}, {"strtoull", "C"}, {"strtod", "C"}, {"strtof", "C"},
        {"strdup", "C"}, {"strndup", "C"}, {"_strdup", "C"}, {"strcasecmp", "CC"}, {"strncasecmp", "CC"}, {"strcasestr", "CC"}, {"strcoll", "CC"}, {"stpcpy", "cC"}, {"strtok_r", "cC"}, {"strsep", ".C"},
        {"system", "C"}, {"remove", "C"}, {"rename", "CC"}, {"unlink", "C"}, {"rmdir", "C"}, {"mkdir", "C"}, {"chdir", "C"}, {"access", "C"}, {"open", "C"}, {"open64", "C"}, {"opendir", "C"}, {"chmod", "C"}, {"readlink", "C"},
        {"realpath", "C"}, {"symlink", "CC"}, {"dlopen", "C"}, {"dlsym", ".C"}, {"setlocale", ".C"}, {"execl", "CC"}, {"execlp", "CC"}, {"execv", "C"}, {"execvp", "C"}, {"execve", "C"}};
    if (name.empty() || name.size() > 40) return nullptr;
    const auto it = kKinds.find(name[0] == '\x01' ? unmarked(name) : name);
    return it == kKinds.end() ? nullptr : it->second;
}

std::string Printer::textKinds(const ExprPtr& format) const {
    std::string out;
    const auto s = format->k == EK::Const && format->isAddr ? f_.prog.stringAt(format->imm, 1) : std::nullopt;
    if (!s || s->wide) return out;
    const std::string& t = s->text;
    for (size_t i = 0; i + 1 < t.size(); ++i) {
        if (t[i] != '%' || t[++i] == '%') continue;
        for (; i < t.size() && (!std::isalpha((unsigned char)t[i]) || std::strchr("hlLqjzt", t[i])); ++i) if (t[i] == '*') out += '.';
        out += i < t.size() && t[i] == 's' ? 'S' : i < t.size() && std::strchr("fFeEgGaA", t[i]) ? 'R' : '.';
    }
    return out;
}

std::optional<Printer::Text> Printer::shortText(const ExprPtr& e) const {
    if (e->k != EK::Const || !e->isAddr || e->w != f_.ptr || f_.prog.hasName(e->imm)) return std::nullopt;
    const auto& img = *f_.prog.image();
    const Section* sec = img.sectionForVA(e->imm);
    const char* symbol = img.symbolForVA(e->imm);
    if (!sec || sec->writable || (symbol && !std::strstr(symbol, "`string'") && std::strncmp(symbol, "??_C@", 5) != 0)) return std::nullopt;
    const auto s = f_.prog.stringAt(e->imm, 1);
    if (!s || s->wide) return std::nullopt;
    CType t{f_.ptr, false, false, 0, 1};
    return Text{markName(img.vaToRVA(e->imm), "\"" + analysis::escapeC(s->text) + "\""), 16, t};
}

Printer::Text Printer::pointed(Text x, char kind) const {
    if (kind == '.') return x;
    const char low = (char)std::tolower((unsigned char)kind);
    if (low == 'v' ? x.t.ptr() : x.t.elem == (low == 'c' ? 1 : 2) || x.t.ty) return x;
    if (x.lit) return x;
    const std::string type = std::string(low == kind ? "" : "const ") + (low == 'v' ? "void *" : low == 'c' ? "char *" : "wchar_t *");
    const std::string plain = "*(" + memName(f_.ptr, kAny, false) + " *)";
    const CType t{f_.ptr, false, false, 0, low == 'w' ? 2 : 1};
    if (x.s.compare(0, plain.size(), plain) == 0) return {"*(" + type + "*)" + x.s.substr(plain.size()), 15, t};
    return cast(x, type, t);
}

Printer::Text Printer::call(const ExprPtr& e, bool wantsResult) {
    std::string args, types, name;
    const Proto* proto = prototype(*e);
    if (proto && !typedArgs(e, *proto, args)) { proto = nullptr; args.clear(); }
    const char* kinds = nullptr;
    std::string more;
    bool fill = false;
    if (!proto && !e->a.empty()) {
        const auto* f = e->target ? f_.prog.function(e->target) : nullptr;
        const VA at = f && f->thunk && f->slot ? f->slot : e->target ? e->target : e->tgt && e->tgt->k == EK::Load && e->tgt->a[0]->k == EK::Const ? e->tgt->a[0]->imm : 0;
        const char* symbol = e->target ? f_.prog.image()->symbolForVA(e->target) : nullptr;
        if (!symbol && at) symbol = f_.prog.image()->symbolForVA(at);
        const char* bang = symbol ? std::strrchr(symbol, '!') : nullptr;
        fill = symbol && std::strstr(symbol, "memset");
        kinds = e->target && f_.prog.hasName(e->target) ? pointerKinds(f_.prog.nameForVA(e->target)) : symbol ? pointerKinds(bang ? bang + 1 : symbol) : nullptr;
    }
    const u64 before = std::exchange(raw_, rawFrom(e->a, kinds));
    const auto halved = [&](size_t i) -> const Name* {
        if (f_.x64 || i + 1 >= e->a.size()) return nullptr;
        const Expr *lo = e->a[i].get(), *hi = e->a[i + 1].get();
        if (lo->k == EK::Cast && lo->w == 4 && !lo->fp) lo = lo->a[0].get();
        if (lo->k != EK::Var || lo->fp || e->a[i]->w != 4 || hi->k != EK::Cast || hi->w != 4 || hi->fp) return nullptr;
        hi = hi->a[0].get();
        if (hi->k != EK::Bin || hi->op != Op::Shr || hi->a[1]->k != EK::Const || hi->a[1]->imm != 32 || hi->a[0]->k != EK::Var || f_.cls(hi->a[0]->var) != f_.cls(lo->var)) return nullptr;
        const Name& n = names_[f_.cls(lo->var)];
        return n.t.fp && n.t.w == 8 ? &n : nullptr;
    };
    if (!proto) for (size_t i = 0; i < e->a.size(); ++i) {
        const ExprPtr& a = e->a[i];
        const Name* both = halved(i);
        if (both) ++i;
        Text x = both ? Text{both->s, 16, both->t} : single(a, expr(a));
        if (kinds && *kinds) {
            const char kind = *kinds++;
            const auto text = std::strchr("CFS", kind) ? shortText(a) : std::nullopt;
            if (kind == 'F') { more = textKinds(a); kinds = more.c_str(); }
            if (kind == 'R') {
                if (a->k == EK::Var && !a->fp && a->w == 8 && names_[f_.cls(a->var)].t.w == 16 && names_[f_.cls(a->var)].t.vec) x = expr(mkVar(a->var, 8, true));
            } else if (text) x = *text; else if (kind != 'S') x = pointed(x, kind == 'F' ? 'C' : kind);
        }
        else if (kinds && fill && args.size() && a->k == EK::Const && !a->isAddr && a->w == 4 && a->imm >> 31) { x.s = std::to_string((i32)a->imm); args += ", " + x.s; types += ", int"; continue; }
        if (!args.empty()) { args += ", "; types += ", "; }
        if (f_.x64 && a->k == EK::Const && !a->isAddr && !a->fp && a->w == 4 && a->imm >> 31) x.s = fmt("0x%llXLL", a->imm);
        if (x.lit && a->w == 8 && a->k == EK::Const && !a->isAddr && x.s.find("LL") == std::string::npos && a->imm > 0x7FFFFFFF) x.s += "LL";
        args += x.s;
        types += x.t.ptr() ? typeName(x.t) : x.t.fp ? typeName(x.t) : memName(x.lit ? f_.ptr : std::max(4, x.t.w), kAny, false);
    }
    raw_ = before;
    CType t{e->w, e->fp};
    if (proto) {
        const CType r = ctype(proto->retRef ? types_.pointerTo({proto->ret}) : Ty{proto->ret});
        if (r.w == e->w && r.fp == e->fp && !types_.isUdt(r.ty)) t = r;
    }
    const auto known = [&](const ExprPtr& g) { return g->k == EK::Const && g->isAddr && (f_.prog.isFunctionStart(g->imm) || f_.prog.image()->isExtern(g->imm)); };
    const auto* thunk = e->target ? f_.prog.function(e->target) : nullptr;
    const char* import = thunk && thunk->thunk && thunk->slot && !f_.prog.hasName(e->target) && !f_.prog.image()->symbolForVA(e->target) ? f_.prog.image()->symbolForVA(thunk->slot) : nullptr;
    if (import) { const char* bang = std::strrchr(import, '!'); name = f_.prog.marked(thunk->slot, bang ? bang + 1 : f_.prog.nameForVA(thunk->slot)); }
    else if (e->target) name = this->name(e->target);
    else if (e->tgt && known(e->tgt)) name = this->name(e->tgt->imm);
    else if (e->tgt && proto) name = paren(expr(e->tgt), 16);
    else if (e->tgt) {
        const ExprPtr& g = e->tgt;
        const char* sym = g->k == EK::Load && g->a[0]->k == EK::Const ? f_.prog.image()->symbolForVA(g->a[0]->imm) : nullptr;
        if (sym && std::strncmp(sym, "??_7", 4) != 0) {
            const char* bang = std::strrchr(sym, '!');
            name = f_.prog.marked(g->a[0]->imm, bang ? bang + 1 : f_.prog.nameForVA(g->a[0]->imm));
        } else {
            const std::string ret = !wantsResult ? "void" : e->fp ? (e->w == 4 ? "float" : "double") : f_.x64 || e->w == 8 ? "__int64" : "int";
            const std::string conv = f_.x64 ? "__fastcall" : e->imm & 2 ? "__thiscall" : e->imm & 1 ? "__stdcall" : "__cdecl";
            const std::string sig = types.empty() ? "void" : types;
            const Text direct = g->k == EK::Load && g->a[0]->k == EK::Const ? expr(g) : Text{};
            if (!direct.s.empty() && direct.prec == 16) name = "((" + ret + " (" + conv + " *)(" + sig + "))" + direct.s + ")";
            else if (g->k == EK::Load) name = "(*(" + ret + " (" + conv + " **)(" + sig + "))" + paren(expr(g->a[0]), 15) + ")";
            else name = "((" + ret + " (" + conv + " *)(" + sig + "))" + paren(expr(g), 15) + ")";
        }
    }
    return {name + "(" + args + ")", 16, t};
}

Printer::Text Printer::expr(const ExprPtr& e, Hint h, int trunc) {
    switch (e->k) {
        case EK::Const:     return constant(e, h);
        case EK::StackAddr: return stackRef((i64)e->imm);
        case EK::Var:       return var(e, h, trunc);
        case EK::Load:
            if (e->plain && !e->fp && lettersAt(e) && f_.prog.stringAt(e->a[0]->imm) && !f_.prog.image()->symbolForVA(e->a[0]->imm))
                return {"*(" + memName(e->w, h, false) + " *)" + paren(address(e->a[0]), 15), 15, CType{e->w, false, true}};
            return load(e->a[0], e->w, e->fp, h);
        case EK::Cast:      return castExpr(e, h, trunc);
        case EK::Call:      return call(e, true);
        case EK::Bin:       return binary(e, h, trunc);
        case EK::Un: {
            if (e->uop == UOp::LNot) return {"!" + paren(truth(e->a[0]), 15), 15, CType{4}};
            Text x = single(e->a[0], expr(e->a[0], kAny, trunc));
            if (x.t.ptr()) x = cast(x, intName(f_.ptr, false), CType{f_.ptr});
            if (e->w == 8 && !e->fp && x.t.w < 8 && !x.lit && !isBool(e->a[0]) && (!trunc || trunc > 4)) x = cast(x, intName(8, x.t.uns), CType{8, false, x.t.uns});
            return {(e->uop == UOp::Neg ? "-" : "~") + (x.s[0] == '-' ? "(" + x.s + ")" : paren(x, 15)), 15, e->w < 4 && !e->fp ? CType{4} : CType{e->w, e->fp, x.t.uns && x.t.w >= e->w}};
        }
        case EK::Select: {
            Text a = expr(e->a[1], h), b = expr(e->a[2], h);
            return {paren(truth(e->a[0]), 4) + " ? " + paren(a, 3) + " : " + paren(b, 3), 3, CType{e->w, e->fp, a.t.uns}};
        }
        case EK::Insert: {
            const int sh = (int)e->imm * 8;
            const u64 keep = ~(maskOf(e->a[1]->w) << sh) & maskOf(e->w);
            ExprPtr hi = mkBin(Op::And, e->a[0], mkConst(keep, e->w), e->w);
            ExprPtr lo = mkCast(e->a[1]->fp ? resize(e->a[1], e->a[1]->w, false) : e->a[1], e->w, false);
            if (e->a[1]->k == EK::Const && !e->a[1]->isAddr) lo = mkConst((e->a[1]->imm & maskOf(e->a[1]->w)) << sh, e->w);
            else if (sh) lo = mkBin(Op::Shl, lo, mkConst(sh, 1), e->w);
            return expr(mkBin(Op::Or, hi, lo, e->w), h);
        }
        case EK::Intrin: {
            CType t{e->w, e->fp};
            if (e->isAddr) return {e->name, 16, t};
            std::string s;
            if (e->a.size() == 2 && (e->name == "_bittest" || e->name == "_bittest64")) {
                const ExprPtr &x = e->a[0], &n = e->a[1];
                const u64 most = x->w * 8 - 1;
                const std::function<bool(const ExprPtr&, int)> fits = [&](const ExprPtr& q, int depth) {
                    if (q->k == EK::Const) return q->imm <= most;
                    if (q->k == EK::Cast && !q->fp && !q->a[0]->fp && (q->w <= q->a[0]->w || !q->sgn)) return fits(q->a[0], depth);
                    if (q->k == EK::Bin && q->op == Op::And) return fits(q->a[1], depth);
                    if (q->k != EK::Var || depth > 2) return false;
                    const SsaVar& v = f_.V[q->var];
                    return v.k == DK::Stmt && v.st && v.st->k == SK::Assign && fits(v.st->e, depth + 1);
                };
                const std::string to = x->w == 8 ? "(const __int64 *)" : "(const int *)", by = expr(fits(n, 0) ? n : mkBin(Op::And, n, mkConst(most, n->w), n->w), kAny, 4).s;
                if (x->k == EK::Var && names_[f_.cls(x->var)].t.w >= x->w && !names_[f_.cls(x->var)].t.vec) {
                    const Name& own = names_[f_.cls(x->var)];
                    return {e->name + "(" + (own.t.w == x->w && !own.t.ptr() && !own.t.fp && !own.t.uns ? "" : to) + "&" + own.s + ", " + by + ")", 16, CType{1, false, true}};
                }
                if (x->k == EK::Load) {
                    Text at = expr(x->a[0]);
                    if (x->a[0]->k == EK::Const && at.prec == 16 && !isQuoted(at.s) && at.s[0] != '(') at = {"&" + at.s, 15, at.t};
                    return {e->name + "(" + to + paren(at, 15) + ", " + by + ")", 16, CType{1, false, true}};
                }
                return {"((" + paren(expr(x), 11) + " >> (" + by + ")) & 1)", 16, CType{x->w}};
            }
            const bool pair = e->name == "__PAIR64__";
            t.uns = pair && h != kSigned;
            const bool mm = e->name.compare(0, 4, "_mm_") == 0;
            const bool locked = e->name.compare(0, 12, "_Interlocked") == 0;
            const char* kinds = pointerKinds(e->name);
            const u64 before = std::exchange(raw_, rawFrom(e->a, kinds));
            const bool lanes = e->name.compare(0, 3, "_mm") == 0 || (e->name.size() > 2 && e->name.compare(0, 2, "__") == 0 && std::islower((unsigned char)e->name[2]));
            for (size_t nth = 0; nth < e->a.size(); ++nth) {
                ExprPtr a = e->a[nth];
                if (lanes && a->k == EK::Var && !a->fp && !a->soft && names_[f_.cls(a->var)].t.w == a->w && names_[f_.cls(a->var)].t.fp) { a = std::make_shared<Expr>(*a); a->soft = true; }
                if (a->k == EK::Const && (e->name.compare(0, 8, "__readfs") == 0 || e->name.compare(0, 8, "__readgs") == 0)) { s += fmt("0x%llXu", a->imm); continue; }
                Text x = pair ? expr(a, kAny, 4) : mm && lanesAt(e->name, (int)nth) ? vectorArg(a, e->name) : mm && (a->w == 16 || (a->w == 8 && a->k != EK::Const && (e->name.compare(0, 9, "_mm_unpac") == 0 || e->name == "_mm_movedup_pd" || e->name == "_mm_move_sd"))) ? vectorArg(a, e->name) : expr(a);
                if (locked && s.empty() && x.t.elem != e->w)
                    x = cast(x, "volatile signed __int" + std::to_string(8 * e->w) + " *", CType{f_.ptr, false, false, 0, e->w});
                if (kinds && *kinds) { if (a->k != EK::Intrin) x = pointed(x, *kinds); ++kinds; }
                if (a->w < 4 && !a->fp && (e->name == "__OFSUB__" || e->name == "__OFADD__" || e->name == "__CFADD__") && (x.lit || x.t.w != a->w || x.t.uns != (e->name == "__CFADD__"))) x = cast(x, intName(a->w, e->name == "__CFADD__"), CType{a->w, false, e->name == "__CFADD__"});
                s += (s.empty() ? "" : ", ") + x.s;
            }
            raw_ = before;
            if (e->w == 16 && mm) t.vec = vectorKind(e->name, true);
            if (pair && e->a.size() == 2) {
                const std::string hi = expr(e->a[0]).s, lo = expr(e->a[1]).s;
                const std::string whole = hi.size() > 9 ? hi.substr(8, hi.size() - 9) : "";
                if (hi.compare(0, 8, "HIDWORD(") == 0 && lo == "LODWORD(" + whole + ")") {
                    const CType is = wholeType(e->a[1]);
                    if (!is.fp || is.w != 8) return {whole, 16, CType{8, false, is.uns}};
                    return h == kSigned ? Text{"*(__int64 *)&" + whole, 15, CType{8}} : Text{bitsOf(whole, 8), 15, CType{8, false, true}};
                }
            }
            return {(pair && h == kSigned ? "__SPAIR64__" : e->name) + "(" + s + ")", 16, t};
        }
        default: return {"?", 16, CType{e->w}};
    }
}

Printer::Text Printer::vectorArg(const ExprPtr& e, const std::string& fn) {
    const char k = vectorKind(fn, false);
    const std::string t = k == 's' ? "__m128" : k == 'd' ? "__m128d" : "__m128i";
    if (e->k == EK::Load && e->a[0]->k != EK::Const && e->a[0]->k != EK::StackAddr)
        return {std::string(k == 's' ? "_mm_loadu_ps((const float *)" : k == 'd' ? "_mm_loadu_pd((const double *)" : "_mm_loadu_si128((const __m128i *)") +
                paren(expr(e->a[0]), 15) + ")", 16, CType{16}};
    const bool part = e->k == EK::Intrin && e->a.size() == 1 && e->w <= 8 && e->a[0]->w == 16 &&
                      (e->name.compare(0, 11, "_mm_cvtsi12") == 0 || e->name == "_mm_cvtsd_f64" || e->name == "_mm_cvtss_f32");
    if (part) return vectorArg(e->a[0], fn);
    if (!e->fp && e->k != EK::Const) {
        const ExprPtr& in = e->k == EK::Cast && e->w == 16 ? e->a[0] : e;
        if (in->k == EK::Var && !in->fp && in->w <= 8 && names_[f_.cls(in->var)].t.fp && !names_[f_.cls(in->var)].t.vec && names_[f_.cls(in->var)].t.w == in->w) return vectorArg(resize(in, in->w, true), fn);
        if (!in->fp && in->w <= 8 && (e->w == 16 || in->w >= 4)) {
            const Text v = {std::string(in->w == 8 ? "_mm_cvtsi64_si128(" : "_mm_cvtsi32_si128(") + expr(in).s + ")", 16, CType{16}};
            return k == 'i' ? v : Text{std::string("_mm_castsi128_") + (k == 's' ? "ps(" : "pd(") + v.s + ")", 16, CType{16}};
        }
    }
    if (e->k == EK::Const && !e->isAddr && !e->fp && e->imm) {
        const std::string v = e->imm >> 32 ? "_mm_cvtsi64_si128(" + fmt("0x%llX", e->imm) + (e->imm >> 63 ? "uLL)" : "LL)") : "_mm_cvtsi32_si128(" + constant(mkConst(e->imm, 4), kAny).s + ")";
        return {k == 'i' ? v : std::string("_mm_castsi128_") + (k == 's' ? "ps(" : "pd(") + v + ")", 16, CType{16}};
    }
    Text x = expr(e);
    if (x.t.vec == k || (x.lit && e->imm)) return x;
    if (x.t.vec) return {std::string("_mm_cast") + (x.t.vec == 's' ? "ps" : x.t.vec == 'd' ? "pd" : "si128") + "_" + (k == 's' ? "ps" : k == 'd' ? "pd" : "si128") + "(" + x.s + ")", 16, CType{16}};
    if (x.t.fp && x.t.w <= 8) {
        const char g = x.t.w == 4 ? 's' : 'd';
        const std::string v = std::string(g == 's' ? "_mm_set_ss(" : "_mm_set_sd(") + x.s + ")";
        return {g == k ? v : std::string(g == 's' ? "_mm_castps_" : "_mm_castpd_") + (k == 's' ? "ps" : k == 'd' ? "pd" : "si128") + "(" + v + ")", 16, CType{16}};
    }
    if (e->k == EK::Const && !e->isAddr && !e->imm) return {"(" + t + ")0LL", 15, CType{16}};
    if (x.prec < 15 || x.s[0] == '_') return x;
    return {x.s[0] == '*' ? "*(" + t + " *)&" + paren(x, 16) : "(" + t + ")" + x.s, 15, CType{16}};
}

static std::string asVector(const std::string& s, char vec) {
    const std::string as = vec == 's' ? "*(__m128 *)" : "*(__m128d *)", plain = "*(_OWORD *)";
    return s.compare(0, plain.size(), plain) == 0 ? as + s.substr(plain.size()) : s[0] == '*' ? as + s.substr(1) : as + "&" + s;
}

Printer::Text Printer::into(const ExprPtr& e, const CType& to) {
    if (to.w == 16 && to.fp && !to.vec && !to.ty) {
        CType as{16};
        as.vec = 's';
        return into(e, as);
    }
    if (to.w == 16 && !to.ty && (to.vec == 's' || to.vec == 'd') && e->k == EK::Load && e->w == 16) {
        const Text x = load(e->a[0], 16, false, kAny);
        const bool global = e->a[0]->k == EK::Const && x.prec == 16 && x.s.find('[') == std::string::npos;
        if (!x.t.vec && !x.t.ptr()) return {global ? std::string(to.vec == 's' ? "(__m128)" : "(__m128d)") + x.s : asVector(x.s, to.vec), 15, to};
    }
    if (to.fp && to.w == 4 && !e->fp && e->w == 8 && e->k != EK::Const && e->k != EK::Call) return into(simplify(mkCast(e, 4, false)), to);
    if (const std::string n = enumText(to.ty, e); !n.empty()) return {n, 16, to};
    if (to.w == e->w && to.w <= 8 && e->k == EK::Var && e->fp != to.fp && types_.isUdt(names_[f_.cls(e->var)].t.ty)) {
        auto same = std::make_shared<Expr>(*e);
        same->fp = to.fp;
        return into(same, to);
    }
    if (to.w == e->w && to.w <= 8 && e->k == EK::Var && !types_.isUdt(names_[f_.cls(e->var)].t.ty)) {
        const Name& n = names_[f_.cls(e->var)];
        if (n.t.w == to.w && n.t.fp && to.fp) return {n.s, 16, n.t};
        if (n.t.w == to.w && n.t.fp) { const Text x{bitsOf(n.s, to.w), to.w == 4 ? 16 : 15, CType{to.w, false, true}}; return to.ptr() ? cast(x, typeName(to), to) : x; }
        if (n.t.w == to.w && to.fp && !n.t.vec) return {(to.w == 8 ? "COERCE_DOUBLE(" : "COERCE_FLOAT(") + n.s + ")", 16, to};
    }
    if (to.fp && to.w == e->w && to.w <= 8 && e->k == EK::Load && !e->fp) return load(e->a[0], e->w, true, kAny);
    if (to.fp && to.w == e->w && e->k == EK::Intrin && (e->name == "COERCE_UNSIGNED_INT64" || e->name == "COERCE_UNSIGNED_INT") && e->a.size() == 1 && e->a[0]->fp && e->a[0]->w == e->w) return into(e->a[0], to);
    if (to.ty && to.ptr() && e->w == f_.ptr) {
        Text x;
        const Ty want = types_.pointee(to.ty);
        if (auto a = typedAddress(e, want)) x = *a;
        else x = expr(e);
        if (!x.t.ptr() || !same(x.t, to)) {
            const Ty from = types_.pointee(x.t.ty);
            const bool any = types_.kind(want) == Types::Kind::Void || types_.kind(want) == Types::Kind::None;
            const bool zero = e->k == EK::Const && !e->isAddr;
            if (zero && !e->imm) return {"nullptr", 16, to, true};
            if (!zero && ((any && x.t.ptr()) || types_.isBase(from, want))) return x;
            x = cast(x, typeName(to), to);
        }
        return x;
    }
    if (e->k == EK::Const && !e->isAddr) {
        if (to.w == 8 && !to.fp && !to.ptr() && !to.ty && e->w == 4 && e->imm >> 31) return {fmt("0x%llXLL", e->imm), 16, to, true};
        if (to.w == 16 && !e->imm) return {"0LL", 16, to, true};
        if (to.fp) return {realBits(e->imm, to.w <= 8 ? to.w : 8), 16, to, true};
        if (to.ptr()) return e->imm ? cast(constant(e, kAny), typeName(to), to) : Text{"nullptr", 16, to, true};
        return constant(e, to.uns ? kUnsigned : kAny);
    }
    if (to.ptr() && e->k == EK::Load && e->a[0]->k != EK::StackAddr && e->w == f_.ptr) {
        Text l = load(e->a[0], e->w, false, kAny);
        const std::string plain = "*(" + memName(e->w, kAny, false) + " *)";
        if (l.s.compare(0, plain.size(), plain) == 0) {
            const std::string t = typeName(to);
            return {"*(" + t + "*)" + l.s.substr(plain.size()), 15, to};
        }
    }
    if (to.w == 16 && to.vec && e->fp && (e->w == 4 || e->w == 8))
        return vectorArg(mkIntrin(e->w == 8 ? "_mm_set_sd" : "_mm_set_ss", {e}, 16), to.vec == 's' ? "_mm_add_ps" : to.vec == 'd' ? "_mm_add_pd" : "_mm_add_epi32");
    if (to.w == 16 && to.vec && !e->fp && e->k == EK::Cast && !e->sgn && !e->a[0]->fp && e->a[0]->w == 8) return into(e->a[0], to);
    if (to.w == 16 && to.vec && !e->fp && e->w == 16 && e->k == EK::Var && !e->soft && names_[f_.cls(e->var)].t.w == 8) {
        auto low = std::make_shared<Expr>(*e);
        low->w = 8;
        return into(low, to);
    }
    if (to.w == 16 && to.vec && (f_.x64 || e->k != EK::Load) && !e->fp && e->w == 8 && e->k != EK::Const)
        return vectorArg(mkIntrin("_mm_cvtsi64_si128", {e}, 16), to.vec == 's' ? "_mm_add_ps" : to.vec == 'd' ? "_mm_add_pd" : "_mm_add_epi32");
    if (const ExprPtr in = to.w != 16 || !to.vec || e->fp ? nullptr : e->k == EK::Load ? e : e->k == EK::Cast && !e->sgn && e->a[0]->k == EK::Load ? e->a[0] : nullptr; in && (in->w == 4 || in->w == 8)) {
        const std::string as = to.vec == 's' ? "_mm_castsi128_ps(" : to.vec == 'd' ? "_mm_castsi128_pd(" : "", end = as.empty() ? "" : ")";
        const Text at = expr(in, kAny);
        if (at.t.fp) return vectorArg(mkIntrin(in->w == 8 ? "_mm_set_sd" : "_mm_set_ss", {resize(in, in->w, true)}, 16), to.vec == 's' ? "_mm_add_ps" : to.vec == 'd' ? "_mm_add_pd" : "_mm_add_epi32");
        if (in->w == 4) return {as + "_mm_cvtsi32_si128(" + at.s + ")" + end, 16, to};
        if (f_.x64) return {as + "_mm_cvtsi64_si128(" + at.s + ")" + end, 16, to};
        return {as + "_mm_loadl_epi64((const __m128i *)" + paren(expr(in->a[0]), 15) + ")" + end, 16, to};
    }
    const bool wider = !to.ptr() && !to.fp && !e->fp && e->w < to.w && !isBool(e);
    Text x = expr(e, wider ? kWiden : to.uns ? kUnsigned : kAny, wider ? e->w : to.w && to.w <= e->w && !to.ptr() ? to.w : 0);
    if (to.ptr()) {
        if (!x.t.ptr() || !same(x.t, to)) x = cast(x, typeName(to), to);
        return x;
    }
    if (to.fp && !e->fp && to.w == e->w && (to.w == 4 || to.w == 8) && !x.lit && !x.t.fp && !x.t.vec && e->k != EK::Call) return {(to.w == 8 ? "COERCE_DOUBLE(" : "COERCE_FLOAT(") + x.s + ")", 16, to};
    if (x.t.ptr() && !to.fp && to.w) return cast(x, intName(to.w, to.uns), to);
    if (to.fp && to.w == 8 && e->fp && e->w == 4) x = single(e, x);
    if (to.w == 16 && !to.ty && to.vec && x.t.vec && x.t.vec != to.vec)
        return {std::string("_mm_cast") + (x.t.vec == 's' ? "ps" : x.t.vec == 'd' ? "pd" : "si128") + (to.vec == 's' ? "_ps(" : to.vec == 'd' ? "_pd(" : "_si128(") + x.s + ")", 16, to};
    if (wider && !x.lit && e->k != EK::Call && (x.t.w > e->w || ((!x.t.uns || e->k == EK::Bin || e->k == EK::Un) && (e->k == EK::Bin || e->k == EK::Un || x.t.w < to.w)))) x = cast(x, intName(e->w, true), CType{e->w, false, true});
    return x;
}

template <class F>
static ExprPtr selfFirst(const ExprPtr& e, F&& self) {
    const bool swaps = e->k == EK::Bin && !e->fp && (e->op == Op::Add || e->op == Op::Mul || e->op == Op::And || e->op == Op::Or || e->op == Op::Xor);
    if (!swaps || self(e->a[0]) || !self(e->a[1])) return e;
    auto r = std::make_shared<Expr>(*e);
    std::swap(r->a[0], r->a[1]);
    return r;
}

std::string Printer::assign(const Stmt& s) {
    const int c = f_.cls(s.def);
    const Name& n = names_[c];
    auto self = [&](const ExprPtr& x) { return x->k == EK::Var && f_.cls(x->var) == c; };
    const ExprPtr e = selfFirst(s.e, self);
    if (s.k == SK::Call) {
        Text x = e->k == EK::Call ? call(e, true) : expr(e);
        if ((n.t.ptr() && !(x.t.ty && x.t.ptr() && same(x.t, n.t))) || (n.t.fp && !e->fp)) x = cast(x, typeName(n.t), n.t);
        return n.s + " = " + x.s;
    }
    bool mixed = false;
    if (e->k == EK::Insert && e->a[0]->k == EK::Var && !self(e->a[0])) walk(e->a[1], [&](const ExprPtr& x) { mixed |= self(x); });
    if (e->k == EK::Insert && e->a[0]->k == EK::Var && !mixed) {
        const int w = e->a[1]->w;
        const std::string part = e->imm == 4 ? "HIDWORD(" : e->imm ? "BYTE1(" : w == 1 ? "LOBYTE(" : w == 2 ? "LOWORD(" : "LODWORD(";
        const std::string set = part + n.s + ") = " + into(e->a[1]->fp ? resize(e->a[1], w, false) : e->a[1], CType{w}).s;
        const SsaVar& base = f_.V[e->a[0]->var];
        if (self(e->a[0]) || base.k == DK::Undef || (base.k == DK::Entry && f_.argIndex(e->a[0]->var) < 0)) return set;
        return n.s + " = " + into(e->a[0], n.t).s + ";\n" + set;
    }
    if (types_.isUdt(n.t.ty)) return var(mkVar(s.def, n.t.w > 8 ? 8 : n.t.w), kAny, 0).s + " = " + expr(e).s;
    if (e->k == EK::Bin && self(e->a[0]) && e->a[0]->w == n.t.w && e->op < Op::Eq && e->op != Op::Rol && e->op != Op::Ror) {
        const ExprPtr& r = e->a[1];
        const i64 step = n.t.ptr() ? n.t.stride() ? (i64)n.t.stride() : INT64_MAX : 1;
        if (r->k == EK::Const && !r->isAddr && e->op == Op::Add && !e->fp) {
            const i64 k = signedOf(r->imm, r->w);
            if (k == step) return "++" + n.s;
            if (k == -step) return "--" + n.s;
            if (k % step == 0) return n.s + (k < 0 ? " -= " : " += ") + std::to_string((k < 0 ? -k : k) / step);
        }
        const bool sign = e->op == Op::Shr || e->op == Op::UDiv || e->op == Op::UMod ? n.t.uns : e->op == Op::Sar || e->op == Op::SDiv || e->op == Op::SMod ? !n.t.uns : true;
        if ((!n.t.ptr() || (step == 1 && (e->op == Op::Add || e->op == Op::Sub))) && sign) {
            const bool bits = e->op == Op::And || e->op == Op::Or || e->op == Op::Xor;
            return n.s + " " + opText(e->op) + "= " + (r->k == EK::Const && !e->fp ? constant(r, kAny, bits) : expr(r, kAny, n.t.fp ? 0 : n.t.w)).s;
        }
    }
    return n.s + " = " + into(e, n.t).s;
}

u64 Printer::rawFrom(const std::vector<ExprPtr>& args, const char* kinds) const {
    if (!kinds || args.size() < 3 || std::tolower((unsigned char)kinds[0]) != 'v' || std::tolower((unsigned char)kinds[1]) != 'v' || args[2]->k != EK::Const) return 0;
    for (int i = 0; i < 2; ++i)
        if (args[i]->k == EK::Const && args[i]->isAddr) if (const auto s = f_.prog.shortStringAt(args[i]->imm); s && args[2]->imm > s->text.size() + 1) return args[i]->imm;
    return 0;
}

bool Printer::throws(const Stmt& s) const {
    if (s.k != SK::Call || s.def >= 0 || s.e->k != EK::Call || s.e->a.size() < 2) return false;
    const Image& img = *f_.prog.image();
    const analysis::Function* f = s.e->target ? f_.prog.function(s.e->target) : nullptr;
    const VA slot = f && f->thunk && f->slot ? f->slot : s.e->tgt && s.e->tgt->k == EK::Load && s.e->tgt->a[0]->k == EK::Const ? s.e->tgt->a[0]->imm : 0;
    const char* symbol = slot ? img.symbolForVA(slot) : nullptr;
    if (const char* bang = symbol ? std::strrchr(symbol, '!') : nullptr) symbol = bang + 1;
    if (symbol && !std::strcmp(symbol, "_CxxThrowException")) return true;
    return s.e->target && f_.prog.nameForVA(s.e->target).compare(0, 18, "_CxxThrowException") == 0;
}

std::string Printer::thrown(const Stmt& s) {
    const ExprPtr &object = s.e->a[0], &info = s.e->a[1];
    const auto zero = [](const ExprPtr& e) { return e->k == EK::Const && !e->isAddr && !e->imm; };
    if (zero(info)) return zero(object) ? "throw;" : "";
    const char* symbol = info->k == EK::Const ? f_.prog.image()->symbolForVA(info->imm) : nullptr;
    const std::string type = symbol ? analysis::thrownType(symbol) : "";
    if (type.empty()) return "";
    Text x = expr(object);
    return "throw (" + type + (type.back() == '*' ? "*)" : " *)") + paren(x, 15) + ";";
}

std::string Printer::statement(const Stmt& s) {
    switch (s.k) {
        case SK::Assign: return assign(s) + ";";
        case SK::Call:
            if (s.e->k == EK::Intrin && s.e->name.compare(0, 6, "__set_") == 0) {
                CType to{s.e->w};
                if (to.w == 16) to.vec = 'i';
                return s.e->name.substr(5) + " = " + into(s.e->a[0], to).s + ";";
            }
            if (throws(s)) if (const std::string t = thrown(s); !t.empty()) return t;
            if (s.def >= 0) return assign(s) + ";";
            return (s.e->k == EK::Call ? call(s.e, false) : expr(s.e)).s + ";";
        case SK::Store: {
            Text l = load(s.addr, s.w, s.e->fp, kAny);
            const ExprPtr e = selfFirst(s.e, [&](const ExprPtr& x) { return x->k == EK::Load && x->w == s.w && equal(x->a[0], s.addr); });
            if (e->k == EK::Bin && e->op < Op::Eq && e->op <= Op::Shl && e->a[0]->k == EK::Load && e->a[0]->w == s.w &&
                equal(e->a[0]->a[0], s.addr) && !l.t.ptr()) {
                const ExprPtr& r = e->a[1];
                if (r->k == EK::Const && !r->isAddr && e->op == Op::Add && !e->fp) {
                    const i64 k = signedOf(r->imm, r->w);
                    if (k == 1) return "++" + l.s + ";";
                    if (k == -1) return "--" + l.s + ";";
                    return l.s + (k < 0 ? " -= " : " += ") + numText((u64)(k < 0 ? -k : k), 8, false, false) + ";";
                }
                const bool bits = e->op == Op::And || e->op == Op::Or || e->op == Op::Xor;
                if (e->op != Op::UDiv && e->op != Op::UMod && e->op != Op::SDiv && e->op != Op::SMod)
                    return l.s + " " + opText(e->op) + "= " + (r->k == EK::Const && !e->fp ? constant(r, kAny, bits) : expr(r, kAny, s.w)).s + ";";
            }
            if (e->k == EK::Bin && e->op == Op::Add && !e->fp && !l.t.ptr()) {
                std::vector<ExprPtr> t;
                terms(e, t);
                for (size_t i = 0; i < t.size(); ++i)
                    if (t[i]->k == EK::Load && t[i]->w == s.w && equal(t[i]->a[0], s.addr)) {
                        t.erase(t.begin() + i);
                        return l.s + " += " + expr(sum(t, s.w), kAny, s.w).s + ";";
                    }
            }
            CType to = l.t.ptr() || l.t.fp || (l.t.ty && l.t.w == s.w) ? l.t : CType{};
            Text x = to.w ? into(e, to) : expr(e, kAny, e->fp ? 0 : s.w);
            if (s.w == 16 && !to.w && (x.t.vec == 's' || x.t.vec == 'd')) l.s = asVector(l.s, x.t.vec);
            return l.s + " = " + x.s + ";";
        }
        case SK::Ret: return s.e ? "return " + (types_.isUdt(ret_.ty) ? expr(s.e) : into(s.e, ret_)).s + ";" : "return;";
        case SK::Asm: return "__asm { " + s.text + " }";
        default: return "";
    }
}

void Printer::line(int depth, const std::string& s) {
    size_t at = 0;
    while (at <= s.size()) {
        size_t nl = s.find('\n', at);
        out_.append((size_t)depth * 2, ' ');
        out_.append(s, at, nl == std::string::npos ? std::string::npos : nl - at);
        out_ += '\n';
        ++row_;
        if (nl == std::string::npos) break;
        at = nl + 1;
    }
}

std::string Printer::caughtBy(const Stmt& s) {
    if (s.k == SK::Assign && s.def >= 0) return names_.count(f_.cls(s.def)) ? names_.at(f_.cls(s.def)).s : "";
    if (s.k == SK::Call) { std::string t = expr(s.e->a[0]).s; return t.rfind('&', 0) == 0 ? t.substr(1) : t; }
    const std::string t = statement(s);
    const size_t at = t.find(" = ");
    return at == std::string::npos ? "" : t.substr(0, at);
}

std::string Printer::clause(const analysis::Guard& g, const std::string& into) const {
    const Image& img = *f_.prog.image();
    if (g.cleanup) return g.cpp ? "__unwind" : "__finally";
    if (!g.cpp) {
        const auto always = [&] {
            const disasm::Disassembler dis(img.bitness());
            VA va = img.rvaToVA(g.filter);
            bool one = false, zero = false;
            for (int i = 0; i < 14; ++i) {
                const u8* p = img.ptrFromRVA(img.vaToRVA(va));
                disasm::Instruction in;
                ZydisDecodedInstruction d;
                ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                if (!p || !img.isExecutableVA(va + 15) || !dis.decode(va, p, 15, in, d, o)) return false;
                va += in.length;
                const auto of = [&](int k) { return o[k].type == ZYDIS_OPERAND_TYPE_REGISTER ? (int)ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, o[k].reg.value)) : -1; };
                const bool number = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
                switch (d.mnemonic) {
                    case ZYDIS_MNEMONIC_RET: return one;
                    case ZYDIS_MNEMONIC_NOP: break;
                    case ZYDIS_MNEMONIC_PUSH:
                        if (o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && p[2] == 0x58) { one = o[0].imm.value.u == 1; ++va; ++i; }
                        else if (o[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
                        break;
                    case ZYDIS_MNEMONIC_POP: if (of(0) != 5 && of(0) != 1) return false; break;
                    case ZYDIS_MNEMONIC_XOR: zero = of(0) == 0 && of(1) == 0; one = false; if (!zero) return false; break;
                    case ZYDIS_MNEMONIC_INC: if (of(0) != 0 || !zero) return false; one = true; zero = false; break;
                    case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: if (!number || (of(0) != 4 && of(0) != 5)) return false; break;
                    case ZYDIS_MNEMONIC_LEA: if (of(0) != 5) return false; break;
                    case ZYDIS_MNEMONIC_MOV:
                        if (of(0) == 0 && number) { one = o[1].imm.value.u == 1; zero = false; }
                        else if (of(0) != 5 && !(o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && o[0].mem.base == ZYDIS_REGISTER_RSP && (of(1) == 1 || of(1) == 2))) return false;
                        break;
                    default: return false;
                }
            }
            return false;
        };
        if (g.filter <= 1 || always()) return "__except ( EXCEPTION_EXECUTE_HANDLER )";
        return "__except ( " + this->name(img.rvaToVA(g.filter)) + "(GetExceptionInformation()) )";
    }
    if (!g.type || (g.adjectives & 0x40)) return "catch ( ... )";
    std::string kind;
    for (u32 r = g.type + 2 * f_.ptr; img.ptrFromRVA(r) && *img.ptrFromRVA(r) && kind.size() < 1024; ++r) kind += (char)*img.ptrFromRVA(r);
    Demangled d;
    std::string type = "?";
    if (kind.size() > 1 && demangle("?x@@3" + (kind[1] == '?' ? kind.substr(std::min<size_t>(3, kind.size())) : kind.substr(1)) + "A", d)) {
        type = d.full;
        if (type.size() > 1 && type.back() == 'x') type.pop_back();
        while (!type.empty() && type.back() == ' ') type.pop_back();
    }
    const bool glued = !type.empty() && type.back() == '*';
    return "catch ( " + std::string(g.adjectives & 1 ? "const " : "") + type + (g.adjectives & 8 ? (glued ? "&" : " &") : into.empty() || glued ? "" : " ") + into + " )";
}

void Printer::here(const Stmt* s) {
    if (!s || !s->ea) return;
    if (s->k == SK::Ret && !s->from.empty()) places_.push_back({*std::min_element(s->from.begin(), s->from.end()), row_});
    places_.push_back({s->ea, row_});
    mains_.push_back({row_, s->ea, s->k == SK::Ret});
    for (VA va : s->from) if (va) places_.push_back({va, row_});
}

void Printer::here(const std::vector<const Stmt*>& all) { for (const Stmt* s : all) here(s); }

void Printer::print(const Seq& s, int depth) {
    auto lines = [](const Seq& q) {
        size_t n = 0;
        for (auto& x : q) if (x->k != NK::Label) ++n;
        return n;
    };
    auto block = [&](const Seq& q) {
        bool label = false;
        for (auto& x : q) label |= x->k == NK::Label && str_->refs[x->label];
        const bool one = lines(q) == 1 && !label && [&] {
            for (auto& x : q) if (x->k == NK::Stmt) {
                if (x->st->k == SK::Assign && x->st->e->k == EK::Insert && assign(*x->st).find('\n') != std::string::npos) return false;
                return true;
            } else if (x->k != NK::Label) return x->k == NK::Goto || x->k == NK::Break || x->k == NK::Continue;
            return false;
        }();
        if (one) { print(q, depth + 1); return; }
        line(depth, "{");
        print(q, depth + 1);
        line(depth, "}");
    };
    for (size_t i = 0; i < s.size(); ++i) {
        const Node& n = *s[i];
        switch (n.k) {
            case NK::Stmt: if (n.st == caught_) break; here(n.st); line(depth, statement(*n.st)); break;
            case NK::Label:
                if (str_->refs[n.label]) {
                    line(0, "LABEL_" + std::to_string(n.label) + ":");
                    size_t j = i + 1;
                    while (j < s.size() && s[j]->k == NK::Label) ++j;
                    if (j == s.size()) line(depth, ";");
                }
                break;
            case NK::Goto:     line(depth, "goto LABEL_" + std::to_string(n.label) + ";"); break;
            case NK::Try: {
                std::vector<const Node*> clauses{&n};
                const auto of = [&](const Node& t) { return f_.traps[(size_t)t.st->target].guard; };
                const auto only = [&](const Seq& q) -> const Node* {
                    const Node* found = nullptr;
                    for (auto& x : q) { if (x->k == NK::Label && !str_->refs[x->label]) continue; if (found) return nullptr; found = x.get(); }
                    return found;
                };
                for (const Node* in = only(n.body); in && in->k == NK::Try && of(*in)->cpp && of(n)->cpp && !of(n)->cleanup && of(*in)->block == of(n)->block; in = only(in->body)) clauses.push_back(in);
                const bool cpp = of(n)->cpp;
                const bool cleanup = of(n)->cleanup;
                here(n.st);
                line(depth, !cpp ? "__try" : cleanup ? "__wind" : "try");
                line(depth, "{");
                print(clauses.back()->body, depth + 1);
                line(depth, "}");
                for (size_t k = clauses.size(); k-- > 0;) {
                    const Node& c = *clauses[k];
                    const Stmt* const before = caught_;
                    std::string into;
                    for (auto& x : c.other) {
                        if (x->k == NK::Label) continue;
                        if (x->k == NK::Stmt && isCaught(*x->st)) { caught_ = x->st; into = caughtBy(*x->st); }
                        break;
                    }
                    const std::string& what = f_.traps[(size_t)c.st->target].what;
                    line(depth, (what.empty() ? clause(*of(c), into) : what == "..." || into.empty() ? "catch ( " + what + " )" : "catch ( " + what + (what.back() == '*' ? "" : " &") + into + " )") + (cleanup && !cpp && !f_.traps[(size_t)c.st->target].called ? " // on an exception, the normal path has its own copy" : ""));
                    line(depth, "{");
                    print(c.other, depth + 1);
                    line(depth, "}");
                    caught_ = before;
                }
                break;
            }
            case NK::Break:    line(depth, "break;"); break;
            case NK::Continue: line(depth, "continue;"); break;
            case NK::If: {
                here(n.tests);
                line(depth, "if ( " + truth(n.cond).s + " )");
                block(n.body);
                if (n.other.empty()) break;
                const Node* chain = n.other.size() == 1 && n.other[0]->k == NK::If ? n.other[0].get() : nullptr;
                if (chain) {
                    std::string keep = std::move(out_);
                    out_.clear();
                    print(n.other, depth);
                    std::string sub = std::move(out_);
                    out_ = std::move(keep);
                    out_.append((size_t)depth * 2, ' ');
                    out_ += "else " + sub.substr((size_t)depth * 2);
                } else {
                    line(depth, "else");
                    block(n.other);
                }
                break;
            }
            case NK::While:
                here(n.tests);
                line(depth, n.cond ? "while ( " + truth(n.cond).s + " )" : "while ( 1 )");
                if (lines(n.body)) block(n.body); else line(depth + 1, ";");
                break;
            case NK::DoWhile:
                line(depth, "do");
                block(n.body);
                here(n.tests);
                line(depth, "while ( " + truth(n.cond).s + " );");
                break;
            case NK::For: {
                std::string a = assign(*n.init), b = assign(*n.st);
                here(n.init);
                here(n.tests);
                here(n.st);
                line(depth, "for ( " + a + "; " + truth(n.cond).s + "; " + b + " )");
                if (lines(n.body)) block(n.body); else line(depth + 1, ";");
                break;
            }
            case NK::Switch:
            {
                ExprPtr on = n.cond;
                i64 bias = 0;
                if (on->k == EK::Bin && (on->op == Op::Add || on->op == Op::Sub) && on->a[1]->k == EK::Const && !on->a[1]->isAddr) {
                    const i64 k = signedOf(on->a[1]->imm, on->a[1]->w);
                    bias = on->op == Op::Add ? -k : k;
                    on = on->a[0];
                }
                const ExprPtr raw = on->k == EK::Cast && !on->fp && !on->a[0]->fp && on->a[0]->w == 1 && on->w > 1 ? on->a[0] : nullptr;
                here(n.st);
                const Text head = expr(on, raw && on->sgn ? kSigned : kAny);
                const bool bare = on->w < 4 && head.t.w == on->w && head.t.uns;
                line(depth, "switch ( " + head.s + " )");
                line(depth, "{");
                for (auto& c : n.cases) {
                    for (i64 v : c.values) {
                        v = bare ? (i64)((u64)(v + bias) & maskOf(on->w)) : signedOf((u64)(v + bias) & maskOf(on->w), on->w);
                        line(depth + 1, "case " + (raw && v >= 32 && v < 127 && v != '\'' && v != '\\' ? std::string("'") + (char)v + "'" : std::to_string(v)) + ":");
                    }
                    if (c.other) line(depth + 1, "default:");
                    print(c.body, depth + 2);
                }
                line(depth, "}");
                break;
            }
        }
    }
}

std::vector<Arg> Printer::args() const {
    std::map<int, CType> known;
    for (const bool vectors : {true, false})
        for (int c : order_)
            if (const auto it = names_.find(c); it != names_.end() && it->second.arg >= 0 && it->second.used && vectors == (f_.V[c].loc >= kXmm0 && f_.V[c].loc < kSt0)) known[it->second.arg] = it->second.t;
    for (auto& [o, n] : slotNames_) if (n.arg >= 0 && n.used) known.try_emplace(n.arg, n.t);
    if (f_.fn.funclet && !f_.proto && known.empty()) return {};
    const auto& places = f_.places();
    const int regs = f_.regArgs();
    std::vector<Arg> out;
    for (int i = 0; i < nArgs_; ++i) {
        auto it = known.find(i);
        const bool fp = i < regs && places[i].fp;
        const auto wide = i >= regs ? f_.wideArgs().find(i - regs) : f_.wideArgs().end();
        if (it == known.end() && wide != f_.wideArgs().end()) it = known.emplace(i, CType{8, wide->second}).first;
        CType t = it != known.end() ? it->second : CType{f_.x64 ? 8 : 4, fp};
        const Param* q = f_.proto && i < (int)f_.proto->params.size() ? &f_.proto->params[i] : nullptr;
        if (q && types_.kind({q->type}) != Types::Kind::Array) t = ctype(q->byRef ? types_.pointerTo({q->type}) : Ty{q->type});
        Arg a;
        a.type = t.ty || it != known.end() ? typeName(t) : fp ? "double" : f_.x64 ? "__int64" : "int";
        a.name = argName(i);
        const bool result = q && f_.proto->retRef && q->byRef && q->name == "retstr";
        a.text = result ? typeName(t) + "__return_ptr __struct_ptr " + a.name : declare(t.ty || it != known.end() ? t : CType{f_.x64 ? 8 : 4, fp}, a.name);
        char at[32];
        std::snprintf(at, sizeof at, f_.x64 ? "[rsp+%Xh]" : "[esp+%Xh]", (int)(i < regs ? places[i].off : f_.abi.firstStack + f_.ptr * (i - regs)));
        const bool vec = !t.ptr() && (t.fp || t.vec) && i < regs && (places[i].alt >= 0 || places[i].loc >= kXmm0);
        a.where = i >= regs || places[i].loc < 0 ? at : vec ? "xmm" + std::to_string(std::max(places[i].alt, places[i].loc) - kXmm0) : locName(places[i].loc, t.ptr() ? f_.ptr : t.w);
        out.push_back(std::move(a));
    }
    return out;
}

std::string Printer::returnWhere() const {
    if (!ret_.w && !ret_.ptr()) return {};
    if (!ret_.ptr() && (ret_.fp || ret_.vec)) return f_.returnsXmm() || ret_.vec ? "xmm0" : "st0";
    return !f_.x64 && ret_.w > 4 && !ret_.ptr() ? "edx:eax" : locName(kRax, ret_.ptr() ? f_.ptr : ret_.w);
}

std::string Printer::signature(const std::string& name) {
    std::string s;
    const bool passed = !f_.proto && ((f_.abi.ints == 3 && f_.fn.argMask) || (!f_.x64 && f_.returnsXmm()));
    for (const Arg& a : args()) s += (s.empty() ? "" : ", ") + a.text + (passed && a.where[0] != '[' ? "@<" + a.where + ">" : "");
    if (f_.proto && f_.proto->variadic) s += s.empty() ? "..." : ", ...";
    if (s.empty()) s = "void";
    std::string conv = "__fastcall";
    if (!f_.x64) {
        const int m = f_.fn.argMask & 3;
        conv = m == 1 ? "__thiscall" : m ? "__fastcall" : f_.fn.retPop ? "__stdcall" : "__cdecl";
    }
    if (f_.proto) conv = f_.proto->conv;
    if (passed) conv = "__usercall";
    const std::string at = passed ? returnWhere() : "";
    if (f_.fn.noreturn) conv += " __noreturn";
    return declare(ret_, conv + " " + name + (at.empty() ? "" : "@<" + at + ">") + "(" + s + ")");
}

std::string Printer::run() {
    str_ = std::make_unique<Structurer>(f_);
    Seq body = str_->run();
    findCopies();
    study();
    number(body);
    nameAll();

    if (f_.returnsValue) {
        int w = 0;
        bool ptrs = true, any = false, bools = true;
        CType first;
        for (int b : f_.rpo)
            for (auto& s : f_.B[b].st)
                if (s->k == SK::Ret && s->e) {
                    w = std::max<int>(w, s->e->w);
                    CType t = quick(s->e);
                    if (!any) first = t;
                    ptrs &= t.ptr() && t.elem == first.elem;
                    bools &= isBool(s->e) || (s->e->k == EK::Const && s->e->imm <= 1 && s->e->w == 1);
                    any = true;
                }
        ret_ = CType{w};
        if (f_.returnsFp) ret_ = CType{w > 8 ? 8 : w, true};
        else if (ptrs && any) ret_ = first;
        else if (w >= 4) ret_ = CType{std::max(w, f_.ptr)};
        if (bools && w == 1) ret_.uns = false;
        isBool_ = bools && w == 1;
    }
    if (f_.proto && f_.proto->retW <= 8) {
        ret_ = ctype(f_.proto->retRef ? types_.pointerTo({f_.proto->ret}) : Ty{f_.proto->ret});
        isBool_ = false;
    }

    const std::string name = this->name(f_.fn.entry);
    out_ = (isBool_ ? "bool " + signature(name).substr(signature(name).find("__")) : signature(name)) + "\n{\n";

    head_ = 0;
    struct Decl { int order; std::string text, key; };
    std::vector<Decl> decls;
    auto add = [&](const Name& n) {
        if (!n.used || n.arg >= 0 || n.s.empty()) return;
        std::string d = n.array ? (n.text ? "char " : "_BYTE ") + n.s + "[" + std::to_string(n.array) + "]" : declare(n.t, n.s);
        decls.push_back({n.order, d + ";" + (n.note.empty() ? "" : " // " + n.note), n.key});
    };
    for (auto& [c, n] : names_) add(n);
    for (auto& [o, n] : slotNames_) add(n);
    std::sort(decls.begin(), decls.end(), [](const Decl& a, const Decl& b) { return a.order < b.order; });
    for (auto& d : decls) {
        declared_.push_back({head_ + 2 + (u32)declared_.size(), d.key});
        out_ += "  " + d.text + "\n";
    }
    if (!decls.empty()) out_ += "\n";
    const std::string head = out_;
    const u32 top = row_ = body_ = (u32)std::count(out_.begin(), out_.end(), '\n');
    print(body, 1);
    if (std::any_of(single_.begin(), single_.end(), [&](u64 a) { return tables_.count(a) != 0; })) {
        out_ = head;
        row_ = top;
        places_.clear();
        mains_.clear();
        print(body, 1);
    }
    out_ += "}\n";
    return std::move(out_);
}

}
