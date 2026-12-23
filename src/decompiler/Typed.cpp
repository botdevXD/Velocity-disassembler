#include "decompiler/Printer.h"
#include <algorithm>
#include <cstring>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

using Kind = Types::Kind;

CType Printer::ctype(Ty t) const {
    CType c;
    c.ty = t;
    c.w = (int)std::min<u64>(types_.size(t), 1 << 20);
    switch (types_.kind(t)) {
        case Kind::Float: c.fp = true; break;
        case Kind::Pointer: {
            const Ty to = types_.pointee(t);
            const bool one = types_.scalar(to);
            c.elem = one ? (int)types_.size(to) : -1;
            c.elemFp = types_.kind(to) == Kind::Float;
            c.step = types_.size(to);
            break;
        }
        case Kind::Struct: case Kind::Union: case Kind::Array: break;
        default: c.uns = types_.isUnsigned(t);
    }
    return c;
}

bool Printer::same(const CType& a, const CType& b) const {
    if (a.ty && b.ty) return types_.same(a.ty, b.ty);
    return a.elem == b.elem && a.elemFp == b.elemFp && a.elem != -1;
}

std::string Printer::declare(const CType& t, const std::string& name) const {
    if (t.ty) return types_.spell(t.ty, name);
    const std::string type = typeName(t);
    return type.back() == '*' ? type + name : type + " " + name;
}

static void flatten(const ExprPtr& e, std::vector<ExprPtr>& out) {
    if (e->k == EK::Bin && e->op == Op::Add && !e->fp) { flatten(e->a[0], out); flatten(e->a[1], out); }
    else out.push_back(e);
}

std::optional<Printer::Object> Printer::object(const ExprPtr& addr, bool names) const {
    if (!types_.any() || addr->w != f_.ptr || addr->fp) return std::nullopt;
    std::vector<ExprPtr> t;
    flatten(addr, t);
    Object o;
    size_t at = t.size();
    for (size_t i = 0; i < t.size() && at == t.size(); ++i) {
        const ExprPtr& b = t[i];
        if (b->k == EK::StackAddr) {
            const i64 off = (i64)b->imm;
            auto it = f_.objects.upper_bound(off);
            if (it == f_.objects.begin()) continue;
            --it;
            if (off - it->first >= (i64)it->second.size || !it->second.whole) continue;
            const auto n = slotNames_.find(it->first);
            o.type = it->second.type;
            if (names && n != slotNames_.end()) o.name = n->second.s;
            o.off = off - it->first;
            at = i;
        } else if (b->k == EK::Const && b->isAddr) {
            if (!f_.prog.image()->vaInImage(b->imm)) continue;
            const u32 rva = (u32)f_.prog.image()->vaToRVA(b->imm);
            const DebugInfo::Global* g = types_.debug()->globalOver(rva);
            if (!g || !types_.size({g->type})) continue;
            if (g->rva != rva && std::strstr(types_.debug()->text(g->name), "`vftable'")) continue;
            o.type = {g->type};
            if (names) o.name = name(f_.prog.image()->rvaToVA(g->rva));
            o.off = rva - g->rva;
            at = i;
        } else {
            const CType q = quick(b);
            if (!q.ty || !q.ptr()) continue;
            o.type = types_.pointee(q.ty);
            if (!o.type || !types_.size(o.type)) { if (!o.type.table) continue; }
            o.base = b;
            at = i;
        }
    }
    if (at == t.size()) return std::nullopt;
    t.erase(t.begin() + (ptrdiff_t)at);
    for (const ExprPtr& x : t) {
        if (x->k == EK::Const && !x->isAddr) { o.off += signedOf(x->imm, x->w); continue; }
        if (x->k == EK::StackAddr || (x->k == EK::Const && x->isAddr)) return std::nullopt;
        const bool mul = x->k == EK::Bin && x->op == Op::Mul && x->a[1]->k == EK::Const;
        const bool shl = x->k == EK::Bin && x->op == Op::Shl && x->a[1]->k == EK::Const && x->a[1]->imm < 32;
        const u64 scale = mul ? x->a[1]->imm : shl ? 1ull << x->a[1]->imm : 1;
        ExprPtr v = mul || shl ? x->a[0] : x;
        if (scale != 1 && v->k == EK::Bin && v->op == Op::Add && !v->fp && v->a[1]->k == EK::Const && !v->a[1]->isAddr) {
            o.off += signedOf(v->a[1]->imm, v->a[1]->w) * (i64)scale;
            v = v->a[0];
        }
        o.vars.push_back(v);
        o.scales.push_back(scale);
    }
    const i64 size = (i64)types_.size(o.type);
    if (o.base && size) {
        for (size_t i = 0; i < o.vars.size();) {
            if (o.scales[i] % (u64)size) { ++i; continue; }
            const u64 m = o.scales[i] / (u64)size;
            o.each.push_back(m == 1 ? o.vars[i] : mkBin(Op::Mul, o.vars[i], mkConst(m, f_.ptr), f_.ptr));
            o.vars.erase(o.vars.begin() + (ptrdiff_t)i);
            o.scales.erase(o.scales.begin() + (ptrdiff_t)i);
        }
        if (o.off < 0 || o.off >= size) {
            o.index = o.off / size - (o.off % size < 0);
            o.off -= o.index * size;
        }
    }
    return o;
}

static ExprPtr plus(const std::vector<ExprPtr>& t, i64 k, int w) {
    ExprPtr r;
    for (const auto& x : t) r = r ? mkBin(Op::Add, r, x, w) : x;
    if (!r) return mkConst((u64)k, w);
    return k ? mkBin(Op::Add, r, mkConst((u64)k, w), w) : r;
}

std::vector<Types::Part> Printer::parts(const Object& o, const Types::Want& want, bool text) {
    Types::Index index;
    if (text)
        index = [&](const std::vector<size_t>& which, u64 size, i64 k) {
            std::vector<ExprPtr> t;
            for (const size_t i : which) {
                const u64 m = o.scales[i] / size;
                t.push_back(m == 1 ? o.vars[i] : mkBin(Op::Mul, o.vars[i], mkConst(m, f_.ptr), f_.ptr));
            }
            return expr(plus(t, k, f_.ptr)).s;
        };
    return types_.parts(o.type, o.off, o.scales, want, index);
}

std::string Printer::objectText(const Object& o, const std::string& path) {
    if (!o.base) return o.name + path;
    Text p = expr(o.base);
    if (o.each.empty() && !o.index) {
        if (path.empty()) return "*" + paren(p, 15);
        if (path[0] == '.') return paren(p, 16) + "->" + path.substr(1);
        return "(*" + paren(p, 15) + ")" + path;
    }
    return paren(p, 16) + "[" + expr(plus(o.each, o.index, f_.ptr)).s + "]" + path;
}

std::string Printer::piece(const std::string& whole, int size, i64 off, int w, Hint) const {
    static const char* const kLow[] = {"", "LOBYTE", "LOWORD", "", "LODWORD", "", "", "", "LOQWORD"};
    static const char* const kHigh[] = {"", "HIBYTE", "HIWORD", "", "HIDWORD", "", "", "", "HIQWORD"};
    if (w > 8 || (w & (w - 1))) return {};
    if (!off) return std::string(kLow[w]) + "(" + whole + ")";
    if (off + w == size && w * 2 == size) return std::string(kHigh[w]) + "(" + whole + ")";
    if (off % w || off + w > size) return {};
    const char* unit = w == 1 ? "BYTE" : w == 2 ? "WORD" : "DWORD";
    return unit + std::to_string(off / w) + "(" + whole + ")";
}

std::optional<Printer::Text> Printer::typedLoad(const ExprPtr& addr, int w, bool fp) {
    const auto o = object(addr, true);
    if (!o) return std::nullopt;
    const Types::Want want{w, fp, {}};
    const auto p = parts(*o, want, true);
    const auto level = [&](const std::string& s) { return s[0] == '*' ? 15 : 16; };
    if (const Types::Part* x = types_.exact(p, want, o->scales.size())) {
        const std::string s = objectText(*o, x->path);
        const CType t = ctype(x->type);
        if (t.fp == fp) return Text{s, level(s), t};
        if (t.fp && w == 4) return Text{"LODWORD(" + s + ")", 16, CType{w, false, true}};
        return Text{"*(" + memName(w, kAny, fp) + " *)&" + (level(s) == 15 ? "(" + s + ")" : s), 15, CType{w, fp, !fp}};
    }
    for (size_t i = p.size(); i-- > 0;) {
        if (p[i].used != o->scales.size()) continue;
        const std::string s = objectText(*o, p[i].path);
        const std::string in = level(s) == 15 ? "(" + s + ")" : s;
        const int size = (int)std::min<u64>(types_.size(p[i].type), 1 << 30);
        if (types_.scalar(p[i].type) && p[i].rest + w <= size && !fp && types_.kind(p[i].type) != Kind::Float)
            if (std::string q = piece(s, size, p[i].rest, w, kAny); !q.empty()) return Text{q, 16, CType{w, false, true}};
        if (types_.kind(p[i].type) == Kind::Struct && !types_.size(p[i].type)) break;
        const CType t{w, fp, !fp};
        const std::string to = s[0] == '*' && s.find_first_of("[.>") == std::string::npos ? s.substr(1) : "&" + in;
        if (!p[i].rest) return Text{"*(" + memName(w, kAny, fp) + " *)" + to, 15, t};
        if (p[i].rest % w == 0 && (i == 0 || types_.scalar(p[i].type)))
            return Text{"*((" + memName(w, kAny, fp) + " *)" + to + " + " + std::to_string(p[i].rest / w) + ")", 15, t};
        return Text{"*(" + memName(w, kAny, fp) + " *)((char *)" + to + " + " + std::to_string(p[i].rest) + ")", 15, t};
    }
    return std::nullopt;
}

std::optional<Printer::Text> Printer::typedAddress(const ExprPtr& addr, Ty want) {
    const auto o = object(addr, true);
    if (!o) return std::nullopt;
    const auto p = parts(*o, {0, false, want}, true);
    const Types::Part* pick = nullptr;
    for (const auto& x : p) {
        if (x.rest || x.used != o->scales.size()) continue;
        const bool itself = o->base && x.path.empty() && o->each.empty() && !o->index;
        if (want && (types_.isBase(x.type, want) || types_.same(x.type, want) || types_.same(types_.element(x.type), want))) { pick = &x; break; }
        if (!pick && !itself) pick = &x;
    }
    if (pick) {
        const Ty e = types_.element(pick->type);
        if (o->base && pick->path.empty() && !e) {
            const Text b = expr(o->base);
            const CType t = ctype(types_.pointerTo(pick->type));
            if (o->each.empty()) return o->index ? Text{paren(b, 12) + (o->index < 0 ? " - " : " + ") + std::to_string(std::abs(o->index)), 12, t} : Text{b.s, b.prec, t};
            return Text{"&" + objectText(*o, ""), 15, t};
        }
        const std::string s = objectText(*o, pick->path);
        if (e) return Text{s, s[0] == '*' ? 15 : 16, ctype(types_.pointerTo(e))};
        return Text{"&" + s, 15, ctype(types_.pointerTo(pick->type))};
    }
    for (size_t i = p.size(); i-- > 0;) {
        if (p[i].used != o->scales.size() || !p[i].rest) continue;
        if (o->base && p[i].path.empty() && o->each.empty() && !o->index) break;
        const std::string s = objectText(*o, p[i].path);
        CType t{f_.ptr};
        t.elem = 1;
        return Text{"(char *)" + (types_.element(p[i].type) ? s : "&" + s) + " + " + std::to_string(p[i].rest), 12, t};
    }
    return std::nullopt;
}

CType Printer::typedQuick(const ExprPtr& e) const {
    CType none;
    none.w = 0;
    const bool load = e->k == EK::Load;
    const auto o = object(load ? e->a[0] : e, false);
    if (!o) return none;
    const Types::Want want{load ? e->w : 0, e->fp, {}};
    const auto p = types_.parts(o->type, o->off, o->scales, want, {});
    if (load) {
        const Types::Part* x = types_.exact(p, want, o->scales.size());
        if (!x) return none;
        const CType t = ctype(x->type);
        return t.fp == e->fp ? t : none;
    }
    for (const auto& x : p) {
        if (x.rest || x.used != o->scales.size() || (o->base && x.path.empty() && &x == &p[0] && o->each.empty() && !o->index)) continue;
        const Ty el = types_.element(x.type);
        return ctype(types_.pointerTo(el ? el : x.type));
    }
    return none;
}

std::string Printer::enumText(Ty t, const ExprPtr& e) const {
    if (!t || e->k != EK::Const || e->isAddr || e->fp || types_.kind(t) != Kind::Enum) return {};
    return types_.enumerator(t, signedOf(e->imm, e->w));
}

const Proto* Printer::prototype(const Expr& call) const {
    if (!types_.any()) return nullptr;
    if (const analysis::Function* f = f_.callee(call)) {
        auto [it, fresh] = protos_.try_emplace(f->entry);
        if (fresh) it->second = protoOf(f_.prog, *f);
        return it->second ? &*it->second : nullptr;
    }
    if (!call.tgt) return nullptr;
    const Ty fn = types_.pointee(quick(call.tgt).ty);
    if (fn.ptrs || types_.kind(fn) != Kind::Function) return nullptr;
    auto [it, fresh] = protos_.try_emplace(~(u64)fn.id);
    if (fresh) it->second = protoOf(f_.prog, fn.id);
    return it->second ? &*it->second : nullptr;
}

Printer::Text Printer::argument(const ExprPtr& a, const Param& p) {
    const Ty t = p.byRef ? types_.pointerTo({p.type}) : Ty{p.type};
    if (types_.kind(t) == Kind::Array) return into(a, ctype(types_.pointerTo(types_.element(t))));
    if (types_.isUdt(t)) {
        const Text x = expr(a);
        return x.t.ty && types_.same(x.t.ty, t) ? x : Text{"(" + types_.spell(t) + ")" + paren(x, 16), 15, ctype(t)};
    }
    return into(a, ctype(t));
}

bool Printer::typedArgs(const ExprPtr& call, const Proto& p, std::string& args) {
    std::vector<std::string> out;
    size_t k = 0;
    const auto& a = call->a;
    const bool pointer = !f_.callee(*call);
    if (pointer && f_.x64 && a.size() < p.params.size()) return false;
    for (const Param& q : p.params) {
        if (q.loc < 0 && q.w > 8 && !q.byRef) {
            const size_t n = (size_t)(q.w + f_.ptr - 1) / (size_t)f_.ptr;
            if (k + n > a.size()) return false;
            std::string s;
            const Ty t{q.type};
            const ExprPtr& first = a[k];
            bool whole = first->k == EK::Load && first->a[0]->k == EK::StackAddr;
            for (size_t i = 1; i < n && whole; ++i) whole = a[k + i]->k == EK::Load && a[k + i]->a[0]->k == EK::StackAddr && a[k + i]->a[0]->imm == first->a[0]->imm + (u64)f_.ptr * i;
            if (whole)
                if (auto x = typedAddress(first->a[0], t); x && x->s[0] == '&' && types_.same(types_.pointee(x->t.ty), t)) { out.push_back(x->s.substr(1)); k += n; continue; }
            for (size_t i = 0; i < n; ++i) {
                const Types::Want want{f_.ptr, true, {}};
                const auto parts = types_.parts(t, (i64)i * f_.ptr, {}, want, {});
                const Types::Part* x = types_.exact(parts, want, 0);
                const bool real = x && types_.kind(x->type) == Kind::Float;
                s += (i ? ", " : "") + (real ? into(resize(a[k + i], f_.ptr, true), ctype(x->type)) : expr(a[k + i])).s;
            }
            out.push_back(types_.spell({q.type}) + "{" + s + "}");
            k += n;
            continue;
        }
        if (k >= a.size()) return false;
        const ExprPtr& x = a[k++];
        if (q.fp != x->fp && !(x->k == EK::Const && !x->isAddr)) { if (pointer) return false; }
        out.push_back(argument(x, q).s);
    }
    if (k < a.size() && !p.variadic) { if (!pointer) return false; }
    if (p.variadic) for (; k < a.size(); ++k) out.push_back(expr(a[k]).s);
    for (size_t i = 0; i < out.size(); ++i) args += (i ? ", " : "") + out[i];
    return true;
}

}
