#include "debug/DebugInfo.h"
#include "debug/CodeView.h"
#include <algorithm>
#include <cstring>

namespace velocity_dism {

using namespace cv;

DebugInfo::Rec DebugInfo::record(TypeId id) const {
    if (id < first_ || id - first_ >= at_.size()) return {};
    const u8* p = types_.data() + at_[id - first_];
    return {get<u16>(p + 2), p + 4, p + 2 + get<u16>(p)};
}

static u64 hashOf(const char* s) {
    u64 h = 1469598103934665603ull;
    for (; *s; ++s) h = (h ^ (u8)*s) * 1099511628211ull;
    return h;
}

struct Udt {
    u16 props = 0;
    u32 fields = 0, under = 0;
    u64 size = 0;
    const char* name = "";
    const char* key = "";
    bool forward() const { return props & 0x80; }
};

static bool isUdt(u16 leaf) { return leaf == LF_CLASS || leaf == LF_STRUCTURE || leaf == LF_INTERFACE || leaf == LF_UNION || leaf == LF_ENUM; }

static bool readUdt(u16 leaf, const u8* p, const u8* end, Udt& u) {
    Cursor c{p, end};
    c.get<u16>();
    u.props = c.get<u16>();
    if (leaf == LF_ENUM) { u.under = c.get<u32>(); u.fields = c.get<u32>(); }
    else {
        u.fields = c.get<u32>();
        if (leaf != LF_UNION) { c.get<u32>(); c.get<u32>(); }
        u.size = c.number();
    }
    u.name = c.text();
    u.key = u.props & 0x200 ? c.text() : u.name;
    if (!*u.key) u.key = u.name;
    return !c.bad;
}

bool DebugInfo::index(std::string& err) {
    at_.clear();
    defs_.clear();
    for (size_t i = 0; i + 4 <= types_.size();) {
        const u16 n = get<u16>(types_.data() + i);
        if (n < 2 || i + 2 + n > types_.size()) { err = "its type records are damaged"; return false; }
        const u16 leaf = get<u16>(types_.data() + i + 2);
        at_.push_back((u32)i);
        Udt u;
        if (isUdt(leaf) && readUdt(leaf, types_.data() + i + 4, types_.data() + i + 2 + n, u) && !u.forward())
            defs_.push_back({hashOf(u.key), first_ + (TypeId)at_.size() - 1});
        i += 2 + (size_t)n;
    }
    std::sort(defs_.begin(), defs_.end());
    return true;
}

DebugInfo::TypeId DebugInfo::definition(TypeId id) const {
    const Rec r = record(id);
    Udt u;
    if (!isUdt(r.leaf) || !readUdt(r.leaf, r.p, r.end, u) || !u.forward()) return id;
    const u64 h = hashOf(u.key);
    for (auto it = std::lower_bound(defs_.begin(), defs_.end(), std::pair<u64, TypeId>{h, 0}); it != defs_.end() && it->first == h; ++it) {
        const Rec d = record(it->second);
        Udt v;
        if (readUdt(d.leaf, d.p, d.end, v) && !std::strcmp(v.key, u.key)) return it->second;
    }
    return id;
}

namespace {
struct Basic { u8 id; DebugInfo::Kind kind; u8 size; bool uns; const char* name; };
using K = DebugInfo::Kind;
const Basic kBasics[] = {
    {0x03, K::Void, 0, false, "void"},              {0x08, K::Int, 4, false, "HRESULT"},
    {0x10, K::Char, 1, false, "char"},              {0x20, K::Int, 1, true, "unsigned __int8"},
    {0x70, K::Char, 1, false, "char"},              {0x71, K::Char, 2, true, "wchar_t"},
    {0x7A, K::Char, 2, true, "char16_t"},           {0x7B, K::Char, 4, true, "char32_t"},
    {0x7C, K::Char, 1, true, "char8_t"},
    {0x68, K::Int, 1, false, "__int8"},             {0x69, K::Int, 1, true, "unsigned __int8"},
    {0x11, K::Int, 2, false, "__int16"},            {0x21, K::Int, 2, true, "unsigned __int16"},
    {0x72, K::Int, 2, false, "__int16"},            {0x73, K::Int, 2, true, "unsigned __int16"},
    {0x12, K::Int, 4, false, "int"},                {0x22, K::Int, 4, true, "unsigned int"},
    {0x74, K::Int, 4, false, "int"},                {0x75, K::Int, 4, true, "unsigned int"},
    {0x13, K::Int, 8, false, "__int64"},            {0x23, K::Int, 8, true, "unsigned __int64"},
    {0x76, K::Int, 8, false, "__int64"},            {0x77, K::Int, 8, true, "unsigned __int64"},
    {0x14, K::Int, 16, false, "__int128"},          {0x24, K::Int, 16, true, "unsigned __int128"},
    {0x78, K::Int, 16, false, "__int128"},          {0x79, K::Int, 16, true, "unsigned __int128"},
    {0x46, K::Float, 2, false, "__int16"},
    {0x40, K::Float, 4, false, "float"},            {0x45, K::Float, 4, false, "float"},
    {0x44, K::Float, 6, false, "_BYTE[6]"},         {0x41, K::Float, 8, false, "double"},
    {0x42, K::Float, 10, false, "long double"},     {0x43, K::Float, 16, false, "_OWORD"},
    {0x30, K::Bool, 1, true, "bool"},               {0x31, K::Bool, 2, true, "_BOOL2"},
    {0x32, K::Bool, 4, true, "_BOOL4"},             {0x33, K::Bool, 8, true, "_BOOL8"},
};
const Basic* basic(u32 id) {
    for (const Basic& b : kBasics) if (b.id == (id & 0xFF)) return &b;
    return nullptr;
}
}

DebugInfo::Type DebugInfo::type(TypeId id) const { return type(id, 0); }

DebugInfo::Type DebugInfo::type(TypeId id, int depth) const {
    Type t;
    t.id = id;
    if (!id || depth > 64) return t;
    if (id < 0x1000) {
        if (id == 0x103) { t.kind = Kind::Pointer; t.size = 8; t.of = 3; return t; }
        const u32 mode = id >> 8 & 0xF;
        if (mode) { t.kind = Kind::Pointer; t.size = mode == 6 ? 8 : mode == 7 ? 16 : mode < 4 ? 2 : 4; t.of = id & 0xFF; return t; }
        if (const Basic* b = basic(id)) { t.kind = b->kind; t.size = b->size; t.uns = b->uns; t.name = b->name; }
        return t;
    }
    const Rec r = record(id);
    Cursor c{r.p, r.end};
    switch (r.leaf) {
        case LF_MODIFIER: {
            const TypeId of = c.get<u32>();
            const u16 cv = c.get<u16>();
            if (of >= id) return t;
            t = type(of, depth + 1);
            t.isConst |= cv & 1;
            t.isVolatile |= cv >> 1 & 1;
            return t;
        }
        case LF_POINTER: {
            t.of = c.get<u32>();
            const u32 attr = c.get<u32>();
            const u32 mode = attr >> 5 & 7;
            t.kind = Kind::Pointer;
            t.size = attr >> 13 & 0x3F;
            if (!t.size) t.size = (attr & 0x1F) == 0xC ? 8 : 4;
            t.isConst = attr >> 10 & 1;
            t.isVolatile = attr >> 9 & 1;
            if (mode == 2 || mode == 3) { t.kind = Kind::Int; t.of = 0; t.name = t.size == 8 ? "__int64" : t.size == 4 ? "int" : ""; if (t.name.empty()) t.kind = Kind::None; }
            if (t.of >= id) t.of = 0;
            return t;
        }
        case LF_ARRAY: {
            t.of = c.get<u32>();
            c.get<u32>();
            t.kind = Kind::Array;
            t.size = c.number();
            if (t.of >= id) t.of = 0;
            return t;
        }
        case LF_BITFIELD: {
            t.of = c.get<u32>();
            t.bits = c.get<u8>();
            t.bit = c.get<u8>();
            t.kind = Kind::Bits;
            if (t.of >= id) t.of = 0;
            const Type u = type(t.of, depth + 1);
            t.size = u.size;
            t.uns = u.uns;
            return t;
        }
        case LF_PROCEDURE: case LF_MFUNCTION: t.kind = Kind::Function; return t;
        case LF_CLASS: case LF_STRUCTURE: case LF_INTERFACE: case LF_UNION: case LF_ENUM: {
            t.id = definition(id);
            const Rec d = record(t.id);
            Udt u;
            if (!readUdt(d.leaf, d.p, d.end, u)) return t;
            t.kind = d.leaf == LF_ENUM ? Kind::Enum : d.leaf == LF_UNION ? Kind::Union : Kind::Struct;
            t.name = u.name;
            t.size = u.size;
            t.complete = !u.forward();
            if (d.leaf == LF_ENUM && u.under < t.id) {
                t.of = u.under;
                const Type v = type(t.of, depth + 1);
                t.size = v.size;
                t.uns = v.uns;
            }
            return t;
        }
        default: return t;
    }
}

void DebugInfo::fields(TypeId list, Fields& out, int depth) const {
    const Rec r = record(list);
    if (r.leaf != LF_FIELDLIST || depth > 512) return;
    Cursor c{r.p, r.end};
    while (c.p < c.end && !c.bad) {
        if (*c.p >= 0xF0) { ++c.p; continue; }
        Member m;
        switch (c.get<u16>()) {
            case LF_BCLASS: case LF_BINTERFACE:
                c.get<u16>();
                m.type = c.get<u32>();
                m.offset = c.number();
                m.base = true;
                if (!c.bad) out.members.push_back(std::move(m));
                break;
            case LF_VBCLASS: case LF_IVBCLASS: c.get<u16>(); c.get<u32>(); c.get<u32>(); c.number(); c.number(); break;
            case LF_MEMBER:
                c.get<u16>();
                m.type = c.get<u32>();
                m.offset = c.number();
                m.name = c.text();
                if (!c.bad) out.members.push_back(std::move(m));
                break;
            case LF_VFUNCTAB:
                c.get<u16>();
                m.type = c.get<u32>();
                m.name = "__vftable";
                m.vtable = true;
                if (!c.bad) out.members.push_back(std::move(m));
                break;
            case LF_VFUNCOFF: c.get<u16>(); c.get<u32>(); c.get<u32>(); break;
            case LF_STMEMBER: c.get<u16>(); c.get<u32>(); c.text(); break;
            case LF_METHOD: {
                c.get<u16>();
                const Rec l = record(c.get<u32>());
                const char* name = c.text();
                if (l.leaf != LF_METHODLIST || c.bad) break;
                for (Cursor q{l.p, l.end}; q.p < q.end;) {
                    const u16 kind = q.get<u16>() >> 2 & 7;
                    q.get<u16>();
                    const TypeId type = q.get<u32>();
                    if (kind != 4 && kind != 6) continue;
                    const u32 at = q.get<u32>();
                    if (!q.bad) out.virtuals.push_back({name, type, at});
                }
                break;
            }
            case LF_NESTTYPE: c.get<u16>(); c.get<u32>(); c.text(); break;
            case LF_ONEMETHOD: {
                const u16 kind = c.get<u16>() >> 2 & 7;
                const TypeId type = c.get<u32>();
                const bool intro = kind == 4 || kind == 6;
                const u32 at = intro ? c.get<u32>() : 0;
                const char* name = c.text();
                if (intro && !c.bad) out.virtuals.push_back({name, type, at});
                break;
            }
            case LF_ENUMERATE: {
                c.get<u16>();
                const i64 v = (i64)c.number();
                const char* name = c.text();
                if (!c.bad) out.values.push_back({name, v});
                break;
            }
            case LF_INDEX: {
                c.get<u16>();
                const u32 next = c.get<u32>();
                if (!c.bad) fields(next, out, depth + 1);
                break;
            }
            default: return;
        }
    }
}

DebugInfo::Fields DebugInfo::fields(TypeId id) const {
    Fields out;
    const Rec r = record(type(id).id);
    Udt u;
    if (isUdt(r.leaf) && readUdt(r.leaf, r.p, r.end, u)) fields(u.fields, out, 0);
    return out;
}
std::vector<DebugInfo::Member> DebugInfo::members(TypeId id) const { return fields(id).members; }
std::vector<std::pair<std::string, i64>> DebugInfo::values(TypeId id) const { return fields(id).values; }
std::vector<DebugInfo::Virtual> DebugInfo::virtuals(TypeId id) const { return fields(id).virtuals; }

std::optional<DebugInfo::Prototype> DebugInfo::prototype(TypeId id) const {
    const Rec r = record(id);
    if (r.leaf != LF_PROCEDURE && r.leaf != LF_MFUNCTION) return std::nullopt;
    Cursor c{r.p, r.end};
    Prototype p;
    p.ret = c.get<u32>();
    if (r.leaf == LF_MFUNCTION) { p.cls = c.get<u32>(); p.self = c.get<u32>(); }
    p.call = c.get<u8>();
    p.cxxReturn = c.get<u8>() & 1;
    c.get<u16>();
    const Rec a = record(c.get<u32>());
    if (c.bad) return std::nullopt;
    if (a.leaf == LF_ARGLIST) {
        Cursor l{a.p, a.end};
        const u32 n = l.get<u32>();
        for (u32 i = 0; i < n && !l.bad; ++i) {
            const u32 arg = l.get<u32>();
            if (l.bad) break;
            if (!arg) { p.variadic = true; break; }
            p.args.push_back(arg);
        }
        if (p.args.size() == 1 && p.args[0] == 3) p.args.clear();
    }
    return p;
}

std::string DebugInfo::spell(TypeId id, const std::string& name) const { return spell(id, name, 0); }

std::string DebugInfo::spell(TypeId id, const std::string& name, int depth) const {
    const Type t = type(id);
    const auto with = [&](std::string s) { return name.empty() ? s : s + (s.back() == '*' ? "" : " ") + name; };
    const std::string cv = std::string(t.isConst ? "const " : "") + (t.isVolatile ? "volatile " : "");
    if (depth > 16) return with("void");
    switch (t.kind) {
        case Kind::Pointer: {
            std::string d = std::string("*") + (t.isConst ? "const " : "") + (t.isVolatile ? "volatile " : "") + name;
            if (t.isConst || t.isVolatile) if (name.empty()) d.pop_back();
            const Type to = type(t.of);
            if (to.kind == Kind::Function || to.kind == Kind::Array) d = "(" + d + ")";
            if (to.kind == Kind::None) return "void " + d;
            return spell(t.of, d, depth + 1);
        }
        case Kind::Array: {
            const u64 one = type(t.of).size;
            return spell(t.of, name + "[" + std::to_string(one ? t.size / one : t.size) + "]", depth + 1);
        }
        case Kind::Function: {
            const auto p = prototype(t.id);
            if (!p) return with("void");
            std::string args;
            if (p->self) args = spell(p->self, {}, depth + 1);
            for (const TypeId a : p->args) args += (args.empty() ? "" : ", ") + spell(a, {}, depth + 1);
            if (p->variadic) args += args.empty() ? "..." : ", ...";
            return spell(p->ret, name + "(" + (args.empty() ? "void" : args) + ")", depth + 1);
        }
        case Kind::None: return with("void");
        case Kind::Bits: return spell(t.of, name, depth + 1) + " : " + std::to_string(t.bits);
        default: return cv + with(t.name.empty() ? "void" : t.name);
    }
}

template <class T>
static const T* atRva(const std::vector<T>& v, u32 rva) {
    auto it = std::lower_bound(v.begin(), v.end(), rva, [](const T& a, u32 r) { return a.rva < r; });
    return it != v.end() && it->rva == rva ? &*it : nullptr;
}
const DebugInfo::Function* DebugInfo::functionAt(u32 rva) const { return atRva(funcs_, rva); }
const DebugInfo::Global*   DebugInfo::globalAt(u32 rva) const { return atRva(globals_, rva); }

const DebugInfo::Global* DebugInfo::globalOver(u32 rva) const {
    auto it = std::upper_bound(globals_.begin(), globals_.end(), rva, [](u32 r, const Global& g) { return r < g.rva; });
    if (it == globals_.begin()) return nullptr;
    --it;
    return it->rva == rva || rva - it->rva < type(it->type).size ? &*it : nullptr;
}

std::vector<std::string> DebugInfo::paramNames(const Function& f) const {
    const auto p = prototype(f.type);
    if (!p) return {};
    std::vector<TypeId> want = p->args;
    if (p->self) want.insert(want.begin(), p->self);
    std::vector<std::string> out(want.size());
    std::vector<const Local*> have;
    for (u32 i = 0; i < f.locals; ++i) if (const Local& l = locals(f)[i]; l.param) have.push_back(&l);
    if (have.size() == want.size()) {
        for (size_t i = 0; i < want.size(); ++i) out[i] = text(have[i]->name);
        return out;
    }
    for (size_t i = 0, k = 0; i < want.size() && k < have.size(); ++i) {
        const Type a = type(want[i]), b = type(have[k]->type);
        const bool byRef = b.kind == Kind::Pointer && a.kind != Kind::Pointer && type(b.of).id == a.id;
        if ((a.id == b.id && a.kind == b.kind) || byRef || (a.kind == Kind::Pointer && b.kind == Kind::Pointer && type(a.of).id == type(b.of).id)) out[i] = text(have[k++]->name);
    }
    return out;
}

std::vector<std::pair<u32, std::string>> DebugInfo::symbols() const {
    std::vector<std::pair<u32, std::string>> out;
    out.reserve(funcs_.size() + globals_.size() + publics_.size());
    for (const Global& g : globals_) out.push_back({g.rva, text(g.name)});
    for (const Function& f : funcs_) out.push_back({f.rva, text(f.name)});
    for (const Public& p : publics_) out.push_back({p.rva, text(p.name)});
    return out;
}

std::vector<u32> DebugInfo::starts() const {
    std::vector<u32> out;
    for (const Function& f : funcs_) out.push_back(f.rva);
    for (const Public& p : publics_) if (p.function) out.push_back(p.rva);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

namespace {
constexpr u32 kFormat = 1;
template <class T>
void put(std::vector<u8>& out, const T* p, size_t n) { const u8* b = reinterpret_cast<const u8*>(p); out.insert(out.end(), b, b + n * sizeof(T)); }
template <class T>
void putAll(std::vector<u8>& out, const std::vector<T>& v) { const u64 n = v.size(); put(out, &n, 1); put(out, v.data(), v.size()); }
template <class T>
bool takeAll(Cursor& c, std::vector<T>& v) {
    const u64 n = c.get<u64>();
    if (c.bad || n > (u64)(c.end - c.p) / sizeof(T)) return false;
    v.resize((size_t)n);
    if (n) std::memcpy((void*)v.data(), c.p, (size_t)n * sizeof(T));
    c.p += n * sizeof(T);
    return true;
}
using Words = std::vector<u32>;
}

std::vector<u8> DebugInfo::save() const {
    std::vector<u8> out;
    out.reserve(types_.size() + pool_.size() + funcs_.size() * 24 + locals_.size() * 16 + (globals_.size() + publics_.size()) * 12 + source_.size() + 128);
    put(out, &kFormat, 1);
    put(out, &first_, 1);
    putAll(out, std::vector<char>(source_.begin(), source_.end()));
    Words w;
    for (const Function& f : funcs_) w.insert(w.end(), {f.rva, f.size, f.type, f.name, f.firstLocal, f.locals});
    putAll(out, w);
    w.clear();
    for (const Global& g : globals_) w.insert(w.end(), {g.rva, g.type, g.name});
    putAll(out, w);
    w.clear();
    for (const Public& p : publics_) w.insert(w.end(), {p.rva, p.name, (u32)p.function});
    putAll(out, w);
    w.clear();
    for (const Local& l : locals_) w.insert(w.end(), {l.name, l.type, (u32)l.offset, l.reg | (u32)l.param << 16});
    putAll(out, w);
    putAll(out, pool_);
    putAll(out, types_);
    return out;
}

std::shared_ptr<DebugInfo> DebugInfo::load(const std::vector<u8>& data, std::string& err) {
    Cursor c{data.data(), data.data() + data.size()};
    auto d = std::make_shared<DebugInfo>();
    const u32 format = c.get<u32>();
    d->first_ = c.get<u32>();
    if (c.bad || format != kFormat) { err = "the symbols in the database are from another version"; return nullptr; }
    std::vector<char> src;
    Words f, g, p, l;
    if (!takeAll(c, src) || !takeAll(c, f) || !takeAll(c, g) || !takeAll(c, p) || !takeAll(c, l) || !takeAll(c, d->pool_) || !takeAll(c, d->types_) ||
        f.size() % 6 || g.size() % 3 || p.size() % 3 || l.size() % 4 || d->pool_.empty() || d->pool_.back()) { err = "the symbols in the database are damaged"; return nullptr; }
    d->source_.assign(src.begin(), src.end());
    const u32 names = (u32)d->pool_.size();
    const auto name = [&](u32 n) { return n < names ? n : 0; };
    for (size_t i = 0; i < l.size(); i += 4) d->locals_.push_back({name(l[i]), l[i + 1], (i32)l[i + 2], (u16)l[i + 3], (l[i + 3] >> 16 & 1) != 0});
    for (size_t i = 0; i < f.size(); i += 6) {
        const bool ok = f[i + 4] <= d->locals_.size() && f[i + 5] <= d->locals_.size() - f[i + 4];
        d->funcs_.push_back({f[i], f[i + 1], f[i + 2], name(f[i + 3]), ok ? f[i + 4] : 0, ok ? f[i + 5] : 0});
    }
    for (size_t i = 0; i < g.size(); i += 3) d->globals_.push_back({g[i], g[i + 1], name(g[i + 2])});
    for (size_t i = 0; i < p.size(); i += 3) d->publics_.push_back({p[i], name(p[i + 1]), p[i + 2] != 0});
    const auto byRva = [](const auto& a, const auto& b) { return a.rva < b.rva; };
    if (!std::is_sorted(d->funcs_.begin(), d->funcs_.end(), byRva) || !std::is_sorted(d->globals_.begin(), d->globals_.end(), byRva)) { err = "the symbols in the database are damaged"; return nullptr; }
    return d->index(err) ? d : nullptr;
}

}
