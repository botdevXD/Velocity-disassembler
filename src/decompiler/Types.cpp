#include "decompiler/Types.h"
#include <algorithm>

namespace velocity_dism::decomp {

const DebugInfo::Type& Types::info(DebugInfo::TypeId id) const {
    auto [it, fresh] = info_.try_emplace(id);
    if (fresh && d_) it->second = d_->type(id);
    return it->second;
}
const std::vector<DebugInfo::Member>& Types::members(DebugInfo::TypeId id) const {
    auto [it, fresh] = members_.try_emplace(info(id).id);
    if (fresh) it->second = d_->members(id);
    return it->second;
}

Types::Kind Types::kind(Ty t) const { return t.ptrs ? Kind::Pointer : t.table ? Kind::Struct : t ? info(t.id).kind : Kind::None; }
u64 Types::size(Ty t) const { return t.ptrs ? (u64)ptr_ : t.table || !t ? 0 : info(t.id).size; }
bool Types::isUnsigned(Ty t) const { return !t.ptrs && !t.table && info(t.id).uns; }

bool Types::scalar(Ty t) const {
    switch (kind(t)) {
        case Kind::Int: case Kind::Float: case Kind::Bool: case Kind::Char: case Kind::Pointer: case Kind::Enum: {
            const u64 n = size(t);
            return n == 1 || n == 2 || n == 4 || n == 8;
        }
        default: return false;
    }
}

Ty Types::pointee(Ty t) const {
    if (t.ptrs) { --t.ptrs; return t; }
    if (t.table || !t) return {};
    const DebugInfo::Type& i = info(t.id);
    return i.kind == Kind::Pointer ? Ty{i.of} : Ty{};
}
Ty Types::element(Ty t) const { return kind(t) == Kind::Array ? Ty{info(t.id).of} : Ty{}; }

bool Types::same(Ty a, Ty b, int depth) const {
    if (!a || !b) return !a && !b;
    const Kind k = kind(a);
    if (k != kind(b) || a.table != b.table || depth > 16) return false;
    if (k == Kind::Pointer) {
        const Ty x = pointee(a), y = pointee(b);
        if (!x || !y) return kind(x) == kind(y);
        return same(x, y, depth + 1);
    }
    const DebugInfo::Type &x = info(a.id), &y = info(b.id);
    if (x.id == y.id) return true;
    switch (k) {
        case Kind::Struct: case Kind::Union: case Kind::Enum: return x.name == y.name && !x.name.empty() && x.name[0] != '<';
        case Kind::Array: return x.size == y.size && same({x.of}, {y.of}, depth + 1);
        case Kind::Function: return d_->spell(x.id) == d_->spell(y.id);
        default: return x.size == y.size && x.uns == y.uns;
    }
}

bool Types::isBase(Ty derived, Ty base) const {
    for (int hop = 0; hop < 32 && isUdt(derived) && !derived.table; ++hop) {
        if (same(derived, base)) return true;
        const DebugInfo::Member* first = nullptr;
        for (const auto& m : members(derived.id)) if (m.base && !m.offset && !first) first = &m;
        if (!first) return false;
        derived = {first->type};
    }
    return false;
}

std::string Types::spell(Ty t, const std::string& name) const {
    std::string s = std::string(t.ptrs, '*') + name;
    if (t.table) return info(t.id).name + "_vtbl" + (s.empty() ? "" : " " + s);
    const Kind k = info(t.id).kind;
    if (t.ptrs && (k == Kind::Array || k == Kind::Function)) s = "(" + s + ")";
    return d_->spell(t.id, s);
}

std::string Types::enumerator(Ty t, i64 value) const {
    if (kind(t) != Kind::Enum) return {};
    const u64 n = size(t);
    const u64 mask = n >= 8 ? ~0ull : (1ull << (n * 8)) - 1;
    for (const auto& [name, v] : d_->values(t.id)) if (((u64)v & mask) == ((u64)value & mask)) return name;
    return {};
}

const DebugInfo::Virtual* Types::virtualAt(DebugInfo::TypeId id, u64 off, int depth) const {
    auto [it, fresh] = virtuals_.try_emplace(info(id).id);
    if (fresh) it->second = d_->virtuals(id);
    for (const auto& v : it->second) if (v.offset == off) return &v;
    if (depth < 32) for (const auto& m : members(id)) if (m.base && !m.offset) if (const auto* v = virtualAt(m.type, off, depth + 1)) return v;
    return nullptr;
}

std::vector<Types::Part> Types::parts(Ty object, i64 off, const std::vector<u64>& scales, const Want& want, const Index& index) const {
    std::vector<Part> out;
    std::vector<size_t> left(scales.size());
    for (size_t i = 0; i < left.size(); ++i) left[i] = i;
    if (d_ && object) descend(object, off, std::move(left), "", "", object, scales, want, index, out, 0);
    return out;
}

const Types::Part* Types::exact(const std::vector<Part>& p, const Want& want, size_t terms) const {
    for (size_t i = p.size(); i-- > 0;)
        if (!p[i].rest && p[i].used == terms && scalar(p[i].type) && size(p[i].type) == (u64)want.w) return &p[i];
    return nullptr;
}

void Types::descend(Ty object, i64 off, std::vector<size_t> left, const std::string& path, const std::string& bases, Ty top,
                    const std::vector<u64>& scales, const Want& want, const Index& index, std::vector<Part>& out, int depth) const {
    out.push_back({bases.empty() ? path : path + "." + bases.substr(0, bases.size() - 2), object, off, scales.size() - left.size()});
    if (depth > 24 || off < 0) return;
    if (object.table && !object.ptrs) {
        if (off % ptr_ || !left.empty()) return;
        if (const auto* v = virtualAt(object.id, (u64)off)) out.push_back({path + "." + v->name, {v->type, 1}, 0, scales.size()});
        return;
    }
    const Kind k = kind(object);
    if (k == Kind::Array) {
        const Ty e = element(object);
        const u64 n = size(e);
        if (!n || (u64)off >= std::max<u64>(size(object), n)) return;
        std::vector<size_t> which, rest;
        for (const size_t i : left) (scales[i] % n == 0 ? which : rest).push_back(i);
        const std::string at = index ? "[" + index(which, n, off / (i64)n) + "]" : "";
        descend(e, off % (i64)n, std::move(rest), path + at, "", e, scales, want, index, out, depth + 1);
        return;
    }
    if (k != Kind::Struct && k != Kind::Union) return;

    std::vector<Part> best;
    int bestScore = -1;
    for (const auto& m : members(object.id)) {
        if (off < (i64)m.offset) continue;
        const i64 in = off - (i64)m.offset;
        std::vector<Part> sub;
        if (m.vtable) {
            if (in >= ptr_) continue;
            const Ty table{top.id, 1, true};
            sub.push_back({path + "." + bases + m.name, table, in, scales.size() - left.size()});
        } else {
            const Ty t{m.type};
            if ((u64)in >= size(t) || kind(t) == Kind::Bits) continue;
            if (m.base) descend(t, in, left, path, bases + info(m.type).name + "::", m.offset ? t : top, scales, want, index, sub, depth + 1);
            else descend(t, in, left, path + "." + bases + m.name, "", t, scales, want, index, sub, depth + 1);
        }
        int score = 0;
        if (want.type) for (const Part& p : sub) if (!p.rest && same(p.type, want.type)) score = 4;
        if (const Part* p = exact(sub, want, scales.size())) score = std::max(score, (kind(p->type) == Kind::Float) == want.fp ? 3 : 2);
        else if (!sub.back().rest) score = std::max(score, 1);
        if (score > bestScore) { bestScore = score; best = std::move(sub); }
        if (bestScore >= (want.type ? 4 : 3)) break;
    }
    out.insert(out.end(), std::make_move_iterator(best.begin()), std::make_move_iterator(best.end()));
}

}
