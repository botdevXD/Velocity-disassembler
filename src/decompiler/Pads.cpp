#include "decompiler/Flow.h"
#include "core/Demangle.h"
#include "core/Names.h"
#include "image/Unwind.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <set>

namespace velocity_dism::decomp {

using namespace ir;

namespace {

constexpr int kNone = -1, kGone = -2;

struct Value {
    enum class K : u8 { Other, Thrown, Which, Number } k = K::Other;
    i64 by = 0;
    bool operator==(const Value&) const = default;
};

struct Knows {
    std::map<i64, Value> at;
    Value flags;
    bool  compared = false;
    bool operator==(const Knows&) const = default;
};

enum class End : u8 { None, Catch, Resume, Terminate };

struct Node {
    bool group = false;
    int  start = -1;
    int  next = kNone;
    std::pair<VA, bool> type{0, false};
    i64  which = 0;
    std::vector<int> blocks;
    std::vector<std::pair<u32, u32>> ranges;
};

i64 keyOf(const ExprPtr& a) {
    if (a->k == EK::Var && a->var < 16) return ((i64)a->var + 1) << 40;
    if (a->k == EK::Bin && (a->op == Op::Add || a->op == Op::Sub) && a->a[0]->k == EK::Var && a->a[0]->var < 16 && a->a[1]->k == EK::Const) {
        const i64 by = signedOf(a->a[1]->imm, a->w) * (a->op == Op::Add ? 1 : -1);
        if (by > -(1ll << 32) && by < 1ll << 32) return (((i64)a->a[0]->var + 1) << 40) + by + (1ll << 33);
    }
    return 0;
}

Value valueOf(const ExprPtr& e, const Knows& s) {
    if (!e) return {};
    const auto find = [&](i64 key) { const auto it = s.at.find(key); return it == s.at.end() ? Value{} : it->second; };
    switch (e->k) {
        case EK::Const: return {Value::K::Number, signedOf(e->imm, e->w)};
        case EK::Var: return e->var < 0 ? Value{} : find(-1 - (i64)e->var);
        case EK::Load: { const i64 key = keyOf(e->a[0]); return key ? find(key) : Value{}; }
        case EK::Cast: return e->a.empty() ? Value{} : valueOf(e->a.back(), s);
        case EK::Bin: {
            if (e->op != Op::Add && e->op != Op::Sub) return {};
            Value a = valueOf(e->a[0], s);
            const Value b = valueOf(e->a[1], s);
            if (b.k != Value::K::Number || (a.k != Value::K::Which && a.k != Value::K::Number)) return {};
            a.by += e->op == Op::Add ? b.by : -b.by;
            return a;
        }
        default: return {};
    }
}

void apply(const Stmt& s, Knows& k) {
    const auto drop = [&](int loc) {
        k.at.erase(-1 - (i64)loc);
        if (loc == kRsp || loc == kRbp) std::erase_if(k.at, [&](const auto& x) { return x.first >> 40 == loc + 1; });
    };
    if (s.k == SK::Store) {
        const i64 key = keyOf(s.addr);
        if (!key) return;
        const Value v = valueOf(s.e, k);
        if (v.k == Value::K::Other) k.at.erase(key); else k.at[key] = v;
        return;
    }
    if (s.k == SK::Assign && s.def == kFlags) {
        k.compared = false;
        const Expr& e = *s.e;
        if (e.k != EK::Flags) return;
        const Value a = e.a.empty() ? Value{} : valueOf(e.a[0], k);
        if (a.k != Value::K::Which) return;
        i64 by = -a.by;
        if (e.fk == FK::Cmp) {
            const Value b = valueOf(e.a[1], k);
            if (b.k != Value::K::Number) return;
            by += b.by;
        } else if (e.fk != FK::Res && !(e.fk == FK::Test && valueOf(e.a[1], k) == a)) return;
        k.flags = {Value::K::Which, by};
        k.compared = true;
        return;
    }
    if (s.k == SK::Assign && s.def >= 0) {
        const Value v = valueOf(s.e, k);
        drop(s.def);
        if (v.k != Value::K::Other) k.at[-1 - (i64)s.def] = v;
        return;
    }
    if (s.def >= 0) drop(s.def);
    for (const int c : s.clob) if (c == kFlags) k.compared = false; else drop(c);
}

}

std::string thrownType(const std::string& name) {
    static const std::string kIs = "`typeinfo for'";
    std::string t = name.compare(0, 5, "__ZTI") == 0 ? name.substr(1) : name;
    if (Demangled d; t.compare(0, 4, "_ZTI") == 0 && demangle(t, d)) t = d.full;
    if (t.compare(0, kIs.size(), kIs) == 0) t = t.substr(kIs.size());
    else if (t.compare(0, 13, "typeinfo for ") == 0) t = t.substr(13);
    std::string stars;
    while (!t.empty() && (t.back() == '*' || t.back() == ' ')) { if (t.back() == '*') stars += '*'; t.pop_back(); }
    if (!stars.empty() && t.size() > 6 && t.compare(t.size() - 6, 6, " const") == 0) t = "const " + t.substr(0, t.size() - 6);
    return stars.empty() ? t : t + " " + stars;
}

bool Flow::readPads(const std::unordered_map<VA, int>& at) {
    using T = Block::T;
    const Image& img = *prog.image();
    if (!img.isUnix() || img.exceptionTables().empty()) return false;
    const unwind::Memory m{img.imageData(), img.imageSize(), img.imageBase(), ptr};

    struct Call { VA from, to; int pad; std::vector<i64> filters; const unwind::Table* table; };
    std::vector<unwind::Table> tables;
    tables.reserve(16);
    std::vector<Call> calls;
    std::vector<int> pads;
    const auto read = [&](const std::pair<u32, u32>& t) {
        if (tables.size() == tables.capacity()) return;
        auto& out = tables.emplace_back();
        if (!unwind::sites(m, img.rvaToVA(t.first), img.rvaToVA(t.second), out)) { tables.pop_back(); return; }
        for (const auto& s : out.sites) {
            const auto it = s.pad ? at.find(s.pad) : at.end();
            covered_.push_back({(u32)img.vaToRVA(s.from), (u32)img.vaToRVA(s.to)});
            if (it == at.end()) continue;
            calls.push_back({s.from, s.to, it->second, s.filters, &out});
            if (std::find(pads.begin(), pads.end(), it->second) == pads.end()) pads.push_back(it->second);
        }
    };
    const auto& all = img.exceptionTables();
    std::vector<u32> homes{(u32)img.vaToRVA(fn.entry)};
    for (const auto& b : fn.blocks) {
        const u32 rva = (u32)img.vaToRVA(b.start);
        const auto& pieces = img.pieces();
        const auto it = std::upper_bound(pieces.begin(), pieces.end(), std::pair<u32, u32>(rva, ~0u));
        if (it != pieces.begin() && rva < std::prev(it)->second && std::find(homes.begin(), homes.end(), std::prev(it)->first) == homes.end()) homes.push_back(std::prev(it)->first);
    }
    for (const u32 home : homes)
        for (auto it = std::lower_bound(all.begin(), all.end(), std::pair<u32, u32>(home, 0)); it != all.end() && it->first == home; ++it) read(*it);
    std::sort(covered_.begin(), covered_.end());
    if (calls.empty() || pads.size() > 400) return false;

    const auto named = [&](const Stmt& s) -> std::string {
        if (s.k != SK::Call || s.e->k != EK::Call) return {};
        const Expr& c = *s.e;
        const analysis::Function* f = c.target ? prog.function(c.target) : nullptr;
        const VA slot = f && f->thunk ? f->slot : c.tgt && c.tgt->k == EK::Load && c.tgt->a[0]->k == EK::Const ? c.tgt->a[0]->imm : 0;
        const char* import = slot ? prog.importName(slot) : nullptr;
        std::string n = import ? std::string(import) : c.target ? prog.nameForVA(c.target) : std::string();
        for (const char* w : {"___cxa_", "__Unwind", "___clang_", "__ZSt"}) if (n.compare(0, std::strlen(w), w) == 0) { n.erase(0, 1); break; }
        return n;
    };
    const auto endOf = [&](const Stmt& s) {
        const std::string n = named(s);
        const auto is = [&](const char* w) { return n.compare(0, std::strlen(w), w) == 0; };
        if (n.empty()) return End::None;
        if (is("__cxa_begin_catch") || is("__cxa_get_exception_ptr")) return End::Catch;
        if (is("_Unwind_Resume") || is("__cxa_end_cleanup")) return End::Resume;
        if (is("_ZSt9terminatev") || is("std::terminate") || is("__clang_call_terminate") || is("__cxa_call_terminate") || is("__cxa_call_unexpected")) return End::Terminate;
        return End::None;
    };
    const auto cutAt = [&](int b, size_t i) {
        const int n = newBlock(B[b].st[i]->ea);
        Block &from = B[b], &to = B[n];
        for (size_t k = i; k < from.st.size(); ++k) to.st.push_back(std::move(from.st[k]));
        from.st.resize(i);
        to.term = from.term;
        to.succ = std::move(from.succ);
        to.cases = std::move(from.cases);
        to.other = std::exchange(from.other, -1);
        from.succ.clear();
        from.cases.clear();
        from.term = T::Next;
        for (const int x : to.succ) std::replace(B[x].pred.begin(), B[x].pred.end(), b, n);
        link(b, n);
        return n;
    };

    std::map<int, Knows> state;
    std::map<int, std::pair<End, size_t>> ends;
    std::map<int, Knows> after;
    std::vector<int> todo = pads;
    for (const int p : pads) state[p].at = {{-1 - (i64)kRax, {Value::K::Thrown, 0}}, {-1 - (i64)kRdx, {Value::K::Which, 0}}};
    for (size_t round = 0; !todo.empty() && round < 40000; ++round) {
        const int b = todo.back();
        todo.pop_back();
        if (!ends.count(b)) {
            ends[b] = {End::None, 0};
            for (size_t i = 0; i < B[b].st.size(); ++i) {
                const End e = endOf(*B[b].st[i]);
                if (e == End::None) continue;
                if (e == End::Catch && i) { const int n = cutAt(b, i); ends[n] = {End::Catch, 0}; }
                else ends[b] = {e, i};
                break;
            }
        }
        if (ends[b].first != End::None) continue;
        if (B[b].term == T::Branch)
            for (const int side : {0, 1}) {
                const int t = B[b].succ[(size_t)side], keep = B[b].succ[(size_t)(1 - side)];
                if (t == keep || std::none_of(B[t].st.begin(), B[t].st.end(), [&](const StmtPtr& s) { return named(*s).compare(0, 16, "__stack_chk_fail") == 0; })) continue;
                B[b].st.pop_back();
                B[b].term = T::Next;
                B[b].succ = {keep};
                if (const auto it = std::find(B[t].pred.begin(), B[t].pred.end(), b); it != B[t].pred.end()) B[t].pred.erase(it);
                break;
            }
        Knows k = state[b];
        for (const auto& s : B[b].st) apply(*s, k);
        after[b] = k;
        for (const int t : B[b].succ) {
            const auto it = state.find(t);
            if (it == state.end()) { state[t] = k; todo.push_back(t); continue; }
            Knows both;
            for (const auto& [key, v] : it->second.at) if (const auto o = k.at.find(key); o != k.at.end() && o->second == v) both.at.insert({key, v});
            if (it->second.compared && k.compared && it->second.flags == k.flags) { both.compared = true; both.flags = k.flags; }
            if (both == it->second) continue;
            it->second = both;
            todo.push_back(t);
        }
    }
    if (!todo.empty()) return false;

    const auto pivot = [&](int b) {
        if (B[b].term != T::Branch || B[b].st.empty() || !after.count(b) || !after[b].compared) return false;
        const Expr& c = *B[b].st.back()->e;
        return c.k == EK::Cond && c.cc != CC::O && c.cc != CC::NO && c.cc != CC::P && c.cc != CC::NP;
    };
    const auto turn = [&](int b, i64 k) {
        const i64 by = after[b].flags.by;
        const u32 x = (u32)k, y = (u32)by;
        bool hit = false;
        switch (B[b].st.back()->e->cc) {
            case CC::Z: hit = k == by; break;
            case CC::NZ: hit = k != by; break;
            case CC::B: hit = x < y; break;
            case CC::NB: hit = x >= y; break;
            case CC::BE: hit = x <= y; break;
            case CC::NBE: hit = x > y; break;
            case CC::S: case CC::L: hit = k < by; break;
            case CC::NS: case CC::NL: hit = k >= by; break;
            case CC::LE: hit = k <= by; break;
            case CC::NLE: hit = k > by; break;
            default: break;
        }
        return B[b].succ[hit ? 0 : 1];
    };
    const auto needed = [&](int b, int loc) {
        std::vector<int> seen = b < 0 ? std::vector<int>{-1 - b} : B[b].succ;
        for (size_t i = 0; i < seen.size() && i < 64; ++i) {
            bool over = false;
            for (const auto& s : B[seen[i]].st) {
                bool read = false;
                const auto look = [&](const ExprPtr& e) { read |= e->k == EK::Var && e->var == loc; };
                walk(s->e, look);
                walk(s->addr, look);
                if (s->k == SK::Call && s->e->k == EK::Call)
                    for (int a = 0; a < abi.ints && !read; ++a) {
                        if (abi.intReg[a] != loc) continue;
                        const analysis::Function* f = s->e->target ? prog.function(s->e->target) : nullptr;
                        const std::string n = named(*s);
                        read = n.compare(0, 6, "__cxa_") == 0 || n.compare(0, 7, "_Unwind") == 0 ? !a : f && !f->thunk && f->fixedArgs < 0 ? (f->argMask >> a & 1) != 0 : a < 2;
                    }
                if (read) return true;
                if (s->def == loc || std::find(s->clob.begin(), s->clob.end(), loc) != s->clob.end()) { over = true; break; }
            }
            if (!over) for (const int t : B[seen[i]].succ) if (std::find(seen.begin(), seen.end(), t) == seen.end()) seen.push_back(t);
        }
        return false;
    };
    const auto matters = [&](int b, const Stmt& s, const Knows& k) {
        if (s.k != SK::Assign || s.def < 0 || s.def == kFlags || s.def == kRsp) return false;
        const Value v = valueOf(s.e, k);
        if (v.k == Value::K::Thrown || v.k == Value::K::Which) return false;
        return s.def >= 32 || !(abi.scratch >> s.def & 1) || needed(b, s.def);
    };
    const auto idle = [&](int b) {
        Knows k = state[b];
        for (const auto& s : B[b].st) {
            if (s->k == SK::Branch) break;
            const bool flags = s->k == SK::Assign && s->def == kFlags;
            if (!flags && (s->k != SK::Assign && s->k != SK::Store)) return false;
            const Value v = flags ? Value{} : valueOf(s->e, k);
            if (s->k == SK::Assign && matters(b, *s, k)) return false;
            if (s->k == SK::Store && ((v.k != Value::K::Thrown && v.k != Value::K::Which) || !keyOf(s->addr))) return false;
            apply(*s, k);
        }
        return true;
    };
    const auto skip = [&](int b) {
        for (int hop = 0; hop < 64; ++hop) {
            if (!ends.count(b) || ends[b].first != End::None || !idle(b) || B[b].term != T::Next || B[b].succ.empty()) break;
            b = B[b].succ[0];
        }
        return b;
    };

    const auto walk = [&](int b, i64 k) {
        for (int hop = 0; hop < 256; ++hop) {
            b = skip(b);
            if (!ends.count(b) || ends[b].first != End::None || !idle(b) || !pivot(b)) break;
            b = turn(b, k);
        }
        return b;
    };
    const auto direct = [&](int b) {
        for (int hop = 0; hop < 4 && ends.count(b); ++hop) {
            if (ends[b].first != End::None) return ends[b].first == End::Catch;
            if (B[b].term != T::Next || std::any_of(B[b].st.begin(), B[b].st.end(), [](const StmtPtr& s) { return s->k == SK::Call; })) return false;
            b = B[b].succ[0];
        }
        return false;
    };

    std::vector<char> meets(B.size(), 0);
    {
        const size_t words = (pads.size() + 63) / 64;
        std::map<int, std::vector<u64>> from;
        std::vector<int> work;
        for (size_t i = 0; i < pads.size(); ++i) {
            const int b = skip(pads[i]);
            auto& set = from.try_emplace(b, words, 0).first->second;
            set[i / 64] |= 1ull << (i % 64);
            work.push_back(b);
        }
        while (!work.empty()) {
            const int b = work.back();
            work.pop_back();
            if (!ends.count(b) || ends[b].first != End::None) continue;
            const std::vector<u64> set = from[b];
            for (const int t : B[b].succ) {
                auto& to = from.try_emplace(t, words, 0).first->second;
                bool grew = false;
                for (size_t w = 0; w < words; ++w) { grew |= (set[w] & ~to[w]) != 0; to[w] |= set[w]; }
                if (grew) work.push_back(t);
            }
        }
        for (const auto& [b, set] : from) for (const int t : B[b].succ) if (const auto it = from.find(t); ends.count(b) && ends[b].first == End::None && it != from.end() && it->second != set) meets[(size_t)t] = 1;
    }

    struct Way { const Call* call; size_t at; };
    std::vector<Node> nodes;
    std::map<int, Way> ways;
    std::map<int, std::set<VA>> twice;
    std::map<int, int> segmentAt;
    std::map<std::pair<int, VA>, int> groupOf;
    const std::function<int(int, Way, int)> arrive = [&](int b, Way w, int from) -> int {
        b = skip(b);
        const auto e = ends.find(b);
        if (e == ends.end()) return kNone;
        const auto& list = w.call->filters;
        while (w.at < list.size() && list[w.at] <= 0 && std::any_of(list.begin() + (ptrdiff_t)w.at, list.end(), [](i64 k) { return k > 0; })) ++w.at;
        const auto known = [&](size_t i) { return list[i] > 0 && std::find(list.begin(), list.begin() + (ptrdiff_t)i, list[i]) != list.begin() + (ptrdiff_t)i; };
        const auto clause = [&](int body) {
            bool slot = false;
            const VA type = w.at < list.size() ? unwind::typeAt(m, *w.call->table, list[w.at], slot) : 0;
            const auto it = groupOf.find({body, type});
            const int id = it == groupOf.end() ? (int)nodes.size() : it->second;
            if (it == groupOf.end()) {
                nodes.emplace_back();
                nodes[(size_t)id].group = true;
                nodes[(size_t)id].start = body;
                nodes[(size_t)id].type = {type, slot};
                nodes[(size_t)id].which = w.at < list.size() ? list[w.at] : 0;
                groupOf[{body, type}] = id;
            }
            size_t next = w.at + 1;
            while (next < list.size() && known(next)) {
                bool other = false;
                twice[id].insert(unwind::typeAt(m, *w.call->table, list[next], other));
                ++next;
            }
            if (from < 0) while (next < list.size() && list[next] <= 0) ++next;
            if (nodes[(size_t)id].next == kNone && type && next < list.size()) {
                const int to = arrive(from >= 0 ? from : body, {w.call, next}, from);
                if (to != id) nodes[(size_t)id].next = to;
            }
            return id;
        };
        if (e->second.first == End::Catch) return clause(b);
        if (e->second.first == End::Resume && !e->second.second) return kNone;
        if (e->second.first != End::None) {
            Knows k = state[b];
            bool quiet = true;
            for (size_t i = 0; i < e->second.second && quiet; ++i) {
                const Stmt& s = *B[b].st[i];
                quiet = (s.k == SK::Assign || s.k == SK::Store) && (s.def == kRsp || (s.e && valueOf(s.e, k).k != Value::K::Other) || (s.def >= 0 && s.def < 16));
                apply(s, k);
            }
            if (quiet) return e->second.first == End::Resume ? kNone : kGone;
        }
        if (idle(b) && pivot(b)) {
            if (w.at >= list.size()) return kNone;
            const int to = walk(b, list[w.at]);
            if (to == b) return kNone;
            from = b;
            return list[w.at] > 0 && direct(to) ? clause(to) : arrive(to, w, -1);
        }
        const auto it = segmentAt.find(b);
        const int id = it == segmentAt.end() ? (int)nodes.size() : it->second;
        if (it == segmentAt.end()) {
            nodes.emplace_back().start = b;
            segmentAt[b] = id;
            ways[id] = w;
        } else if (list.size() - w.at > ways[id].call->filters.size() - ways[id].at) ways[id] = w;
        return id;
    };

    std::map<const Call*, int> first;
    for (const Call& c : calls) first[&c] = arrive(c.pad, {&c, 0}, -1);
    const auto spread = [&](int id, bool bounded) {
        std::vector<int> seen{nodes[(size_t)id].start};
        std::vector<int> out;
        for (size_t i = 0; i < seen.size() && seen.size() < 4000; ++i) {
            const int b = seen[i];
            if (ends[b].first != End::None) continue;
            if (pivot(b)) { out.push_back(b); continue; }
            for (const int t : B[b].succ) {
                if (std::find(seen.begin(), seen.end(), t) != seen.end()) continue;
                const auto e = ends.find(t);
                if (e == ends.end()) continue;
                if (e->second.first == End::Catch || (pivot(t) && idle(t)) || ((size_t)t < meets.size() && meets[(size_t)t]) || (bounded && segmentAt.count(t))) { out.push_back(t); continue; }
                seen.push_back(t);
            }
        }
        return std::pair(seen, out);
    };
    for (size_t id = 0; id < nodes.size() && nodes.size() < 2000; ++id) {
        if (nodes[id].group) continue;
        const auto [seen, out] = spread((int)id, false);
        for (const int b : out) if (pivot(b) && !idle(b)) { const int n = cutAt(b, B[b].st.size() - 1); ends[n] = {End::None, 0}; state[n] = after[b]; after[n] = after[b]; ends[b] = {End::None, 0}; arrive(n, ways[(int)id], -1); } else arrive(b, ways[(int)id], -1);
    }
    for (size_t id = 0; id < nodes.size(); ++id) {
        if (nodes[id].group) continue;
        const auto [seen, out] = spread((int)id, true);
        nodes[id].blocks = seen;
        for (const int b : out) { const int next = arrive(b, ways[(int)id], -1); if (next != (int)id && next >= 0) { nodes[id].next = next; break; } }
    }
    if (nodes.size() >= 2000) return false;

    {
        std::vector<std::vector<int>> homes(calls.size());
        std::vector<std::pair<VA, int>> spots;
        for (int b = 0; b < (int)B.size(); ++b) for (const auto& s : B[b].st) if (s->ea && (spots.empty() || spots.back() != std::pair(s->ea, b))) spots.push_back({s->ea, b});
        std::sort(spots.begin(), spots.end());
        for (size_t i = 0; i < calls.size(); ++i) {
            for (auto it = std::lower_bound(spots.begin(), spots.end(), std::pair(calls[i].from, -1)); it != spots.end() && it->first < calls[i].to; ++it) homes[i].push_back(it->second);
            std::sort(homes[i].begin(), homes[i].end());
            homes[i].erase(std::unique(homes[i].begin(), homes[i].end()), homes[i].end());
        }
        std::vector<std::vector<int>> flow(B.size());
        for (int b = 0; b < (int)B.size(); ++b) flow[(size_t)b] = B[b].succ;
        for (size_t i = 0; i < calls.size(); ++i)
            for (int n = first[&calls[i]], hop = 0; n >= 0 && hop < 2000; n = nodes[(size_t)n].next, ++hop)
                if (nodes[(size_t)n].group) for (const int b : homes[i]) flow[(size_t)b].push_back(nodes[(size_t)n].start);
        const auto below = [&](int n, int top) { for (int hop = 0; n >= 0 && hop < 2000; n = nodes[(size_t)n].next, ++hop) if (n == top) return true; return false; };
        const auto depthOf = [&](int n) { int d = 0; for (; n >= 0 && d < 2000; n = nodes[(size_t)n].next) ++d; return d; };
        const auto bodyOf = [&](int id) {
            std::vector<int> body{nodes[(size_t)id].start};
            for (size_t i = 0; i < body.size() && body.size() < 4000; ++i) {
                if (std::any_of(B[body[i]].st.begin(), B[body[i]].st.end(), [&](const StmtPtr& s) { return named(*s).compare(0, 15, "__cxa_end_catch") == 0; })) continue;
                for (const int t : B[body[i]].succ) if (std::find(body.begin(), body.end(), t) == body.end()) body.push_back(t);
            }
            return body;
        };
        for (const auto& [id, types] : twice) {
            if (types.empty()) continue;
            const std::vector<int> body = bodyOf(id);
            const int up = nodes[(size_t)id].next;
            int best = kNone, sure = kNone, found = 0;
            for (int n = 0; n < (int)nodes.size(); ++n) {
                if (!nodes[(size_t)n].group || !types.count(nodes[(size_t)n].type.first) || below(n, id) || below(id, n) || (up >= 0 && !below(n, up))) continue;
                ++found;
                best = n;
                for (size_t i = 0; i < calls.size(); ++i)
                    if (!homes[i].empty() && below(first[&calls[i]], n) && std::all_of(homes[i].begin(), homes[i].end(), [&](int b) { return std::find(body.begin(), body.end(), b) != body.end(); }) && (sure < 0 || depthOf(n) > depthOf(sure))) sure = n;
            }
            if (sure >= 0 || found == 1) nodes[(size_t)id].next = sure >= 0 ? sure : best;
        }
        std::vector<int> number;
        std::vector<std::vector<int>> into;
        for (int id = 0; id < (int)nodes.size(); ++id) {
            if (!nodes[(size_t)id].group || nodes[(size_t)id].next != kNone || nodes[(size_t)id].type.first) continue;
            const std::vector<int> body = bodyOf(id);
            const auto inside = [&](int b) { return std::find(body.begin(), body.end(), b) != body.end(); };
            int around = kNone;
            bool known = false;
            for (size_t i = 0; i < calls.size(); ++i) {
                if (homes[i].empty() || !std::all_of(homes[i].begin(), homes[i].end(), inside)) continue;
                int n = first[&calls[i]];
                const auto local = [&](int x) {
                    for (size_t k = 0; k < calls.size(); ++k) if (below(first[&calls[k]], x) && !std::all_of(homes[k].begin(), homes[k].end(), inside)) return false;
                    return true;
                };
                while (n >= 0 && local(n)) n = nodes[(size_t)n].next;
                known = true;
                if (n >= 0 && !below(n, id) && depthOf(n) > depthOf(around)) around = n;
            }
            if (!known) {
                if (number.empty()) {
                    number.assign(B.size(), -1);
                    into.resize(B.size());
                    for (int b = 0; b < (int)B.size(); ++b) for (const int t : flow[(size_t)b]) into[(size_t)t].push_back(b);
                    int count = 0;
                    std::vector<std::pair<int, size_t>> stack{{entry_, 0}};
                    std::vector<char> seen(B.size(), 0);
                    seen[(size_t)entry_] = 1;
                    while (!stack.empty()) {
                        auto& [b, i] = stack.back();
                        if (i < flow[(size_t)b].size()) { const int t = flow[(size_t)b][i++]; if (!std::exchange(seen[(size_t)t], 1)) stack.push_back({t, 0}); }
                        else { number[(size_t)b] = count++; stack.pop_back(); }
                    }
                }
                std::vector<char> before(B.size(), 0), later(B.size(), 0);
                std::vector<int> left;
                const auto flood = [&](std::vector<char>& mark, bool forward) {
                    for (size_t i = 0; i < calls.size(); ++i) if (below(first[&calls[i]], id)) for (const int b : homes[i]) if (!std::exchange(mark[(size_t)b], 1)) left.push_back(b);
                    while (!left.empty()) {
                        const int b = left.back();
                        left.pop_back();
                        if (forward) { for (const int t : flow[(size_t)b]) if (number[(size_t)t] >= 0 && number[(size_t)t] < number[(size_t)b] && !std::exchange(mark[(size_t)t], 1)) left.push_back(t); }
                        else for (const int p : into[(size_t)b]) if (number[(size_t)p] > number[(size_t)b] && !std::exchange(mark[(size_t)p], 1)) left.push_back(p);
                    }
                };
                flood(before, false);
                flood(later, true);
                for (int n = 0; n < (int)nodes.size(); ++n) {
                    if (n == id || below(n, id) || below(id, n)) continue;
                    bool up = false, down = false, mixed = false;
                    for (size_t i = 0; i < calls.size(); ++i) {
                        if (!below(first[&calls[i]], n)) continue;
                        for (const int b : homes[i]) { up |= before[(size_t)b] && !later[(size_t)b]; down |= later[(size_t)b] && !before[(size_t)b]; mixed |= below(first[&calls[i]], id); }
                    }
                    if (up && down && !mixed && depthOf(n) > depthOf(around)) around = n;
                }
            }
            if (around >= 0) nodes[(size_t)id].next = around;
        }
        for (int id = 0; id < (int)nodes.size(); ++id) {
            const Node& x = nodes[(size_t)id];
            if (x.group || std::any_of(calls.begin(), calls.end(), [&](const Call& c) { return first[&c] == id; })) continue;
            std::set<int> sets;
            bool plain = true;
            for (const int b : x.blocks) {
                Knows k = state.count(b) ? state[b] : Knows{};
                const size_t stop = ends[b].first == End::Resume ? ends[b].second : B[b].st.size();
                for (size_t i = 0; i < stop; ++i) {
                    const Stmt& own = *B[b].st[i];
                    plain &= own.k == SK::Branch || own.k == SK::Assign || (own.k == SK::Store && own.dead);
                    if (matters(b, own, k)) sets.insert(own.def);
                    apply(own, k);
                }
            }
            const auto before = [&](int n) { std::vector<int> in; for (int p = 0; p < (int)nodes.size(); ++p) if (nodes[(size_t)p].next == n) in.push_back(p); return in; };
            const std::vector<int> in = before(id);
            if (!plain || in.size() != 1 || !nodes[(size_t)in[0]].group) continue;
            const int last = in[0];
            int top = last;
            std::vector<int> team{last};
            for (int hop = 0; hop < 256; ++hop) {
                const std::vector<int> up = before(top);
                if (up.size() != 1 || !nodes[(size_t)up[0]].group || std::any_of(calls.begin(), calls.end(), [&](const Call& c) { return first[&c] == top; })) break;
                team.push_back(top = up[0]);
            }
            const bool safe = std::none_of(team.begin(), team.end(), [&](int n) { return std::any_of(sets.begin(), sets.end(), [&](int loc) { return needed(-1 - nodes[(size_t)n].start, loc); }); });
            if (!safe) continue;
            for (int n = 0; n < (int)nodes.size(); ++n) if (n != id && nodes[(size_t)n].next == top) nodes[(size_t)n].next = id;
            for (auto& [c, n] : first) if (n == top) n = id;
            const int out = nodes[(size_t)id].next;
            nodes[(size_t)last].next = out;
            nodes[(size_t)id].next = top;
        }
    }
    for (const Call& c : calls) {
        std::vector<char> been(nodes.size(), 0);
        for (int n = first[&c]; n >= 0 && !std::exchange(been[(size_t)n], 1); n = nodes[(size_t)n].next) nodes[(size_t)n].ranges.push_back({(u32)img.vaToRVA(c.from), (u32)img.vaToRVA(c.to)});
    }

    std::vector<int> depth(nodes.size(), 0), order;
    for (size_t id = 0; id < nodes.size(); ++id) {
        for (int n = nodes[id].next, hop = 0; n >= 0 && hop < 2000; n = nodes[(size_t)n].next, ++hop) ++depth[id];
        if (!nodes[id].ranges.empty() && (nodes[id].group || unwinds_)) order.push_back((int)id);
    }
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) { return depth[(size_t)a] > depth[(size_t)b]; });
    const auto merged = [&](int id) {
        auto r = nodes[(size_t)id].ranges;
        std::sort(r.begin(), r.end());
        r.erase(std::unique(r.begin(), r.end()), r.end());
        return r;
    };
    std::vector<int> beside(nodes.size());
    {
        std::vector<int> sorted;
        std::vector<char> placed(nodes.size(), 0);
        for (const int id : order) {
            if (std::exchange(placed[(size_t)id], 1)) continue;
            sorted.push_back(id);
            beside[(size_t)id] = id + 1;
            for (int n = id; nodes[(size_t)n].group;) {
                const int next = nodes[(size_t)n].next;
                if (next < 0 || !nodes[(size_t)n].type.first || !nodes[(size_t)next].group || placed[(size_t)next] || std::find(order.begin(), order.end(), next) == order.end() || merged(n) != merged(next)) break;
                placed[(size_t)next] = 1;
                beside[(size_t)next] = id + 1;
                sorted.push_back(next);
                n = next;
            }
        }
        order = std::move(sorted);
    }
    std::map<int, std::vector<int>> trapsOf;
    const auto typeName = [&](VA type, bool slot) -> std::string {
        if (!type) return "...";
        if (!(type - img.imageBase() < img.imageSize())) type = type - img.storedAddress(img.imageBase()) + img.imageBase();
        std::string n;
        if (slot) {
            if (const char* import = img.importAt(type)) n = import;
            else if (const u8* at = img.vaInImage(type, (u64)ptr) ? img.ptrFromVA(type) : nullptr) {
                u64 v = 0;
                std::memcpy(&v, at, (size_t)ptr);
                if (v) n = prog.nameForVA(v - img.storedAddress(img.imageBase()) + img.imageBase());
            }
        } else n = prog.nameForVA(type);
        return thrownType(n);
    };
    const auto wipe = [&](int b) {
        Knows k = state.count(b) ? state[b] : Knows{};
        for (auto& s : B[b].st) {
            const bool ours = s->k == SK::Store && s->e && (valueOf(s->e, k).k == Value::K::Thrown || valueOf(s->e, k).k == Value::K::Which);
            apply(*s, k);
            if (ours) s->dead = true;
        }
    };
    for (const auto& [b, k] : state) wipe(b);
    std::map<int, int> heldAt;
    for (const int id : order) {
        const Node x = nodes[(size_t)id];
        auto ranges = x.ranges;
        std::sort(ranges.begin(), ranges.end());
        std::vector<std::pair<u32, u32>> whole;
        for (const auto& r : ranges) if (!whole.empty() && r.first <= whole.back().second) whole.back().second = std::max(whole.back().second, r.second); else whole.push_back(r);
        const auto add = [&](int handler) -> Trap& {
            auto& g = padGuards_.emplace_back(std::make_unique<analysis::Guard>());
            g->cpp = true;
            g->block = (u32)beside[(size_t)id];
            g->ranges = whole;
            trapsOf[id].push_back((int)traps.size());
            Trap& t = traps.emplace_back();
            t.guard = g.get();
            t.handler = handler;
            return t;
        };
        if (x.group) {
            const auto [type, slot] = x.type;
            int body = x.start, core = body;
            for (int hop = 0; hop < 4 && (!ends.count(core) || ends[core].first != End::Catch) && !B[core].succ.empty(); ++hop) core = B[core].succ[0];
            const auto [it, fresh] = heldAt.try_emplace(core, 0);
            if (fresh) {
                it->second = nLocs_++;
                for (int hop = 0, b = core; hop < 4; ++hop) {
                    for (auto& c : B[b].st) {
                        if (endOf(*c) != End::Catch) continue;
                        auto to = stmt(SK::Assign, c->ea);
                        to->def = kRax;
                        to->e = mkVar(it->second, ptr);
                        c = std::move(to);
                    }
                    if (B[b].succ.size() != 1) break;
                    b = B[b].succ[0];
                }
            }
            const int p = newBlock(B[body].start);
            B[p].term = T::Next;
            auto s = stmt(SK::Assign, B[body].start);
            s->def = it->second;
            s->e = mkIntrin("__caught", {}, ptr);
            B[p].st.push_back(std::move(s));
            if (x.which > 0 && state.count(body))
                for (const auto& [key, v] : state[body].at) {
                    if (key >= 0 || v.k != Value::K::Which) continue;
                    auto set = stmt(SK::Assign, B[body].start);
                    set->def = (int)(-1 - key);
                    set->e = mkConst((u64)(x.which + v.by), 8);
                    B[p].st.push_back(std::move(set));
                }
            link(p, body);
            add(p).what = typeName(type, slot);
            continue;
        }
        const std::map<int, std::pair<End, size_t>> stops = ends;
        bool acts = false;
        for (const int b : x.blocks) {
            const auto& [e, i] = stops.at(b);
            Knows now = state.count(b) ? state[b] : Knows{};
            for (size_t k = 0; k < (e == End::Resume ? i : B[b].st.size()); ++k) {
                const Stmt& s = *B[b].st[k];
                const bool counts = matters(b, s, now);
                apply(s, now);
                acts |= !s.dead && (counts || (s.k == SK::Call && named(s).compare(0, 15, "__cxa_end_catch") != 0) || s.k == SK::Asm || (s.k == SK::Store && !(s.addr && keyOf(s.addr) && (keyOf(s.addr) >> 40) == kRsp + 1 && !x64)));
            }
        }
        if (!acts) continue;
        const auto to = copyBlocks(x.blocks);
        for (const auto& [b, n] : to) {
            Block& y = B[n];
            y.clean = true;
            const auto& [e, i] = stops.at(b);
            {
                Knows k = state.count(b) ? state[b] : Knows{};
                for (auto& s : y.st) {
                    const Value v = s->k == SK::Assign && s->def >= 0 && s->def < 16 ? valueOf(s->e, k) : Value{};
                    apply(*s, k);
                    if (v.k == Value::K::Thrown || v.k == Value::K::Which) s->dead = true;
                }
            }
            const auto close = [&] {
                for (const int t : y.succ) if (const auto it = std::find(B[t].pred.begin(), B[t].pred.end(), n); it != B[t].pred.end()) B[t].pred.erase(it);
                y.succ.clear();
                y.cases.clear();
                y.other = -1;
                y.st.push_back(resumeStmt());
                y.term = T::Stop;
                y.resumes = true;
            };
            if (e == End::Resume) { y.st.resize(i); close(); std::erase_if(y.st, [](const StmtPtr& s) { return s->dead; }); continue; }
            if (e == End::Terminate) continue;
            if (pivot(b)) { y.st.pop_back(); close(); continue; }
            if (y.succ.size() == 1 && !to.count(B[b].succ[0])) { if (y.term == T::Branch) y.st.pop_back(); close(); continue; }
            for (size_t k = 0; k < y.succ.size(); ++k) {
                if (to.count(B[b].succ[k])) continue;
                const int stop = newBlock(B[b].start);
                B[stop].clean = B[stop].resumes = true;
                B[stop].st.push_back(resumeStmt());
                B[stop].term = T::Stop;
                Block& z = B[n];
                const int was = z.succ[k];
                if (const auto it = std::find(B[was].pred.begin(), B[was].pred.end(), n); it != B[was].pred.end()) B[was].pred.erase(it);
                z.succ[k] = stop;
                for (auto& c : z.cases) if (c.second == was) c.second = stop;
                if (z.other == was) z.other = stop;
                B[stop].pred.push_back(n);
                padStops_.push_back({stop, (int)traps.size()});
            }
        }
        for (const auto& [b, n] : to) padStops_.push_back({n, (int)traps.size()});
        Trap& t = add(to.at(x.start));
        const_cast<analysis::Guard*>(t.guard)->cleanup = true;
    }
    for (const auto& [id, mine] : trapsOf)
        for (int n = nodes[(size_t)id].next, hop = 0; n >= 0 && hop < 2000; n = nodes[(size_t)n].next, ++hop)
            if (beside[(size_t)n] == beside[(size_t)id]) continue;
            else if (const auto it = trapsOf.find(n); it != trapsOf.end()) for (const int g : mine) traps[(size_t)g].around.insert(traps[(size_t)g].around.end(), it->second.begin(), it->second.end());
    if (traps.empty()) return false;
    for (int b = 0; b < (int)B.size(); ++b)
        for (size_t i = 0; i < B[b].st.size();) {
            if (named(*B[b].st[i]).compare(0, 15, "__cxa_end_catch") != 0) { ++i; continue; }
            B[b].st.erase(B[b].st.begin() + (ptrdiff_t)i);
            padCloses_.push_back(b);
            B[b].closes = true;
        }
    return true;
}

}
