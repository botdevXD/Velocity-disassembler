#include "analysis/Rtti.h"
#include "core/Demangle.h"
#include <algorithm>
#include <atomic>
#include <bit>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <map>
#include <set>
#include <string_view>
#include <unordered_map>
#if defined(_M_X64) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define VELOCITY_DISM_SSE2
#endif

namespace velocity_dism::analysis {

const char* noteText(RttiField::Note note) {
    static const char* const kText[RttiField::Notes] = {
        "", "reference to RTTI's vftable", "internal runtime reference", "type descriptor name",
        "signature", "offset of this vtable in complete class (from top)", "offset of constructor displacement", "reference to type description",
        "reference to hierarchy description", "reference to object's base",
        "signature", "attributes", "# of items in the array of base classes", "reference to the array of base classes",
        "", "",
        "reference to type description", "# of sub elements within base class array", "member displacement", "vftable displacement", "displacement within vftable",
        "base class attributes", "reference to class hierarchy descriptor",
        "attributes", "destructor of the exception object", "forward compatibility handler", "array of catchable types",
        "# of catchable types", "",
        "properties", "reference to type description", "member displacement", "vftable displacement", "displacement within vftable", "size of the type", "copy constructor",
    };
    return kText[note];
}

namespace {

struct Names {
    std::string_view s;
    size_t           i = 0;
    int              depth = 0;

    char at(size_t k = 0) const { return i + k < s.size() ? s[i + k] : 0; }
    bool eat(std::string_view t) { if (s.compare(i, t.size(), t) != 0) return false; i += t.size(); return true; }
    bool word() {
        const size_t e = s.find('@', i);
        if (e == std::string_view::npos || e == i) return false;
        i = e + 1;
        return true;
    }
    bool number() {
        eat("?");
        if (at() >= '0' && at() <= '9') { ++i; return true; }
        while (at() >= 'A' && at() <= 'P') ++i;
        return eat("@");
    }
    bool symbol() {
        if (!eat("?")) return false;
        if (!name(nullptr)) return false;
        const char k = at();
        if (k >= '0' && k <= '4') { ++i; if (!type()) return false; while (at() == 'E' || at() == 'F' || at() == 'I') ++i; ++i; return i <= s.size(); }
        if (k == 'Y' || k == 'Z' || (k >= 'A' && k <= 'X')) {
            ++i;
            const bool member = k < 'Y' && k != 'C' && k != 'D' && k != 'K' && k != 'L' && k != 'S' && k != 'T';
            return function(member);
        }
        return false;
    }
    bool piece() {
        if (at() >= '0' && at() <= '9') { ++i; return true; }
        if (eat("?$")) return word() && arguments();
        if (at() == '?' && at(1) == 'A') return word();
        if (at() == '?' && at(1) == '?') {
            i += 1;
            return symbol();
        }
        if (at() == '?') {
            ++i;
            if (at(0) == '?') return false;
            if (!number()) return false;
            return at() != '?' || symbol();
        }
        return word();
    }
    bool name(std::vector<std::string>* pieces) {
        if (++depth > 60) return false;
        while (at() != '@') {
            const size_t from = i;
            if (i >= s.size() || !piece()) return false;
            if (pieces) pieces->push_back(std::string(s.substr(from, i - from)));
        }
        ++i;
        --depth;
        return true;
    }
    bool arguments() {
        if (++depth > 60) return false;
        while (!eat("@")) {
            if (i >= s.size()) return false;
            if (eat("$$$V") || eat("$$V") || eat("$$Z") || eat("$S")) continue;
            if (eat("$0")) { if (!number()) return false; continue; }
            if (eat("$1") || eat("$E")) { if (eat("@")) continue; if (!symbol()) return false; continue; }
            if (eat("$M")) { if (!type()) return false; continue; }
            if (eat("$D") || eat("$Q")) { if (!number()) return false; continue; }
            if (eat("$F") || eat("$G")) { if (!number() || !number()) return false; continue; }
            if (!type()) return false;
        }
        --depth;
        return true;
    }
    void modifiers() { while (at() == 'E' || at() == 'F' || at() == 'I') ++i; }
    bool function(bool member) {
        if (member) {
            modifiers();
            while (at() == 'G' || at() == 'H') ++i;
            if (at() < 'A' || at() > 'D') return false;
            ++i;
        }
        if (at() < 'A' || at() > 'Z') return false;
        ++i;
        if (!eat("@") && !type()) return false;
        if (!eat("X")) {
            for (;;) {
                if (eat("@")) break;
                if (eat("Z")) break;
                if (i >= s.size() || !type()) return false;
            }
        }
        return eat("Z") || eat("_E");
    }
    bool pointee() {
        modifiers();
        if (eat("6")) return function(false);
        if (eat("8")) return name(nullptr) && function(true);
        const char c = at();
        if (c >= 'A' && c <= 'D') { ++i; return type(); }
        if (c >= 'Q' && c <= 'T') { ++i; return name(nullptr) && type(); }
        return false;
    }
    bool type() {
        if (depth > 60) return false;
        const char c = at();
        if (c >= '0' && c <= '9') { ++i; return true; }
        if (eat("$$Q") || eat("$$R")) return pointee();
        if (eat("$$A")) return eat("6") ? function(false) : eat("8") && eat("@") && eat("@") && function(true);
        if (eat("$$B")) return type();
        if (eat("$$C")) { modifiers(); ++i; return type(); }
        if (eat("$$T")) return true;
        if (c == '?') { ++i; modifiers(); if (at() < 'A' || at() > 'D') return false; ++i; return type(); }
        if (c == 'A' || c == 'B' || (c >= 'P' && c <= 'S')) { ++i; return pointee(); }
        if (c == 'T' || c == 'U' || c == 'V') { ++i; return name(nullptr); }
        if (c == 'W') { i += 2; return name(nullptr); }
        if (c == 'Y') {
            ++i;
            const size_t from = i;
            if (!number()) return false;
            int n = s[from] >= '0' && s[from] <= '9' ? s[from] - '0' + 1 : 0;
            for (size_t k = from; !n && k + 1 < i; ++k) n = n * 16 + s[k] - 'A';
            for (int k = 0; k < n; ++k) if (!number()) return false;
            return type();
        }
        if (c == '_') { i += 2; return i <= s.size(); }
        if ((c >= 'C' && c <= 'O') || c == 'X') { ++i; return true; }
        return false;
    }
};

bool piecesOf(std::string_view cls, std::vector<std::string>& out, std::vector<std::string>& seen) {
    Names n{cls};
    std::vector<std::string> raw;
    if (!n.name(&raw) || n.i != cls.size()) return false;
    for (const std::string& p : raw) {
        if (p.size() == 1) {
            const size_t k = (size_t)(p[0] - '0');
            if (k >= seen.size()) return false;
            out.push_back(seen[k]);
            continue;
        }
        if (p[0] == '?' && p[1] != '$' && p[1] != 'A') return false;
        out.push_back(p);
        if (seen.size() < 10 && std::find(seen.begin(), seen.end(), p) == seen.end()) seen.push_back(p);
    }
    return true;
}

std::string pathText(std::string_view cls, const std::vector<std::string_view>& path) {
    std::string plain;
    for (const auto p : path) plain += p;
    if (path.empty()) return plain;
    std::vector<std::string> own, seen;
    if (!piecesOf(cls, own, seen)) return plain;
    std::string out;
    for (const auto p : path) {
        std::vector<std::string> parts, inner;
        if (!piecesOf(p, parts, inner)) return plain;
        for (const std::string& x : parts) {
            const auto it = std::find(seen.begin(), seen.end(), x);
            if (it != seen.end()) { out += (char)('0' + (it - seen.begin())); continue; }
            out += x;
            if (seen.size() < 10) seen.push_back(x);
        }
        out += '@';
    }
    return out;
}

std::string numberText(i64 v) {
    std::string s;
    if (v < 0) { s = "?"; v = -v; }
    if (v == 0) return s + "A@";
    if (v <= 10) return s + (char)('0' + v - 1);
    std::string d;
    for (; v; v >>= 4) d.insert(d.begin(), (char)('A' + (v & 15)));
    return s + d + "@";
}

std::string join(std::initializer_list<std::string_view> parts) {
    size_t n = 0;
    for (const auto p : parts) n += p.size();
    std::string s;
    s.reserve(n);
    for (const auto p : parts) s += p;
    return s;
}

struct Bits {
    std::vector<std::atomic<u64>> w;
    explicit Bits(size_t bytes) : w(bytes / 256 + 1) {}
    void set(u32 rva) { w[rva >> 8].fetch_or(1ull << (rva >> 2 & 63), std::memory_order_relaxed); }
    bool has(u32 rva) const { return !(rva & 3) && w[rva >> 8].load(std::memory_order_relaxed) >> (rva >> 2 & 63) & 1; }
};

struct Base {
    u32 at = 0, type = 0, contained = 0, attributes = 0;
    i32 mdisp = 0, pdisp = 0, vdisp = 0;
};

}

struct RttiSearch::Finder {
    const Image& img;
    ThreadPool&  pool;
    const u8*    mem;
    u32          size;
    bool         x64;
    u32          ptr;
    u64          stored;
    std::vector<std::pair<u32, u32>> ranges;
    Rtti         out;

    std::unordered_map<u32, std::string_view>  types;
    std::map<u32, std::vector<Base>>           hierarchies;
    std::map<u32, std::pair<u32, u32>>         arrays;
    std::unordered_map<u32, std::vector<std::pair<u32, u32>>> locators;
    Bits                                       polymorphic, classes;

    Finder(const Image& i, ThreadPool& p) : img(i), pool(p), mem(i.imageData()), size((u32)i.imageSize()), x64(i.is64()), ptr(x64 ? 8 : 4), stored(i.storedAddress(i.imageBase())), polymorphic(size), classes(size) {
        for (const auto& s : img.sections()) {
            const u32 from = ((u32)s.rva + 3) & ~3u, to = (u32)std::min<u64>((u64)s.rva + (s.virtualSize ? std::min(s.rawSize, s.virtualSize) : s.rawSize), size);
            for (u32 a = from; a < to; a += kChunk) ranges.push_back({a, std::min(to, a + kChunk)});
        }
    }
    static constexpr u32 kChunk = 1u << 20;

    template <class T> T get(u32 at) const { T v; std::memcpy(&v, mem + at, sizeof v); return v; }
    bool fits(u32 at, u64 n) const { return at && (u64)at + n <= size; }

    u32 pointer(u32 at) const {
        if (!fits(at, ptr)) return 0;
        const u64 v = x64 ? get<u64>(at) : get<u32>(at);
        if (v < stored || v - stored >= size) return 0;
        if (img.exactPointers() && !std::binary_search(img.relocs().begin(), img.relocs().end(), at)) return 0;
        return (u32)(v - stored);
    }
    u32 ref(u32 at) const {
        if (!x64) return pointer(at);
        const u32 v = get<u32>(at);
        return v < size ? v : 0;
    }
    bool code(u32 rva) const { return rva && img.isExecutableVA(img.rvaToVA(rva)); }

    size_t typeName(u32 type) const {
        const u32 at = type + 2 * ptr;
        if (type & 3 || !fits(type, 2ull * ptr + 3) || mem[at] != '.') return 0;
        size_t n = 1;
        while (at + n < size && n < 4096 && mem[at + n] > 0x20 && mem[at + n] < 0x7F) ++n;
        return n >= 2 && at + n < size && !mem[at + n] ? n : 0;
    }
    bool classType(u32 type) const { return type < size && classes.has(type); }
    bool classNamed(u32 type) const {
        const size_t n = typeName(type);
        const u8* s = mem + type + 2 * ptr;
        return n > 6 && s[1] == '?' && s[2] == 'A' && (s[3] == 'V' || s[3] == 'U' || s[3] == 'T') && s[n - 1] == '@' && s[n - 2] == '@';
    }
    bool hierarchy(u32 at, u32 type) const {
        if (at & 3 || !fits(at, 16) || get<u32>(at) || get<u32>(at + 4) > 7) return false;
        const u32 n = get<u32>(at + 8), list = ref(at + 12);
        if (!n || n > 4096 || list & 3 || !fits(list, 4ull * n)) return false;
        const u32 self = ref(list);
        return !(self & 3) && fits(self, 24) && get<u32>(self + 4) == n - 1 && (!type || ref(self) == type) && classType(ref(self));
    }
    bool locator(u32 at) const {
        if (!fits(at, x64 ? 24 : 20)) return false;
        if (x64 ? get<u32>(at) != 1 || get<u32>(at + 20) != at : get<u32>(at) != 0) return false;
        if (get<u32>(at + 4) & 3 || get<u32>(at + 4) > 0x4000000) return false;
        const u32 type = ref(at + 12);
        return type && classType(type) && hierarchy(ref(at + 16), type);
    }
    bool catchable(u32 at) const {
        if (!fits(at, 28) || get<u32>(at) > 0x1F) return false;
        const i32 m = get<i32>(at + 8), p = get<i32>(at + 12), v = get<i32>(at + 16), n = get<i32>(at + 20);
        if (n <= 0 || n > 0x1000000 || m < 0 || m > 0x1000000 || p < -1 || p > 0x1000000 || v < 0 || v > 0x100000) return false;
        const u32 type = ref(at + 4);
        if (!type || !typeName(type)) return false;
        return get<u32>(at + 24) == 0 || code(ref(at + 24));
    }

    template <class F> std::vector<u32> scan(F&& hit) {
        std::vector<std::vector<u32>> parts(ranges.size());
        pool.parallelFor(0, ranges.size(), [&](size_t i) {
            for (u32 a = ranges[i].first; a + 4 <= ranges[i].second; a += 4) if (hit(a)) parts[i].push_back(a);
        });
        std::vector<u32> all;
        for (const auto& p : parts) all.insert(all.end(), p.begin(), p.end());
        std::sort(all.begin(), all.end());
        all.erase(std::unique(all.begin(), all.end()), all.end());
        return all;
    }

    void field(Rtti& to, u32 rva, RttiField::Note note, bool isRef = false, bool start = false, u32 bytes = 4) const {
        to.fields.push_back({rva, (u8)bytes, note, isRef && rva && (x64 && bytes == 4), start});
    }
    void field(u32 rva, RttiField::Note note, bool isRef = false, bool start = false, u32 bytes = 4) { field(out, rva, note, isRef, start, bytes); }

    std::vector<std::vector<u32>> perRange() const { return std::vector<std::vector<u32>>(ranges.size()); }
    static std::vector<u32> joined(const std::vector<std::vector<u32>>& parts) {
        std::vector<u32> all;
        for (const auto& p : parts) all.insert(all.end(), p.begin(), p.end());
        std::sort(all.begin(), all.end());
        all.erase(std::unique(all.begin(), all.end()), all.end());
        return all;
    }
    template <class F> std::vector<u32> only(const std::vector<u32>& list, F&& hit) {
        std::vector<char> good(list.size(), 0);
        pool.parallelWork(0, list.size(), 1024, [&](size_t i, unsigned) { good[i] = hit(list[i]); });
        std::vector<u32> kept;
        for (size_t i = 0; i < list.size(); ++i) if (good[i]) kept.push_back(list[i]);
        return kept;
    }

    template <class F> void smallOrNamed(u32 from, u32 to, F&& hit) const {
        const u32 named = 2 * ptr;
        u32 a = from;
#ifdef VELOCITY_DISM_SSE2
        const __m128i none = _mm_setzero_si128(), one = _mm_set1_epi32(-1), low = _mm_set1_epi32(0xFFFFFF), text = _mm_set1_epi32('.' | '?' << 8 | 'A' << 16);
        const auto load = [&](u32 at) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(mem + at)); };
        for (; (u64)a + 16 <= to && (u64)a + named + 16 <= size; a += 16) {
            const __m128i v = load(a);
            const __m128i small = _mm_or_si128(_mm_cmpeq_epi32(v, none), _mm_cmpeq_epi32(_mm_srli_epi32(_mm_add_epi32(v, one), 8), none));
            const __m128i name = _mm_cmpeq_epi32(_mm_and_si128(load(a + named), low), text);
            for (int m = _mm_movemask_ps(_mm_castsi128_ps(_mm_or_si128(small, name))); m; m &= m - 1) hit(a + 4 * std::countr_zero((unsigned)m));
        }
#endif
        for (; a + 4 <= to; a += 4) {
            const bool name = a + (u64)named + 4 <= size && get<u32>(a + named) << 8 == ('.' | '?' << 8 | 'A' << 16) << 8;
            if (name || get<u32>(a) <= 256) hit(a);
        }
    }

    template <class T, class F> void each(const std::vector<T>& list, F&& make) {
        for (const T& x : list) make(x, out);
    }
    void addType(u32 type) {
        const size_t n = typeName(type);
        if (!n || !types.emplace(type, std::string_view((const char*)mem + type + 2 * ptr, n)).second) return;
        field(type, RttiField::TypeTable, true, true, ptr);
        field(type + ptr, RttiField::TypeSpare, false, false, ptr);
        field(type + 2 * ptr, RttiField::TypeName, false, false, 0);
        out.names.push_back({type, join({"??_R0", types[type].substr(1), "@8"})});
    }
    std::string_view className(u32 type) const {
        const auto it = types.find(type);
        return it == types.end() ? std::string_view() : it->second.substr(4);
    }

    void addHierarchy(u32 first) {
        std::vector<u32> todo{first};
        while (!todo.empty()) {
            const u32 at = todo.back();
            todo.pop_back();
            if (hierarchies.count(at) || !hierarchy(at, 0)) continue;
            const u32 n = get<u32>(at + 8), list = ref(at + 12);
            std::vector<Base> bases;
            for (u32 i = 0; i < n; ++i) {
                const u32 b = ref(list + 4 * i);
                if (b & 3 || !fits(b, 24) || !classType(ref(b)) || get<u32>(b + 4) >= n - i) break;
                bases.push_back({b, ref(b), get<u32>(b + 4), get<u32>(b + 20), get<i32>(b + 8), get<i32>(b + 12), get<i32>(b + 16)});
                if (bases.back().attributes & 0x40 && fits(b, 28))
                    if (const u32 more = ref(b + 24); more && !hierarchies.count(more)) todo.push_back(more);
            }
            for (const Base& b : bases) addType(b.type);
            if (bases.size() == n) arrays[list] = {n, bases[0].type};
            hierarchies.emplace(at, std::move(bases));
        }
    }

    bool isPolymorphic(const std::vector<Base>& t, size_t i) const {
        if (t[i].attributes & 0x20) return false;
        for (size_t k = i; k <= i + t[i].contained && k < t.size(); ++k) if (polymorphic.has(t[k].type)) return true;
        return false;
    }

    bool offsetsHave(u32 type, u32 offset) const {
        const auto it = locators.find(type);
        if (it == locators.end()) return false;
        for (const auto& l : it->second) if (l.first == offset) return true;
        return false;
    }

    struct Path {
        std::vector<u32> names, virtuals;
        u32 next = 0;
        size_t node = 0;
    };

    std::vector<Path> pathsOf(const std::vector<Base>& t, size_t i, int depth = 0) const {
        std::vector<Path> all;
        if (depth > 64 || !isPolymorphic(t, i)) return all;
        std::vector<size_t> direct;
        for (size_t k = i + 1; k <= i + t[i].contained && k < t.size(); k += t[k].contained + 1) direct.push_back(k);
        bool shares = false, over = false;
        for (size_t k : direct) if (isPolymorphic(t, k)) (t[k].attributes & 0x10 ? over : shares) = true;
        if (!shares && (!over || offsetsHave(t[i].type, 0))) { Path p; p.node = i; p.next = t[i].type; all.push_back(p); }
        std::vector<u32> seen;
        for (size_t k : direct) {
            const bool virt = (t[k].attributes & 0x10) != 0;
            if (virt && std::find(seen.begin(), seen.end(), t[k].type) != seen.end()) continue;
            for (Path p : pathsOf(t, k, depth + 1)) {
                if (std::any_of(p.virtuals.begin(), p.virtuals.end(), [&](u32 v) { return std::find(seen.begin(), seen.end(), v) != seen.end(); })) continue;
                if (p.names.empty() || p.names.back() != t[k].type) p.next = t[k].type;
                if (virt) p.virtuals.push_back(t[k].type);
                all.push_back(std::move(p));
            }
            if (virt) seen.push_back(t[k].type);
            for (size_t m = k + 1; m <= k + t[k].contained && m < t.size(); ++m) if (t[m].attributes & 0x10) seen.push_back(t[m].type);
        }
        for (bool changed = true; changed;) {
            changed = false;
            std::map<std::vector<u32>, std::vector<size_t>> same;
            for (size_t k = 0; k < all.size(); ++k) same[all[k].names].push_back(k);
            for (const auto& [names, which] : same) {
                if (which.size() < 2) continue;
                for (size_t k : which) if (all[k].next) { all[k].names.push_back(all[k].next); all[k].next = 0; changed = true; }
            }
        }
        return all;
    }

    struct Match {
        std::vector<std::pair<u32, Path>> found;
        std::vector<Path> open;
        std::vector<u32>  left;
    };
    Match matchTables(u32 type, const std::vector<Base>& t) const {
        Match m;
        for (const auto& l : locators.at(type)) m.left.push_back(l.first);
        std::sort(m.left.begin(), m.left.end());
        m.left.erase(std::unique(m.left.begin(), m.left.end()), m.left.end());
        for (Path& p : pathsOf(t, 0)) {
            const Base& b = t[p.node];
            const auto it = b.pdisp == -1 ? std::find(m.left.begin(), m.left.end(), (u32)b.mdisp) : m.left.end();
            if (it != m.left.end() && p.virtuals.empty()) { m.found.push_back({*it, std::move(p)}); m.left.erase(it); }
            else if (!p.virtuals.empty()) m.open.push_back(std::move(p));
        }
        return m;
    }

    std::unordered_map<u32, std::string> tablePaths(u32 type, const std::vector<Base>& t) const {
        std::unordered_map<u32, std::string> found;
        const std::string_view cls = className(type);
        const auto text = [&](const Path& p) {
            std::vector<std::string_view> path;
            for (u32 n : p.names) path.push_back(className(n));
            return pathText(cls, path);
        };
        Match m = matchTables(type, t);
        auto& [matched, open, left] = m;
        for (const auto& [offset, p] : matched) found.emplace(offset, text(p));
        std::stable_sort(open.begin(), open.end(), [&](const Path& a, const Path& b) {
            const Base &x = t[a.node], &y = t[b.node];
            return std::pair(x.vdisp, x.mdisp) < std::pair(y.vdisp, y.mdisp);
        });
        for (size_t k = 0; k < left.size(); ++k) {
            if (left.size() == open.size()) { found.emplace(left[k], text(open[k])); continue; }
            Path p;
            for (size_t n = 1; n < t.size(); ++n) if (t[n].pdisp == -1 && left[k] && t[n].mdisp == (i32)left[k]) { p.names = {t[n].type}; break; }
            found.emplace(left[k], text(p));
        }
        return found;
    }

    void learnPolymorphic() {
        for (const auto& [type, list] : locators) polymorphic.set(type);
        for (const auto& [type, list] : locators)
            for (const auto& [offset, at] : list) {
                const auto h = hierarchies.find(ref(at + 16));
                if (h == hierarchies.end() || (h->second[0].attributes & 0x20)) continue;
                const auto& t = h->second;
                size_t last = 0;
                bool known = false;
                for (size_t k = 1; k < t.size(); ++k)
                    if (t[k].pdisp == -1 && t[k].mdisp == (i32)offset && !(t[k].attributes & 0x30)) { last = k; known = known || polymorphic.has(t[k].type); }
                if (last && !known) polymorphic.set(t[last].type);
            }
        bool more = true;
        for (int round = 0; round < 8 && more; ++round) {
            more = false;
            for (const auto& [type, list] : locators) {
                const auto h = hierarchies.find(ref(list[0].second + 16));
                if (h == hierarchies.end()) continue;
                std::set<u32> unknown;
                const auto& t = h->second;
                for (size_t k = 1; k < t.size(); ++k) if (t[k].attributes & 0x10 && !(t[k].attributes & 0x20) && !isPolymorphic(t, k)) unknown.insert(t[k].type);
                if (unknown.empty()) continue;
                const Match m = matchTables(type, t);
                if (m.left.size() != m.open.size() + unknown.size()) continue;
                for (u32 u : unknown) polymorphic.set(u);
                more = true;
            }
        }
    }

    void nameClasses() {
        std::vector<std::pair<u32, const std::vector<Base>*>> all;
        for (const auto& [at, bases] : hierarchies) all.push_back({at, &bases});
        each(all, [&](const auto& h, Rtti& to) {
            const auto& [at, bases] = h;
            field(to, at, RttiField::HierSignature, false, true);
            field(to, at + 4, RttiField::HierAttributes);
            field(to, at + 8, RttiField::HierCount);
            field(to, at + 12, RttiField::HierArray, true);
            if (!bases->empty()) to.names.push_back({at, join({"??_R3", className((*bases)[0].type), "8"})});
        });
        out.classes = hierarchies.size();
        const std::vector<std::pair<u32, std::pair<u32, u32>>> lists(arrays.begin(), arrays.end());
        each(lists, [&](const auto& a, Rtti& to) {
            const u32 list = a.first, n = a.second.first;
            for (u32 i = 0; i < n; ++i) field(to, list + 4 * i, RttiField::BaseItem, true, i == 0);
            if (fits(list + 4 * n, 4) && !get<u32>(list + 4 * n)) field(to, list + 4 * n, RttiField::BaseEnd);
            to.names.push_back({list, join({"??_R2", className(a.second.second), "8"})});
        });
        Bits done(size);
        std::vector<const Base*> parents;
        for (const auto& [at, bases] : hierarchies)
            for (const Base& b : bases) if (!done.has(b.at)) { done.set(b.at); parents.push_back(&b); }
        each(parents, [&](const Base* p, Rtti& to) {
            const Base& b = *p;
            static constexpr RttiField::Note kNotes[] = {RttiField::BaseType, RttiField::BaseContained, RttiField::BaseMember, RttiField::BaseTable, RttiField::BaseInTable, RttiField::BaseAttributes};
            for (u32 i = 0; i < 6; ++i) field(to, b.at + 4 * i, kNotes[i], i == 0, i == 0);
            if (b.attributes & 0x40 && fits(b.at, 28)) field(to, b.at + 24, RttiField::BaseHierarchy, true);
            to.names.push_back({b.at, join({"??_R1", numberText(b.mdisp), numberText(b.pdisp), numberText(b.vdisp), numberText(b.attributes), className(b.type), "8"})});
        });
    }

    void nameTables(const std::vector<u32>& slots) {
        std::vector<std::pair<u32, u32>> of;
        for (u32 s : slots) of.push_back({pointer(s), s});
        std::sort(of.begin(), of.end());
        std::vector<std::pair<u32, const std::vector<std::pair<u32, u32>>*>> all;
        for (const auto& [type, list] : locators) all.push_back({type, &list});
        each(all, [&](const auto& l, Rtti& to) {
            const u32 type = l.first;
            const auto& list = *l.second;
            const auto h = hierarchies.find(ref(list[0].second + 16));
            if (h == hierarchies.end() || h->second.empty()) return;
            const auto paths = tablePaths(type, h->second);
            for (const auto& [offset, at] : list) {
                const std::string tail = join({className(type), "6B", paths.at(offset), "@"});
                to.names.push_back({at, join({"??_R4", tail})});
                static constexpr RttiField::Note kNotes[] = {RttiField::LocSignature, RttiField::LocOffset, RttiField::LocCtor, RttiField::LocType, RttiField::LocHierarchy, RttiField::LocSelf};
                for (u32 i = 0; i < (x64 ? 6u : 5u); ++i) field(to, at + 4 * i, kNotes[i], i >= 3, i == 0);
                for (auto it = std::lower_bound(of.begin(), of.end(), std::pair<u32, u32>(at, 0)); it != of.end() && it->first == at; ++it) {
                    field(to, it->second, RttiField::None, true, true, ptr);
                    to.names.push_back({it->second + ptr, join({"??_7", tail})});
                    ++to.tables;
                }
            }
        });
    }

    u32 typeInfoTable() const {
        std::unordered_map<u32, size_t> votes;
        for (const auto& [type, name] : types) if (const u32 t = pointer(type)) ++votes[t];
        u32 best = 0;
        size_t most = 0;
        for (const auto& [t, n] : votes) if (n > most || (n == most && t < best)) { best = t; most = n; }
        return best;
    }

    void nameThrows() {
        std::set<u32> doneLists, doneKinds;
        for (u32 t : throws) {
            const u32 list = ref(t + 12), n = get<u32>(list), flags = get<u32>(t);
            const u32 type = ref(ref(list + 4) + 4);
            if (!typeName(type)) continue;
            addType(type);
            const std::string count = std::to_string(n), thrown(types[type].substr(1));
            field(t, RttiField::ThrowAttributes, false, true);
            field(t + 4, RttiField::ThrowDestructor, true);
            field(t + 8, RttiField::ThrowForward, true);
            field(t + 12, RttiField::ThrowArray, true);
            out.names.push_back({t, "_TI" + count + (flags & 1 ? "C" : "") + (flags & 2 ? "V" : "") + (flags & 4 ? "U" : "") + thrown});
            if (!doneLists.insert(list).second) continue;
            out.names.push_back({list, "_CTA" + count + thrown});
            field(list, RttiField::CatchCount, false, true);
            for (u32 i = 0; i < n; ++i) {
                const u32 c = ref(list + 4 + 4 * i);
                field(list + 4 + 4 * i, RttiField::CatchItem, true);
                if (!doneKinds.insert(c).second) continue;
                addType(ref(c + 4));
                static constexpr RttiField::Note kNotes[] = {RttiField::CatchProperties, RttiField::CatchType, RttiField::CatchMember, RttiField::CatchTable, RttiField::CatchInTable, RttiField::CatchSize, RttiField::CatchCopy};
                for (u32 k = 0; k < 7; ++k) field(c + 4 * k, kNotes[k], k == 1 || k == 6, k == 0);
            }
        }
    }

    std::vector<u32> locs, slots, throws, described, callees;

    void search() {
        if (size < 64) return;
        if (img.isUnix()) return itanium();
        Bits kinds(size), found(size), known(size);
        auto type = perRange(), locator_ = perRange(), list = perRange(), thrown = perRange(), slot_ = perRange();
        std::atomic<bool> any{false};
        pool.parallelWork(0, ranges.size(), 1, [&](size_t i, unsigned) {
            smallOrNamed(ranges[i].first, ranges[i].second, [&](u32 at) {
                if (at + 2ull * ptr + 4 <= size && get<u32>(at + 2 * ptr) << 8 == ('.' | '?' << 8 | 'A' << 16) << 8 && classNamed(at)) classes.set(at);
                const u32 v = get<u32>(at);
                if (v > 256) return;
                if (catchable(at)) { kinds.set(at); any.store(true, std::memory_order_relaxed); }
                if (v == (x64 ? 1u : 0u) && fits(at, x64 ? 24 : 20) && (!x64 || get<u32>(at + 20) == at) && ref(at + 12) && ref(at + 16)) locator_[i].push_back(at);
                if (v && fits(at, 8)) if (const u32 c = ref(at + 4); c && !(c & 3) && catchable(c)) list[i].push_back(at);
                if (v <= 0x1F && fits(at, 16)) if (const u32 l = ref(at + 12); l && !(l & 3) && fits(l, 8) && get<u32>(l) - 1 < 256) thrown[i].push_back(at);
            });
        });
        locs = only(joined(locator_), [&](u32 at) { return locator(at); });
        for (const u32 at : locs) found.set(at);
        auto described_ = perRange();
        pool.parallelWork(0, ranges.size(), 1, [&](size_t i, unsigned) {
            for (u32 at = (ranges[i].first + ptr - 1) & ~(ptr - 1); at + 2ull * ptr <= size && at + 4 <= ranges[i].second; at += ptr) {
                const u64 to = (x64 ? get<u64>(at) : get<u32>(at)) - stored;
                if (to >= size) continue;
                if (found.has((u32)to) && pointer(at)) slot_[i].push_back(at);
                if (fits(at, 2ull * ptr + 3) && mem[at + 2 * ptr] == '.' && typeName(at)) described_[i].push_back(at);
            }
        });
        slots = joined(slot_);
        described = joined(described_);
        if (!any) return;
        const std::vector<u32> lists = only(joined(list), [&](u32 at) {
            const u32 n = get<u32>(at);
            if (!fits(at, 4 + 4ull * n)) return false;
            for (u32 i = 0; i < n; ++i) { const u32 c = ref(at + 4 + 4 * i); if (!c || !kinds.has(c)) return false; }
            return true;
        });
        for (const u32 l : lists) known.set(l);
        throws = only(joined(thrown), [&](u32 at) {
            if (!known.has(ref(at + 12))) return false;
            for (u32 k : {4u, 8u}) if (get<u32>(at + k) && !code(ref(at + k))) return false;
            return true;
        });
        std::set<u32> doneLists;
        for (const u32 t : throws) {
            const u32 l = ref(t + 12);
            if (!typeName(ref(ref(l + 4) + 4))) continue;
            callees.push_back(t + 4);
            if (doneLists.insert(l).second) for (u32 i = 0; i < get<u32>(l); ++i) callees.push_back(ref(l + 4 + 4 * i) + 24);
        }
        std::sort(callees.begin(), callees.end());
        callees.erase(std::unique(callees.begin(), callees.end()), callees.end());
    }

    void name() {
        for (u32 at : locs) {
            addType(ref(at + 12));
            addHierarchy(ref(at + 16));
            locators[ref(at + 12)].push_back({get<u32>(at + 4), at});
        }
        nameThrows();
        if (const u32 table = typeInfoTable()) {
            for (const u32 at : described) if (pointerIs(at, table)) addType(at);
            bool own = false;
            for (u32 s : slots) own = own || s + ptr == table;
            if (!own && types.size() > 1) out.names.push_back({table, "??_7type_info@@6B@"});
        }
        learnPolymorphic();        nameClasses();        nameTables(slots);    }
    bool pointerIs(u32 at, u32 to) const {
        if (!fits(at, ptr)) return false;
        return (x64 ? get<u64>(at) : (u64)get<u32>(at)) == stored + to && pointer(at) == to;
    }

    u32 slot(u32 at) const { return img.format() != Format::Elf && !std::binary_search(img.relocs().begin(), img.relocs().end(), at) ? 0 : pointer(at); }

    static int infoKind(const char* n) { return std::strstr(n, "__vmi_class") ? 3 : std::strstr(n, "__si_class") ? 2 : std::strstr(n, "17__class_type_info") ? 1 : 0; }

    std::unordered_map<u32, int> infoTables() {
        std::unordered_map<u32, int> out;
        const std::string start = std::string(img.underscored() ? "_" : "") + "_ZTVN10__cxxabiv1";
        for (size_t i = 0; i < img.symbolCount(); ++i)
            if (const auto s = img.symbol(i); std::strncmp(s.name, start.c_str(), start.size()) == 0) out[s.rva + 2 * ptr] = infoKind(s.name);
        if (!out.empty() || img.format() != Format::Elf) return out;
        std::unordered_map<u32, int> texts, types;
        static constexpr std::string_view kNames[] = {"N10__cxxabiv117__class_type_infoE", "N10__cxxabiv120__si_class_type_infoE", "N10__cxxabiv121__vmi_class_type_infoE", "N10__cxxabiv119__pointer_type_infoE"};
        for (const std::string_view n : kNames) {
            const std::string_view all((const char*)mem, size);
            const size_t at = all.find(std::string(n) + '\0');
            if (at != std::string_view::npos) texts[(u32)at] = infoKind(n.data());
        }
        if (texts.empty()) return out;
        for (const u32 at : scan([&](u32 a) { return a % ptr == 0 && texts.count(pointer(a)); })) if (at >= (u32)ptr) types[at - ptr] = texts[pointer(at)];
        for (const u32 at : scan([&](u32 a) { return a % ptr == 0 && types.count(pointer(a)); }))
            if (at >= (u32)ptr && (x64 ? get<u64>(at - ptr) : (u64)get<u32>(at - ptr)) == 0 && code(pointer(at + ptr))) out[at + ptr] = types[pointer(at)];
        return out;
    }

    void itanium() {
        std::map<u32, int> infos;
        const std::string z = img.underscored() ? "__Z" : "_Z";
        const auto known = infoTables();
        if (known.empty()) return;
        const std::vector<u32> held = img.format() == Format::MachO || img.exactPointers() ? img.relocs() : scan([&](u32 a) { return a % ptr == 0 && pointer(a) && !code(a); });
        for (u32 at : held) if (const auto k = known.find(pointer(at)); k != known.end() && fits(at, 2ull * ptr)) infos[at] = k->second;
        std::unordered_map<u32, std::string> named;
        for (const auto& [at, kind] : infos) {
            const u32 text = slot(at + ptr);
            size_t n = 0;
            while (text && text + n < size && n < 4096 && mem[text + n] > 0x20 && mem[text + n] < 0x7F) ++n;
            if (!n || text + n >= size || mem[text + n]) continue;
            std::string name((const char*)mem + text, n);
            if (name[0] == '*') name.erase(0, 1);
            Demangled d;
            if (!demangle(z + "TI" + name, d)) continue;
            named[at] = name;
            out.names.push_back({at, z + "TI" + name});
            out.names.push_back({text, z + "TS" + name});
        }
        std::unordered_map<u32, bool> mixed;
        const std::function<bool(u32, int)> hasVirtual = [&](u32 at, int depth) {
            const auto k = infos.find(at);
            if (depth > 64) return true;
            if (k == infos.end()) return true;
            if (k->second < 2) return false;
            if (const auto it = mixed.find(at); it != mixed.end()) return it->second;
            bool any = false;
            if (k->second == 2) any = hasVirtual(slot(at + 2 * ptr), depth + 1);
            else {
                const u32 n = fits(at, 2 * ptr + 8) ? get<u32>(at + 2 * ptr + 4) : 0;
                for (u32 i = 0; i < n && i < 256 && !any; ++i) {
                    const u32 b = at + 2 * ptr + 8 + i * 2 * ptr;
                    if (!fits(b, 2ull * ptr)) return true;
                    any = (get<u32>(b + ptr) & 1) || hasVirtual(slot(b), depth + 1);
                }
            }
            return mixed[at] = any;
        };
        std::unordered_map<u32, std::vector<u32>> tables;
        for (u32 at : held) {
            const u32 to = slot(at);
            if (!to || !named.count(to) || at < ptr || !fits(at, 2ull * ptr)) continue;
            if ((x64 ? get<u64>(at - ptr) : (u64)get<u32>(at - ptr)) != 0 || std::binary_search(img.relocs().begin(), img.relocs().end(), at - ptr)) continue;
            const u32 first = slot(at + ptr);
            if (!code(first) && !img.importAt(img.rvaToVA(at + ptr))) continue;
            auto it = infos.upper_bound(at);
            if (it != infos.begin()) {
                --it;
                u32 end = it->first + (it->second == 2 ? 3 : 2) * ptr;
                if (it->second == 3) end += 8 + 2 * ptr * std::min<u32>(get<u32>(it->first + 2 * ptr + 4), 4096);
                if (at < end) continue;
            }
            tables[to].push_back(at - ptr);
        }
        for (const auto& [type, list] : tables)
            if (list.size() == 1 && !hasVirtual(type, 0)) { out.names.push_back({list[0], z + "TV" + named[type]}); ++out.tables; }
        out.classes = named.size();
    }

    Rtti finish() {
        if (size < 64) return {};
        if (!img.isUnix()) name();
        std::sort(out.fields.begin(), out.fields.end(), [](const RttiField& a, const RttiField& b) { return std::pair(a.rva, !a.start) < std::pair(b.rva, !b.start); });
        std::vector<RttiField> kept;
        kept.reserve(out.fields.size());
        u32 end = 0;
        for (const RttiField& f : out.fields) {
            if (f.rva < end || (!kept.empty() && kept.back().rva == f.rva)) continue;
            kept.push_back(f);
            end = f.rva + f.size;
        }
        out.fields = std::move(kept);
        std::sort(out.names.begin(), out.names.end());
        out.names.erase(std::unique(out.names.begin(), out.names.end()), out.names.end());
        return std::move(out);
    }
};

RttiSearch::RttiSearch(const Image& img, ThreadPool& pool) : finder_(std::make_unique<Finder>(img, pool)) { finder_->search(); }
RttiSearch::~RttiSearch() = default;
const std::vector<u32>& RttiSearch::callees() const { return finder_->callees; }
Rtti RttiSearch::names() { return finder_->finish(); }

}
