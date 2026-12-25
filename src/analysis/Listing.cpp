#include "analysis/Listing.h"
#include "core/Names.h"
#include "analysis/Unwind.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ostream>

namespace velocity_dism::analysis {

static constexpr u32 kRvaMask    = (1u << 29) - 1;
static constexpr i64 kHeaderRows = 6;
static i64 codeRows(const Function& fn) { return kHeaderRows + (i64)(fn.insns.size() + fn.labelCount()) + 1; }
static constexpr i64 kSectionRows = 4;

static std::string hexDigits(u64 v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%llX", (unsigned long long)v);
    return buf;
}

static std::string sectionName(const Program& prog, const Section* s) {
    if (!s) return "HEADER";
    if (!s->name.empty()) return s->name;
    char buf[16];
    std::snprintf(buf, sizeof(buf), "seg%03zu", (size_t)(s - prog.image()->sections().data()));
    return buf;
}

template <class Body>
void Listing::spread(ThreadPool* pool, size_t n, size_t step, Body&& body) {
    if (pool) pool->parallelWork(0, n, step, [&](size_t i, unsigned) { body(i); });
    else for (size_t i = 0; i < n; ++i) body(i);
}

Listing::Listing(const Program& prog, ThreadPool* pool) : prog_(prog), asm_(prog) {
    const Image& img = *prog.image();
    fns_.reserve(prog.functions().size());
    for (const auto& [va, fn] : prog.functions()) fns_.push_back(&fn);
    findRuntimeFunctions();
    std::vector<size_t> order(img.sections().size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return img.sections()[a].rva < img.sections()[b].rva; });

    struct Range { size_t from, to; RVA at, end; u32 section; };
    std::vector<Range> ranges;
    std::vector<Part>  parts;
    for (size_t si : order) {
        const Section& sec = img.sections()[si];
        const RVA end = std::min<RVA>(sec.rva + (sec.virtualSize ? sec.virtualSize : sec.rawSize), img.imageSize());
        if (end <= sec.rva) continue;
        const auto first = [&](RVA at) {
            return static_cast<size_t>(std::lower_bound(fns_.begin(), fns_.end(), img.rvaToVA(at), [](const Function* f, VA v) { return f->entry < v; }) - fns_.begin());
        };
        parts.emplace_back().push_back({0, (u32)sec.rva, 0, (u32)si, 0, BlockKind::Section});
        ranges.push_back({});
        constexpr size_t kStep = 2048;
        size_t from = first(sec.rva);
        const size_t to = first(end);
        RVA at = sec.rva;
        for (;; from += kStep) {
            const size_t next = std::min(to, from + kStep);
            const RVA stop = next < to ? img.vaToRVA(fns_[next]->entry) : end;
            ranges.push_back({from, next, at, stop, (u32)si});
            parts.emplace_back();
            at = stop;
            if (next == to) break;
        }
    }
    spread(pool, ranges.size(), 1, [&](size_t i) { if (const Range& r = ranges[i]; r.end) addFunctions(r.from, r.to, r.at, r.end, r.section, parts[i]); });
    size_t n = 0;
    for (const Part& p : parts) n += p.size();
    blocks_.reserve(n);
    for (const Part& p : parts) blocks_.insert(blocks_.end(), p.begin(), p.end());
    addItems(pool);
    findPointed(pool);
    for (Block& b : blocks_) {
        b.row = rows_;
        rows_ += b.kind == BlockKind::Section ? kSectionRows : b.kind == BlockKind::Data ? b.count
               : codeRows(*fns_[b.index]);
    }
}

void Listing::addItems(ThreadPool* pool) {
    constexpr u32 kLarge = 1u << 18;
    constexpr size_t kStep = 1024;
    const auto sectionOf = [&](const Block& b) -> const Section& { return prog_.image()->sections()[b.index]; };

    struct Piece { size_t block; u32 from, to; RVA end = 0; std::vector<u32> items; };
    std::vector<Piece> pieces;
    std::vector<std::vector<u32>> groups((blocks_.size() + kStep - 1) / kStep);
    for (size_t i = 0; i < blocks_.size(); ++i) {
        const Block& b = blocks_[i];
        if (b.kind != BlockKind::Data || b.end - b.rva <= kLarge) continue;
        for (u32 at = b.rva; at < b.end; at += std::min(kLarge, b.end - at)) pieces.push_back({i, at, std::min(b.end, at + std::min(kLarge, b.end - at)), 0, {}});
    }
    spread(pool, groups.size() + pieces.size(), 1, [&](size_t n) {
        if (n < pieces.size()) {
            Piece& p = pieces[n];
            const Block& b = blocks_[p.block];
            p.end = addData(p.from, b.end, p.to, sectionOf(b), p.items);
            return;
        }
        std::vector<u32>& out = groups[n - pieces.size()];
        for (size_t i = (n - pieces.size()) * kStep; i < std::min(blocks_.size(), (n - pieces.size() + 1) * kStep); ++i) {
            Block& b = blocks_[i];
            if (b.kind != BlockKind::Data || b.end - b.rva > kLarge) continue;
            const size_t from = out.size();
            addData(b.rva, b.end, b.end, sectionOf(b), out);
            b.count = (u32)(out.size() - from);
        }
    });

    struct Run { const u32* from; size_t n, to; };
    std::vector<Run> runs;
    std::vector<std::vector<u32>> joints(pieces.size());
    size_t total = 0, piece = 0;
    const auto put = [&](const u32* from, size_t n) { if (n) runs.push_back({from, n, total}); total += n; };
    for (size_t g = 0; g < groups.size(); ++g) {
        size_t used = 0;
        for (size_t i = g * kStep; i < std::min(blocks_.size(), (g + 1) * kStep); ++i) {
            Block& b = blocks_[i];
            if (b.kind != BlockKind::Data) continue;
            const Section& sec = sectionOf(b);
            b.index = (u32)total;
            if (b.end - b.rva <= kLarge) {
                if (!runs.empty() && runs.back().from + runs.back().n == groups[g].data() + used) { runs.back().n += b.count; total += b.count; }
                else put(groups[g].data() + used, b.count);
                used += b.count;
                continue;
            }
            RVA at = b.rva;
            for (; piece < pieces.size() && pieces[piece].block == i; ++piece) {
                Piece& p = pieces[piece];
                if (at >= p.to) continue;
                if (at != p.from) {
                    at = addData(at, b.end, p.to, sec, joints[piece], &p.items);
                    put(joints[piece].data(), joints[piece].size());
                    if (at >= p.to) continue;
                }
                const auto from = std::lower_bound(p.items.begin(), p.items.end(), (u32)at, [](u32 item, u32 r) { return (item & kRvaMask) < r; });
                put(p.items.data() + (from - p.items.begin()), (size_t)(p.items.end() - from));
                at = p.end;
            }
            b.count = (u32)(total - b.index);
        }
    }
    items_.resize(total);
    spread(pool, runs.size(), 1, [&](size_t i) { std::copy_n(runs[i].from, runs[i].n, items_.begin() + runs[i].to); });
}

void Listing::addPointed(u64 rva, std::vector<u32>& out) const {
    const Image& img = *prog_.image();
    const int ptr = img.is64() ? 8 : 4;
    u64 v = 0;
    if (rva + ptr > img.imageSize()) return;
    std::memcpy(&v, img.imageData() + rva, (size_t)ptr);
    if (const auto to = v ? img.absToVA(rva, v, ptr) : std::nullopt; to && !prog_.isCodeByte(*to)) out.push_back((u32)img.vaToRVA(*to));
}

void Listing::addPointedInString(u64 from, u64 to, std::vector<u32>& out) const {
    const u64 ptr = prog_.image()->is64() ? 8 : 4;
    for (u64 p = (from - std::min<u64>(from, ptr - 1) + ptr - 1) / ptr * ptr; p < to; p += ptr) addPointed(p, out);
}

void Listing::findPointed(ThreadPool* pool) {
    const u32 kind = (u32)(prog_.image()->is64() ? Item::Q : Item::D);
    constexpr size_t kStep = 1u << 17;
    std::vector<std::vector<u32>> found((items_.size() + kStep - 1) / kStep);
    if (!found.empty())
        for (const auto& [rva, s] : prog_.madeStrings()) addPointedInString(rva, rva + s.bytes, found[0]);
    spread(pool, found.size(), 1, [&](size_t n) {
        for (size_t i = n * kStep; i < std::min(items_.size(), (n + 1) * kStep); ++i) {
            if (items_[i] >> 29 == kind) addPointed(items_[i] & kRvaMask, found[n]);
        }
        std::sort(found[n].begin(), found[n].end());
        found[n].erase(std::unique(found[n].begin(), found[n].end()), found[n].end());
    });
    for (size_t by = 1; by < found.size(); by *= 2)
        spread(pool, (found.size() + 2 * by - 1) / (2 * by), 1, [&](size_t n) {
            const size_t a = n * 2 * by, b = a + by;
            if (b >= found.size() || found[b].empty()) return;
            std::vector<u32> both(found[a].size() + found[b].size());
            both.erase(std::set_union(found[a].begin(), found[a].end(), found[b].begin(), found[b].end(), both.begin()), both.end());
            found[a] = std::move(both);
            found[b] = {};
        });
    pointed_ = found.empty() ? std::vector<u32>() : std::move(found[0]);
    pointed_.shrink_to_fit();
}

size_t Listing::memoryBytes() const {
    return (pointed_.capacity() + unwind_.capacity() + parents_.capacity() + handlers_.capacity()) * sizeof(u32) + blocks_.capacity() * sizeof(Block) + items_.capacity() * sizeof(u32) +
           fns_.capacity() * sizeof(void*);
}

void Listing::findRuntimeFunctions() {
    const Image& img = *prog_.image();
    const auto& dir = img.directory(pe::DIR_EXCEPTION);
    if (!img.is64() || !dir.VirtualAddress || dir.Size < 12 || (u64)dir.VirtualAddress + dir.Size > img.imageSize()) return;
    rtFrom_ = dir.VirtualAddress;
    rtTo_ = rtFrom_ + dir.Size / 12 * 12;
    forEachRuntimeFunction(img, [&](u32, const u32* e, const UnwindRefs& u) {
        if (!(e[2] & 1) && e[2] < img.imageSize()) unwind_.push_back(e[2]);
        if (u.parent) parents_.push_back(u.parent);
        if (u.handler) handlers_.push_back(u.handler);
    });
    for (auto* v : {&unwind_, &parents_, &handlers_}) {
        std::sort(v->begin(), v->end());
        v->erase(std::unique(v->begin(), v->end()), v->end());
        v->shrink_to_fit();
    }
}

bool Listing::isRuntimeFunction(u32 rva) const {
    if (rva >= rtFrom_ && rva < rtTo_) return (rva - rtFrom_) % 12 == 0;
    return std::binary_search(parents_.begin(), parents_.end(), rva);
}

bool Listing::inUnwindInfo(u32 rva) const {
    const auto it = std::upper_bound(unwind_.begin(), unwind_.end(), rva);
    if (it == unwind_.begin()) return false;
    const u32 at = *std::prev(it);
    const Image& img = *prog_.image();
    if (at + 4ull > img.imageSize()) return false;
    const u8* u = img.imageData() + at;
    return rva < at + 4 + 2 * ((u[2] + 1u) & ~1u) + (u[0] >> 3 & 4 ? 12u : u[0] >> 3 & 3 ? 4u : 0u);
}

const Image::RvaTable* Listing::rvaTableAt(u32 rva) const {
    for (const auto& t : prog_.image()->rvaTables()) if (rva >= t.rva && rva < t.end()) return &t;
    return nullptr;
}

bool Listing::isCodeRva(u32 rva) const {
    if (const auto* t = rvaTableAt(rva)) return (rva - t->rva) % t->stride == 0;
    return std::binary_search(handlers_.begin(), handlers_.end(), rva);
}

std::string Listing::runtimeFunction(const u8* p) const {
    const Image& img = *prog_.image();
    u32 e[3];
    std::memcpy(e, p, 12);
    char end[32], info[32];
    const VA stop = img.rvaToVA(e[1]);
    const u8 c = e[1] < img.imageSize() ? img.imageData()[e[1]] : 0;
    std::snprintf(end, sizeof end, c == 0xCC || c == 0x90 ? "algn_%llX" : "byte_%llX", (unsigned long long)stop);
    std::snprintf(info, sizeof info, "stru_%llX", (unsigned long long)img.rvaToVA(e[2] & ~1u));
    const VA inf = img.rvaToVA(e[2] & ~1u);
    return "RUNTIME_FUNCTION <rva " + name(img.rvaToVA(e[0])) + ", rva " +
           (prog_.isCodeByte(stop) || prog_.hasName(stop) ? name(stop) : std::string(end)) + ", rva " +
           (prog_.hasName(inf) ? name(inf) : std::string(info)) + (e[2] & 1 ? "+1>" : ">");
}

void Listing::addFunctions(size_t from, size_t to, RVA at, RVA end, u32 section, Part& out) const {
    const Image& img = *prog_.image();
    for (size_t i = from; i < to; ++i) {
        const RVA entry = img.vaToRVA(fns_[i]->entry);
        addGap(at, entry, section, out);
        out.push_back({0, (u32)entry, 0, (u32)i, 0, BlockKind::Code});
        at = entry;
    }
    addGap(at, end, section, out);
}

void Listing::addGap(RVA from, RVA to, u32 section, Part& out) const {
    const auto& map = prog_.codeMap();
    auto next = [&](RVA r, bool code) {
        while (r < to) {
            u64 w = map[r >> 6];
            if (!code) w = ~w;
            w >>= (r & 63);
            if (w) {
                while (!(w & 1)) { w >>= 1; ++r; }
                return std::min(r, to);
            }
            r = (r | 63) + 1;
        }
        return to;
    };
    while (from < to) {
        RVA a = next(from, false);
        RVA b = next(a, true);
        if (a < b) out.push_back({0, (u32)a, (u32)b, section, 0, BlockKind::Data});
        from = b;
    }
}

static size_t nopAt(const u8* p, size_t n, bool x64) {
    size_t i = 0;
    while (i < n && (p[i] == 0x66 || p[i] == 0x2E)) ++i;
    if (i < n && p[i] == 0x90) return i + 1;
    if (!x64 && i + 2 < n && p[i] == 0x8D) {
        const u8 m = p[i + 1], reg = m >> 3 & 7, rm = m & 7, mod = m >> 6;
        const size_t len = i + 2 + (rm == 4) + (mod == 1 ? 1 : 4);
        if ((mod == 1 || mod == 2) && len <= n && (reg == 6 || reg == 7) && (rm == reg || (rm == 4 && p[i + 2] == (0x20 | reg))) &&
            std::all_of(p + i + 2 + (rm == 4), p + len, [](u8 c) { return !c; })) return len;
    }
    if (i + 2 >= n || p[i] != 0x0F || p[i + 1] != 0x1F) return 0;
    const u8 mod = p[i + 2] >> 6, rm = p[i + 2] & 7;
    const size_t len = i + 3 + (rm == 4 && mod != 3) + (mod == 1 ? 1 : mod == 2 ? 4 : 0);
    return len <= n && mod != 3 ? len : 0;
}

RVA Listing::addData(RVA from, RVA to, RVA stop, const Section& sec, std::vector<u32>& out, const std::vector<u32>* meet) const {
    const Image& img = *prog_.image();
    const u8* mem = img.imageData();
    const auto& refs = prog_.dataItems();
    auto ref = std::lower_bound(refs.begin(), refs.end(), (u32)from,
                                [](const DataItem& d, u32 r) { return d.rva < r; });
    const RVA initEnd = sec.rva + sec.rawSize;
    const int ptr = img.is64() ? 8 : 4;

    auto put = [&](RVA r, Item k) { out.push_back((u32)r | ((u32)k << 29)); };
    auto text = [](u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; };
    RVA noText = from;
    auto strAt = [&](RVA r, size_t minLen) -> size_t {
        if (r < noText) return 0;
        RVA e = r;
        while (e < to && text(mem[e])) ++e;
        if (e < to && mem[e] == 0) return e - r >= minLen ? e - r + 1 : 0;
        noText = e;
        return 0;
    };
    auto wideAt = [&](RVA r, size_t minLen) -> size_t {
        size_t n = 0;
        while (r + 2 * n + 1 < to && text(mem[r + 2 * n]) && mem[r + 2 * n + 1] == 0) ++n;
        bool ended = r + 2 * n + 1 < to && mem[r + 2 * n] == 0 && mem[r + 2 * n + 1] == 0;
        return ended && n >= minLen ? 2 * n + 2 : 0;
    };

    auto uw = std::lower_bound(unwind_.begin(), unwind_.end(), (u32)from);
    auto pa = std::lower_bound(parents_.begin(), parents_.end(), (u32)from);
    auto ha = std::lower_bound(handlers_.begin(), handlers_.end(), (u32)from);
    const auto& fields = prog_.rtti().fields;
    auto rf = std::lower_bound(fields.begin(), fields.end(), (u32)from, [](const RttiField& f, u32 r) { return f.rva < r; });
    std::vector<const Image::RvaTable*> tables;
    for (const auto& t : img.rvaTables()) if (t.rva < to && t.end() > from) tables.push_back(&t);
    size_t met = 0;
    const auto& made = prog_.madeStrings();
    auto own = made.lower_bound(from);
    RVA p = from;
    while (p < stop) {
        if (meet) {
            while (met < meet->size() && ((*meet)[met] & kRvaMask) < p) ++met;
            if (met < meet->size() && ((*meet)[met] & kRvaMask) == p) break;
        }
        while (ref != refs.end() && ref->rva < p) ++ref;
        while (uw != unwind_.end() && *uw < p) ++uw;
        while (pa != parents_.end() && *pa < p) ++pa;
        while (ha != handlers_.end() && *ha < p) ++ha;
        while (rf != fields.end() && rf->rva < p) ++rf;
        while (own != made.end() && own->first < p) ++own;
        if (own != made.end() && own->first == p && p + own->second.bytes <= to) {
            put(p, own->second.wide ? Item::WStr : Item::Str);
            p += own->second.bytes;
            continue;
        }
        const RVA most = own != made.end() ? std::min<RVA>(to, own->first) : to;
        if (rf != fields.end() && rf->rva == p) {
            const size_t n = rf->size ? rf->size : strAt(p, 1);
            if (n && p + n <= most) { put(p, !rf->size ? Item::Str : n == 8 ? Item::Q : Item::D); p += n; continue; }
        }
        RVA fixed = to;
        if (const auto n = rf != fields.end() && rf->rva == p ? rf + 1 : rf; n != fields.end()) fixed = std::min<RVA>(fixed, n->rva);
        if (pa != parents_.end()) fixed = std::min<RVA>(fixed, *pa);
        if (ha != handlers_.end()) fixed = std::min<RVA>(fixed, *ha);
        fixed = std::min<RVA>(fixed, most);
        const Image::RvaTable* table = nullptr;
        for (const auto* t : tables) {
            if (p >= t->rva && p < t->end()) table = t;
            else if (t->rva > p) fixed = std::min<RVA>(fixed, t->rva);
        }
        if (table) {
            const u32 in = (u32)(p - table->rva) % table->stride;
            const bool rva = in == 0 && p + 4 <= most;
            put(p, rva ? Item::D : Item::B);
            p += rva ? 4 : 1;
            continue;
        }
        if (ha != handlers_.end() && *ha == p && p + 4 <= most) { put(p, Item::D); p += 4; continue; }
        const bool info = uw != unwind_.end() && *uw == p;
        u8 acc = 0;
        auto nx = ref;
        if (nx != refs.end() && nx->rva == p) { acc = nx->access; ++nx; }
        RVA edge = nx != refs.end() ? std::min<RVA>(nx->rva, fixed) : fixed;
        if (auto n = uw + (info ? 1 : 0); n != unwind_.end()) edge = std::min<RVA>(edge, *n);
        if (isRuntimeFunction((u32)p) && p + 12 <= most) {
            u32 e[2];
            std::memcpy(e, mem + p, 8);
            if (e[0] && e[0] < e[1] && e[1] <= img.imageSize()) { put(p, Item::X); p += 12; continue; }
        }

        if (p < initEnd && !info && (acc == 0 || (acc & kAccAddr))) {
            size_t minLen = acc ? 4 : 5;
            if (size_t n = strAt(p, minLen); n && p + n <= fixed)  { put(p, Item::Str);  p += n; continue; }
            if (size_t n = wideAt(p, minLen); n && p + n <= fixed) { put(p, Item::WStr); p += n; continue; }
        }
        int w = acc & kAcc8 ? 8 : acc & kAcc4 ? 4 : acc & kAcc2 ? 2 : acc & kAcc1 ? 1 : acc & kAcc16 ? 16 : 0;
        if (w == 16 && isRuntimeFunction((u32)p)) w = 8;
        if (w && p + w <= fixed) {
            put(p, w == 16 ? Item::X : w == 8 ? Item::Q : w == 4 ? Item::D : w == 2 ? Item::W : Item::B);
            p += w;
            continue;
        }
        if (p % ptr == 0 && p + ptr <= edge) {
            u64 v = 0;
            std::memcpy(&v, mem + p, ptr);
            if (v && img.absToVA(p, v, ptr)) { put(p, ptr == 8 ? Item::Q : Item::D); p += ptr; continue; }
        }
        if (sec.executable) {
            const RVA next = std::min<RVA>((p | 15) + 1, to);
            RVA q = p;
            while (q < next && next <= edge) { const size_t n = nopAt(mem + q, next - q, img.is64()); if (!n) break; q += n; }
            if (q == next && next <= edge) { put(p, Item::Fill); p = next; continue; }
        }
        const bool empty = p >= initEnd && !mem[p];
        RVA run = empty ? std::max<RVA>(edge, p + 1) : p + 1;
        while (!empty && run < edge && mem[run] == mem[p]) ++run;
        bool pad = mem[p] == 0 || mem[p] == 0xCC || mem[p] == 0x90;
        bool toText = mem[p] == 0 && run < edge && run - p < 8 && strAt(run, 5);
        if (pad && (run - p >= 16 || run == to || (run - p > 1 && run == edge) || toText)) {
            put(p, Item::Fill);
            p = run;
            continue;
        }
        if (p % 8 == 0 && p + 8 <= edge)      { put(p, Item::Q); p += 8; }
        else if (p % 4 == 0 && p + 4 <= edge) { put(p, Item::D); p += 4; }
        else                                  { put(p, Item::B); p += 1; }
    }
    return p;
}

std::optional<Listing::Moved> Listing::remake(RVA from, RVA to, ThreadPool* pool) {
    auto b = std::upper_bound(blocks_.begin(), blocks_.end(), (u32)from, [](u32 v, const Block& x) { return v < x.rva; });
    while (b != blocks_.begin() && (--b)->kind != BlockKind::Data) if (b->kind == BlockKind::Section) return std::nullopt;
    if (b == blocks_.end() || b->kind != BlockKind::Data || from >= b->end || !b->count) return std::nullopt;
    const auto items = items_.begin() + b->index, last = items + b->count;
    const auto after = [](u32 v, u32 x) { return v < (x & kRvaMask); };
    constexpr u32 kBack = 64;
    const u32 start = (u32)from - std::min<u32>((u32)from - b->rva, kBack);
    const auto first = std::prev(std::max(items + 1, std::upper_bound(items, last, start, after)));
    const auto behind = std::lower_bound(items, last, (u32)to, [](u32 x, u32 v) { return (x & kRvaMask) < v; });
    const Section* sec = prog_.image()->sectionForVA(prog_.image()->rvaToVA(b->rva));
    if (!sec) return std::nullopt;
    std::vector<u32> fresh, meet;
    auto end = last;
    for (size_t room = 4096;; room *= 16) {
        const size_t n = std::min<size_t>(room, (size_t)(last - behind));
        meet.assign(behind, behind + (ptrdiff_t)n);
        fresh.clear();
        const bool all = n == (size_t)(last - behind);
        const RVA stop = all ? b->end : meet.back() & kRvaMask;
        const RVA p = addData(*first & kRvaMask, b->end, stop, *sec, fresh, &meet);
        const auto at = std::lower_bound(meet.begin(), meet.end(), (u32)p, [](u32 x, u32 v) { return (x & kRvaMask) < v; });
        if (at != meet.end() && (*at & kRvaMask) == p) { end = behind + (at - meet.begin()); break; }
        if (all) break;
    }
    const u32 kind = (u32)(prog_.image()->is64() ? Item::Q : Item::D);
    const auto pointed = [&](auto at, auto stop, bool text) {
        std::vector<u32> all;
        for (; at != stop; ++at) if (*at >> 29 == kind) addPointed(*at & kRvaMask, all);
        if (text) addPointedInString(from, to, all);
        std::sort(all.begin(), all.end());
        all.erase(std::unique(all.begin(), all.end()), all.end());
        return all;
    };
    const bool made = prog_.madeStringAt(prog_.image()->rvaToVA(from)) != nullptr;
    const bool others = pointed(first, end, !made) != pointed(fresh.begin(), fresh.end(), made);
    Moved m{b->row + (first - items), end - first, (i64)fresh.size()};
    const size_t at = (size_t)(first - items_.begin());
    if (m.after > m.before) items_.insert(end, (size_t)(m.after - m.before), 0u);
    else items_.erase(first + (ptrdiff_t)m.after, end);
    std::copy(fresh.begin(), fresh.end(), items_.begin() + (ptrdiff_t)at);
    const i64 by = m.after - m.before;
    b->count = (u32)((i64)b->count + by);
    for (++b; b != blocks_.end(); ++b) {
        b->row += by;
        if (b->kind == BlockKind::Data) b->index = (u32)((i64)b->index + by);
    }
    rows_ += by;
    if (others) findPointed(pool);
    return m;
}

std::optional<Listing::Moved> Listing::labelled(VA va) {
    const Function* fn = prog_.functionContaining(va);
    const auto at = fn ? std::lower_bound(fns_.begin(), fns_.end(), fn->entry, [](const Function* f, VA v) { return f->entry < v; }) : fns_.end();
    const i64 row = itemRow(va);
    if (at == fns_.end() || row < 0) return std::nullopt;
    const auto code = std::find_if(blocks_.begin(), blocks_.end(), [&](const Block& b) { return b.kind == BlockKind::Code && fns_[b.index] == *at; });
    if (code == blocks_.end()) return std::nullopt;
    const i64 next = std::next(code) == blocks_.end() ? rows_ : std::next(code)->row, by = codeRows(*fn) - (next - code->row);
    if (by <= 0) return std::nullopt;
    for (auto b = std::next(code); b != blocks_.end(); ++b) b->row += by;
    rows_ += by;
    return Moved{row - 1, 0, by};
}

size_t Listing::itemSize(const Block& b, size_t i) const {
    u32 r = items_[b.index + i] & kRvaMask;
    switch (static_cast<Item>(items_[b.index + i] >> 29)) {
        case Item::Q: return 8;
        case Item::D: return 4;
        case Item::W: return 2;
        case Item::B: return 1;
        case Item::X: return isRuntimeFunction(r) ? 12 : 16;
        default: return (i + 1 < b.count ? items_[b.index + i + 1] & kRvaMask : b.end) - r;
    }
}

void Listing::write(std::ostream& out, ThreadPool& pool) const {
    constexpr i64 kChunk = 4096;
    std::vector<std::string> parts(pool.size() * 4);
    for (i64 r = 0; r < rows_; r += kChunk * (i64)parts.size()) {
        pool.parallelFor(0, parts.size(), [&](size_t p) {
            parts[p].clear();
            i64 from = r + (i64)p * kChunk, to = std::min(from + kChunk, rows_);
            for (i64 k = from; k < to; ++k) { parts[p] += row(k); parts[p] += '\n'; }
        });
        for (auto& p : parts) out << p;
    }
}

std::string Listing::prefix(VA va) const {
    char buf[64];
    std::snprintf(buf, sizeof(buf), prog_.image()->is64() ? "%s:%016llX " : "%s:%08llX ",
                  sectionName(prog_, prog_.image()->sectionForVA(va)).c_str(), (unsigned long long)va);
    return buf;
}

std::string Listing::noteAt(VA va) const {
    const std::string* note = prog_.comment(va);
    return note ? "    " + std::string(1, kNoteMark) + "; " + *note : std::string();
}

std::string Listing::name(VA va) const { return prog_.marked(va, prog_.fullName(va)); }
std::string Listing::ref(VA va) const { return prog_.marked(va, prog_.refName(va, 0, true)); }

std::string Listing::row(i64 r) const { return unmarked(markedRow(r)); }

std::string Listing::markedRow(i64 r) const {
    if (r < 0 || r >= rows_) return {};
    auto it = std::upper_bound(blocks_.begin(), blocks_.end(), r,
                               [](i64 v, const Block& b) { return v < b.row; });
    const Block& b = *std::prev(it);
    r -= b.row;
    switch (b.kind) {
        case BlockKind::Section: return sectionRow(prog_.image()->sections()[b.index], r);
        case BlockKind::Code:    return codeRow(*fns_[b.index], r);
        default:                 return dataRow(b, r);
    }
}

std::string Listing::sectionRow(const Section& s, i64 r) const {
    char buf[256];
    switch (r) {
        case 1:
            return "; ===========================================================================";
        case 2:
            std::snprintf(buf, sizeof(buf), "; Section %s   VA %llX   size %X   flags %s%s%s (%08X)",
                          sectionName(prog_, &s).c_str(), (unsigned long long)prog_.image()->rvaToVA(s.rva),
                          s.virtualSize, s.readable ? "R" : "", s.writable ? "W" : "",
                          s.executable ? "X" : "", s.characteristics);
            return buf;
        case 3:
            return "; ===========================================================================";
        default: return {};
    }
}

std::string Listing::codeRow(const Function& fn, i64 r) const {
    switch (r) {
        case 0: case 5: return {};
        case 1: return "; =============== S U B R O U T I N E =======================================";
        case 2: case 4: return ";";
        case 3: return "; " + prog_.marked(fn.entry, fn.name);
    }
    r -= kHeaderRows;
    if (r == (i64)(fn.insns.size() + fn.labelCount())) return "; end of " + prog_.marked(fn.entry, fn.name);

    const auto [bb, k] = insnAt(fn, r);
    const BasicBlock& b = *bb;
    if (k < 0) return prefix(b.start) + name(b.start) + ":" + refsOf(fn, b);
    const disasm::Instruction& in = fn.insns[b.firstInsn + k];
    std::string s = prefix(in.address) + "    " + asm_.text(in);
    std::string c = asm_.comment(in);
    if (!c.empty()) s += "    ; " + c;
    return s + noteAt(in.address);
}

std::string Listing::refsOf(const Function& fn, const BasicBlock& b) const {
    constexpr size_t kMost = 2;
    struct Ref { VA from; XrefKind kind; };
    std::vector<Ref> code, data;
    for (const XrefRec& x : prog_.refsTo(b.start)) (x.kind <= XrefKind::Branch ? code : data).push_back({prog_.image()->rvaToVA(x.from), x.kind});
    for (const VA p : b.preds) {
        const BasicBlock* from = fn.block(p);
        if (!from) continue;
        const disasm::Instruction& last = fn.insns[from->firstInsn + from->insnCount - 1];
        if (last.isUncondJump() && !last.hasTarget && std::none_of(code.begin(), code.end(), [&](const Ref& r) { return r.from == last.address; })) code.push_back({last.address, XrefKind::Jump});
    }
    std::string s;
    for (auto* all : {&code, &data}) {
        if (all->empty()) continue;
        std::sort(all->begin(), all->end(), [](const Ref& x, const Ref& y) { return x.from < y.from; });
        s += (s.empty() ? "        ; " : "  ") + std::string(all == &code ? "CODE XREF:" : "DATA XREF:");
        for (size_t i = 0; i < all->size() && i < kMost; ++i) {
            const auto [from, kind] = (*all)[i];
            const auto in = std::lower_bound(fn.insns.begin(), fn.insns.end(), from, [](const disasm::Instruction& x, VA v) { return x.address < v; });
            const bool own = in != fn.insns.end() && in->address == from, back = from < fn.entry;
            s += " " + markName(prog_.image()->vaToRVA(from), !own ? prog_.where(from) : from == fn.entry ? fn.name : fn.name + (back ? "-" : "+") + hexDigits(back ? fn.entry - from : from - fn.entry)) + xrefLetter(kind);
        }
        if (all->size() > kMost) s += " ...";
    }
    return s;
}

static size_t entryBlock(const Function& fn) {
    const size_t i = fn.blockIndex(fn.entry);
    return i == Function::kNoBlock ? 0 : i;
}

static size_t turned(const Function& fn, size_t insn, size_t first) {
    const size_t from = fn.blocks[first].firstInsn;
    return insn >= from ? insn - from : insn + fn.insns.size() - from;
}

static i64 labelsAbove(const Function& fn, size_t block, size_t first) {
    const i64 by = (i64)fn.blocks[block].labels - (i64)fn.blocks[first].labels;
    return block >= first ? by : by + (i64)fn.labelCount();
}

std::pair<const BasicBlock*, i64> Listing::insnAt(const Function& fn, i64 r) {
    const size_t n = fn.blocks.size(), first = entryBlock(fn);
    const auto at = [&](size_t i) { const size_t b = (first + i) % n; return (i64)turned(fn, fn.blocks[b].firstInsn, first) + labelsAbove(fn, b, first); };
    size_t lo = 0, hi = n;
    while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; (at(mid) <= r ? lo : hi) = mid; }
    const BasicBlock& b = fn.blocks[(first + lo) % n];
    return {&b, r - at(lo) - b.label};
}

const Listing::Block* Listing::blockAt(i64 r) const {
    if (r < 0 || r >= rows_) return nullptr;
    auto it = std::upper_bound(blocks_.begin(), blocks_.end(), r, [](i64 v, const Block& b) { return v < b.row; });
    return it == blocks_.begin() ? nullptr : &*std::prev(it);
}

std::optional<VA> Listing::addressOf(i64 r) const {
    const Block* b = blockAt(r);
    if (!b) return std::nullopt;
    const Image& img = *prog_.image();
    r -= b->row;
    if (b->kind == BlockKind::Data) return img.rvaToVA(items_[b->index + r] & kRvaMask);
    if (b->kind == BlockKind::Section) return img.rvaToVA(b->rva);
    const Function& fn = *fns_[b->index];
    r = std::min<i64>(r - kHeaderRows, (i64)(fn.insns.size() + fn.labelCount()) - 1);
    if (r < 0) return fn.entry;
    const auto [bb, k] = insnAt(fn, r);
    return k < 0 ? bb->start : fn.insns[bb->firstInsn + k].address;
}

size_t Listing::textFrom(const std::string& row) {
    if (row.empty() || row[0] == ';') return 0;
    const size_t colon = row.find(':'), space = colon == std::string::npos ? colon : row.find(' ', colon);
    return space == std::string::npos ? 0 : space + 1;
}

Listing::RowInfo Listing::info(i64 r) const {
    RowInfo i;
    const Block* b = blockAt(r);
    if (!b || b->kind == BlockKind::Section) return i;
    const Image& img = *prog_.image();
    r -= b->row;
    if (b->kind == BlockKind::Code) {
        const Function& fn = *fns_[b->index];
        r -= kHeaderRows;
        if (r < 0 || r >= (i64)(fn.insns.size() + fn.labelCount())) return i;
        const auto [bb, k] = insnAt(fn, r);
        if (k < 0) return i;
        i.insn = &fn.insns[bb->firstInsn + k];
        i.rva  = (u32)img.vaToRVA(i.insn->address);
        i.size = i.insn->length;
        return i;
    }
    const auto kindAt = [&](i64 k) { return static_cast<Item>(items_[b->index + k] >> 29); };
    const Item kind = kindAt(r);
    i.item = true;
    i.rva  = items_[b->index + r] & kRvaMask;
    i.size = (u32)itemSize(*b, (size_t)r);
    const VA va = img.rvaToVA(i.rva);
    const Section* sec = img.sectionForVA(va);
    const bool file = sec && i.rva < sec->rva + sec->rawSize;
    i.number = file && i.size <= 16 && (kind == Item::Q || kind == Item::D || kind == Item::W || kind == Item::B || (kind == Item::X && i.size == 16));
    i.explored = !(kind == Item::Q || kind == Item::D || kind == Item::B) || prog_.accessAt(va) || prog_.hasName(va) || img.symbolForVA(va) ||
                 rvaTableAt(i.rva) || isCodeRva(i.rva) || inUnwindInfo(i.rva) || prog_.rttiAt(i.rva);
    if (!i.explored && file && i.size == (img.is64() ? 8u : 4u)) {
        u64 v = 0;
        std::memcpy(&v, img.imageData() + i.rva, i.size);
        i.explored = v && img.absToVA(i.rva, v, (int)i.size);
    }
    if (!i.explored && file && sec->executable) {
        const u8* mem = img.imageData();
        const auto padding = [&](i64 k) { const u8 c = mem[items_[b->index + k] & kRvaMask]; return kindAt(k) == Item::B && (c == 0xCC || c == 0x90); };
        i64 k = r;
        while (k > 0 && r - k < 16 && padding(k - 1)) --k;
        if (!padding(r) && (k == 0 || kindAt(k - 1) == Item::Fill)) { i.stray = true; i.end = b->end; }
    }
    return i;
}

static std::string hexImm(u64 v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), v < 10 ? "%llu" : "0x%llX", (unsigned long long)v);
    return buf;
}

std::string Listing::dataRow(const Block& b, i64 r) const {
    const Image& img = *prog_.image();
    u32 rva = items_[b.index + r] & kRvaMask;
    VA  va  = img.rvaToVA(rva);

    std::string s;
    const Item item = static_cast<Item>(items_[b.index + r] >> 29);
    if (item == Item::Str || item == Item::WStr || prog_.hasName(va) || prog_.accessAt(va) || img.symbolForVA(va) || std::binary_search(pointed_.begin(), pointed_.end(), rva)) s = prog_.refName(va, 0, true);
    else if (std::binary_search(unwind_.begin(), unwind_.end(), rva)) s = "stru_" + hexDigits(va);
    else if (const RttiField* f = prog_.rttiAt(rva); f && f->start && f->size == 4) s = "stru_" + hexDigits(va);
    const std::string pad(s.size() < 24 ? 24 - s.size() : 0, ' ');
    std::string row = prefix(va) + (s.empty() ? s : prog_.marked(va, s)) + pad + " " + dataText(b, r);
    if (const RttiField* f = prog_.rttiAt(rva)) if (const char* note = noteText(f->note); *note) row += std::string("    ; ") + note;
    return row + noteAt(va);
}

std::string Listing::dataText(const Block& b, i64 r) const {
    const Image& img = *prog_.image();
    u32  rva  = items_[b.index + r] & kRvaMask;
    Item kind = static_cast<Item>(items_[b.index + r] >> 29);
    size_t size = itemSize(b, (size_t)r);
    VA va = img.rvaToVA(rva);
    const u8* p = img.imageData() + rva;
    const Section* sec = img.sectionForVA(va);
    bool uninit = sec && rva >= sec->rva + sec->rawSize;
    std::string s;

    switch (kind) {
        case Item::Str: case Item::WStr: {
            auto lit = prog_.stringAt(va, kind == Item::WStr ? 2 : 1);
            std::string t = lit ? lit->text : std::string();
            const auto* own = prog_.madeStringAt(va);
            const bool open = own && own->second.bytes <= t.size() * (own->second.wide ? 2 : 1);
            if (t.size() > 512) t = t.substr(0, 512) + "...";
            return s + (kind == Item::WStr ? "text \"UTF-16LE\", \"" : "db \"") + escapeC(t) + (open ? "\"" : "\",0");
        }
        case Item::Fill:
            if (uninit) return s + "db " + hexImm(size) + " dup(?)";
            if (*p) {
                const u64 to = rva + size, align = std::min<u64>(to & (0 - to), 32);
                if (size < align) return s + "align " + (align > 9 ? hexDigits(align) + "h" : std::to_string(align));
            }
            return s + "db " + hexImm(size) + " dup(" + (*p ? hexImm(*p) : "0") + ")";
        case Item::X: {
            if (isRuntimeFunction(rva)) return s + runtimeFunction(p);
            if (uninit) return s + "xmmword ?";
            char buf[48];
            u64 lo, hi;
            std::memcpy(&lo, p, 8);
            std::memcpy(&hi, p + 8, 8);
            std::snprintf(buf, sizeof(buf), "xmmword 0x%016llX%016llX", (unsigned long long)hi, (unsigned long long)lo);
            return s + buf;
        }
        default: break;
    }
    const char* dir = size == 8 ? "dq " : size == 4 ? "dd " : size == 2 ? "dw " : "db ";
    if (uninit) return s + dir + "?";
    u64 v = 0;
    std::memcpy(&v, p, size);
    if (v && size == 4 && v < img.imageSize() && isCodeRva(rva)) return s + "dd rva " + name(img.rvaToVA(v));
    if (const RttiField* f = v && size == 4 ? prog_.rttiAt(rva) : nullptr; f && f->ref && v < img.imageSize()) return s + "dd rva " + ref(img.rvaToVA(v));
    if (v && size == (img.is64() ? 8u : 4u))
        if (auto to = img.absToVA(rva, v, (int)size)) {
            const std::string text = prog_.quotedAt(*to);
            return s + dir + "offset " + ref(*to) + (text.empty() ? "" : "    ; " + text);
        }
    s += dir + hexImm(v);
    if (size == 1 && v >= 0x20 && v < 0x7F) { s += "    ; '"; s += (char)v; s += "'"; }
    return s;
}

std::string Listing::textAt(VA va) const {
    if (const Function* fn = prog_.functionContaining(va)) {
        auto in = std::upper_bound(fn->insns.begin(), fn->insns.end(), va,
                                   [](VA v, const disasm::Instruction& x) { return v < x.address; });
        return in == fn->insns.begin() ? std::string() : unmarked(asm_.text(*std::prev(in)));
    }
    const i64 r = rowForVA(va);
    if (r < 0) return {};
    auto it = std::prev(std::upper_bound(blocks_.begin(), blocks_.end(), r, [](i64 v, const Block& b) { return v < b.row; }));
    return it->kind == BlockKind::Data ? unmarked(dataText(*it, r - it->row)) : std::string();
}

i64 Listing::itemRow(VA va) const { return findRow(va, false); }
i64 Listing::rowForVA(VA va) const { return findRow(va, true); }

i64 Listing::findRow(VA va, bool heading) const {
    const Image& img = *prog_.image();
    if (!img.vaInImage(va)) return -1;
    if (const Function* fn = prog_.functionContaining(va)) {
        auto fi = std::lower_bound(fns_.begin(), fns_.end(), fn->entry,
                                   [](const Function* f, VA v) { return f->entry < v; });
        u32 idx = (u32)(fi - fns_.begin());
        auto b = std::lower_bound(blocks_.begin(), blocks_.end(), (u32)img.vaToRVA(fn->entry),
                                  [](const Block& x, u32 v) { return x.rva < v; });
        while (b != blocks_.end() && !(b->kind == BlockKind::Code && b->index == idx)) ++b;
        if (b == blocks_.end()) return -1;
        if (heading && va == fn->entry) return b->row;
        auto in = std::upper_bound(fn->insns.begin(), fn->insns.end(), va,
                                   [](VA v, const disasm::Instruction& x) { return v < x.address; });
        size_t k = (size_t)(in - fn->insns.begin()) - 1;
        auto bb = std::upper_bound(fn->blocks.begin(), fn->blocks.end(), k,
                                   [](size_t v, const BasicBlock& x) { return v < x.firstInsn; });
        const size_t first = entryBlock(*fn), own = (size_t)(bb - fn->blocks.begin()) - 1;
        return b->row + kHeaderRows + (i64)turned(*fn, k, first) + labelsAbove(*fn, own, first) + fn->blocks[own].label;
    }
    u32 rva = (u32)img.vaToRVA(va);
    auto b = std::upper_bound(blocks_.begin(), blocks_.end(), rva,
                              [](u32 v, const Block& x) { return v < x.rva; });
    while (b != blocks_.begin()) {
        --b;
        if (b->kind != BlockKind::Data) { if (b->kind == BlockKind::Section) return -1; continue; }
        if (rva >= b->end) return -1;
        auto first = items_.begin() + b->index;
        auto it = std::upper_bound(first, first + b->count, rva,
                                   [](u32 v, u32 x) { return v < (x & kRvaMask); });
        return b->row + (it - first) - 1;
    }
    return -1;
}

}
