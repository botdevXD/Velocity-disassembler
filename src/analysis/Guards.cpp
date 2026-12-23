#include "analysis/Guards.h"
#include "pe/PEFormat.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <unordered_map>

namespace velocity_dism::analysis {

namespace {

constexpr u32 kMagic = 0x19930520;
constexpr u32 kMost = 4096;

struct Part { u32 begin, end, owner, info; };

struct Reader {
    const Image& img;
    const u8*    mem;
    u32          size;

    explicit Reader(const Image& i) : img(i), mem(i.imageData()), size((u32)i.imageSize()) {}

    bool fits(u64 at, u64 n) const { return at <= size && n <= size - at; }
    u32  word(u32 at) const { u32 v = 0; if (fits(at, 4)) std::memcpy(&v, mem + at, 4); return v; }
    u8   byte(u32 at) const { return fits(at, 1) ? mem[at] : 0; }
    bool code(u32 at) const { return at && at < size && img.isExecutableVA(img.rvaToVA(at)); }
    u32  pointer(u32 at) const {
        const auto to = img.absToVA(at, word(at), 4);
        return to && img.vaInImage(*to) ? (u32)img.vaToRVA(*to) : 0;
    }
};

struct Packed {
    const Reader& r;
    u32 at;
    bool bad = false;

    u32 number() {
        static constexpr u8 kLength[16] = {1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5};
        const u32 n = kLength[r.byte(at) & 15];
        if (!r.fits(at, n)) { bad = true; return 0; }
        u32 v = 0;
        if (n == 5) std::memcpy(&v, r.mem + at + 1, 4);
        else { std::memcpy(&v, r.mem + at, n); v >>= n; }
        at += n;
        return v;
    }
    u32 word() { if (!r.fits(at, 4)) { bad = true; return 0; } const u32 v = r.word(at); at += 4; return v; }
    u8  byte() { if (!r.fits(at, 1)) { bad = true; return 0; } return r.mem[at++]; }
};

struct State { u32 at; i32 state; };

class Finder {
public:
    explicit Finder(const Image& img) : r_(img) {}

    std::vector<Guarded> run(ThreadPool& pool) {
        if (r_.img.format() != Format::PE) return {};
        if (r_.img.is64()) wide(); else narrow(pool);
        std::erase_if(out_, [](const Guarded& g) { return g.tries.empty(); });
        for (Guarded& g : out_) if (g.tries[0].cpp) std::stable_sort(g.tries.begin(), g.tries.end(), [](const Guard& a, const Guard& b) { return a.high - a.low != b.high - b.low ? a.high - a.low < b.high - b.low : a.block < b.block; });
        std::sort(out_.begin(), out_.end(), [](const Guarded& a, const Guarded& b) { return a.fn != b.fn ? a.fn < b.fn : a.anchor < b.anchor; });
        return std::move(out_);
    }

private:
    const Part* partAt(u32 at) const {
        const auto it = std::upper_bound(parts_.begin(), parts_.end(), at, [](u32 v, const Part& p) { return v < p.begin; });
        return it != parts_.begin() && at < std::prev(it)->end ? &*std::prev(it) : nullptr;
    }

    u32 ownerOf(u32 info, u32 begin) const {
        for (int hop = 0; hop < 32; ++hop) {
            if ((info & 3) || !r_.fits(info, 4) || !(r_.byte(info) >> 3 & 4)) return begin;
            const u32 up = info + 4 + 2 * ((r_.byte(info + 2) + 1u) & ~1u);
            if (!r_.fits(up, 12)) return begin;
            begin = r_.word(up);
            info = r_.word(up + 8);
        }
        return begin;
    }

    void wide() {
        const auto& dir = r_.img.directory(pe::DIR_EXCEPTION);
        if (!dir.VirtualAddress || (u64)dir.VirtualAddress + dir.Size > r_.size) return;
        std::vector<std::pair<Part, u32>> guarded;
        for (u32 at = dir.VirtualAddress; at + 12 <= dir.VirtualAddress + dir.Size; at += 12) {
            const u32 begin = r_.word(at), end = r_.word(at + 4), info = r_.word(at + 8);
            if (!begin || begin >= end || end > r_.size || (info & 3) || !r_.fits(info, 8)) continue;
            const Part p{begin, end, ownerOf(info, begin), info};
            parts_.push_back(p);
            const u32 data = info + 4 + 2 * ((r_.byte(info + 2) + 1u) & ~1u);
            if ((r_.byte(info) >> 3 & 3) && !(r_.byte(info) >> 3 & 4) && r_.fits(data, 12) && r_.code(r_.word(data))) guarded.push_back({p, data + 4});
        }
        std::sort(parts_.begin(), parts_.end(), [](const Part& a, const Part& b) { return a.begin < b.begin; });
        std::map<u32, std::vector<Part>> shared;
        for (const auto& [p, data] : guarded) {
            const u32 first = r_.word(data);
            if (r_.fits(first, 40) && first > 0x1000 && r_.word(first) >= kMagic && r_.word(first) <= kMagic + 2) shared[first].push_back(p);
            else if (!scopes(p, data)) packed(p, first);
        }
        for (const auto& [info, all] : shared) classic(info, all);
    }

    Guarded& add(const Part& p) {
        Guarded& g = out_.emplace_back();
        g.fn = p.owner;
        const u8 frame = r_.byte(p.info + 3);
        if (frame & 15) { g.frameReg = frame & 15; g.frameOff = (frame >> 4) * 16; }
        return g;
    }

    bool scopes(const Part& p, u32 data) {
        const u32 count = r_.word(data);
        if (!count || count > kMost || !r_.fits(data + 4, 16ull * count)) return false;
        std::vector<Guard> tries;
        for (u32 i = 0; i < count; ++i) {
            const u32 at = data + 4 + 16 * i, begin = r_.word(at), end = r_.word(at + 4), filter = r_.word(at + 8), target = r_.word(at + 12);
            const Part* in = partAt(begin);
            if (begin >= end || !in || in->owner != p.owner || !(filter == 1 || r_.code(filter)) || (target && !r_.code(target))) return false;
            if (!target) continue;
            Guard* same = nullptr;
            for (Guard& g : tries) if (g.handler == target && g.filter == filter) same = &g;
            if (!same) {
                same = &tries.emplace_back();
                same->handler = target;
                same->filter = filter;
                same->block = (u32)tries.size();
            }
            same->ranges.push_back({begin, end});
        }
        if (!tries.empty()) add(p).tries = std::move(tries);
        return true;
    }

    std::vector<u32> resumesOf(u32 handler, u32 owner, const std::vector<u32>& rooms = {}) const {
        std::vector<u32> to;
        const Part* in = partAt(handler);
        if (!in) return to;
        for (u32 at = handler; at + 7 <= in->end; ++at) {
            if (r_.byte(at) != 0x48 || r_.byte(at + 1) != 0x8D || r_.byte(at + 2) != 0x05) continue;
            const u32 there = at + 7 + r_.word(at + 3);
            const Part* p = partAt(there);
            if (p && (p->owner == owner || std::find(rooms.begin(), rooms.end(), p->begin) != rooms.end()) && there != p->begin && std::find(to.begin(), to.end(), there) == to.end()) to.push_back(there);
        }
        return to;
    }

    void rangesOf(Guard& g, const std::vector<State>& map, i32 low, i32 high) const {
        for (size_t i = 0; i < map.size(); ++i) {
            if (map[i].state < low || map[i].state > high) continue;
            const Part* p = partAt(map[i].at);
            if (!p) continue;
            const u32 end = i + 1 < map.size() && map[i + 1].at > map[i].at ? std::min(map[i + 1].at, p->end) : p->end;
            if (!g.ranges.empty() && g.ranges.back().second == map[i].at) g.ranges.back().second = end;
            else g.ranges.push_back({map[i].at, end});
        }
    }

    void classic(u32 info, const std::vector<Part>& all) {
        const u32 blocks = r_.word(info + 12), table = r_.word(info + 16), entries = r_.word(info + 20), ips = r_.word(info + 24);
        if (!blocks || blocks > kMost || entries > 1u << 20 || !r_.fits(table, 20ull * blocks) || !r_.fits(ips, 8ull * entries)) return;
        std::vector<State> map;
        for (u32 i = 0; i < entries; ++i) map.push_back({r_.word(ips + 8 * i), (i32)r_.word(ips + 8 * i + 4)});
        std::vector<Guard> tries;
        std::vector<u32> handlers;
        for (u32 b = 0; b < blocks; ++b) {
            const u32 at = table + 20 * b, count = r_.word(at + 12), list = r_.word(at + 16);
            if (!count || count > kMost || !r_.fits(list, 20ull * count)) return;
            for (u32 k = 0; k < count; ++k) {
                Guard& g = tries.emplace_back();
                const u32 h = list + 20 * k;
                g.cpp = g.funclet = true;
                g.adjectives = r_.word(h);
                g.type = r_.word(h + 4);
                g.object = (i32)r_.word(h + 8);
                g.handler = r_.word(h + 12);
                g.block = b + 1;
                if (!r_.code(g.handler)) return;
                g.low = (i32)r_.word(at);
                g.high = (i32)r_.word(at + 4);
                rangesOf(g, map, g.low, g.high);
                handlers.push_back(g.handler);
            }
        }
        for (const Part& p : all) {
            if (std::find(handlers.begin(), handlers.end(), p.begin) != handlers.end()) continue;
            for (Guard& g : tries) g.resume = resumesOf(g.handler, p.owner, handlers);
            add(p).tries = std::move(tries);
            return;
        }
    }

    void packed(const Part& p, u32 info) {
        if (info < 0x1000 || !r_.fits(info, 8) || r_.code(info)) return;
        Packed c{r_, info};
        const u8 head = c.byte();
        if ((head & 0x80) || !(head & 0x10)) return;
        if (head & 4) c.number();
        if (head & 8) c.word();
        Packed blocks{r_, c.word()};
        const u32 states = c.word();
        if (c.bad || !r_.fits(blocks.at, 8) || !r_.fits(states, 2) || r_.code(blocks.at) || r_.code(states)) return;

        std::vector<State> map;
        const auto read = [&](u32 at, u32 from) {
            Packed s{r_, at};
            const u32 n = s.number();
            if (n > 1u << 20) return false;
            u32 ip = from;
            for (u32 i = 0; i < n && !s.bad; ++i) { ip += s.number(); map.push_back({ip, (i32)s.number() - 1}); }
            return !s.bad;
        };
        if (head & 2) {
            Packed s{r_, states};
            const u32 n = s.number();
            if (n > kMost) return;
            for (u32 i = 0; i < n; ++i) { const u32 from = s.word(), at = s.word(); if (s.bad || !read(at, from)) return; }
        } else if (!read(states, p.begin)) return;

        const u32 count = blocks.number();
        if (!count || count > kMost) return;
        std::vector<Guard> tries;
        for (u32 b = 0; b < count; ++b) {
            const i32 low = (i32)blocks.number(), high = (i32)blocks.number();
            blocks.number();
            Packed list{r_, blocks.word()};
            const u32 n = list.number();
            if (blocks.bad || low > high || !n || n > kMost) return;
            for (u32 k = 0; k < n; ++k) {
                Guard& g = tries.emplace_back();
                const u8 h = list.byte();
                g.cpp = g.funclet = true;
                g.block = b + 1;
                if (h & 1) g.adjectives = list.number();
                if (h & 2) g.type = list.word();
                if (h & 4) g.object = (i32)list.number();
                g.handler = list.word();
                for (int i = 0; i < (h >> 4 & 3); ++i) g.resume.push_back(h & 8 ? list.word() : p.begin + list.number());
                if (list.bad || !partAt(g.handler) || partAt(g.handler)->begin != g.handler) return;
                g.counted = g.resume.size() > 1;
                for (const u32 to : g.resume) if (!r_.code(to)) return;
                if (g.resume.empty()) g.resume = resumesOf(g.handler, p.owner);
                g.low = low;
                g.high = high;
                rangesOf(g, map, low, high);
            }
        }
        add(p).tries = std::move(tries);
    }

    void narrow(ThreadPool& pool) {
        std::unordered_map<u32, u32> infos;
        for (const Section& s : r_.img.sections()) {
            if (s.executable) continue;
            const u32 end = std::min<u32>((u32)s.rva + s.rawSize, r_.size);
            for (u32 at = (u32)(s.rva + 3) & ~3u; at + 36 <= end; at += 4)
                if (const u32 m = r_.word(at); m >= kMagic && m <= kMagic + 2 && r_.word(at + 4) < 1u << 20 && r_.word(at + 12) <= kMost) infos.emplace(at, 0);
        }
        struct Found { u32 anchor, table; i32 state; bool cpp; };
        std::vector<std::pair<u32, u32>> pieces;
        for (const Section& s : r_.img.sections()) {
            if (!s.executable) continue;
            const u32 end = std::min<u32>((u32)s.rva + s.rawSize, r_.size);
            for (u32 at = (u32)s.rva; at < end; at += 1u << 18) pieces.push_back({at, std::min(end, at + (1u << 18))});
        }
        std::vector<std::vector<Found>> found(pieces.size());
        pool.parallelFor(0, pieces.size(), [&](size_t i) {
            for (u32 at = pieces[i].first; at < pieces[i].second && r_.fits(at, 24); ++at) {
                i32 state = -4;
                u32 to = 0;
                const bool pushed = r_.mem[at] == 0x68;
                const auto calls = [&] { const u8* p = r_.mem + at + 5; return p[0] == 0xE8 || (p[0] == 0x6A && p[2] == 0xE8) || (p[0] == 0x68 && p[5] == 0xE8); };
                if (pushed) to = r_.pointer(at + 1);
                else if (r_.mem[at] == 0xB8 && calls()) to = r_.pointer(at + 1);
                else if (r_.mem[at] == 0xC7 && r_.mem[at + 1] == 0x45) { to = r_.pointer(at + 3); state = (i8)r_.mem[at + 2] + 4; }
                else if (r_.mem[at] == 0xC7 && r_.mem[at + 1] == 0x85) { to = r_.pointer(at + 6); state = (i32)r_.word(at + 2) + 4; }
                if (!to || state >= 0) continue;
                if (r_.code(to)) {
                    if (infos.empty()) continue;
                    for (u32 k = to; k < to + 48 && r_.fits(k, 10); ++k) {
                        if (r_.mem[k] == 0xC3 || r_.mem[k] == 0xCC) break;
                        if (r_.mem[k] != 0xB8 || r_.mem[k + 5] != 0xE9) continue;
                        if (const u32 info = r_.pointer(k + 1); infos.count(info)) { found[i].push_back({at, info, state, true}); break; }
                    }
                    continue;
                }
                if (r_.mem[at] == 0xB8) continue;
                if (!pushed) {
                    bool linked = false;
                    for (u32 k = at; k < at + 64 && r_.fits(k, 8) && !linked; ++k) linked = r_.mem[k] == 0x64 && (!r_.word(k + 2) || !r_.word(k + 3));
                    if (linked) found[i].push_back({at, to, state, false});
                    continue;
                }
                static constexpr u8 kLink[] = {0x64, 0xA1, 0, 0, 0, 0}, kHelper[] = {0x64, 0xFF, 0x35, 0, 0, 0, 0};
                const bool plain = r_.mem[at + 5] == 0x68 && !std::memcmp(r_.mem + at + 10, kLink, sizeof kLink);
                bool helped = false;
                if (!plain && r_.mem[at + 5] == 0xE8)
                    if (const u32 call = at + 10 + r_.word(at + 6); r_.code(call) && r_.fits(call, 12)) helped = r_.mem[call] == 0x68 && (!std::memcmp(r_.mem + call + 5, kHelper, sizeof kHelper) || !std::memcmp(r_.mem + call + 5, kLink, sizeof kLink));
                if (plain || helped) found[i].push_back({at, to, state, false});
            }
        });
        for (const auto& list : found)
            for (const Found& f : list) {
                Guarded g;
                g.anchor = f.anchor;
                g.state = f.state;
                if (f.cpp ? oldClassic(g, f.table) : oldScopes(g, f.table)) out_.push_back(std::move(g));
            }
    }

    bool oldClassic(Guarded& out, u32 info) const {
        const u32 blocks = r_.word(info + 12), table = r_.pointer(info + 16);
        if (!blocks || !table || !r_.fits(table, 20ull * blocks)) return false;
        for (u32 b = 0; b < blocks; ++b) {
            const u32 at = table + 20 * b, count = r_.word(at + 12), list = r_.pointer(at + 16);
            const i32 low = (i32)r_.word(at), high = (i32)r_.word(at + 4);
            if (low > high || !count || count > kMost || !list || !r_.fits(list, 16ull * count)) return false;
            for (u32 k = 0; k < count; ++k) {
                Guard& g = out.tries.emplace_back();
                const u32 h = list + 16 * k;
                g.cpp = true;
                g.adjectives = r_.word(h);
                g.type = r_.pointer(h + 4);
                g.object = (i32)r_.word(h + 8);
                g.handler = r_.pointer(h + 12);
                g.block = b + 1;
                g.states.push_back({low, high});
                g.low = low;
                g.high = high;
                g.within = high + 1;
                if (!r_.code(g.handler)) return false;
            }
        }
        return true;
    }

    bool oldScopes(Guarded& out, u32 table) const {
        u32 at = table;
        i32 none = -1;
        if (r_.word(table) != ~0u) {
            if (!r_.fits(table, 28) || r_.word(table + 16) != 0xFFFFFFFE) return false;
            at = table + 16;
            none = -2;
        }
        struct Entry { i32 outer; u32 filter, handler; };
        std::vector<Entry> all;
        for (; all.size() < kMost && r_.fits(at, 12); at += 12) {
            const Entry e{(i32)r_.word(at), r_.pointer(at + 4), r_.pointer(at + 8)};
            if ((e.outer != none && (e.outer < 0 || e.outer >= (i32)all.size())) || !r_.code(e.handler) || (r_.word(at + 4) && !r_.code(e.filter))) break;
            all.push_back(e);
        }
        for (size_t i = all.size(); i-- > 0;) {
            if (!all[i].filter) continue;
            Guard& g = out.tries.emplace_back();
            g.handler = all[i].handler;
            g.filter = all[i].filter;
            g.block = (u32)(all.size() - i);
            g.within = all[i].outer;
            for (size_t k = i; k < all.size(); ++k) {
                i32 up = (i32)k;
                while (up > (i32)i) up = all[up].outer;
                if (up == (i32)i) g.states.push_back({(i32)k, (i32)k});
            }
        }
        return !out.tries.empty();
    }

    Reader               r_;
    std::vector<Part>    parts_;
    std::vector<Guarded> out_;
};

}

std::vector<Guarded> findGuards(const Image& img, ThreadPool& pool) { return Finder(img).run(pool); }

}
