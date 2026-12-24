#include "analysis/Guards.h"
#include "pe/PEFormat.h"
#include <algorithm>
#include <cstring>
#include <iterator>
#include <map>
#include <memory>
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
struct Step { i32 to = -1; u32 action = 0, destroys = 0; i32 object = 0; bool pointed = false; };

class Finder {
public:
    explicit Finder(const Image& img) : r_(img) {}
    Finder(const Finder& all, int) : r_(all.r_), known_(&all.parts_) {}

    std::vector<Guarded> run(ThreadPool& pool) {
        if (r_.img.format() != Format::PE) return {};
        if (r_.img.is64()) wide(pool); else narrow(pool);
        std::erase_if(out_, [](const Guarded& g) { return g.tries.empty(); });
        for (Guarded& g : out_) order(g);
        std::sort(out_.begin(), out_.end(), [](const Guarded& a, const Guarded& b) { return a.fn != b.fn ? a.fn < b.fn : a.anchor < b.anchor; });
        std::sort(cleanups.begin(), cleanups.end());
        cleanups.erase(std::unique(cleanups.begin(), cleanups.end()), cleanups.end());
        return std::move(out_);
    }

    Guarded lookup(const Guarded* known, u32 fn, u32 end) {
        Guarded out = known ? *known : Guarded{};
        out.fn = fn;
        if (r_.img.format() != Format::PE) return out;
        if (!r_.img.is64()) {
            Found f;
            for (u32 at = fn; at < std::min(end, fn + 0x40) && r_.fits(at, 24); ++at) {
                if (known && known->anchor && at != known->anchor) continue;
                if (!anchored(at, nullptr, f)) continue;
                out.anchor = f.anchor;
                out.state = f.state;
                if (f.cpp) addSteps(out.tries, oldSteps(f.table), nullptr, r_.word(f.table + 12));
                else { out.tries.clear(); oldScopes(out, f.table, true); }
                break;
            }
            order(out);
            return out;
        }
        const Part* const p = partAt(fn);
        if (!p || p->begin != fn || !(r_.byte(p->info) >> 3 & 3) || (r_.byte(p->info) >> 3 & 4)) return out;
        const Part part = *p;
        const u32 data = part.info + 4 + 2 * ((r_.byte(part.info + 2) + 1u) & ~1u);
        if (!r_.fits(data, 12) || !r_.code(r_.word(data))) return out;
        if (const u8 frame = r_.byte(part.info + 3); frame & 15) { out.frameReg = frame & 15; out.frameOff = (frame >> 4) * 16; }
        const u32 first = r_.word(data + 4);
        if (r_.fits(first, 40) && first > 0x1000 && r_.word(first) >= kMagic && r_.word(first) <= kMagic + 2) {
            const u32 blocks = r_.word(first + 12), entries = r_.word(first + 20), ips = r_.word(first + 24);
            out.info = first;
            if (blocks > kMost || entries > 1u << 20 || !r_.fits(ips, 8ull * entries)) return out;
            std::vector<State> map;
            for (u32 i = 0; i < entries; ++i) map.push_back({r_.word(ips + 8 * i), (i32)r_.word(ips + 8 * i + 4)});
            addSteps(out.tries, stepsAt(r_.word(first + 4), r_.word(first + 8)), &map, blocks);
        } else {
            std::vector<Guard> tries;
            if (scopesOf(part, data + 4, tries, true)) out.tries = std::move(tries);
            else packed(part, first, &out);
        }
        order(out);
        return out;
    }

    bool quiet(u32 fn, u32 end) const {
        if (r_.img.format() != Format::PE) return false;
        if (!r_.img.is64()) {
            Found f;
            for (u32 at = fn; at < std::min(end, fn + 0x40) && r_.fits(at, 24); ++at) if (anchored(at, nullptr, f)) return f.cpp && r_.word(f.table) == kMagic + 2 && (r_.word(f.table + 32) & 4);
            return false;
        }
        const Part* const p = partAt(fn);
        if (!p || p->begin != fn || !(r_.byte(p->info) >> 3 & 3) || (r_.byte(p->info) >> 3 & 4)) return false;
        const u32 data = p->info + 4 + 2 * ((r_.byte(p->info + 2) + 1u) & ~1u);
        if (!r_.fits(data, 8) || !r_.code(r_.word(data))) return false;
        const u32 info = r_.word(data + 4);
        if (info < 0x1000 || !r_.fits(info, 40)) return false;
        if (r_.word(info) == kMagic + 2) return (r_.word(info + 36) & 4) != 0;
        std::vector<Guard> tries;
        if (scopesOf(*p, data + 4, tries, true)) return false;
        const u8 head = r_.byte(info);
        return (head & 0xC0) == 0x40 && !inside(info);
    }

    std::vector<u32> cleanups;

private:
    struct Found { u32 anchor = 0, table = 0; i32 state = -4; bool cpp = false; };

    static void order(Guarded& g) {
        if (g.tries.empty() || !g.tries[0].cpp) return;
        std::stable_sort(g.tries.begin(), g.tries.end(), [](const Guard& a, const Guard& b) { return a.high - a.low != b.high - b.low ? a.high - a.low < b.high - b.low : a.block < b.block; });
    }

    const Part* partAt(u32 at) const {
        const std::vector<Part>& parts = known_ ? *known_ : parts_;
        if (parts.empty() && r_.img.is64()) {
            const auto& dir = r_.img.directory(pe::DIR_EXCEPTION);
            if (!dir.VirtualAddress || (u64)dir.VirtualAddress + dir.Size > r_.size) return nullptr;
            u32 lo = 0, hi = dir.Size / 12;
            while (lo < hi) { const u32 mid = (lo + hi) / 2; if (r_.word(dir.VirtualAddress + 12 * mid) <= at) lo = mid + 1; else hi = mid; }
            if (!lo) return nullptr;
            const u32 e = dir.VirtualAddress + 12 * (lo - 1);
            last_ = {r_.word(e), r_.word(e + 4), r_.word(e), r_.word(e + 8)};
            return at < last_.end && !(last_.info & 3) && r_.fits(last_.info, 8) ? &last_ : nullptr;
        }
        const auto it = std::upper_bound(parts.begin(), parts.end(), at, [](u32 v, const Part& p) { return v < p.begin; });
        return it != parts.begin() && at < std::prev(it)->end ? &*std::prev(it) : nullptr;
    }

    bool inside(u32 at) const { return partAt(at) != nullptr; }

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

    void wide(ThreadPool& pool) {
        const auto& dir = r_.img.directory(pe::DIR_EXCEPTION);
        if (!dir.VirtualAddress || (u64)dir.VirtualAddress + dir.Size > r_.size) return;
        using Held = std::vector<std::pair<Part, u32>>;
        const u32 count = dir.Size / 12, chunk = 8192, chunks = (count + chunk - 1) / chunk;
        std::vector<std::vector<Part>> pieces(chunks);
        std::vector<Held> found(chunks);
        pool.parallelFor(0, chunks, [&](size_t c) {
            for (u32 i = (u32)c * chunk; i < std::min(count, ((u32)c + 1) * chunk); ++i) {
                const u32 at = dir.VirtualAddress + 12 * i;
                const u32 begin = r_.word(at), end = r_.word(at + 4), info = r_.word(at + 8);
                if (!begin || begin >= end || end > r_.size || (info & 3) || !r_.fits(info, 8)) continue;
                const Part p{begin, end, ownerOf(info, begin), info};
                pieces[c].push_back(p);
                const u32 data = info + 4 + 2 * ((r_.byte(info + 2) + 1u) & ~1u);
                if ((r_.byte(info) >> 3 & 3) && !(r_.byte(info) >> 3 & 4) && r_.fits(data, 12) && r_.code(r_.word(data))) found[c].push_back({p, data + 4});
            }
        });
        for (const auto& p : pieces) parts_.insert(parts_.end(), p.begin(), p.end());
        std::sort(parts_.begin(), parts_.end(), [](const Part& a, const Part& b) { return a.begin < b.begin; });
        std::vector<std::unique_ptr<Finder>> own(chunks);
        std::vector<std::vector<std::pair<u32, Part>>> older(chunks);
        pool.parallelFor(0, chunks, [&](size_t c) {
            own[c] = std::make_unique<Finder>(*this, 0);
            for (const auto& [p, data] : found[c]) {
                const u32 first = r_.word(data);
                if (r_.fits(first, 40) && first > 0x1000 && r_.word(first) >= kMagic && r_.word(first) <= kMagic + 2) older[c].push_back({first, p});
                else if (!own[c]->scopes(p, data)) own[c]->packed(p, first);
            }
        });
        std::map<u32, std::vector<Part>> shared;
        for (u32 c = 0; c < chunks; ++c) {
            std::move(own[c]->out_.begin(), own[c]->out_.end(), std::back_inserter(out_));
            cleanups.insert(cleanups.end(), own[c]->cleanups.begin(), own[c]->cleanups.end());
            for (const auto& [first, p] : older[c]) shared[first].push_back(p);
        }
        for (const auto& [info, all] : shared) {
            loose(stepsAt(r_.word(info + 4), r_.word(info + 8)));
            classic(info, all);
        }
    }

    void loose(const std::vector<Step>& steps) {
        for (const Step& s : steps) if (const u32 at = s.action ? s.action : s.destroys; at && !partAt(at)) cleanups.push_back(at);
    }

    Guarded& add(const Part& p) {
        Guarded& g = out_.emplace_back();
        g.fn = p.owner;
        const u8 frame = r_.byte(p.info + 3);
        if (frame & 15) { g.frameReg = frame & 15; g.frameOff = (frame >> 4) * 16; }
        return g;
    }

    bool scopes(const Part& p, u32 data) {
        std::vector<Guard> tries;
        if (!scopesOf(p, data, tries, false)) return false;
        if (!tries.empty()) add(p).tries = std::move(tries);
        return true;
    }

    bool scopesOf(const Part& p, u32 data, std::vector<Guard>& tries, bool all) const {
        const u32 count = r_.word(data);
        if (!count || count > kMost || !r_.fits(data + 4, 16ull * count)) return false;
        for (u32 i = 0; i < count; ++i) {
            const u32 at = data + 4 + 16 * i, begin = r_.word(at), end = r_.word(at + 4), filter = r_.word(at + 8), target = r_.word(at + 12);
            const Part* in = all ? &p : partAt(begin);
            if (begin >= end || !in || in->owner != p.owner || !(filter == 1 || r_.code(filter)) || (target && !r_.code(target))) return false;
            if (!target && (!all || filter == 1)) continue;
            const bool last = !target;
            Guard* same = nullptr;
            for (Guard& g : tries) if (g.cleanup == last && g.handler == (last ? filter : target) && (last || g.filter == filter)) same = &g;
            if (!same) {
                same = &tries.emplace_back();
                same->handler = last ? filter : target;
                same->filter = last ? 0 : filter;
                same->cleanup = same->funclet = last;
                same->block = (u32)tries.size();
            }
            same->ranges.push_back({begin, end});
        }
        const auto size = [](const Guard& g) { u64 n = 0; for (const auto& [from, to] : g.ranges) n += to - from; return n; };
        bool mixed = false;
        for (size_t i = 0; i < tries.size() && tries.size() < 256; ++i)
            for (size_t k = i + 1; k < tries.size() && !mixed; ++k) {
                if (tries[i].ranges.size() < 2 || size(tries[i]) <= size(tries[k])) continue;
                mixed = std::all_of(tries[k].ranges.begin(), tries[k].ranges.end(), [&](const auto& r) { return std::any_of(tries[i].ranges.begin(), tries[i].ranges.end(), [&](const auto& w) { return r.first >= w.first && r.second <= w.second; }); });
            }
        if (mixed) std::stable_sort(tries.begin(), tries.end(), [&](const Guard& a, const Guard& b) { return size(a) < size(b); });
        return true;
    }

    void addSteps(std::vector<Guard>& tries, const std::vector<Step>& steps, const std::vector<State>* map, u32 blocks) const {
        const i32 n = (i32)steps.size();
        for (i32 s = 0; s < n; ++s) if (steps[(size_t)s].to >= s || steps[(size_t)s].to < -1) return;
        std::vector<i32> top((size_t)n), own((size_t)n, -1);
        for (i32 s = n; s-- > 0;) {
            top[(size_t)s] = std::max(top[(size_t)s], s);
            if (const i32 up = steps[(size_t)s].to; up >= 0) top[(size_t)up] = std::max(top[(size_t)up], top[(size_t)s]);
        }
        const size_t first = tries.size();
        for (i32 s = 0; s < n && tries.size() < kMost; ++s) {
            const Step& step = steps[(size_t)s];
            if (!step.action && !step.destroys) continue;
            own[(size_t)s] = (i32)tries.size();
            Guard& g = tries.emplace_back();
            g.cpp = g.cleanup = true;
            g.funclet = step.action != 0;
            g.handler = step.action;
            g.destroys = step.destroys;
            g.object = step.object;
            g.pointed = step.pointed;
            g.block = blocks + 1 + (u32)s;
            g.low = s;
            g.high = top[(size_t)s];
            g.within = step.to;
        }
        size_t budget = 1u << 20;
        const auto climb = [&](i32 state, const auto& f) {
            for (; state >= 0 && state < n && budget; state = steps[(size_t)state].to, --budget) if (own[(size_t)state] >= 0) f(tries[(size_t)own[(size_t)state]]);
        };
        if (!map) for (i32 s = 0; s < n; ++s) climb(s, [&](Guard& g) { if (!g.states.empty() && g.states.back().second == s - 1) g.states.back().second = s; else g.states.push_back({s, s}); });
        else
            for (size_t i = 0; i < map->size(); ++i) {
                const State& m = (*map)[i];
                const Part* p = m.state >= 0 ? partAt(m.at) : nullptr;
                if (!p) continue;
                const u32 end = i + 1 < map->size() && (*map)[i + 1].at > m.at ? std::min((*map)[i + 1].at, p->end) : p->end;
                climb(m.state, [&](Guard& g) { if (!g.ranges.empty() && g.ranges.back().second == m.at) g.ranges.back().second = end; else g.ranges.push_back({m.at, end}); });
            }
        tries.erase(std::remove_if(tries.begin() + (ptrdiff_t)first, tries.end(), [](const Guard& g) { return g.ranges.empty() && g.states.empty(); }), tries.end());
    }

    std::vector<Step> stepsAt(u32 n, u32 at) const {
        std::vector<Step> steps;
        if (!n || n > 1u << 16 || !r_.fits(at, 8ull * n)) return steps;
        for (u32 i = 0; i < n; ++i) {
            const u32 action = r_.word(at + 8 * i + 4);
            if (action && !r_.code(action)) return {};
            steps.push_back({(i32)r_.word(at + 8 * i), action});
        }
        return steps;
    }

    std::vector<Step> oldSteps(u32 info) const {
        std::vector<Step> steps;
        const u32 n = r_.word(info + 4), at = r_.pointer(info + 8);
        if (!n || n > 1u << 16 || !at || !r_.fits(at, 8ull * n)) return steps;
        for (u32 i = 0; i < n; ++i) {
            const u32 action = r_.pointer(at + 8 * i + 4);
            if (r_.word(at + 8 * i + 4) && !r_.code(action)) return {};
            steps.push_back({(i32)r_.word(at + 8 * i), action});
        }
        return steps;
    }

    std::vector<Step> packedSteps(u32 at) const {
        std::vector<Step> steps;
        Packed c{r_, at};
        const u32 n = c.number();
        if (!n || n > 1u << 16) return steps;
        std::unordered_map<u32, i32> starts;
        for (u32 i = 0; i < n; ++i) {
            const u32 here = c.at, head = c.number(), back = head >> 2;
            starts[here] = (i32)i;
            Step s;
            if (const auto it = starts.find(here - back); back && it != starts.end()) s.to = it->second;
            if ((head & 3) == 3) s.action = c.word();
            else if (head & 3) { s.destroys = c.word(); s.object = (i32)c.number(); s.pointed = (head & 3) == 2; }
            if (c.bad || (s.action && !r_.code(s.action)) || (s.destroys && !r_.code(s.destroys))) return {};
            steps.push_back(s);
        }
        return steps;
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

    void packed(const Part& p, u32 info, Guarded* only = nullptr) {
        if (info < 0x1000 || !r_.fits(info, 8) || inside(info)) return;
        Packed c{r_, info};
        const u8 head = c.byte();
        if ((head & 0x80) || !(head & (only ? 8 : 0x18))) return;
        if (head & 4) c.number();
        const u32 unwinds = head & 8 ? c.word() : 0;
        if (!only && !c.bad && unwinds && r_.fits(unwinds, 2) && !inside(unwinds)) loose(packedSteps(unwinds));
        if (!only && !(head & 0x10)) return;
        Packed blocks{r_, head & 0x10 ? c.word() : 0};
        const u32 states = c.word();
        if (c.bad || ((head & 0x10) && (!r_.fits(blocks.at, 8) || inside(blocks.at))) || !r_.fits(states, 2) || inside(states)) return;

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

        if (only) {
            if (!r_.fits(unwinds, 2) || inside(unwinds)) return;
            const u32 count = head & 0x10 ? blocks.number() : 0;
            std::sort(map.begin(), map.end(), [](const State& a, const State& b) { return a.at < b.at; });
            addSteps(only->tries, packedSteps(unwinds), &map, count);
            return;
        }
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
            const u32 end = std::min<u32>((u32)s.rva + s.rawSize, r_.size);
            for (u32 at = (u32)(s.rva + 3) & ~3u; at + 36 <= end; at += 4)
                if (const u32 m = r_.word(at); m >= kMagic && m <= kMagic + 2 && r_.word(at + 4) < 1u << 20 && r_.word(at + 12) <= kMost) infos.emplace(at, 0);
        }
        std::vector<std::pair<u32, u32>> pieces;
        for (const Section& s : r_.img.sections()) {
            if (!s.executable) continue;
            const u32 end = std::min<u32>((u32)s.rva + s.rawSize, r_.size);
            for (u32 at = (u32)s.rva; at < end; at += 1u << 18) pieces.push_back({at, std::min(end, at + (1u << 18))});
        }
        std::vector<std::vector<Found>> found(pieces.size());
        pool.parallelFor(0, pieces.size(), [&](size_t i) {
            Found f;
            for (u32 at = pieces[i].first; at < pieces[i].second && r_.fits(at, 24); ++at) if (anchored(at, &infos, f)) found[i].push_back(f);
        });
        for (const auto& list : found)
            for (const Found& f : list) {
                Guarded g;
                g.anchor = f.anchor;
                g.state = f.state;
                if (f.cpp) { for (const Step& s : oldSteps(f.table)) if (s.action) cleanups.push_back(s.action); }
                else {
                    Guarded whole;
                    oldScopes(whole, f.table, true);
                    for (const Guard& t : whole.tries) if (t.cleanup) cleanups.push_back(t.handler);
                }
                if (f.cpp ? oldClassic(g, f.table) : oldScopes(g, f.table, false)) out_.push_back(std::move(g));
            }
    }

    bool anchored(u32 at, const std::unordered_map<u32, u32>* infos, Found& out) const {
        i32 state = -4;
        u32 to = 0;
        const bool pushed = r_.mem[at] == 0x68;
        const auto calls = [&] { const u8* p = r_.mem + at + 5; return p[0] == 0xE8 || (p[0] == 0x6A && p[2] == 0xE8) || (p[0] == 0x68 && p[5] == 0xE8); };
        if (pushed) to = r_.pointer(at + 1);
        else if (r_.mem[at] == 0xB8 && calls()) to = r_.pointer(at + 1);
        else if (r_.mem[at] == 0xC7 && r_.mem[at + 1] == 0x45) { to = r_.pointer(at + 3); state = (i8)r_.mem[at + 2] + 4; }
        else if (r_.mem[at] == 0xC7 && r_.mem[at + 1] == 0x85) { to = r_.pointer(at + 6); state = (i32)r_.word(at + 2) + 4; }
        if (!to || state >= 0) return false;
        const auto known = [&](u32 info) { return infos ? infos->count(info) != 0 : r_.fits(info, 36) && r_.word(info) >= kMagic && r_.word(info) <= kMagic + 2; };
        if (r_.code(to)) {
            for (u32 k = to; (!infos || !infos->empty()) && k < to + 48 && r_.fits(k, 10); ++k) {
                if (r_.mem[k] == 0xC3 || r_.mem[k] == 0xCC) break;
                if (r_.mem[k] != 0xB8 || r_.mem[k + 5] != 0xE9) continue;
                if (const u32 info = r_.pointer(k + 1); known(info)) { out = {at, info, state, true}; return true; }
            }
            if (r_.img.isCodeSection(r_.img.rvaToVA(to))) return false;
        }
        if (r_.mem[at] == 0xB8) return false;
        out = {at, to, state, false};
        if (!pushed) {
            for (u32 k = at; k < at + 64 && r_.fits(k, 8); ++k) if (r_.mem[k] == 0x64 && (!r_.word(k + 2) || !r_.word(k + 3))) return true;
            return false;
        }
        static constexpr u8 kLink[] = {0x64, 0xA1, 0, 0, 0, 0}, kHelper[] = {0x64, 0xFF, 0x35, 0, 0, 0, 0};
        if (r_.mem[at + 5] == 0x68 && !std::memcmp(r_.mem + at + 10, kLink, sizeof kLink)) return true;
        if (r_.mem[at + 5] != 0xE8) return false;
        const u32 call = at + 10 + r_.word(at + 6);
        return r_.code(call) && r_.fits(call, 12) && r_.mem[call] == 0x68 && (!std::memcmp(r_.mem + call + 5, kHelper, sizeof kHelper) || !std::memcmp(r_.mem + call + 5, kLink, sizeof kLink));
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

    bool oldScopes(Guarded& out, u32 table, bool complete) const {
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
            if (!all[i].filter && !complete) continue;
            Guard& g = out.tries.emplace_back();
            g.handler = all[i].handler;
            g.filter = all[i].filter;
            g.cleanup = g.funclet = !all[i].filter;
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
    const std::vector<Part>* known_ = nullptr;
    mutable Part         last_{};
    std::vector<Guarded> out_;
};

}

std::vector<Guarded> findGuards(const Image& img, ThreadPool& pool, std::vector<u32>& cleanups) {
    Finder f(img);
    std::vector<Guarded> all = f.run(pool);
    cleanups = std::move(f.cleanups);
    return all;
}

Guarded withCleanups(const Image& img, const Guarded* known, u32 fn, u32 end) { return Finder(img).lookup(known, fn, end); }
bool neverThrows(const Image& img, u32 fn, u32 end) { return Finder(img).quiet(fn, end); }

}
