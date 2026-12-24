#include "debugger/Remote.h"
#include "image/Unwind.h"
#include <algorithm>
#include <cstring>

namespace velocity_dism::debugger::elf {

namespace {

constexpr u32 kLoad = 1, kDynamic = 2, kInterpreter = 3, kNote = 4, kUnwind = 0x6474E550;
constexpr u64 kMostSymbols = 4000000, kMostText = 256u << 20;

struct Section { u32 type = 0, link = 0; u64 at = 0, offset = 0, size = 0; std::string name; };

u64 word(const u8* p, bool x64) {
    u64 v = 0;
    std::memcpy(&v, p, x64 ? 8 : 4);
    return v;
}

void hash(u32& to, const void* p, size_t n) { for (size_t i = 0; i < n; ++i) to = (to ^ ((const u8*)p)[i]) * 16777619u; }

std::vector<u8> bytes(const Reader& read, u64 at, u64 n, u64 most) {
    std::vector<u8> b((size_t)std::min(n, most));
    b.resize(b.empty() ? 0 : read(at, b.data(), b.size()));
    return b;
}

std::vector<Section> sections(const Reader& file, const Headers& h) {
    u8 b[64] = {};
    if (file(0, b, sizeof b) != sizeof b || std::memcmp(b, "\x7F" "ELF", 4) || (b[4] == 2) != h.x64) return {};
    u16 step = 0, count = 0, names = 0;
    std::memcpy(&step, b + (h.x64 ? 58 : 46), 2);
    std::memcpy(&count, b + (h.x64 ? 60 : 48), 2);
    std::memcpy(&names, b + (h.x64 ? 62 : 50), 2);
    if (step < (h.x64 ? 64 : 40)) return {};
    const std::vector<u8> table = bytes(file, word(b + (h.x64 ? 40 : 32), h.x64), (u64)step * count, 8u << 20);
    std::vector<Section> all;
    std::vector<u32> named;
    for (size_t i = 0; i + step <= table.size(); i += step) {
        const u8* p = table.data() + i;
        Section s;
        u32 name = 0;
        std::memcpy(&name, p, 4);
        std::memcpy(&s.type, p + 4, 4);
        s.at = word(p + (h.x64 ? 16 : 12), h.x64);
        s.offset = word(p + (h.x64 ? 24 : 16), h.x64);
        s.size = word(p + (h.x64 ? 32 : 20), h.x64);
        std::memcpy(&s.link, p + (h.x64 ? 40 : 24), 4);
        all.push_back(std::move(s));
        named.push_back(name);
    }
    if (names < all.size()) {
        const std::vector<u8> text = bytes(file, all[names].offset, all[names].size, 1u << 20);
        for (size_t i = 0; i < all.size(); ++i)
            if (named[i] < text.size()) all[i].name.assign((const char*)text.data() + named[i], strnlen((const char*)text.data() + named[i], text.size() - named[i]));
    }
    return all;
}

struct Named { u32 from = 0, to = 0; bool strong = false; std::string name; };

void collect(const std::vector<u8>& symbols, const std::vector<u8>& text, const Headers& h, std::vector<Named>& out) {
    const size_t step = h.x64 ? 24 : 16;
    const u64 low = h.base - h.bias;
    for (size_t i = step; i + step <= symbols.size(); i += step) {
        const u8* s = symbols.data() + i;
        u32 name = 0, narrow[2] = {};
        u16 section = 0;
        u64 value = 0, size = 0;
        std::memcpy(&name, s, 4);
        const u8 info = s[h.x64 ? 4 : 12], kind = info & 15;
        std::memcpy(&section, s + (h.x64 ? 6 : 14), 2);
        if (h.x64) { std::memcpy(&value, s + 8, 8); std::memcpy(&size, s + 16, 8); }
        else { std::memcpy(narrow, s + 4, 8); value = narrow[0]; size = narrow[1]; }
        if (!name || !section || section == 0xFFF1 || (kind > 2 && kind != 10) || name >= text.size() || value < low || value - low >= h.size) continue;
        const char* t = (const char*)text.data() + name;
        const std::string n(t, strnlen(t, std::min<size_t>(text.size() - name, 1024)));
        if (n.empty() || (!kind && n[0] == '$')) continue;
        out.push_back({(u32)(value - low), (u32)std::min<u64>(value - low + size, h.size), (info >> 4) == 1, n});
    }
}

Names sorted(std::vector<Named> all) {
    std::stable_sort(all.begin(), all.end(), [](const Named& a, const Named& b) {
        if (a.from != b.from) return a.from < b.from;
        if (a.strong != b.strong) return a.strong;
        return (a.to > a.from) > (b.to > b.from);
    });
    Names out;
    u32 reach = 0;
    bool sized = false;
    for (Named& n : all) {
        if (sized && n.from > reach) out.push_back({reach, {}});
        out.push_back({n.from, std::move(n.name)});
        if (n.to > n.from) { reach = std::max(reach, n.to); sized = true; }
        else if (n.from >= reach) sized = false;
    }
    if (sized) out.push_back({reach, {}});
    return out;
}

struct Cpu { u64 r[17] = {}; bool known[17] = {}; };
constexpr int kReturn = 16;

int column(u64 dwarf, bool x64) {
    static constexpr int kWide[] = {0, 2, 1, 3, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15, kReturn};
    if (x64) return dwarf < 17 ? kWide[dwarf] : -1;
    return dwarf < 8 ? (int)dwarf : dwarf == 8 ? kReturn : -1;
}

struct Rule {
    enum Kind : u8 { Same, Undefined, Offset, ValueOffset, Register, Expression, ValueExpression } kind = Same;
    i64       v = 0;
    const u8* p = nullptr;
    size_t    n = 0;
};

struct Row {
    int       from = -1;
    i64       offset = 0;
    const u8* p = nullptr;
    size_t    n = 0;
    Rule      rules[17];
};

struct Code {
    bool x64 = true;
    int  ptr = 8;
    u64  begin = 0, end = 0, codeStep = 1;
    i64  dataStep = 1;
    int  returns = kReturn;
    bool signal = false;
    u8   encoding = 0;
    std::vector<u8> common, own;
    size_t commonAt = 0, ownAt = 0;
    u64    ownBase = 0;
};

bool entryBytes(const Reader& read, u64 at, std::vector<u8>& out) {
    u32 n = 0;
    if (!take(read, at, n) || !n || n >= 0x100000) return false;
    out = bytes(read, at + 4, n, n);
    return out.size() == n;
}

bool readCode(const Reader& read, u64 at, bool x64, Code& c) {
    c.x64 = x64;
    c.ptr = x64 ? 8 : 4;
    u32 back = 0;
    if (!entryBytes(read, at, c.own) || c.own.size() < 8) return false;
    std::memcpy(&back, c.own.data(), 4);
    if (!back || !entryBytes(read, at + 4 - back, c.common) || c.common.size() < 8) return false;
    const u8 *p = c.common.data() + 4, *end = c.common.data() + c.common.size();
    const u8 version = *p++;
    const char* const how = (const char*)p;
    const size_t letters = strnlen(how, (size_t)(end - p));
    p += letters + 1;
    if ((version != 1 && version != 3) || p >= end) return false;
    c.codeStep = unwind::uleb(p, end);
    c.dataStep = unwind::sleb(p, end);
    if (p >= end) return false;
    c.returns = column(version == 1 ? *p++ : unwind::uleb(p, end), x64);
    if (c.returns < 0) return false;
    const bool sized = letters && how[0] == 'z';
    if (letters && !sized) return false;
    if (sized) {
        const u64 n = unwind::uleb(p, end);
        if (n > (u64)(end - p)) return false;
        const u8* const next = p + n;
        const unwind::Memory m{c.common.data(), c.common.size(), at + 8 - back, c.ptr};
        for (size_t i = 1; i < letters && p <= next; ++i) {
            if (how[i] == 'R' && p < end) c.encoding = *p++;
            else if (how[i] == 'L') ++p;
            else if (how[i] == 'P' && p < end) { const u8 e = *p++; unwind::value(m, p, e); }
            else if (how[i] == 'S') c.signal = true;
            else if (how[i] != 'B') break;
        }
        p = next;
    }
    c.commonAt = (size_t)(p - c.common.data());
    c.ownBase = at + 4;
    const unwind::Memory m{c.own.data(), c.own.size(), c.ownBase, c.ptr};
    p = c.own.data() + 4;
    end = c.own.data() + c.own.size();
    c.begin = unwind::value(m, p, c.encoding & 0x7F);
    if (c.encoding & 0x80 && !take(read, c.begin, c.begin)) return false;
    c.end = c.begin + unwind::value(m, p, c.encoding & 0x0F);
    if (sized) { const u64 n = unwind::uleb(p, end); if (n > (u64)(end - p)) return false; p += n; }
    c.ownAt = (size_t)(p - c.own.data());
    return true;
}

bool find(const Place& in, const Module& m, u64 ip, Code& out) {
    const Reader& read = in.read;
    Headers h;
    if (!readHeaders(read, m.base, h)) return false;
    u8 head[4] = {};
    u32 count = 0;
    if (!h.unwind || h.unwindSize < 12 || !take(read, h.unwind, head) || head[0] != 1 || head[2] != 0x03 || head[3] != 0x3B) {
        if (!in.unwinds) return false;
        const Entries& all = in.unwinds(m);
        auto e = std::upper_bound(all.begin(), all.end(), ip, [](u64 v, const auto& x) { return v < x.first; });
        return e != all.begin() && readCode(read, (--e)->second, h.x64, out) && ip >= out.begin && ip < out.end;
    }
    const int wide = (head[1] & 15) == 4 || (head[1] & 15) == 12 || (!(head[1] & 7) && h.x64) ? 8 : 4;
    const u64 table = h.unwind + 8 + (u64)wide;
    if (!take(read, h.unwind + 4 + (u64)wide, count) || !count) return false;
    const auto at = [&](u64 v) { return h.x64 ? v : (u64)(u32)v; };
    u32 lo = 0, hi = std::min<u32>(count, (u32)(h.unwindSize / 8));
    i32 e[2] = {};
    while (hi - lo > 1) {
        const u32 mid = lo + (hi - lo) / 2;
        if (!take(read, table + mid * 8ull, e)) return false;
        if (at(h.unwind + (i64)e[0]) <= ip) lo = mid; else hi = mid;
    }
    if (!take(read, table + lo * 8ull, e) || !readCode(read, at(h.unwind + (i64)e[1]), h.x64, out)) return false;
    return ip >= out.begin && ip < out.end;
}

bool run(const Code& c, const u8* p, const u8* end, const unwind::Memory& m, u64 to, Row& row, const Row* first) {
    std::vector<Row> kept;
    u64 at = c.begin;
    const auto rule = [&](u64 reg, Rule::Kind kind, i64 v) { if (const int k = column(reg, c.x64); k >= 0) row.rules[k] = {kind, v, nullptr, 0}; };
    const auto block = [&](const u8*& b, size_t& n) {
        const u64 size = unwind::uleb(p, end);
        if (size > (u64)(end - p)) return false;
        b = p;
        n = (size_t)size;
        p += size;
        return true;
    };
    const auto move = [&](u64 by) { at += by * c.codeStep; return at <= to; };
    while (p < end) {
        const u8 op = *p++, low = op & 63;
        switch (op >> 6) {
            case 1: if (!move(low)) return true; continue;
            case 2: rule(low, Rule::Offset, (i64)unwind::uleb(p, end) * c.dataStep); continue;
            case 3: if (const int k = column(low, c.x64); k >= 0) row.rules[k] = first ? first->rules[k] : Rule{}; continue;
            default: break;
        }
        const auto number = [&](int n) { u32 v = 0; if (end - p < n) { p = end; return v; } std::memcpy(&v, p, (size_t)n); p += n; return v; };
        switch (op) {
            case 0x00: break;
            case 0x01: at = unwind::value(m, p, c.encoding); if (at > to) return true; break;
            case 0x02: if (!move(number(1))) return true; break;
            case 0x03: if (!move(number(2))) return true; break;
            case 0x04: if (!move(number(4))) return true; break;
            case 0x05: { const u64 r = unwind::uleb(p, end); rule(r, Rule::Offset, (i64)unwind::uleb(p, end) * c.dataStep); break; }
            case 0x06: { const int k = column(unwind::uleb(p, end), c.x64); if (k >= 0) row.rules[k] = first ? first->rules[k] : Rule{}; break; }
            case 0x07: rule(unwind::uleb(p, end), Rule::Undefined, 0); break;
            case 0x08: rule(unwind::uleb(p, end), Rule::Same, 0); break;
            case 0x09: { const u64 r = unwind::uleb(p, end); rule(r, Rule::Register, column(unwind::uleb(p, end), c.x64)); break; }
            case 0x0A: kept.push_back(row); if (kept.size() > 64) return false; break;
            case 0x0B: if (kept.empty()) return false; row = kept.back(); kept.pop_back(); break;
            case 0x0C: row.from = column(unwind::uleb(p, end), c.x64); row.offset = (i64)unwind::uleb(p, end); row.p = nullptr; break;
            case 0x0D: row.from = column(unwind::uleb(p, end), c.x64); break;
            case 0x0E: row.offset = (i64)unwind::uleb(p, end); break;
            case 0x0F: if (!block(row.p, row.n)) return false; break;
            case 0x10: case 0x16: {
                const int k = column(unwind::uleb(p, end), c.x64);
                Rule r{op == 0x10 ? Rule::Expression : Rule::ValueExpression};
                if (!block(r.p, r.n)) return false;
                if (k >= 0) row.rules[k] = r;
                break;
            }
            case 0x11: { const u64 r = unwind::uleb(p, end); rule(r, Rule::Offset, unwind::sleb(p, end) * c.dataStep); break; }
            case 0x12: row.from = column(unwind::uleb(p, end), c.x64); row.offset = unwind::sleb(p, end) * c.dataStep; row.p = nullptr; break;
            case 0x13: row.offset = unwind::sleb(p, end) * c.dataStep; break;
            case 0x14: { const u64 r = unwind::uleb(p, end); rule(r, Rule::ValueOffset, (i64)unwind::uleb(p, end) * c.dataStep); break; }
            case 0x15: { const u64 r = unwind::uleb(p, end); rule(r, Rule::ValueOffset, unwind::sleb(p, end) * c.dataStep); break; }
            case 0x2E: unwind::uleb(p, end); break;
            default: return false;
        }
    }
    return true;
}

bool compute(const Reader& read, const Cpu& cpu, bool x64, const u8* p, size_t n, const u64* start, u64& out) {
    std::vector<u64> s;
    if (start) s.push_back(*start);
    const u8 *const begin = p, *const end = p + n;
    const int ptr = x64 ? 8 : 4;
    const auto fit = [&](u64 v) { return x64 ? v : (u64)(u32)v; };
    const auto pop = [&](u64& v) { if (s.empty()) return false; v = s.back(); s.pop_back(); return true; };
    const auto load = [&](u64 at, int size, u64& v) { v = 0; return size > 0 && size <= 8 && read(at, &v, (size_t)size) == (size_t)size; };
    const auto number = [&](int size, bool sign) {
        u64 v = 0;
        if (end - p < size) { p = end; return v; }
        std::memcpy(&v, p, (size_t)size);
        p += size;
        if (sign && size < 8 && v >> (size * 8 - 1)) v |= ~0ull << (size * 8);
        return v;
    };
    for (int steps = 0; p < end; ++steps) {
        if (steps > 1000 || s.size() > 256) return false;
        const u8 op = *p++;
        u64 a = 0, b = 0;
        if (op >= 0x30 && op <= 0x4F) { s.push_back(op - 0x30u); continue; }
        if ((op >= 0x50 && op <= 0x6F) || (op >= 0x70 && op <= 0x8F)) {
            const int r = column(op >= 0x70 ? op - 0x70u : op - 0x50u, x64);
            if (r < 0 || !cpu.known[r]) return false;
            s.push_back(fit(cpu.r[r] + (op >= 0x70 ? (u64)unwind::sleb(p, end) : 0)));
            continue;
        }
        switch (op) {
            case 0x03: s.push_back(number(ptr, false)); break;
            case 0x06: if (!pop(a) || !load(a, ptr, b)) return false; s.push_back(b); break;
            case 0x08: s.push_back(number(1, false)); break;
            case 0x09: s.push_back(number(1, true)); break;
            case 0x0A: s.push_back(number(2, false)); break;
            case 0x0B: s.push_back(number(2, true)); break;
            case 0x0C: s.push_back(number(4, false)); break;
            case 0x0D: s.push_back(number(4, true)); break;
            case 0x0E: case 0x0F: s.push_back(number(8, false)); break;
            case 0x10: s.push_back(unwind::uleb(p, end)); break;
            case 0x11: s.push_back((u64)unwind::sleb(p, end)); break;
            case 0x12: if (s.empty()) return false; s.push_back(s.back()); break;
            case 0x13: if (!pop(a)) return false; break;
            case 0x14: if (s.size() < 2) return false; s.push_back(s[s.size() - 2]); break;
            case 0x15: a = number(1, false); if (a >= s.size()) return false; s.push_back(s[s.size() - 1 - (size_t)a]); break;
            case 0x16: if (s.size() < 2) return false; std::swap(s[s.size() - 1], s[s.size() - 2]); break;
            case 0x17: if (s.size() < 3) return false; std::rotate(s.end() - 3, s.end() - 1, s.end()); break;
            case 0x19: if (!pop(a)) return false; s.push_back((i64)a < 0 ? 0 - a : a); break;
            case 0x1F: if (!pop(a)) return false; s.push_back(0 - a); break;
            case 0x20: if (!pop(a)) return false; s.push_back(~a); break;
            case 0x23: if (!pop(a)) return false; s.push_back(a + unwind::uleb(p, end)); break;
            case 0x1A: case 0x1B: case 0x1C: case 0x1D: case 0x1E: case 0x21: case 0x22: case 0x24: case 0x25: case 0x26: case 0x27:
            case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x2D: case 0x2E: {
                if (!pop(b) || !pop(a)) return false;
                if ((op == 0x1B || op == 0x1D) && !b) return false;
                const i64 x = (i64)a, y = (i64)b;
                switch (op) {
                    case 0x1A: a &= b; break;
                    case 0x1B: a = y == -1 ? 0 - a : (u64)(x / y); break;
                    case 0x1C: a -= b; break;
                    case 0x1D: a %= b; break;
                    case 0x1E: a *= b; break;
                    case 0x21: a |= b; break;
                    case 0x22: a += b; break;
                    case 0x24: a = b < 64 ? a << b : 0; break;
                    case 0x25: a = b < 64 ? a >> b : 0; break;
                    case 0x26: a = (u64)(x >> std::min<u64>(b, 63)); break;
                    case 0x27: a ^= b; break;
                    case 0x29: a = x == y; break;
                    case 0x2A: a = x >= y; break;
                    case 0x2B: a = x > y; break;
                    case 0x2C: a = x <= y; break;
                    case 0x2D: a = x < y; break;
                    default: a = x != y; break;
                }
                s.push_back(a);
                break;
            }
            case 0x28: case 0x2F: {
                const i64 by = (i64)number(2, true);
                if (op == 0x28 && !pop(a)) return false;
                if (op == 0x28 && !a) break;
                if (by < begin - p || by > end - p) return false;
                p += by;
                break;
            }
            case 0x94: a = number(1, false); if (!pop(b) || !load(b, (int)a, a)) return false; s.push_back(a); break;
            case 0x96: break;
            default: return false;
        }
        if (!s.empty()) s.back() = fit(s.back());
    }
    if (s.empty()) return false;
    out = s.back();
    return true;
}

struct Up { u64 slot = 0; bool guess = false, signal = false, last = false; };

bool byRules(const Reader& read, const Code& c, u64 ip, Cpu& cpu, Up& up) {
    Row first, row;
    const unwind::Memory common{c.common.data(), c.common.size(), 0, c.ptr}, own{c.own.data(), c.own.size(), c.ownBase, c.ptr};
    if (!run(c, c.common.data() + c.commonAt, c.common.data() + c.common.size(), common, ~0ull, first, nullptr)) return false;
    row = first;
    if (!run(c, c.own.data() + c.ownAt, c.own.data() + c.own.size(), own, ip, row, &first)) return false;
    const auto fit = [&](u64 v) { return c.x64 ? v : (u64)(u32)v; };
    u64 cfa = 0;
    if (row.p) { if (!compute(read, cpu, c.x64, row.p, row.n, nullptr, cfa)) return false; }
    else if (row.from < 0 || !cpu.known[row.from]) return false;
    else cfa = fit(cpu.r[row.from] + (u64)row.offset);
    if (row.rules[c.returns].kind == Rule::Undefined) { up.last = true; return true; }
    Cpu next = cpu;
    next.r[kSp] = cfa;
    next.known[kSp] = true;
    next.known[kReturn] = false;
    for (int k = 0; k < 17; ++k) {
        const Rule& r = row.rules[k];
        u64 v = 0;
        bool ok = true;
        const auto load = [&](u64 at) { up.slot = k == c.returns ? at : up.slot; v = 0; return read(at, &v, (size_t)c.ptr) == (size_t)c.ptr; };
        switch (r.kind) {
            case Rule::Same:
                if (k == kSp || k == kReturn) continue;
                v = cpu.r[k];
                ok = cpu.known[k];
                break;
            case Rule::Undefined: ok = false; break;
            case Rule::Offset: ok = load(fit(cfa + (u64)r.v)); break;
            case Rule::ValueOffset: v = fit(cfa + (u64)r.v); break;
            case Rule::Register: ok = r.v >= 0 && cpu.known[r.v]; v = ok ? cpu.r[r.v] : 0; break;
            case Rule::Expression: ok = compute(read, cpu, c.x64, r.p, r.n, &cfa, v) && load(v); break;
            case Rule::ValueExpression: ok = compute(read, cpu, c.x64, r.p, r.n, &cfa, v); break;
        }
        next.r[k] = v;
        next.known[k] = ok;
    }
    if (!next.known[c.returns]) return false;
    next.r[kReturn] = next.r[c.returns];
    next.known[kReturn] = true;
    up.signal = c.signal;
    cpu = next;
    return true;
}

bool byFrame(const Reader& read, const std::vector<Module>& modules, bool x64, Cpu& cpu, bool top, Up& up) {
    const u64 ptr = x64 ? 8 : 4, sp = cpu.r[kSp];
    u64 to = 0;
    for (u64 at = sp; top && at < sp + 4 * ptr; at += ptr) {
        if (read(at, &to, (size_t)ptr) != ptr || !afterCall(read, modules, to)) continue;
        up = {at, true, false, false};
        cpu.r[kSp] = at + ptr;
        cpu.r[kReturn] = to;
        return true;
    }
    const u64 bp = cpu.r[kBp];
    u64 pair[2] = {};
    if (!cpu.known[kBp] || bp < sp || bp - sp > 8u << 20 || bp % ptr) return false;
    for (int i = 0; i < 2; ++i) if (read(bp + (u64)i * ptr, &pair[i], (size_t)ptr) != ptr) return false;
    if (!afterCall(read, modules, pair[1])) return false;
    up = {bp + ptr, true, false, false};
    cpu.r[kBp] = pair[0];
    cpu.r[kSp] = bp + 2 * ptr;
    cpu.r[kReturn] = pair[1];
    return true;
}

bool step(const Place& in, bool x64, Cpu& cpu, bool exact, bool top, Up& up) {
    const u64 ip = cpu.r[kReturn] - (exact ? 0 : 1);
    const Module* m = moduleAt(in.modules, ip);
    Code c;
    up = {};
    if (m && find(in, *m, ip, c) && c.x64 == x64) return byRules(in.read, c, ip, cpu, up);
    return byFrame(in.read, in.modules, x64, cpu, top, up);
}

Cpu cpuOf(const Registers& now) {
    Cpu c;
    for (int i = 0; i < (now.x64 ? 16 : 8); ++i) { c.r[i] = now.general[i]; c.known[i] = true; }
    c.r[kReturn] = now.ip;
    c.known[kReturn] = true;
    return c;
}

}

bool readHeaders(const Reader& read, u64 at, Headers& out) {
    u8 b[64] = {};
    if (read(at, b, sizeof b) != sizeof b || std::memcmp(b, "\x7F" "ELF", 4) || (b[4] != 1 && b[4] != 2)) return false;
    out = {};
    out.x64 = b[4] == 2;
    u16 type = 0, machine = 0, step = 0, count = 0;
    std::memcpy(&type, b + 16, 2);
    std::memcpy(&machine, b + 18, 2);
    std::memcpy(&step, b + (out.x64 ? 54 : 42), 2);
    std::memcpy(&count, b + (out.x64 ? 56 : 44), 2);
    if ((machine != 62 && machine != 3) || (type != 2 && type != 3) || step < (out.x64 ? 56 : 32) || !count) return false;
    const u64 entry = word(b + 24, out.x64), table = word(b + (out.x64 ? 32 : 28), out.x64);
    const std::vector<u8> parts = bytes(read, at + table, (u64)step * count, 1u << 20);
    if (parts.size() < (u64)step * count) return false;
    u64 low = ~0ull, high = 0, here = 0;
    bool placed = false;
    out.stamp = 2166136261u;
    hash(out.stamp, b + 16, 8);
    hash(out.stamp, parts.data(), parts.size());
    for (u16 i = 0; i < count; ++i) {
        const u8* p = parts.data() + (size_t)i * step;
        Headers::Part x;
        std::memcpy(&x.type, p, 4);
        if (out.x64) { std::memcpy(&x.flags, p + 4, 4); x.offset = word(p + 8, true); x.at = word(p + 16, true); x.stored = word(p + 32, true); x.size = word(p + 40, true); }
        else { x.offset = word(p + 4, false); x.at = word(p + 8, false); x.stored = word(p + 16, false); x.size = word(p + 20, false); std::memcpy(&x.flags, p + 24, 4); }
        out.interpreted |= x.type == kInterpreter;
        if (x.type == kLoad && x.size) {
            low = std::min<u64>(low, x.at & ~0xFFFull);
            high = std::max(high, x.at + x.size);
            if (!placed && x.offset < 0x1000) { here = x.at - x.offset; placed = true; }
        }
        out.parts.push_back(x);
    }
    if (!placed || high <= low) return false;
    const auto fit = [&](u64 v) { return out.x64 ? v : (u64)(u32)v; };
    out.bias = fit(at - here);
    out.base = fit(out.bias + low);
    out.size = high - low;
    out.entry = entry ? fit(out.bias + entry) : 0;
    out.program = type == 2 || out.interpreted;
    for (const Headers::Part& x : out.parts) {
        if (x.type == kDynamic) { out.dynamic = fit(out.bias + x.at); out.dynamicSize = x.size; }
        if (x.type == kUnwind) { out.unwind = fit(out.bias + x.at); out.unwindSize = x.size; }
        if (x.type == kNote) { const std::vector<u8> n = bytes(read, fit(out.bias + x.at), x.stored, 4096); hash(out.stamp, n.data(), n.size()); }
    }
    return true;
}

Names readSymbols(const Reader& file, const Headers& h) {
    const std::vector<Section> all = sections(file, h);
    std::vector<Named> out;
    for (const Section& s : all)
        if ((s.type == 2 || s.type == 11) && s.link < all.size())
            collect(bytes(file, s.offset, s.size, kMostSymbols * 24), bytes(file, all[s.link].offset, all[s.link].size, kMostText), h, out);
    return sorted(std::move(out));
}

Entries readUnwinds(const Reader& file, const Reader& read, const Headers& h) {
    Entries out;
    for (const Section& s : sections(file, h)) {
        if (s.name != ".eh_frame" || !s.at) continue;
        const u64 from = h.x64 ? h.bias + s.at : (u64)(u32)(h.bias + s.at);
        const std::vector<u8> all = bytes(read, from, s.size, 64u << 20);
        const Reader near = [&](u64 at, void* to, size_t n) {
            if (at < from || at - from >= all.size()) return (size_t)0;
            n = std::min(n, all.size() - (size_t)(at - from));
            std::memcpy(to, all.data() + (at - from), n);
            return n;
        };
        for (u64 at = 0; at + 8 <= all.size();) {
            u32 n = 0, back = 0;
            std::memcpy(&n, all.data() + at, 4);
            std::memcpy(&back, all.data() + at + 4, 4);
            Code c;
            if (n == ~0u) break;
            if (n && back && readCode(near, from + at, h.x64, c) && c.end > c.begin) out.push_back({c.begin, from + at});
            at += 4ull + n;
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

Names readDynamic(const Reader& read, const Headers& h) {
    const std::vector<u8> table = bytes(read, h.dynamic, h.dynamicSize, 1u << 16);
    const size_t ptr = h.x64 ? 8 : 4;
    u64 symbols = 0, text = 0, textSize = 0, plain = 0, quick = 0;
    for (size_t i = 0; i + 2 * ptr <= table.size(); i += 2 * ptr) {
        const u64 tag = word(table.data() + i, h.x64), v = word(table.data() + i + ptr, h.x64);
        if (!tag) break;
        const u64 at = v >= h.base && v - h.base < h.size ? v : h.x64 ? h.bias + v : (u64)(u32)(h.bias + v);
        if (tag == 4) plain = at;
        if (tag == 5) text = at;
        if (tag == 6) symbols = at;
        if (tag == 10) textSize = v;
        if (tag == 0x6FFFFEF5) quick = at;
    }
    if (!symbols || !text) return {};
    u64 count = 0;
    u32 head[4] = {};
    if (plain && read(plain, head, 8) == 8) count = head[1];
    else if (quick && take(read, quick, head)) {
        const u64 buckets = quick + 16 + head[2] * (u64)ptr, chains = buckets + head[0] * 4ull;
        const std::vector<u8> b = bytes(read, buckets, head[0] * 4ull, 16u << 20);
        u32 last = 0;
        for (size_t i = 0; i + 4 <= b.size(); i += 4) { u32 v = 0; std::memcpy(&v, b.data() + i, 4); last = std::max(last, v); }
        if (last >= head[1])
            for (u32 link = 0; last < kMostSymbols && take(read, chains + (last - head[1]) * 4ull, link); ++last) if (link & 1) break;
        count = last ? last + 1ull : head[1];
    }
    std::vector<Named> out;
    collect(bytes(read, symbols, std::min<u64>(count, kMostSymbols) * (h.x64 ? 24 : 16), kMostSymbols * 24), bytes(read, text, textSize, kMostText), h, out);
    return sorted(std::move(out));
}

std::vector<Frame> walk(const Place& in, const Registers& now, size_t most) {
    std::vector<Frame> out{{now.ip, now.general[kSp], 0, false}};
    Cpu c = cpuOf(now);
    bool exact = true;
    while (out.size() < most) {
        const u64 sp = c.r[kSp];
        Up up;
        if (!step(in, now.x64, c, exact, out.size() == 1, up) || up.last || !c.r[kReturn]) break;
        if (!up.signal && c.r[kSp] <= sp) break;
        const bool known = moduleAt(in.modules, c.r[kReturn]) != nullptr;
        u8 code = 0;
        if (!known && !take(in.read, c.r[kReturn], code)) break;
        exact = up.signal;
        out.push_back({c.r[kReturn], c.r[kSp], up.slot, up.guess});
        if (!known) break;
    }
    return out;
}

std::optional<Frame> callerOf(const Place& in, const Registers& now) {
    Cpu c = cpuOf(now);
    Up up;
    if (!moduleAt(in.modules, now.ip) || !step(in, now.x64, c, true, true, up) || up.last || up.guess || up.signal || !up.slot || !moduleAt(in.modules, c.r[kReturn])) return std::nullopt;
    return Frame{c.r[kReturn], c.r[kSp], up.slot, false};
}

u64 functionAt(const Place& in, u64 address) {
    const Module* m = moduleAt(in.modules, address);
    Code c;
    return m && find(in, *m, address, c) ? c.begin : 0;
}

}
