#include "image/Unwind.h"
#include <algorithm>
#include <cstring>
#include <map>

namespace velocity_dism::unwind {

u64 uleb(const u8*& p, const u8* end) {
    u64 v = 0;
    for (int shift = 0; p < end; shift += 7) {
        const u8 b = *p++;
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        if (!(b & 0x80)) break;
    }
    return v;
}

i64 sleb(const u8*& p, const u8* end) {
    u64 v = 0;
    int shift = 0;
    u8 b = 0;
    do {
        if (p >= end) break;
        b = *p++;
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
    } while (b & 0x80);
    return (i64)((b & 0x40) && shift < 64 ? v | ~0ull << shift : v);
}

u64 value(const Memory& m, const u8*& p, u8 encoding) {
    if (encoding == 0xFF) return 0;
    const u8* const end = m.data + m.size;
    const u64 here = (u64)(p - m.data) + m.base;
    u64 v = 0;
    const auto take = [&](int n, bool sign) {
        if (end - p < n) { p = end; return; }
        std::memcpy(&v, p, (size_t)n);
        p += n;
        if (sign && n < 8 && v >> (n * 8 - 1)) v |= ~0ull << (n * 8);
    };
    switch (encoding & 0x0F) {
        case 0x00: take(m.ptr, false); break;
        case 0x01: v = uleb(p, end); break;
        case 0x02: take(2, false); break;
        case 0x03: take(4, false); break;
        case 0x04: case 0x0C: take(8, false); break;
        case 0x08: take(m.ptr, true); break;
        case 0x09: v = (u64)sleb(p, end); break;
        case 0x0A: take(2, true); break;
        case 0x0B: take(4, true); break;
        default: p = end; return 0;
    }
    if (!v) return 0;
    if ((encoding & 0x70) == 0x10) v += here;
    return m.ptr == 4 ? (u32)v : v;
}

bool sites(const Memory& m, u64 function, u64 table, Table& out) {
    if (table < m.base || table - m.base >= m.size || function < m.base) return false;
    const u8 *p = m.data + (table - m.base), *const end = m.data + m.size;
    if (end - p < 4) return false;
    const u8 start = *p++;
    const u64 from = start == 0xFF ? function : value(m, p, start);
    if (p >= end) return false;
    out.coding = *p++;
    if (out.coding != 0xFF) { const u64 by = uleb(p, end); out.types = (u64)(p - m.data) + m.base + by; }
    if (p >= end) return false;
    const u8 encoding = *p++;
    const u64 bytes = uleb(p, end);
    if (bytes > (u64)(end - p)) return false;
    const u8 *const stop = p + bytes;
    while (p < stop && out.sites.size() < 1u << 16) {
        Site s;
        s.from = function + value(m, p, encoding);
        s.to = s.from + value(m, p, encoding);
        const u64 pad = value(m, p, encoding), action = uleb(p, end);
        if (pad) s.pad = from + pad;
        if (action && action <= m.size) {
            const u8* a = stop + (action - 1);
            for (int hop = 0; hop < 256 && a >= stop && a < end; ++hop) {
                s.filters.push_back(sleb(a, end));
                const u8* const here = a;
                const i64 next = sleb(a, end);
                if (!next || next > end - here || next < stop - here) break;
                a = here + next;
            }
        }
        if (s.to > s.from) out.sites.push_back(std::move(s));
    }
    return !out.sites.empty();
}

u64 typeAt(const Memory& m, const Table& t, i64 filter, bool& slot) {
    slot = false;
    if (t.coding == 0xFF || filter <= 0) return 0;
    static constexpr int kSizes[16] = {0, 0, 2, 4, 8, 0, 0, 0, 0, 0, 2, 4, 8, 0, 0, 0};
    const u64 size = (u64)(kSizes[t.coding & 15] ? kSizes[t.coding & 15] : m.ptr), at = (u64)filter * size;
    if (t.types < m.base + at || t.types - m.base > m.size) return 0;
    const u8* p = m.data + (t.types - at - m.base);
    slot = (t.coding & 0x80) != 0;
    return value(m, p, t.coding & 0x7F);
}

void landingPads(const Memory& m, u64 function, u64 table, std::vector<u32>& out) {
    if (table < m.base || table - m.base >= m.size || function < m.base) return;
    const u8 *p = m.data + (table - m.base), *const end = m.data + m.size;
    if (end - p < 4) return;
    const u8 start = *p++;
    const u64 from = start == 0xFF ? function : value(m, p, start);
    if (p >= end) return;
    const u8 types = *p++;
    if (types != 0xFF) uleb(p, end);
    if (p >= end) return;
    const u8 encoding = *p++;
    const u64 bytes = uleb(p, end);
    const u8* const stop = bytes < (u64)(end - p) ? p + bytes : end;
    while (p < stop) {
        value(m, p, encoding);
        value(m, p, encoding);
        const u64 pad = value(m, p, encoding);
        uleb(p, end);
        if (pad && from + pad >= m.base && from + pad - m.base < m.size) out.push_back((u32)(from + pad - m.base));
    }
}

namespace {

struct Common {
    bool good = false, augmented = false;
    u8   pointers = 0, tables = 0xFF;
    u64  codeAlign = 1;
    i64  dataAlign = 1;
    u64  reg = 0, offset = 0;
};

struct Rules { u64 reg = 0, offset = 0; };

Rules opening(const Memory& m, const u8* p, const u8* end, Rules r) {
    while (p < end) {
        const u8 op = *p++;
        switch (op >> 6) {
            case 1: return r;
            case 2: uleb(p, end); continue;
            case 3: continue;
            default: break;
        }
        switch (op) {
            case 0x00: case 0x0A: case 0x0B: case 0x2D: break;
            case 0x01: case 0x02: case 0x03: case 0x04: case 0x1D: return r;
            case 0x05: case 0x09: case 0x14: uleb(p, end); uleb(p, end); break;
            case 0x06: case 0x07: case 0x08: case 0x2E: uleb(p, end); break;
            case 0x0C: r.reg = uleb(p, end); r.offset = uleb(p, end); break;
            case 0x0D: r.reg = uleb(p, end); break;
            case 0x0E: r.offset = uleb(p, end); break;
            case 0x0F: { const u64 n = uleb(p, end); p += std::min<u64>(n, (u64)(end - p)); r.reg = ~0ull; break; }
            case 0x10: case 0x16: { uleb(p, end); const u64 n = uleb(p, end); p += std::min<u64>(n, (u64)(end - p)); break; }
            case 0x11: case 0x15: uleb(p, end); sleb(p, end); break;
            case 0x12: r.reg = uleb(p, end); r.offset = (u64)sleb(p, end); break;
            case 0x13: r.offset = (u64)sleb(p, end); break;
            default: return r;
        }
    }
    (void)m;
    return r;
}

Common common(const Memory& m, const u8* p, const u8* end) {
    Common c;
    if (end - p < 3) return c;
    const u8 version = *p++;
    if (version != 1 && version != 3 && version != 4) return c;
    const char* const letters = reinterpret_cast<const char*>(p);
    const size_t n = strnlen(letters, (size_t)(end - p));
    p += std::min<size_t>(n + 1, (size_t)(end - p));
    if (version == 4) p += std::min<ptrdiff_t>(2, end - p);
    if (n >= 2 && letters[0] == 'e' && letters[1] == 'h') p += std::min<ptrdiff_t>(m.ptr, end - p);
    c.codeAlign = uleb(p, end);
    c.dataAlign = sleb(p, end);
    if (version == 1) { if (p < end) ++p; } else uleb(p, end);
    if (n && letters[0] == 'z') {
        c.augmented = true;
        const u64 bytes = uleb(p, end);
        const u8* const after = p + std::min<u64>(bytes, (u64)(end - p));
        for (size_t i = 1; i < n && p < after; ++i) {
            if (letters[i] == 'R') c.pointers = *p++;
            else if (letters[i] == 'L') c.tables = *p++;
            else if (letters[i] == 'P') { const u8 how = *p++; value(m, p, how & 0x7F); }
            else if (letters[i] != 'S' && letters[i] != 'B') break;
        }
        p = after;
    }
    const Rules r = opening(m, p, end, {});
    c.reg = r.reg;
    c.offset = r.offset;
    c.good = true;
    return c;
}

}

void frames(const Memory& m, u64 from, u64 to, std::vector<Frame>& out) {
    std::map<u64, Common> known;
    for (u64 at = from; at + 4 <= to && to <= m.size;) {
        u32 small = 0;
        std::memcpy(&small, m.data + at, 4);
        if (!small) { at += 4; continue; }
        u64 size = small, body = at + 4;
        if (small == 0xFFFFFFFF) {
            if (at + 12 > to) break;
            std::memcpy(&size, m.data + at + 4, 8);
            body = at + 12;
        }
        if (size < 4 || size > to - body) break;
        u32 id = 0;
        std::memcpy(&id, m.data + body, 4);
        const u8 *p = m.data + body + 4, *const end = m.data + body + size;
        at = body + size;
        if (!id || id > body) continue;
        const u64 parent = body - id;
        auto it = known.find(parent);
        if (it == known.end()) {
            u32 bytes = 0, zero = 1;
            if (parent + 8 <= m.size) { std::memcpy(&bytes, m.data + parent, 4); std::memcpy(&zero, m.data + parent + 4, 4); }
            Common c;
            if (!zero && bytes >= 4 && bytes <= m.size - parent - 4) c = common(m, m.data + parent + 8, m.data + parent + 4 + bytes);
            it = known.emplace(parent, c).first;
        }
        const Common& c = it->second;
        if (!c.good || (c.pointers & 0x80)) continue;
        Frame f;
        f.begin = value(m, p, c.pointers);
        f.size = value(m, p, c.pointers & 0x0F);
        if (c.augmented) {
            const u64 bytes = uleb(p, end);
            const u8* const after = p + std::min<u64>(bytes, (u64)(end - p));
            if (c.tables != 0xFF && p < after) f.table = value(m, p, c.tables & 0x7F);
            p = after;
        }
        const Rules now = opening(m, p, end, {c.reg, c.offset});
        f.middle = now.reg != c.reg || now.offset != c.offset;
        if (f.begin && f.size) out.push_back(f);
    }
}

}
