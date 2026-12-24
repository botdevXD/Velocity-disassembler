#include "core/Xpress.h"
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <iterator>

namespace velocity_dism::xpress {
namespace {

constexpr size_t kHeader = 24, kChunk = 65536, kTable = 256, kFarthest = 65535;
constexpr int    kSymbols = 512, kLongest = 15, kEnd = 256;
constexpr u32    kMagic = 0xC0E5510A;
constexpr u8     kAlgorithm = 4;

u16 word(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 dword(const u8* p) { return (u32)word(p) | (u32)word(p + 2) << 16; }
template <class T> void put(std::vector<u8>& out, T v) { for (size_t i = 0; i < sizeof v; ++i) out.push_back((u8)((u64)v >> (8 * i))); }

u8 check(const u8* header) {
    u32 c = 0;
    for (size_t i = 0; i < kHeader; ++i) {
        c ^= i == 6 ? 0 : header[i];
        for (int k = 0; k < 8; ++k) c = c & 1 ? c >> 1 ^ 0xEDB88320 : c >> 1;
    }
    return (u8)c;
}

struct Item { u32 length; u16 offset; u8 literal; };

int symbolOf(const Item& x) {
    if (!x.length) return x.literal;
    return 256 + (std::bit_width((unsigned)x.offset) - 1) * 16 + (int)std::min<u32>(x.length - 3, 15);
}

using Lengths = std::array<u8, kSymbols>;

Lengths lengthsOf(const std::array<u32, kSymbols>& uses) {
    struct Coin { u64 weight; int symbol, a, b; };
    Lengths out{};
    std::vector<Coin> coins;
    std::vector<int> single, row;
    for (int s = 0; s < kSymbols; ++s) if (uses[s]) { single.push_back((int)coins.size()); coins.push_back({uses[s], s, -1, -1}); }
    if (single.size() == 1) { out[coins[0].symbol] = 1; return out; }
    std::stable_sort(single.begin(), single.end(), [&](int a, int b) { return coins[a].weight < coins[b].weight; });
    for (int bit = 0; bit < kLongest; ++bit) {
        std::vector<int> pairs, next;
        for (size_t i = 0; i + 1 < row.size(); i += 2) { pairs.push_back((int)coins.size()); coins.push_back({coins[row[i]].weight + coins[row[i + 1]].weight, -1, row[i], row[i + 1]}); }
        std::merge(single.begin(), single.end(), pairs.begin(), pairs.end(), std::back_inserter(next), [&](int a, int b) { return coins[a].weight < coins[b].weight; });
        row = std::move(next);
    }
    std::vector<int> todo(row.begin(), row.begin() + (ptrdiff_t)std::min(row.size(), 2 * single.size() - 2));
    while (!todo.empty()) {
        const Coin c = coins[todo.back()];
        todo.pop_back();
        if (c.symbol >= 0) ++out[c.symbol];
        else { todo.push_back(c.a); todo.push_back(c.b); }
    }
    return out;
}

std::array<u16, kSymbols> codesOf(const Lengths& lengths) {
    std::array<u16, kSymbols> out{};
    u32 code = 0;
    for (int n = 1; n <= kLongest; ++n, code <<= 1)
        for (int s = 0; s < kSymbols; ++s) if (lengths[s] == n) out[s] = (u16)code++;
    return out;
}

class Bits {
public:
    explicit Bits(std::vector<u8>& out) : out_(out) { slot_[0] = room(); slot_[1] = room(); }
    void add(u32 v, int n) {
        have_ += n;
        if (have_ > 16) {
            have_ -= 16;
            const u32 all = bits_ << (n - have_) | v >> have_;
            store(slot_[0], (u16)all);
            slot_[0] = slot_[1];
            slot_[1] = room();
            bits_ = v & ((1u << have_) - 1);
        } else bits_ = bits_ << n | v;
    }
    void finish() { store(slot_[0], (u16)(bits_ << (16 - have_))); store(slot_[1], 0); }

private:
    size_t room() { out_.resize(out_.size() + 2); return out_.size() - 2; }
    void store(size_t at, u16 v) { out_[at] = (u8)v; out_[at + 1] = (u8)(v >> 8); }
    std::vector<u8>& out_;
    size_t           slot_[2];
    u32              bits_ = 0;
    int              have_ = 0;
};

class Matcher {
public:
    explicit Matcher(std::span<const u8> raw) : raw_(raw), head_(1u << 15, -1), before_(kChunk, -1) {}

    void add(size_t at) {
        if (at + 3 > raw_.size()) return;
        i32& h = head_[hash(at)];
        before_[at % kChunk] = h;
        h = (i32)at;
    }
    Item find(size_t at, size_t end) const {
        Item best{0, 0, raw_[at]};
        const u32 most = (u32)(end - at);
        if (most < 3 || at + 3 > raw_.size()) return best;
        i32 c = head_[hash(at)];
        for (int i = 0; i < 24 && c >= 0 && at - (size_t)c <= kFarthest; ++i) {
            const u8 *a = raw_.data() + at, *b = raw_.data() + c;
            if (!best.length || (best.length < most && a[best.length] == b[best.length])) {
                u32 n = 0;
                while (n < most && a[n] == b[n]) ++n;
                if (n >= 3 && n > best.length) best = {n, (u16)(at - (size_t)c), raw_[at]};
                if (n == most) break;
            }
            const i32 next = before_[(size_t)c % kChunk];
            if (next >= c) break;
            c = next;
        }
        return best;
    }

private:
    size_t hash(size_t at) const { return ((u32)raw_[at] | (u32)raw_[at + 1] << 8 | (u32)raw_[at + 2] << 16) * 0x9E3779B1u >> 17; }
    std::span<const u8> raw_;
    std::vector<i32>    head_, before_;
};

void packBlock(std::span<const u8> raw, std::vector<u8>& out) {
    Matcher find(raw);
    std::vector<Item> items;
    for (size_t from = 0; from < raw.size(); from += kChunk) {
        const size_t end = std::min(from + kChunk, raw.size());
        const bool last = end == raw.size();
        items.clear();
        std::array<u32, kSymbols> uses{};
        for (size_t at = from; at < end;) {
            Item x = find.find(at, end);
            find.add(at);
            if (x.length && x.length < 64 && at + 1 < end)
                if (const Item later = find.find(at + 1, end); later.length > x.length) x.length = 0;
            for (size_t i = 1; i < x.length; ++i) find.add(at + i);
            at += std::max<u32>(x.length, 1);
            ++uses[symbolOf(x)];
            items.push_back(x);
        }
        if (last) ++uses[kEnd];
        const Lengths lengths = lengthsOf(uses);
        const auto codes = codesOf(lengths);
        for (int s = 0; s < kSymbols; s += 2) out.push_back((u8)(lengths[s] | lengths[s + 1] << 4));
        Bits bits(out);
        for (const Item& x : items) {
            const int s = symbolOf(x);
            bits.add(codes[s], lengths[s]);
            if (!x.length) continue;
            if (const u32 n = x.length - 3; n >= 15) {
                if (n < 15 + 255) out.push_back((u8)(n - 15));
                else { out.push_back(255); put(out, (u16)(n < 65536 ? n : 0)); if (n >= 65536) put(out, n); }
            }
            const int width = std::bit_width((unsigned)x.offset) - 1;
            if (width) bits.add(x.offset - (1u << width), width);
        }
        if (last) bits.add(codes[kEnd], lengths[kEnd]);
        bits.finish();
    }
}

bool unpackBlock(const u8* p, const u8* const end, u8* const out, const size_t size) {
    std::vector<u16> table(1u << kLongest);
    size_t at = 0;
    while (at < size) {
        if ((size_t)(end - p) < kTable + 4) return false;
        Lengths lengths;
        for (int s = 0; s < kSymbols; s += 2) { lengths[s] = p[s / 2] & 15; lengths[s + 1] = p[s / 2] >> 4; }
        size_t full = 0;
        for (int n = 1; n <= kLongest; ++n)
            for (int s = 0; s < kSymbols; ++s) {
                if (lengths[s] != n) continue;
                const size_t take = (size_t)1 << (kLongest - n);
                if (take > table.size() - full) return false;
                std::fill_n(table.begin() + (ptrdiff_t)full, take, (u16)s);
                full += take;
            }
        if (full != table.size() && full * 2 != table.size()) return false;
        std::fill(table.begin() + (ptrdiff_t)full, table.end(), (u16)0xFFFF);
        p += kTable;
        u32 bits = (u32)word(p) << 16 | word(p + 2);
        int extra = 16;
        p += 4;
        const auto drop = [&](int n) {
            bits <<= n;
            extra -= n;
            if (extra >= 0) return;
            if (end - p >= 2) { bits |= (u32)word(p) << -extra; p += 2; }
            extra += 16;
        };
        const size_t stop = at + kChunk;
        while (at < stop && at < size) {
            const u16 s = table[bits >> (32 - kLongest)];
            if (s == 0xFFFF) return false;
            drop(lengths[s]);
            if (s < 256) { out[at++] = (u8)s; continue; }
            size_t length = (s - 256) & 15;
            const int width = (s - 256) >> 4;
            if (length == 15) {
                if (p == end) return false;
                length = *p++;
                if (length == 255) {
                    if (end - p < 2) return false;
                    length = word(p);
                    p += 2;
                    if (!length) { if (end - p < 4) return false; length = dword(p); p += 4; }
                    if (length < 15) return false;
                    length -= 15;
                }
                length += 15;
            }
            length += 3;
            const size_t offset = (width ? bits >> (32 - width) : 0) + ((size_t)1 << width);
            if (width) drop(width);
            if (offset > at || length > size - at) return false;
            for (const u8* from = out + at - offset; length; --length) out[at++] = *from++;
        }
    }
    return true;
}

}

std::vector<u8> pack(std::span<const u8> raw) {
    std::vector<u8> out;
    out.reserve(raw.size() / 2 + 1024);
    put(out, kMagic);
    put(out, (u16)kHeader);
    out.push_back(0);
    out.push_back(kAlgorithm);
    put(out, (u64)raw.size());
    put(out, (u64)raw.size());
    out[6] = check(out.data());
    if (raw.empty()) return out;
    put(out, (u32)0);
    packBlock(raw, out);
    if (out.size() - kHeader - 4 >= raw.size()) {
        out.resize(kHeader + 4);
        out.insert(out.end(), raw.begin(), raw.end());
    }
    const u32 size = (u32)(out.size() - kHeader - 4);
    std::memcpy(out.data() + kHeader, &size, 4);
    return out;
}

bool unpack(std::span<const u8> packed, u8* out, size_t size) {
    if (packed.size() < kHeader || dword(packed.data()) != kMagic || word(packed.data() + 4) != kHeader || packed[7] != kAlgorithm || packed[6] != check(packed.data())) return false;
    u64 whole = 0, block = 0;
    std::memcpy(&whole, packed.data() + 8, 8);
    std::memcpy(&block, packed.data() + 16, 8);
    if (whole != size || (size && !block)) return false;
    const u8 *p = packed.data() + kHeader, *const end = packed.data() + packed.size();
    for (size_t at = 0; at < size;) {
        if (end - p < 4) return false;
        const u32 have = dword(p);
        p += 4;
        const size_t want = (size_t)std::min<u64>(block, size - at);
        if (have > (size_t)(end - p) || have > want) return false;
        if (have == want) std::memcpy(out + at, p, want);
        else if (!unpackBlock(p, p + have, out + at, want)) return false;
        p += have;
        at += want;
    }
    return p == end;
}

}
