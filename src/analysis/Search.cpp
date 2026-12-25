#include "analysis/Search.h"
#include "analysis/Abi.h"
#include "core/Names.h"
#include "analysis/DataRefs.h"
#include "core/Words.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <queue>

namespace velocity_dism::analysis {

template <class Put>
static bool putUtf16(const std::string& s, size_t i, size_t end, Put put) {
    const auto unit = [&](u32 value) {
        put((u8)value, 0xFF);
        put((u8)(value >> 8), 0xFF);
    };
    while (i < end) {
        const u8 first = (u8)s[i++];
        if (first < 0x80) { unit(first); continue; }
        if (first < 0xC2 || first > 0xF4) return false;
        const int extra = first < 0xE0 ? 1 : first < 0xF0 ? 2 : 3;
        if (end - i < (size_t)extra) return false;
        u32 cp = first & (0x3F >> extra);
        for (int n = 0; n < extra; ++n) {
            const u8 next = (u8)s[i++];
            if ((next & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3F);
        }
        if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) return false;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            unit(0xD800 + (cp >> 10));
            cp = 0xDC00 + (cp & 0x3FF);
        }
        unit(cp);
    }
    return true;
}

std::string parseBytes(const std::string& s, bool wide, Query& q) {
    q.kind = Query::Kind::Bytes;
    q.bytes.clear();
    q.mask.clear();
    const auto put = [&](u8 b, u8 m) { q.bytes.push_back(b & m); q.mask.push_back(m); };
    const auto part = [](char c) { return std::isxdigit((unsigned char)c) || c == '?'; };
    for (size_t i = 0; i < s.size();) {
        const char c = s[i];
        if (std::isspace((unsigned char)c) || c == ',') { ++i; continue; }
        if (c == '"') {
            const size_t end = s.find('"', ++i);
            if (end == std::string::npos) return "Missing closing quote";
            if (wide) {
                if (!putUtf16(s, i, end, put)) return "Invalid UTF-8 in quoted text";
            } else {
                for (; i < end; ++i) put((u8)s[i], 0xFF);
            }
            i = end + 1;
            continue;
        }
        if ((c == '\\' || c == '0') && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) i += 2;
        size_t e = i;
        while (e < s.size() && part(s[e])) ++e;
        const std::string run = s.substr(i, e - i);
        if (run.empty()) {
            size_t z = i;
            while (z < s.size() && !std::isspace((unsigned char)s[z])) ++z;
            return "\"" + s.substr(i, z - i) + "\" is not a hex byte";
        }
        const auto digit = [](char d) { return d == '?' ? 0 : d <= '9' ? d - '0' : (d | 32) - 'a' + 10; };
        if (run.size() == 1) put((u8)digit(run[0]), run[0] == '?' ? 0 : 0xFF);
        else if (run.size() % 2) return "\"" + run + "\" has an odd number of digits";
        else for (size_t k = 0; k < run.size(); k += 2)
            put((u8)(digit(run[k]) << 4 | digit(run[k + 1])), (u8)((run[k] == '?' ? 0 : 0xF0) | (run[k + 1] == '?' ? 0 : 0x0F)));
        i = e;
    }
    if (q.bytes.empty()) return "Nothing to search for";
    if (std::all_of(q.mask.begin(), q.mask.end(), [](u8 m) { return m == 0; })) return "Only wildcards, that would match everywhere";
    return {};
}

std::string bytesText(const Query& q) {
    static const char* const kHex = "0123456789ABCDEF";
    std::string s;
    for (size_t i = 0; i < q.bytes.size(); ++i) {
        if (i) s += ' ';
        s += q.mask[i] & 0xF0 ? kHex[q.bytes[i] >> 4] : '?';
        s += q.mask[i] & 0x0F ? kHex[q.bytes[i] & 15] : '?';
    }
    return s;
}

bool parseValue(const std::string& text, bool decimal, u64& v) {
    std::string s;
    for (char c : text) if (!std::isspace((unsigned char)c)) s += c;
    const bool minus = !s.empty() && s[0] == '-';
    if (minus) s.erase(0, 1);
    if (!decimal) {
        if (s.size() > 2 && s[0] == '0' && (s[1] | 32) == 'x') s.erase(0, 2);
        else if (s.size() > 1 && (s.back() | 32) == 'h') s.pop_back();
    }
    if (s.empty()) return false;
    v = 0;
    for (char c : s) {
        const int d = c >= '0' && c <= '9' ? c - '0' : !decimal && std::isxdigit((unsigned char)c) ? (c | 32) - 'a' + 10 : -1;
        const u64 base = decimal ? 10 : 16;
        if (d < 0 || v > (~0ull - d) / base) return false;
        v = v * base + d;
    }
    if (minus) v = 0 - v;
    return true;
}

static const std::array<char, 256> kLower = [] {
    std::array<char, 256> t{};
    for (int i = 0; i < 256; ++i) t[i] = (char)(i >= 'A' && i <= 'Z' ? i + 32 : i);
    return t;
}();

TextMatcher::TextMatcher(const Query& q) : needles_{q.text}, matchCase_(q.matchCase), wholeWord_(q.wholeWord) {
    if (q.regex) regex_.emplace(q.text, matchCase_ ? std::regex::ECMAScript : std::regex::ECMAScript | std::regex::icase);
    else {
        if (std::string shown = escapeC(q.text); shown != q.text) needles_.push_back(std::move(shown));
        if (!matchCase_) for (std::string& n : needles_) for (char& c : n) c = kLower[(u8)c];
    }
}

std::optional<std::pair<int, int>> TextMatcher::find(const std::string& s, size_t from) const {
    if (from > s.size()) return std::nullopt;
    if (regex_) {
        for (std::sregex_iterator it(s.begin() + from, s.end(), *regex_), end; it != end; ++it) {
            const size_t a = from + it->position(), b = a + it->length();
            if (b > a && (!wholeWord_ || wholeWord(s, a, b))) return std::pair((int)a, (int)b);
        }
        return std::nullopt;
    }
    std::optional<std::pair<int, int>> first;
    for (const std::string& needle : needles_) {
        const size_t n = needle.size();
        for (size_t i = from; n && i + n <= s.size() && (!first || i < (size_t)first->first); ++i) {
            size_t k = 0;
            if (matchCase_) while (k < n && s[i + k] == needle[k]) ++k;
            else while (k < n && kLower[(u8)s[i + k]] == needle[k]) ++k;
            if (k == n && (!wholeWord_ || wholeWord(s, i, i + n))) { first = std::pair((int)i, (int)(i + n)); break; }
        }
    }
    return first;
}

bool sameValue(u64 v, u64 held, int bits) {
    if (bits <= 0 || bits >= 64) return v == held;
    const u64 mask = (1ull << bits) - 1, above = v >> bits;
    if ((v & mask) != (held & mask)) return false;
    return above == 0 || (above == ~0ull >> bits && (v >> (bits - 1) & 1));
}

static bool valueInCode(const Image& img, const disasm::Disassembler& dis, const disasm::Instruction& in, const Query& q, bool address) {
    const u64 v = q.value;
    if (!address && v != 1 && !std::memchr(in.bytes, (u8)v, in.length) && !std::memchr(in.bytes, 0x62, in.length)) return false;
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!dis.reDecode(in, d, ops)) return false;
    for (int i = 0; i < d.operand_count_visible; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && q.constants && !op.imm.is_relative) {
            const auto to = immTarget(img, in.address, d, op);
            if (to ? *to == v : sameValue(v, op.imm.value.u, d.operand_width)) return true;
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && q.offsets) {
            const auto to = memTarget(img, in.address, d, op);
            if (to && img.vaInImage(*to)) { if (*to == v) return true; }
            else if (op.mem.disp.value && sameValue(v, (u64)op.mem.disp.value, img.is64() ? 64 : 32)) return true;
        }
    }
    return false;
}

static bool valueInData(const Image& img, const Listing::RowInfo& r, const Query& q) {
    if (!q.data || !r.number) return false;
    const u8* p = img.imageData() + r.rva;
    u64 x[2] = {0, 0};
    std::memcpy(x, p, std::min<size_t>(r.size, 16));
    if (r.size == 16) return x[0] == q.value || x[1] == q.value;
    if (sameValue(q.value, x[0], (int)r.size * 8)) return true;
    if (r.size == 8 && !r.explored && q.value > 0xFF && q.value <= 0xFFFFFFFF && ((u32)x[0] == q.value || x[0] >> 32 == q.value)) return true;
    if (x[0] && r.size == (img.is64() ? 8u : 4u)) if (const auto to = img.absToVA(r.rva, x[0], (int)r.size)) return *to == q.value;
    return false;
}

static size_t anchorOf(const Query& q) {
    static const std::array<u8, 256> common = [] {
        std::array<u8, 256> t{};
        for (u8 b : {0x00, 0xFF, 0x48, 0x8B, 0xCC, 0x24, 0x89, 0x0F, 0x4C, 0x8D, 0x01, 0x08, 0x10, 0x20, 0xE8, 0x83, 0x05, 0x45, 0x41, 0xC0}) t[b] = 1;
        t[0x00] = 3; t[0xFF] = t[0x48] = t[0x8B] = t[0xCC] = 2;
        return t;
    }();
    size_t best = ~size_t(0);
    for (size_t i = 0; i < q.bytes.size(); ++i)
        if (q.mask[i] == 0xFF && (best == ~size_t(0) || common[q.bytes[i]] < common[q.bytes[best]])) best = i;
    return best;
}

static bool bytesAt(const u8* p, const Query& q) {
    for (size_t i = 0; i < q.bytes.size(); ++i) if ((p[i] & q.mask[i]) != q.bytes[i]) return false;
    return true;
}

template <class F>
static void scanBytes(const u8* mem, u32 lo, u32 hi, bool up, const Query& q, size_t anchor, F&& f) {
    if (anchor == ~size_t(0) || up) {
        const u8 want = anchor == ~size_t(0) ? 0 : q.bytes[anchor];
        for (u32 n = hi - lo, k = 0; k < n; ++k) {
            const u32 p = up ? hi - 1 - k : lo + k;
            if (anchor != ~size_t(0) && mem[p + anchor] != want) continue;
            if (bytesAt(mem + p, q) && !f(p)) return;
        }
        return;
    }
    for (u32 p = lo; p < hi; ++p) {
        const void* at = std::memchr(mem + p + anchor, q.bytes[anchor], hi - p);
        if (!at) return;
        p = (u32)((const u8*)at - mem - anchor);
        if (bytesAt(mem + p, q) && !f(p)) return;
    }
}

std::vector<Search::Area> Search::areas() const {
    const Image& img = *prog_.image();
    std::vector<Area> all;
    for (const auto& s : img.sections()) {
        const u64 size = std::min<u64>(s.rawSize, s.virtualSize ? s.virtualSize : s.rawSize), to = std::min<u64>(s.rva + size, img.imageSize());
        if (s.rva < to) all.push_back({(u32)s.rva, (u32)to});
    }
    std::sort(all.begin(), all.end(), [](const Area& a, const Area& b) { return a.from < b.from; });
    return all;
}

static bool looksLikeCode(const Image& img, const disasm::Disassembler& dis, u32 rva, u32 end) {
    const u8* mem = img.imageData();
    int good = 0;
    while (rva < end && good < 6) {
        disasm::Instruction in;
        if ((!mem[rva] && !good) || !dis.decode(img.rvaToVA(rva), mem + rva, end - rva, in)) return false;
        rva += in.length;
        if (in.mnemonic == ZYDIS_MNEMONIC_NOP || in.mnemonic == ZYDIS_MNEMONIC_INT3) continue;
        ++good;
        if (in.isReturn() || in.isUncondJump()) return true;
    }
    return good >= 3;
}

template <class R, class F>
static std::optional<R> nearest(ThreadPool& pool, i64 from, i64 to, bool up, i64 most, Search::Progress& p, i64& seen, i64 total, F&& f) {
    i64  left = to - from, grain = 256;
    bool alone = true;
    while (left > 0) {
        if (p.stop.load()) return std::nullopt;
        const size_t n = alone ? 1 : pool.size() * 4;
        std::vector<std::optional<R>> found(n);
        std::atomic<size_t> best{n};
        const auto piece = [&](size_t i) {
            const i64 skip = (i64)i * grain;
            if (i > best.load() || p.stop.load() || skip >= left) return;
            const i64 size = std::min(grain, left - skip);
            const i64 lo = up ? from + left - skip - size : to - left + skip;
            found[i] = f(lo, lo + size);
            if (!found[i]) return;
            size_t b = best.load();
            while (i < b && !best.compare_exchange_weak(b, i)) {}
        };
        if (alone) piece(0); else pool.parallelFor(0, n, piece);
        for (auto& r : found) if (r) return r;
        const i64 did = std::min(left, (i64)n * grain);
        left -= did;
        seen += did;
        p.done.store((float)((double)seen / (double)std::max<i64>(total, 1)));
        if (!alone) grain = std::min(grain * 2, most);
        alone = false;
    }
    return std::nullopt;
}

template <class R, class F>
static void everything(ThreadPool& pool, i64 from, i64 to, i64 grain, size_t most, Search::Progress& p, i64& seen, i64 total, std::vector<R>& out, F&& f) {
    const size_t n = pool.size() * 4;
    std::vector<std::vector<R>> found(n);
    while (from < to && out.size() < most && !p.stop.load()) {
        pool.parallelFor(0, n, [&](size_t i) {
            found[i].clear();
            const i64 lo = from + (i64)i * grain;
            if (lo < to && !p.stop.load()) f(lo, std::min(to, lo + grain), found[i]);
        });
        for (auto& v : found) for (auto& h : v) if (out.size() < most) out.push_back(h);
        seen += std::min((i64)n * grain, to - from);
        from += (i64)n * grain;
        p.done.store((float)((double)seen / (double)std::max<i64>(total, 1)));
    }
}

namespace {
class RowTest {
public:
    RowTest(const Program& prog, const Listing& list, const Query& q, const std::function<std::string(i64)>& rows)
        : img_(*prog.image()), list_(list), q_(q), rows_(rows), dis_(img_.bitness()), address_(img_.vaInImage(q.value)) {
        if (q.kind == Query::Kind::Text) text_.emplace(q);
    }

    std::optional<Search::Hit> operator()(i64 r) const {
        using Kind = Query::Kind;
        if (q_.kind == Kind::Text) {
            const std::string s = rows_ ? unmarked(rows_(r)) : list_.row(r);
            const auto m = text_->find(s, Listing::textFrom(s));
            if (!m) return std::nullopt;
            const auto at = list_.addressOf(r);
            return Search::Hit{r, at ? (u32)img_.vaToRVA(*at) : 0, m->first, m->second};
        }
        const Listing::RowInfo i = list_.info(r);
        const bool code = i.insn != nullptr;
        bool yes = false;
        switch (q_.kind) {
            case Kind::Code:       yes = code; break;
            case Kind::Data:       yes = i.item && i.explored; break;
            case Kind::Explored:   yes = code || (i.item && i.explored); break;
            case Kind::Unexplored: yes = i.item && !i.explored; break;
            case Kind::NoFunction: yes = i.stray && looksLikeCode(img_, dis_, i.rva, i.end); break;
            case Kind::Value:      yes = code ? valueInCode(img_, dis_, *i.insn, q_, address_) : i.item && valueInData(img_, i, q_); break;
            default: break;
        }
        return yes ? std::optional(Search::Hit{r, i.rva}) : std::nullopt;
    }

private:
    const Image&                     img_;
    const Listing&                         list_;
    const Query&                           q_;
    const std::function<std::string(i64)>& rows_;
    disasm::Disassembler                   dis_;
    std::optional<TextMatcher>             text_;
    bool                                   address_;
};
}

std::optional<Search::Hit> Search::next(const Query& q, const Hit& at, bool up, Progress& p, bool& wrapped) const {
    wrapped = false;
    i64 seen = 0;
    if (q.kind == Query::Kind::Bytes) {
        const u8* mem = prog_.image()->imageData();
        const size_t anchor = anchorOf(q), len = q.bytes.size();
        std::vector<Area> all = areas();
        i64 total = 0;
        for (auto& a : all) { a.to = a.to - a.from >= len ? (u32)(a.to - len + 1) : a.from; total += a.to - a.from; }
        const i64 split = up ? at.rva : (i64)at.rva + 1;
        for (int turn = 0; turn < 2; ++turn) {
            const bool low = (turn == 0) == up;
            for (size_t k = 0; k < all.size(); ++k) {
                const Area& a = all[up ? all.size() - 1 - k : k];
                const i64 lo = low ? a.from : std::max<i64>(a.from, split), hi = low ? std::min<i64>(a.to, split) : a.to;
                const auto hit = nearest<u32>(pool_, lo, hi, up, 1 << 18, p, seen, total, [&](i64 from, i64 to) {
                    std::optional<u32> f;
                    scanBytes(mem, (u32)from, (u32)to, up, q, anchor, [&](u32 r) { f = r; return false; });
                    return f;
                });
                if (hit) { wrapped = turn == 1; return Hit{list_.itemRow(prog_.image()->rvaToVA(*hit)), *hit}; }
            }
        }
        return std::nullopt;
    }
    const RowTest test(prog_, list_, q, rows_);
    const auto find = [&](i64 from, i64 to) {
        return nearest<Hit>(pool_, from, to, up, 8192, p, seen, list_.rowCount(), [&](i64 lo, i64 hi) {
            std::optional<Hit> h;
            for (i64 k = 0; k < hi - lo && !h; ++k) h = test(up ? hi - 1 - k : lo + k);
            return h;
        });
    };
    const i64 rows = list_.rowCount(), here = std::clamp<i64>(at.row, 0, std::max<i64>(rows - 1, 0));
    auto hit = up ? find(0, here) : find(here + 1, rows);
    if (hit || (q.kind != Query::Kind::Text && q.kind != Query::Kind::Value)) return hit;
    hit = up ? find(here, rows) : find(0, std::min(here + 1, rows));
    wrapped = hit.has_value();
    return hit;
}

std::vector<Search::Hit> Search::all(const Query& q, size_t most, Progress& p) const {
    std::vector<Hit> out;
    i64 seen = 0;
    if (q.kind == Query::Kind::Bytes) {
        const u8* mem = prog_.image()->imageData();
        const size_t anchor = anchorOf(q), len = q.bytes.size();
        const std::vector<Area> all = areas();
        i64 total = 0;
        for (const Area& a : all) total += a.to - a.from;
        for (const Area& a : all) {
            if (a.to - a.from < len) continue;
            everything<Hit>(pool_, a.from, (i64)(a.to - len + 1), 1 << 16, most, p, seen, total, out, [&](i64 lo, i64 hi, std::vector<Hit>& to) {
                scanBytes(mem, (u32)lo, (u32)hi, false, q, anchor, [&](u32 r) {
                    to.push_back({list_.itemRow(prog_.image()->rvaToVA(r)), r});
                    return to.size() < most;
                });
            });
        }
        return out;
    }
    const RowTest test(prog_, list_, q, rows_);
    everything<Hit>(pool_, 0, list_.rowCount(), 8192, most, p, seen, list_.rowCount(), out, [&](i64 lo, i64 hi, std::vector<Hit>& to) {
        for (i64 r = lo; r < hi; ++r) if (auto h = test(r)) to.push_back(*h);
    });
    return out;
}

ZydisRegister registerNamed(const std::string& name) {
    static const std::unordered_map<std::string, ZydisRegister> all = [] {
        std::unordered_map<std::string, ZydisRegister> m;
        for (int r = 1; r <= ZYDIS_REGISTER_MAX_VALUE; ++r)
            switch (ZydisRegisterGetClass((ZydisRegister)r)) {
                case ZYDIS_REGCLASS_GPR8: case ZYDIS_REGCLASS_GPR16: case ZYDIS_REGCLASS_GPR32: case ZYDIS_REGCLASS_GPR64: case ZYDIS_REGCLASS_X87:
                case ZYDIS_REGCLASS_MMX: case ZYDIS_REGCLASS_XMM: case ZYDIS_REGCLASS_YMM: case ZYDIS_REGCLASS_ZMM: case ZYDIS_REGCLASS_MASK:
                    m[ZydisRegisterGetString((ZydisRegister)r)] = (ZydisRegister)r;
                default: break;
            }
        return m;
    }();
    const auto it = all.find(name);
    return it == all.end() ? ZYDIS_REGISTER_NONE : it->second;
}

static ZydisRegister wholeRegister(ZydisRegister r, bool is64) {
    const ZydisRegister w = ZydisRegisterGetLargestEnclosing(is64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LONG_COMPAT_32, r);
    return w == ZYDIS_REGISTER_NONE ? r : w;
}

bool sameRegister(ZydisRegister a, ZydisRegister b, bool is64) { return wholeRegister(a, is64) == wholeRegister(b, is64); }

RegisterEffect registerEffect(const Program& prog, const Function& fn, const disasm::Instruction& in, ZydisRegister reg) {
    const Image& img = *prog.image();
    const auto whole = [&](ZydisRegister r) { return wholeRegister(r, img.is64()); };
    const ZydisRegister w = whole(reg);
    RegisterEffect fx;
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    static thread_local std::optional<disasm::Disassembler> dis;
    if (!dis || dis->bitness() != img.bitness()) dis.emplace(img.bitness());
    if (!dis->reDecode(in, d, ops)) return fx;

    const bool same = d.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                      ops[0].reg.value == ops[1].reg.value;
    const bool zero = same && (d.mnemonic == ZYDIS_MNEMONIC_XOR || d.mnemonic == ZYDIS_MNEMONIC_SUB || d.mnemonic == ZYDIS_MNEMONIC_XORPS ||
                               d.mnemonic == ZYDIS_MNEMONIC_XORPD || d.mnemonic == ZYDIS_MNEMONIC_PXOR);
    for (int i = 0; i < d.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value != ZYDIS_REGISTER_NONE && whole(op.reg.value) == w) {
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) && !zero) fx.reads = true;
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
                fx.writes = true;
                if ((op.actions & ZYDIS_OPERAND_ACTION_WRITE) && op.size >= 32) fx.replaces = true;
            }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if ((op.mem.base != ZYDIS_REGISTER_NONE && whole(op.mem.base) == w) || (op.mem.index != ZYDIS_REGISTER_NONE && whole(op.mem.index) == w)) fx.reads = true;
        }
    }

    const bool leaves = (in.isUncondJump() || (in.isCondJump() && !in.neverJumps())) && (in.hasTarget ? !fn.block(in.target) : !fn.switchAt(in.address));
    if (!in.isCall() && !leaves) return fx;
    int gpr = -1, vec = -1;
    switch (ZydisRegisterGetClass(w)) {
        case ZYDIS_REGCLASS_GPR32: case ZYDIS_REGCLASS_GPR64: gpr = ZydisRegisterGetId(w); break;
        case ZYDIS_REGCLASS_XMM: case ZYDIS_REGCLASS_YMM: case ZYDIS_REGCLASS_ZMM: vec = ZydisRegisterGetId(w); break;
        default: return fx;
    }
    const Function* to = in.hasTarget ? prog.function(in.target) : nullptr;
    const Abi& abi = abiOf(img);
    const int reg32 = gpr >= 0 ? gpr : 16 + vec;
    const u16 arg = abi.bit(reg32);
    if (arg && (to && to->fixedArgs < 0 ? ((to->argMask | to->argPass) & arg) != 0 : img.is64())) fx.reads = true;
    const bool lost = reg32 < 32 && abi.scratch >> reg32 & 1 ? !to || to->clobbers >> reg32 & 1 : !img.is64() && vec >= 0;
    if (lost && in.isCall()) fx.writes = fx.replaces = true;
    return fx;
}

RegisterTrace traceRegister(const Program& prog, const Function& fn, VA at, ZydisRegister reg, bool definition) {
    RegisterTrace out;
    const auto in = std::lower_bound(fn.insns.begin(), fn.insns.end(), at, [](const disasm::Instruction& x, VA v) { return x.address < v; });
    if (in == fn.insns.end() || in->address != at) return out;
    const size_t first = (size_t)(in - fn.insns.begin());
    const auto bb = std::prev(std::upper_bound(fn.blocks.begin(), fn.blocks.end(), first, [](size_t v, const BasicBlock& b) { return v < b.firstInsn; }));

    struct Step { size_t far, block; bool operator>(const Step& o) const { return far > o.far; } };
    std::priority_queue<Step, std::vector<Step>, std::greater<Step>> todo;
    std::vector<bool> seen(fn.blocks.size());
    std::vector<std::pair<size_t, VA>> found;
    const auto walk = [&](const BasicBlock& b, i64 i, size_t& far) {
        const i64 end = definition ? (i64)b.firstInsn - 1 : (i64)(b.firstInsn + b.insnCount);
        for (; i != end; i += definition ? -1 : 1) {
            ++far;
            const RegisterEffect fx = registerEffect(prog, fn, fn.insns[i], reg);
            if (definition ? fx.writes : fx.reads) { found.push_back({far, fn.insns[i].address}); return true; }
            if (fx.replaces) return true;
        }
        return false;
    };
    const auto leave = [&](const BasicBlock& b, size_t far) {
        if (definition && b.start == fn.entry) out.open = true;
        const auto& to = definition ? b.preds : b.succs;
        if (!definition && to.empty()) out.open = true;
        for (VA v : to) {
            const size_t i = fn.blockIndex(v);
            if (i != Function::kNoBlock) { if (!seen[i]) todo.push({far, i}); }
            else if (!definition) out.open = true;
        }
    };
    size_t far = 0;
    if (!walk(*bb, (i64)first + (definition ? -1 : 1), far)) leave(*bb, far);
    while (!todo.empty()) {
        Step s = todo.top();
        todo.pop();
        if (seen[s.block]) continue;
        seen[s.block] = true;
        const BasicBlock& b = fn.blocks[s.block];
        if (!walk(b, definition ? (i64)(b.firstInsn + b.insnCount) - 1 : (i64)b.firstInsn, s.far)) leave(b, s.far);
    }
    std::sort(found.begin(), found.end());
    for (const auto& [d, va] : found) if (std::find(out.at.begin(), out.at.end(), va) == out.at.end()) out.at.push_back(va);
    return out;
}

}
