#include "image/Image.h"
#include "core/Log.h"
#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace velocity_dism {

namespace {

constexpr u32 kX64 = 0x01000007, kX86 = 7, kArm64 = 0x0100000C;

enum : u32 {
    LC_SEGMENT = 0x1, LC_SYMTAB = 0x2, LC_UNIXTHREAD = 0x5, LC_DYSYMTAB = 0xB, LC_LOAD_DYLIB = 0xC, LC_SEGMENT_64 = 0x19,
    LC_LOAD_WEAK_DYLIB = 0x80000018, LC_REEXPORT_DYLIB = 0x8000001F, LC_LAZY_LOAD_DYLIB = 0x20, LC_DYLD_INFO = 0x22,
    LC_DYLD_INFO_ONLY = 0x80000022, LC_LOAD_UPWARD_DYLIB = 0x80000023, LC_FUNCTION_STARTS = 0x26, LC_MAIN = 0x80000028,
    LC_DYLD_EXPORTS_TRIE = 0x80000033, LC_DYLD_CHAINED_FIXUPS = 0x80000034,
};
enum : u32 { MH_OBJECT = 1, MH_EXECUTE = 2, MH_DYLIB = 6, MH_DSYM = 10 };
enum : u32 { S_ZEROFILL = 1, S_NON_LAZY = 6, S_LAZY = 7, S_STUBS = 8, S_GB_ZEROFILL = 12, S_THREAD_ZEROFILL = 18 };

struct Command { u32 cmd, size; };
struct Segment64 { char name[16]; u64 vmaddr, vmsize, fileoff, filesize; u32 maxprot, initprot, sections, flags; };
struct Segment32 { char name[16]; u32 vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sections, flags; };
struct Section64 { char name[16], segment[16]; u64 addr, size; u32 offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3; };
struct Section32 { char name[16], segment[16]; u32 addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2; };
struct Nlist64 { u32 name; u8 type, section; u16 desc; u64 value; };
#pragma pack(push, 4)
struct Nlist32 { u32 name; u8 type, section; u16 desc; u32 value; };
#pragma pack(pop)

u32 swap32(u32 v) { return v >> 24 | (v >> 8 & 0xFF00) | (v << 8 & 0xFF0000) | v << 24; }
std::string fixed(const char* s) { return std::string(s, strnlen(s, 16)); }

}

struct MachOReader {
    Image&      img;
    std::string& err;
    const u8*   file;
    u64         size;
    bool        x64 = true;
    int         ptr = 8;

    struct Seg { std::string name; u64 at, vsize, off, fsize; u32 prot; };
    struct Sec { u64 at, size; u32 type, first, stride; bool code; };
    std::vector<Seg>         segs;
    std::vector<Sec>         secs;
    std::vector<std::string> libs;
    struct Range { u32 off = 0, size = 0; };
    Range rebase, bind, weak, lazy, exports, chains, funcs;
    u32 symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    u32 indirect = 0, nindirect = 0, extrel = 0, nextrel = 0, locrel = 0, nlocrel = 0;
    u64 entry = 0;

    struct Extern { std::string name; int lib = 0; u32 room = 8, rva = 0, slot = 0; bool stub = false; };
    std::vector<Extern> ext;
    std::unordered_map<std::string, u32> extOf;
    struct Bound { u32 rva; u32 ext; i64 addend; };
    std::vector<Bound> bound;

    template <class T> bool get(u64 off, T& out) const {
        if (off > size || sizeof(T) > size - off) return false;
        std::memcpy(&out, file + off, sizeof(T));
        return true;
    }
    bool fail(const char* what) { err = what; return false; }

    bool pick() {
        u32 magic = 0;
        if (!get(0, magic)) return fail("not a Mach-O file");
        if (magic != 0xBEBAFECA && magic != 0xBFBAFECA) return true;
        const bool wide = magic == 0xBFBAFECA;
        u32 count = 0;
        get(4, count);
        count = swap32(count);
        if (!count || count > 40) return fail("not a Mach-O file (0xCAFEBABE is also what Java classes start with)");
        u64 best = 0, bestSize = 0;
        int score = 0;
        bool arm = false;
        for (u32 i = 0; i < count; ++i) {
            const u64 at = 8 + (u64)i * (wide ? 32 : 20);
            u32 f[8] = {};
            for (int k = 0; k < (wide ? 8 : 5); ++k) if (!get(at + 4 * k, f[k])) return fail("truncated universal file");
            for (u32& v : f) v = swap32(v);
            const u64 off = wide ? (u64)f[2] << 32 | f[3] : f[2], n = wide ? (u64)f[4] << 32 | f[5] : f[3];
            arm |= (f[0] & 0xFFFFFF) == 12;
            const int s = f[0] == kX64 ? ((f[1] & 0xFFFFFF) == 3 ? 3 : 2) : f[0] == kX86 ? 1 : 0;
            if (s <= score) continue;
            if (off > size || n > size - off) return fail("truncated universal file");
            score = s;
            best = off;
            bestSize = n;
        }
        if (!score) return fail(arm ? "this Mac file only has ARM code, and only x86 and x86-64 can be read" : "no x86 or x86-64 code in this universal file");
        file += best;
        size = bestSize;
        return true;
    }

    bool commands() {
        u32 h[7];
        if (!get(0, h)) return fail("truncated Mach-O header");
        if (h[0] == 0xCFFAEDFE || h[0] == 0xCEFAEDFE) return fail("big-endian Mach-O files (PowerPC) can't be read");
        if (h[0] != 0xFEEDFACF && h[0] != 0xFEEDFACE) return fail("bad Mach-O magic");
        x64 = h[1] == kX64;
        ptr = x64 ? 8 : 4;
        if ((h[1] & 0xFFFFFF) == 12) return fail("this Mac file only has ARM code, and only x86 and x86-64 can be read");
        if (!x64 && h[1] != kX86) return fail("not an x86 or x86-64 Mach-O file");
        if (x64 != (h[0] == 0xFEEDFACF)) return fail("bad Mach-O header");
        if (h[3] == MH_OBJECT) return fail("this is an object file (.o), open the program or library it is linked into");
        if (h[3] == MH_DSYM) return fail("this is a debug symbol file (dSYM), open the program itself");
        img.format_ = Format::MachO;
        img.bitness_ = x64 ? Bitness::Bits64 : Bitness::Bits32;
        img.machine_ = x64 ? 0x8664 : 0x14C;
        img.characteristics_ = h[3] == MH_EXECUTE ? 0x0002 : 0x2002;
        u64 at = x64 ? 32 : 28;
        for (u32 i = 0; i < h[4]; ++i) {
            Command c;
            if (!get(at, c) || c.size < 8 || c.size > size - at) return fail("truncated Mach-O load commands");
            u32 w[12] = {};
            for (u32 k = 0; k < 12 && 8 + 4 * k + 4 <= c.size; ++k) get(at + 8 + 4 * k, w[k]);
            switch (c.cmd) {
                case LC_SEGMENT_64: { Segment64 s; if (x64 && get(at + 8, s)) segment<Segment64, Section64>(s, at + 8, at + c.size); break; }
                case LC_SEGMENT:    { Segment32 s; if (!x64 && get(at + 8, s)) segment<Segment32, Section32>(s, at + 8, at + c.size); break; }
                case LC_SYMTAB: symoff = w[0]; nsyms = w[1]; stroff = w[2]; strsize = w[3]; break;
                case LC_DYSYMTAB: {
                    u32 d[18] = {};
                    get(at + 8, d);
                    indirect = d[12]; nindirect = d[13]; extrel = d[14]; nextrel = d[15]; locrel = d[16]; nlocrel = d[17];
                    break;
                }
                case LC_LOAD_DYLIB: case LC_LOAD_WEAK_DYLIB: case LC_REEXPORT_DYLIB: case LC_LAZY_LOAD_DYLIB: case LC_LOAD_UPWARD_DYLIB: {
                    std::string n = w[0] < c.size ? std::string(reinterpret_cast<const char*>(file + at + w[0]), strnlen(reinterpret_cast<const char*>(file + at + w[0]), c.size - w[0])) : "";
                    libs.push_back(n.substr(n.rfind('/') + 1));
                    break;
                }
                case LC_DYLD_INFO: case LC_DYLD_INFO_ONLY:
                    rebase = {w[0], w[1]}; bind = {w[2], w[3]}; weak = {w[4], w[5]}; lazy = {w[6], w[7]}; exports = {w[8], w[9]};
                    break;
                case LC_DYLD_EXPORTS_TRIE:   exports = {w[0], w[1]}; break;
                case LC_DYLD_CHAINED_FIXUPS: chains = {w[0], w[1]}; break;
                case LC_FUNCTION_STARTS:     funcs = {w[0], w[1]}; break;
                case LC_MAIN: entry = (u64)w[1] << 32 | w[0]; break;
                case LC_UNIXTHREAD:
                    if (x64 && w[0] == 4) { u64 rip = 0; get(at + 16 + 16 * 8, rip); entryVa = rip; }
                    if (!x64 && w[0] == 1) { u32 eip = 0; get(at + 16 + 10 * 4, eip); entryVa = eip; }
                    break;
                default: break;
            }
            at += c.size;
        }
        return true;
    }
    u64 entryVa = 0;

    struct RawSection { std::string name; u64 addr, size; u32 flags, reserved1, reserved2, prot; std::string segment; };
    std::vector<RawSection> raw;

    template <class S, class T> void segment(const S& s, u64 at, u64 end) {
        segs.push_back({fixed(s.name), s.vmaddr, s.vmsize, s.fileoff, s.filesize, s.initprot});
        at += sizeof(S);
        for (u32 i = 0; i < s.sections && at + sizeof(T) <= end; ++i, at += sizeof(T)) {
            T t;
            if (!get(at, t)) break;
            raw.push_back({fixed(t.name), t.addr, t.size, t.flags, t.reserved1, t.reserved2, s.initprot, fixed(t.segment)});
        }
    }

    bool layout() {
        u64 lo = ~0ull, hi = 0;
        for (const Seg& s : segs) if (s.fsize && s.off == 0 && s.name != "__PAGEZERO") lo = std::min(lo, s.at);
        const auto skip = [&](const Seg& s) { return s.name == "__PAGEZERO" || s.name == "__LINKEDIT" || !s.vsize; };
        for (const Seg& s : segs) if (!skip(s)) { if (lo == ~0ull) lo = s.at; lo = std::min(lo, s.at); }
        if (lo == ~0ull) return fail("the Mach-O file has no segments");
        for (const Seg& s : segs) if (!skip(s)) {
            if (s.vsize > (u64)1 << 40 || s.at + s.vsize - lo > 512ull << 20) return fail("the Mach-O image is larger than 512 MB");
            hi = std::max(hi, s.at + s.vsize - lo);
        }
        img.imageBase_ = img.origBase_ = lo;
        img.mapped_.assign((size_t)hi, 0);
        for (const Seg& s : segs) {
            if (skip(s) || s.off >= size) continue;
            const u64 n = std::min({s.fsize, s.vsize, size - s.off});
            std::memcpy(img.mapped_.data() + (s.at - lo), file + s.off, (size_t)n);
        }
        for (const RawSection& r : raw) {
            if (r.addr < lo || r.addr - lo > hi || r.size > hi - (r.addr - lo) || !r.size || r.segment == "__LINKEDIT") continue;
            const u32 type = r.flags & 0xFF;
            Section s;
            s.name = r.name;
            s.rva = r.addr - lo;
            s.virtualSize = (u32)r.size;
            s.rawSize = type == S_ZEROFILL || type == S_GB_ZEROFILL || type == S_THREAD_ZEROFILL ? 0 : (u32)r.size;
            s.code = s.executable = (r.flags & 0x80000400) != 0 || (r.name == "__text" && (r.prot & 4));
            s.readable = true;
            s.writable = (r.prot & 2) != 0 && r.segment != "__DATA_CONST";
            s.characteristics = r.flags;
            if (s.name == "__text" && img.codeSection_ < 0) img.codeSection_ = (int)img.sections_.size();
            img.sections_.push_back(std::move(s));
            secs.push_back({r.addr - lo, r.size, type, r.reserved1, r.reserved2, (r.flags & 0x80000400) != 0});
        }
        std::vector<size_t> order(secs.size());
        for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return secs[a].at < secs[b].at; });
        std::vector<Section> a;
        std::vector<Sec> b;
        int text = -1;
        for (size_t i : order) {
            if ((int)i == img.codeSection_) text = (int)a.size();
            a.push_back(img.sections_[i]);
            b.push_back(secs[i]);
        }
        img.sections_ = std::move(a);
        secs = std::move(b);
        img.codeSection_ = text;
        if (entryVa >= lo && entryVa - lo < hi) entry = entryVa - lo;
        if (entry < hi) img.entryRVA_ = entry;
        return true;
    }

    static u64 uleb(const u8*& p, const u8* end) {
        u64 v = 0;
        for (int shift = 0; p < end; shift += 7) {
            const u8 b = *p++;
            if (shift < 64) v |= (u64)(b & 0x7F) << shift;
            if (!(b & 0x80)) break;
        }
        return v;
    }
    static i64 sleb(const u8*& p, const u8* end) {
        i64 v = 0;
        int shift = 0;
        u8 b = 0;
        do {
            if (p >= end) break;
            b = *p++;
            if (shift < 64) v |= (i64)(b & 0x7F) << shift;
            shift += 7;
        } while (b & 0x80);
        return (b & 0x40) && shift < 64 ? v | -((i64)1 << shift) : v;
    }
    std::pair<const u8*, const u8*> range(const Range& r) const {
        if (r.off >= size) return {file, file};
        return {file + r.off, file + r.off + std::min<u64>(r.size, size - r.off)};
    }
    u64 place(u32 seg, u64 off) const {
        if (seg >= segs.size() || off > segs[seg].vsize) return ~0ull;
        const u64 at = segs[seg].at + off - img.origBase_;
        return at + (u64)ptr <= img.mapped_.size() ? at : ~0ull;
    }
    u32 externOf(const std::string& name, int lib) {
        const auto [it, fresh] = extOf.try_emplace(name, (u32)ext.size());
        if (fresh) ext.push_back({name, lib});
        return it->second;
    }

    void rebases() {
        auto [p, end] = range(rebase);
        u32 seg = 0;
        u64 off = 0, budget = img.mapped_.size();
        const auto mark = [&](u64 n, u64 step) {
            for (; n && budget; --n, --budget, off += step) if (const u64 at = place(seg, off); at != ~0ull) img.relocs_.push_back((u32)at);
        };
        while (p < end) {
            const u8 op = *p++, imm = op & 0xF;
            switch (op & 0xF0) {
                case 0x00: return;
                case 0x10: break;
                case 0x20: seg = imm; off = uleb(p, end); break;
                case 0x30: off += uleb(p, end); break;
                case 0x40: off += (u64)imm * ptr; break;
                case 0x50: mark(imm, ptr); break;
                case 0x60: mark(uleb(p, end), ptr); break;
                case 0x70: mark(1, ptr + uleb(p, end)); break;
                case 0x80: { const u64 n = uleb(p, end); mark(n, ptr + uleb(p, end)); break; }
                default: return;
            }
        }
    }

    void binds(const Range& r, bool isLazy) {
        auto [p, end] = range(r);
        u32 seg = 0, sym = ~0u;
        u64 off = 0, budget = img.mapped_.size();
        i64 addend = 0;
        int lib = 0;
        std::string name;
        const auto mark = [&](u64 n, u64 step) {
            if (sym == ~0u && !name.empty()) sym = externOf(name, lib);
            for (; n && budget; --n, --budget, off += step)
                if (const u64 at = place(seg, off); at != ~0ull && sym != ~0u) bound.push_back({(u32)at, sym, addend});
        };
        while (p < end) {
            const u8 op = *p++, imm = op & 0xF;
            switch (op & 0xF0) {
                case 0x00: if (!isLazy) return; break;
                case 0x10: lib = imm; break;
                case 0x20: lib = (int)uleb(p, end); break;
                case 0x30: lib = imm ? (int)(i8)(0xF0 | imm) : 0; break;
                case 0x40:
                    name.assign(reinterpret_cast<const char*>(p), strnlen(reinterpret_cast<const char*>(p), end - p));
                    p = std::min(end, p + name.size() + 1);
                    sym = ~0u;
                    break;
                case 0x50: break;
                case 0x60: addend = sleb(p, end); break;
                case 0x70: seg = imm; off = uleb(p, end); break;
                case 0x80: off += uleb(p, end); break;
                case 0x90: mark(1, ptr); break;
                case 0xA0: mark(1, ptr + uleb(p, end)); break;
                case 0xB0: mark(1, ptr + (u64)imm * ptr); break;
                case 0xC0: { const u64 n = uleb(p, end); mark(n, ptr + uleb(p, end)); break; }
                default: return;
            }
        }
    }

    void chained() {
        const auto [base, end] = range(chains);
        const u64 n = (u64)(end - base);
        const auto at = [&](u64 off, auto& v) { if (off > n || sizeof v > n - off) return false; std::memcpy(&v, base + off, sizeof v); return true; };
        u32 h[7];
        if (!at(0, h) || h[6]) return;
        std::unordered_map<std::string, u32> own;
        for (const auto& e : img.exports_) if (e.va) own.emplace(e.name, (u32)(e.va - img.imageBase_));
        std::vector<std::pair<u32, i64>> imports;
        std::vector<u32> local;
        for (u32 i = 0; i < h[4]; ++i) {
            u64 name = 0;
            i64 addend = 0;
            int lib = 0;
            if (h[5] == 3) {
                u64 v[2];
                if (!at(h[2] + 16ull * i, v)) break;
                lib = (i16)(v[0] & 0xFFFF);
                name = v[0] >> 32;
                addend = (i64)v[1];
            } else {
                u32 v = 0;
                if (!at(h[2] + (h[5] == 2 ? 8ull : 4ull) * i, v)) break;
                lib = (i8)(v & 0xFF);
                name = v >> 9;
                if (h[5] == 2) { i32 a = 0; at(h[2] + 8ull * i + 4, a); addend = a; }
            }
            const u64 s = h[3] + name;
            const std::string as = s < n ? std::string(reinterpret_cast<const char*>(base + s), strnlen(reinterpret_cast<const char*>(base + s), (size_t)(n - s))) : "";
            const auto mine = lib == -3 ? own.find(as) : own.end();
            local.push_back(mine != own.end() ? mine->second : 0);
            imports.push_back({s < n && mine == own.end() ? externOf(as, lib) : ~0u, addend});
        }
        u32 count = 0;
        at(h[1], count);
        for (u32 seg = 0; seg < count && seg < segs.size(); ++seg) {
            u32 info = 0;
            if (!at(h[1] + 4ull + 4ull * seg, info) || !info) continue;
            const u64 s = (u64)h[1] + info;
            u16 page = 0, format = 0, pages = 0;
            if (!at(s + 4, page) || !at(s + 6, format) || !at(s + 20, pages)) continue;
            if (format != 2 && format != 6 && format != 3) { VELOCITY_DISM_WARN("unknown pointer format %u in %s", format, segs[seg].name.c_str()); continue; }
            for (u32 k = 0; k < pages; ++k) {
                u16 first = 0;
                if (!at(s + 22 + 2ull * k, first) || first == 0xFFFF || (first & 0x8000)) continue;
                u64 off = (u64)k * page + first;
                for (u32 steps = 0; steps <= page; ++steps) {
                    const u64 to = place(seg, off);
                    if (to == ~0ull) break;
                    u64 v = 0, next = 0;
                    std::memcpy(&v, img.mapped_.data() + to, ptr);
                    u64 value = 0;
                    bool isBind = false;
                    u32 which = 0;
                    i64 add = 0;
                    if (format == 3) {
                        next = v >> 26 & 31;
                        isBind = v >> 31;
                        which = (u32)(v & 0xFFFFF);
                        add = (i64)(v >> 20 & 63);
                        value = v & 0x3FFFFFF;
                    } else {
                        next = v >> 51 & 0xFFF;
                        isBind = v >> 63;
                        which = (u32)(v & 0xFFFFFF);
                        add = (i64)(v >> 24 & 0xFF);
                        value = (v & 0xFFFFFFFFFull) + (format == 6 ? img.origBase_ : 0) + ((v >> 36 & 0xFF) << 56);
                    }
                    if (isBind && which < local.size() && local[which]) {
                        value = img.origBase_ + local[which] + imports[which].second + add;
                        isBind = false;
                    }
                    if (isBind) {
                        if (which < imports.size() && imports[which].first != ~0u) bound.push_back({(u32)to, imports[which].first, imports[which].second + add});
                    } else {
                        std::memcpy(img.mapped_.data() + to, &value, ptr);
                        img.relocs_.push_back((u32)to);
                    }
                    if (!next) break;
                    off += next * 4;
                }
            }
        }
    }

    std::string symbolName(u32 index, u8* type = nullptr) const {
        if (index >= nsyms) return {};
        u32 name = 0;
        const u64 at = symoff + (u64)index * (x64 ? 16 : 12);
        if (!get(at, name)) return {};
        if (type) get(at + 4, *type);
        return text(name);
    }
    std::string text(u32 name) const {
        if (name >= strsize || (u64)stroff + name >= size) return {};
        const char* s = reinterpret_cast<const char*>(file + stroff + name);
        return std::string(s, strnlen(s, (size_t)std::min<u64>(strsize - name, size - stroff - name)));
    }

    void classic() {
        u64 base = img.origBase_;
        if (x64) for (const Seg& s : segs) if (s.prot & 2) { base = s.at; break; }
        for (int part = 0; part < 2; ++part) {
            const u32 off = part ? extrel : locrel, n = part ? nextrel : nlocrel;
            for (u32 i = 0; i < n; ++i) {
                u32 r[2];
                if (!get(off + 8ull * i, r)) break;
                if (r[0] >> 31 || (r[1] >> 24 & 1) || (r[1] >> 25 & 3) != (x64 ? 3u : 2u)) continue;
                const u64 at = base + r[0] - img.origBase_;
                if (at + ptr > img.mapped_.size()) continue;
                if (!part) { img.relocs_.push_back((u32)at); continue; }
                u64 add = 0;
                std::memcpy(&add, img.mapped_.data() + at, ptr);
                const std::string name = symbolName(r[1] & 0xFFFFFF);
                if (!name.empty()) bound.push_back({(u32)at, externOf(name, 0), (i64)add});
            }
        }
    }

    struct Named { u32 rva, name; u8 rank; };
    std::vector<Named> named;
    std::vector<std::pair<u32, std::string>> made;

    void symbols() {
        const u64 step = x64 ? 16 : 12;
        if (symoff >= size || stroff >= size) return;
        const u32 n = (u32)std::min<u64>(nsyms, (size - symoff) / step);
        named.reserve(n);
        for (u32 i = 0; i < n; ++i) {
            u32 name;
            u8 type, desc;
            u64 value = 0;
            const u8* p = file + symoff + i * step;
            std::memcpy(&name, p, 4);
            type = p[4];
            desc = p[7];
            std::memcpy(&value, p + 8, ptr);
            if (type & 0xE0 || (type & 0x0E) != 0x0E || value < img.imageBase_ || value - img.imageBase_ >= img.mapped_.size()) continue;
            if (name >= strsize || !*(file + std::min<u64>(size - 1, (u64)stroff + name))) continue;
            named.push_back({(u32)(value - img.imageBase_), name, (u8)(type & 1 ? type & 0x10 ? 1 : 0 : 2)});
            if (desc & 2) alternate.push_back((u32)(value - img.imageBase_));
        }
        std::stable_sort(named.begin(), named.end(), [](const Named& a, const Named& b) { return a.rva != b.rva ? a.rva < b.rva : a.rank < b.rank; });
        named.erase(std::unique(named.begin(), named.end(), [](const Named& a, const Named& b) { return a.rva == b.rva; }), named.end());
        std::sort(alternate.begin(), alternate.end());
    }
    std::vector<u32> alternate;

    void indirects() {
        std::unordered_map<u32, u32> slots;
        slots.reserve(bound.size());
        for (u32 i = 0; i < bound.size(); ++i) slots.emplace(bound[i].rva, i);
        for (const Sec& s : secs) {
            const bool stubs = s.type == S_STUBS;
            if (!stubs && s.type != S_NON_LAZY && s.type != S_LAZY) continue;
            const u32 step = stubs ? s.stride : (u32)ptr;
            if (!step) continue;
            for (u64 k = 0; (k + 1) * step <= s.size; ++k) {
                const u32 at = (u32)(s.at + k * step);
                u32 index = 0;
                std::string name;
                u8 type = 0;
                if (s.first + k < nindirect && get(indirect + 4ull * (s.first + k), index) && index < 0x40000000) name = symbolName(index, &type);
                if (stubs) {
                    img.starts_.push_back(at);
                    if (name.empty()) name = slotName(at, slots);
                    if (!name.empty()) { made.push_back({at, name}); if (auto it = extOf.find(name); it != extOf.end()) ext[it->second].stub = true; }
                    if (!name.empty() && !x64 && img.mapped_[at] == 0xF4 && step == 5) jumps.push_back({at, name});
                    continue;
                }
                if (auto it = slots.find(at); it != slots.end()) name = ext[bound[it->second].ext].name;
                else if (!name.empty() && (type & 0x0E) == 0 && (type & 1)) {
                    slots.emplace(at, (u32)bound.size());
                    bound.push_back({at, externOf(name, 0), 0});
                }
                if (!name.empty()) made.push_back({at, name + "_ptr"});
            }
        }
        for (const auto& [at, name] : jumps) externOf(name, 0);
        for (const Bound& b : bound) {
            Extern& e = ext[b.ext];
            const Section* s = img.sectionForVA(img.imageBase_ + b.rva);
            const u32 type = s ? s->characteristics & 0xFF : 0;
            if (!e.slot || type == S_LAZY || type == S_NON_LAZY) e.slot = b.rva;
        }
    }
    std::vector<std::pair<u32, std::string>> jumps;

    std::string slotName(u32 stub, const std::unordered_map<u32, u32>& slots) const {
        const u8* p = img.mapped_.data() + stub;
        if (stub + 6 > img.mapped_.size() || p[0] != 0xFF || p[1] != 0x25) return {};
        u32 d;
        std::memcpy(&d, p + 2, 4);
        const auto it = slots.find(x64 ? stub + 6 + d : d - (u32)img.origBase_);
        return it == slots.end() ? std::string() : ext[bound[it->second].ext].name;
    }

    void undefined() {
        if (ext.empty()) return;
        for (const Bound& b : bound) if (b.addend > 0 && b.addend < 0x1000) ext[b.ext].room = std::max(ext[b.ext].room, (u32)(b.addend + 15) & ~7u);
        const u32 start = (u32)(img.mapped_.size() + 15) & ~15u;
        u64 at = start;
        for (Extern& e : ext) { e.rva = (u32)at; at += e.room; }
        if (at > 600ull << 20) return;
        img.mapped_.resize((size_t)at, 0);
        Section s;
        s.name = "UNDEF";
        s.rva = start;
        s.virtualSize = (u32)(at - start);
        s.readable = true;
        img.sections_.push_back(s);
        for (const Bound& b : bound) {
            const u64 v = img.origBase_ + ext[b.ext].rva + (b.addend > 0 && b.addend < 0x1000 ? (u64)b.addend : 0);
            std::memcpy(img.mapped_.data() + b.rva, &v, ptr);
            img.relocs_.push_back(b.rva);
        }
        for (const auto& [stub, name] : jumps) {
            const u32 rel = ext[extOf[name]].rva - (stub + 5);
            img.mapped_[stub] = 0xE9;
            std::memcpy(img.mapped_.data() + stub + 1, &rel, 4);
        }
        for (const Extern& e : ext) {
            made.push_back({e.rva, (e.stub ? "__imp_" : "") + e.name});
            ImportedSymbol i;
            i.dll = e.lib > 0 && e.lib <= (int)libs.size() ? libs[e.lib - 1] : e.lib == -1 ? "main executable" : e.lib == -2 ? "flat lookup" : e.lib == -3 ? "weak lookup" : "";
            i.name = e.name;
            i.iatVA = img.imageBase_ + (e.slot ? e.slot : e.rva);
            img.imports_.push_back(std::move(i));
        }
        img.externs_ = {start, (u32)at};
    }

    void trie() {
        const auto [base, end] = range(exports);
        struct Node { u64 at; std::string name; };
        std::vector<Node> todo;
        if (base < end) todo.push_back({0, ""});
        std::vector<char> seen((size_t)(end - base), 0);
        while (!todo.empty()) {
            const Node n = std::move(todo.back());
            todo.pop_back();
            if (n.at >= seen.size() || seen[n.at] || n.name.size() > 1 << 16) continue;
            seen[n.at] = 1;
            const u8* p = base + n.at;
            const u64 info = uleb(p, end);
            const u8* kids = info < (u64)(end - p) ? p + info : end;
            if (info) {
                const u64 flags = uleb(p, end);
                ExportedSymbol e;
                e.name = n.name;
                e.ordinal = (u32)img.exports_.size();
                if (flags & 8) {
                    const u64 lib = uleb(p, end);
                    const std::string as(reinterpret_cast<const char*>(p), strnlen(reinterpret_cast<const char*>(p), end - p));
                    e.isForwarder = true;
                    e.forwarder = (lib && lib <= libs.size() ? libs[lib - 1] : "?") + "." + (as.empty() ? n.name : as);
                } else {
                    const u64 rva = uleb(p, end);
                    if ((flags & 3) != 2 && rva < img.mapped_.size()) e.va = img.imageBase_ + rva;
                }
                if (e.va || e.isForwarder) img.exports_.push_back(std::move(e));
            }
            if (kids >= end) continue;
            p = kids;
            const u8 count = *p++;
            std::vector<Node> next;
            for (u32 i = 0; i < count && p < end; ++i) {
                const std::string part(reinterpret_cast<const char*>(p), strnlen(reinterpret_cast<const char*>(p), end - p));
                p = std::min(end, p + part.size() + 1);
                next.push_back({uleb(p, end), n.name + part});
            }
            todo.insert(todo.end(), next.rbegin(), next.rend());
        }
    }

    void exported() {
        if (!img.exports_.empty() || !(img.characteristics_ & 0x2000)) return;
        for (const Named& s : named) if (s.rank == 0) {
            ExportedSymbol e;
            e.name = text(s.name);
            e.ordinal = (u32)img.exports_.size();
            e.va = img.imageBase_ + s.rva;
            img.exports_.push_back(std::move(e));
        }
    }

    void names() {
        auto& pool = img.pool_;
        size_t bytes = 0;
        const char* strings = reinterpret_cast<const char*>(file) + stroff;
        const u64 room = stroff < size ? std::min<u64>(strsize, size - stroff) : 0;
        for (const Named& s : named) bytes += strnlen(strings + s.name, (size_t)(room - s.name)) + 1;
        if (bytes > 0xF0000000ull) return;
        pool.reserve(bytes);
        img.syms_.reserve(named.size() + made.size());
        for (const Named& s : named) {
            img.syms_.push_back({s.rva, (u32)pool.size()});
            const size_t n = strnlen(strings + s.name, (size_t)(room - s.name));
            pool.insert(pool.end(), strings + s.name, strings + s.name + n);
            pool.push_back(0);
        }
        img.addSymbols(made, false);
        for (const auto& e : img.exports_) if (e.va && !img.symbolForVA(e.va)) img.addSymbols({{(u32)(e.va - img.imageBase_), e.name}}, false);
    }

    void functions() {
        auto [p, end] = range(funcs);
        u64 at = 0;
        bool any = false;
        while (p < end) {
            const u64 d = uleb(p, end);
            if (!d) break;
            at += d;
            if (at >= img.mapped_.size()) break;
            any = true;
            img.starts_.push_back((u32)at);
        }
        if (!any) {
            for (const Named& s : named)
                if (img.isExecutableVA(img.imageBase_ + s.rva) && !std::binary_search(alternate.begin(), alternate.end(), s.rva)) img.starts_.push_back(s.rva);
        }
        unwind(!any);
        helpers();
        std::sort(img.pads_.begin(), img.pads_.end());
        img.pads_.erase(std::unique(img.pads_.begin(), img.pads_.end()), img.pads_.end());
        std::sort(img.starts_.begin(), img.starts_.end());
        img.starts_.erase(std::unique(img.starts_.begin(), img.starts_.end()), img.starts_.end());
    }

    void unwind(bool wantStarts) {
        const Section* s = nullptr;
        for (const Section& x : img.sections_) if (x.name == "__unwind_info") s = &x;
        if (!s) return;
        const u8* const mem = img.mapped_.data();
        const u64 n = s->virtualSize;
        const auto word = [&](u64 off) { u32 v = 0; if (off + 4 <= n) std::memcpy(&v, mem + s->rva + off, 4); return v; };
        if (word(0) != 1) return;
        const u32 index = word(20), count = word(24);
        if (count < 2 || count > n / 12) return;
        const u32 first = word(index + 8), last = word(index + 12ull * (count - 1) + 8);
        for (u64 at = first; at + 8 <= last && at + 8 <= n; at += 8) table(word(at), word(at + 4));
        if (wantStarts)
            for (u32 i = 0; i + 1 < count; ++i) {
                const u32 base = word(index + 12ull * i), page = word(index + 12ull * i + 4);
                if (!page) continue;
                const u32 kind = word(page), shape = word(page + 4), entries = shape >> 16, off = shape & 0xFFFF;
                for (u32 k = 0; k < entries && k < 4096; ++k) {
                    const u32 at = kind == 2 ? word(page + off + 8ull * k) : base + (word(page + off + 4ull * k) & 0xFFFFFF);
                    if (img.isExecutableVA(img.imageBase_ + at)) img.starts_.push_back(at);
                }
            }
    }

    void helpers() {
        for (const Section& s : img.sections_) {
            if (s.name != "__stub_helper" || !s.executable) continue;
            const u8* const p = img.mapped_.data() + s.rva;
            const auto entryAt = [&](u32 o) {
                i32 to = 0;
                if (o + 10 > s.virtualSize || p[o] != 0x68 || p[o + 5] != 0xE9) return false;
                std::memcpy(&to, p + o + 6, 4);
                return (i64)o + 10 + to == 0;
            };
            img.starts_.push_back((u32)s.rva);
            u32 o = 8;
            while (o < 20 && !entryAt(o)) ++o;
            for (; entryAt(o); o += 10) img.pads_.push_back({(u32)s.rva, (u32)s.rva + o});
        }
    }

    void table(u32 fn, u32 at) {
        const u8* const mem = img.mapped_.data();
        if (at >= img.mapped_.size() || fn >= img.mapped_.size()) return;
        const u8 *p = mem + at, *const end = mem + img.mapped_.size();
        const auto value = [&](u8 enc) -> u64 {
            switch (enc & 0x0F) {
                case 0x01: return uleb(p, end);
                case 0x02: case 0x0A: { u16 v = 0; if (end - p >= 2) std::memcpy(&v, p, 2); p += 2; return v; }
                case 0x03: case 0x0B: { u32 v = 0; if (end - p >= 4) std::memcpy(&v, p, 4); p += 4; return v; }
                case 0x09: return (u64)sleb(p, end);
                case 0x04: case 0x0C: case 0x00: { u64 v = 0; if (end - p >= ptr) std::memcpy(&v, p, ptr); p += ptr; return v; }
                default: p = end; return 0;
            }
        };
        if (end - p < 4) return;
        const u8 start = *p++;
        if (start != 0xFF) return;
        const u8 types = *p++;
        if (types != 0xFF) uleb(p, end);
        if (p >= end) return;
        const u8 enc = *p++;
        const u64 bytes = uleb(p, end);
        const u8* const stop = bytes < (u64)(end - p) ? p + bytes : end;
        while (p < stop) {
            value(enc);
            value(enc);
            const u64 pad = value(enc);
            uleb(p, end);
            if (pad && fn + pad < img.mapped_.size() && img.isExecutableVA(img.imageBase_ + fn + pad)) img.pads_.push_back({fn, (u32)(fn + pad)});
        }
    }

    bool run() {
        if (!pick() || !commands() || !layout()) return false;
        trie();
        if (chains.size) chained();
        else if (rebase.size || bind.size || lazy.size) { rebases(); binds(bind, false); binds(lazy, true); }
        else classic();
        symbols();
        indirects();
        undefined();
        exported();
        std::sort(img.relocs_.begin(), img.relocs_.end());
        img.relocs_.erase(std::unique(img.relocs_.begin(), img.relocs_.end()), img.relocs_.end());
        names();
        functions();
        img.sizeOfImage_ = (u32)img.mapped_.size();
        return true;
    }
};

bool Image::parseMachO(std::string& err) {
    return MachOReader{*this, err, raw_.data(), raw_.size()}.run();
}

}
