#include "image/Image.h"
#include "image/Unwind.h"
#include <algorithm>
#include <cstring>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace velocity_dism {

namespace {

enum : u16 { kObject = 1, kProgram = 2, kShared = 3, kCore = 4 };
enum : u32 { kLoad = 1, kDynamicPart = 2, kInterpreter = 3, kFrameHeader = 0x6474E550, kReadOnly = 0x6474E552 };
enum : u32 { kSymbols = 2, kStrings = 3, kRela = 4, kNoBits = 8, kRel = 9, kDynamicSymbols = 11 };
enum : u64 { kWrite = 1, kAlloc = 2, kExecute = 4, kThread = 0x400 };
enum : u8 { kNoType = 0, kData = 1, kFunction = 2, kSectionName = 3, kFileName = 4, kThreadData = 6, kResolver = 10 };
enum class Fix : u8 { None, Relative, Symbol, Slot, Resolver, Near, Short };

struct Dynamic {
    u64 strings = 0, stringsSize = 0, symbols = 0, hash = 0, gnuHash = 0, got = 0, init = 0, fini = 0;
    u64 rela = 0, relaSize = 0, rel = 0, relSize = 0, relr = 0, relrSize = 0, plt = 0, pltSize = 0, pltKind = 0;
    u64 inits = 0, initsSize = 0, finis = 0, finisSize = 0, versions = 0, needs = 0, needCount = 0, flags1 = 0;
};

const char* machineName(u16 m) {
    switch (m) {
        case 40: case 183: return "ARM";
        case 243: return "RISC-V";
        case 8: return "MIPS";
        case 20: case 21: return "PowerPC";
        case 22: return "S/390";
        case 258: return "LoongArch";
        default: return nullptr;
    }
}

Fix fixOf(bool x64, u32 type) {
    if (x64)
        switch (type) {
            case 1: return Fix::Symbol;
            case 2: return Fix::Near;
            case 6: case 7: return Fix::Slot;
            case 8: case 38: return Fix::Relative;
            case 10: case 11: return Fix::Short;
            case 37: return Fix::Resolver;
            default: return Fix::None;
        }
    switch (type) {
        case 1: return Fix::Symbol;
        case 2: return Fix::Near;
        case 6: case 7: return Fix::Slot;
        case 8: return Fix::Relative;
        case 42: return Fix::Resolver;
        default: return Fix::None;
    }
}

}

struct ElfReader {
    Image&       img;
    std::string& err;
    const u8*    file;
    u64          size;
    bool         x64 = true;
    int          ptr = 8;

    u16 type = 0;
    u64 entry = 0, base = 0;
    struct Part { u32 type, flags; u64 offset, at, fileSize, size; };
    struct Sec { std::string name; u32 nameAt = 0, type = 0, link = 0, info = 0; u64 flags = 0, at = 0, offset = 0, size = 0, step = 0; };
    std::vector<Part> parts;
    std::vector<Sec>  secs;
    Dynamic           dyn;
    bool              headless = false;

    struct Symbol {
        u32 name = 0; u8 info = 0; u16 section = 0; u64 value = 0, size = 0;
        u8 kind() const { return info & 15; }
        u8 bind() const { return info >> 4; }
    };

    struct Extern { std::string name, lib; u32 room = 8, rva = 0, slot = 0; bool stub = false; };
    std::vector<Extern>                      ext;
    std::unordered_map<std::string, u32>     extOf;
    struct Bound { u32 rva, ext; i64 addend; bool near; };
    std::vector<Bound>                       bound;
    std::unordered_map<u32, u32>             slots, inner;
    std::unordered_map<u32, std::string>     innerName;
    std::unordered_map<u16, std::string>     versionLib;
    std::vector<std::pair<u32, std::string>> made;

    template <class T> bool get(u64 off, T& out) const {
        if (off > size || sizeof(T) > size - off) return false;
        std::memcpy(&out, file + off, sizeof(T));
        return true;
    }
    u64 word(u64 off) const {
        u64 v = 0;
        if (off <= size && (u64)ptr <= size - off) std::memcpy(&v, file + off, (size_t)ptr);
        return v;
    }
    bool fail(std::string what) { err = std::move(what); return false; }

    u8* mem(u64 va, u64 n) const {
        const u64 rva = va - base;
        return va < base || rva > img.mapped_.size() || n > img.mapped_.size() - rva ? nullptr : img.mapped_.data() + rva;
    }
    template <class T> T load(u64 va) const {
        T v{};
        if (const u8* p = mem(va, sizeof(T))) std::memcpy(&v, p, sizeof(T));
        return v;
    }
    u64 loadPtr(u64 va) const { return x64 ? load<u64>(va) : load<u32>(va); }
    void store(u64 va, u64 v) { if (u8* p = mem(va, (u64)ptr)) std::memcpy(p, &v, (size_t)ptr); }
    bool code(u64 va) const { return va >= base && img.isExecutableVA(va); }

    std::string text(u64 off, u64 room, u64 at) const {
        if (at >= room || off >= size || at >= size - off) return {};
        const char* s = reinterpret_cast<const char*>(file + off + at);
        return std::string(s, strnlen(s, (size_t)std::min(room - at, size - off - at)));
    }

    bool section(u64 at, Sec& s) const {
        const u64 step = x64 ? 64 : 40;
        if (at > size || step > size - at) return false;
        get(at, s.nameAt);
        get(at + 4, s.type);
        u64 f[8] = {};
        if (x64) {
            for (int i = 0; i < 4; ++i) get(at + 8 + 8ull * i, f[i]);
            get(at + 40, s.link);
            get(at + 44, s.info);
            get(at + 56, s.step);
        } else {
            for (int i = 0; i < 4; ++i) { u32 v = 0; get(at + 8 + 4ull * i, v); f[i] = v; }
            get(at + 24, s.link);
            get(at + 28, s.info);
            u32 v = 0;
            get(at + 36, v);
            s.step = v;
        }
        s.flags = f[0]; s.at = f[1]; s.offset = f[2]; s.size = f[3];
        return true;
    }

    bool header() {
        u8 id[16];
        if (!get(0, id)) return fail("truncated ELF header");
        if (id[4] != 1 && id[4] != 2) return fail("bad ELF header");
        if (id[5] == 2) return fail("big-endian ELF files can't be read, only x86 and x86-64");
        x64 = id[4] == 2;
        ptr = x64 ? 8 : 4;
        u16 machine = 0, n[5] = {};
        if (!get(16, type) || !get(18, machine) || !get(x64 ? 54 : 42, n)) return fail("truncated ELF header");
        if (const char* other = machineName(machine)) return fail(std::string("this Linux program is for ") + other + ", and only x86 and x86-64 can be read");
        if (machine != 62 && machine != 3) return fail("this ELF file is for another processor, and only x86 and x86-64 can be read");
        if ((machine == 62) != x64) return fail("this ELF file uses the x32 format, which can't be read");
        if (type == kCore) return fail("this is a core dump, open the program itself");
        if (type == kObject) return fail("this is an object file (.o or .ko), open the program or library it is linked into");
        if (type != kProgram && type != kShared) return fail("not a Linux program or library");
        entry = word(24);
        const u64 programs = word(24 + (u64)ptr), sections = word(24 + 2ull * ptr);
        u64 parted = n[1], cut = sections ? n[3] : 0;
        u32 names = n[4];
        if (Sec zero; sections && (!cut || parted == 0xFFFF || names == 0xFFFF) && section(sections, zero)) {
            if (!cut) cut = zero.size;
            if (parted == 0xFFFF) parted = zero.info;
            if (names == 0xFFFF) names = zero.link;
        }
        for (u64 i = 0; i < parted && i < 65536; ++i) {
            const u64 p = programs + i * n[0];
            Part x{};
            if (!get(p, x.type)) break;
            if (x64) {
                get(p + 4, x.flags); get(p + 8, x.offset); get(p + 16, x.at); get(p + 32, x.fileSize); get(p + 40, x.size);
            } else {
                u32 w[6] = {};
                if (!get(p + 4, w)) break;
                x.offset = w[0]; x.at = w[1]; x.fileSize = w[3]; x.size = w[4]; x.flags = w[5];
            }
            parts.push_back(x);
        }
        if (n[2] >= (x64 ? 64 : 40))
            for (u64 i = 0; i < cut && i < 1u << 20; ++i) {
                Sec s;
                if (!section(sections + i * n[2], s)) break;
                secs.push_back(std::move(s));
            }
        if (names < secs.size() && secs[names].type == kStrings)
            for (Sec& s : secs) s.name = text(secs[names].offset, secs[names].size, s.nameAt);
        img.format_ = Format::Elf;
        img.bitness_ = x64 ? Bitness::Bits64 : Bitness::Bits32;
        img.machine_ = x64 ? 0x8664 : 0x14C;
        return true;
    }

    bool layout() {
        u64 lo = ~0ull, hi = 0;
        for (const Part& p : parts) {
            if (p.type != kLoad || !p.size) continue;
            if (p.at + p.size < p.at) return fail("bad ELF segments");
            lo = std::min<u64>(lo, p.at & ~0xFFFull);
            hi = std::max(hi, p.at + p.size);
        }
        if (lo == ~0ull) return fail("the ELF file has no segments to load");
        if (hi - lo > 512ull << 20) return fail("the ELF image is larger than 512 MB");
        base = img.imageBase_ = img.origBase_ = lo;
        img.loose_ = type == kProgram;
        img.mapped_.assign((size_t)(hi - lo), 0);
        for (const Part& p : parts) {
            if (p.type != kLoad || p.offset >= size) continue;
            std::memcpy(img.mapped_.data() + (p.at - lo), file + p.offset, (size_t)std::min({p.fileSize, p.size, size - p.offset}));
        }
        u64 frozen = 0, frozenEnd = 0;
        for (const Part& p : parts) if (p.type == kReadOnly) { frozen = p.at; frozenEnd = p.at + p.size; }
        const auto add = [&](std::string name, u64 at, u64 bytes, u64 stored, bool write, bool run, u64 flags) {
            Section s;
            s.name = std::move(name);
            s.rva = at - lo;
            s.virtualSize = (u32)bytes;
            s.rawSize = (u32)stored;
            s.readable = true;
            s.writable = write && !(at >= frozen && at + bytes <= frozenEnd);
            s.code = s.executable = run;
            s.characteristics = (u32)flags;
            img.sections_.push_back(std::move(s));
        };
        bool runs = false, hollow = false;
        for (const Sec& s : secs) {
            if (!(s.flags & kAlloc) || !s.size || s.at < lo || s.at - lo > hi - lo || s.size > hi - s.at || (s.type == kNoBits && (s.flags & kThread))) continue;
            add(s.name, s.at, s.size, s.type == kNoBits ? 0 : s.size, s.flags & kWrite, s.flags & kExecute, s.flags);
            runs |= (s.flags & kExecute) && s.type != kNoBits;
            hollow |= (s.flags & kExecute) && s.type == kNoBits;
        }
        if (hollow && !runs) return fail("this file only has debug information, open the program itself");
        if (!runs) {
            headless = true;
            img.sections_.clear();
            for (const Part& p : parts) {
                if (p.type != kLoad || !p.size) continue;
                const u64 stored = std::min(p.fileSize, p.size);
                if (stored) add("LOAD", p.at, stored, stored, p.flags & 2, p.flags & 1, p.flags);
                if (p.size > stored) add("LOAD", p.at + stored, p.size - stored, 0, p.flags & 2, false, p.flags);
            }
        }
        std::stable_sort(img.sections_.begin(), img.sections_.end(), [](const Section& a, const Section& b) { return a.rva < b.rva; });
        for (size_t i = 0; i < img.sections_.size(); ++i)
            if (const Section& s = img.sections_[i]; s.executable && (s.name == ".text" || (headless && img.codeSection_ < 0))) img.codeSection_ = (int)i;
        for (size_t i = 0; i < img.sections_.size() && img.codeSection_ < 0; ++i) if (img.sections_[i].executable) img.codeSection_ = (int)i;
        if (entry >= lo && entry < hi) img.entryRVA_ = entry - lo;
        return true;
    }

    void dynamic() {
        bool interpreted = false;
        for (const Part& p : parts) {
            interpreted |= p.type == kInterpreter;
            if (p.type != kDynamicPart) continue;
            for (u64 at = p.at; at + 2ull * ptr <= p.at + p.size; at += 2ull * ptr) {
                const u64 tag = loadPtr(at), v = loadPtr(at + (u64)ptr);
                if (!tag) break;
                switch (tag) {
                    case 2: dyn.pltSize = v; break;
                    case 3: dyn.got = v; break;
                    case 4: dyn.hash = v; break;
                    case 5: dyn.strings = v; break;
                    case 6: dyn.symbols = v; break;
                    case 7: dyn.rela = v; break;
                    case 8: dyn.relaSize = v; break;
                    case 10: dyn.stringsSize = v; break;
                    case 12: dyn.init = v; break;
                    case 13: dyn.fini = v; break;
                    case 17: dyn.rel = v; break;
                    case 18: dyn.relSize = v; break;
                    case 20: dyn.pltKind = v; break;
                    case 23: dyn.plt = v; break;
                    case 25: dyn.inits = v; break;
                    case 26: dyn.finis = v; break;
                    case 27: dyn.initsSize = v; break;
                    case 28: dyn.finisSize = v; break;
                    case 35: dyn.relrSize = v; break;
                    case 36: dyn.relr = v; break;
                    case 0x6FFFFEF5: dyn.gnuHash = v; break;
                    case 0x6FFFFFF0: dyn.versions = v; break;
                    case 0x6FFFFFFB: dyn.flags1 = v; break;
                    case 0x6FFFFFFE: dyn.needs = v; break;
                    case 0x6FFFFFFF: dyn.needCount = v; break;
                    default: break;
                }
            }
        }
        const bool library = type == kShared && !interpreted && !(dyn.flags1 & 0x08000000);
        img.characteristics_ = library ? 0x2002 : 0x0002;
        if (!x64) {
            img.got_ = dyn.got >= base && dyn.got - base < img.mapped_.size() ? (u32)(dyn.got - base) : 0;
            for (const char* name : {".got.plt", ".got"})
                for (const Section& s : img.sections_) if (!img.got_ && s.name == name) img.got_ = (u32)s.rva;
        }
        u64 need = dyn.needs;
        u32 budget = 65536;
        for (u64 i = 0; i < dyn.needCount && i < 4096 && need && budget; ++i) {
            const std::string lib = dynText(load<u32>(need + 4));
            u64 aux = need + load<u32>(need + 8);
            for (u32 k = 0, n = load<u16>(need + 2); k < n && budget; ++k, --budget) {
                versionLib[load<u16>(aux + 6) & 0x7FFF] = lib;
                const u32 next = load<u32>(aux + 12);
                if (!next) break;
                aux += next;
            }
            const u32 next = load<u32>(need + 12);
            need = next ? need + next : 0;
        }
    }

    std::string dynText(u64 at) const {
        if (at >= dyn.stringsSize) return {};
        const u64 room = std::min<u64>(dyn.stringsSize - at, img.mapped_.size());
        const u8* p = mem(dyn.strings + at, 1);
        if (!p) return {};
        const u64 most = std::min<u64>(room, (u64)(img.mapped_.data() + img.mapped_.size() - p));
        return std::string(reinterpret_cast<const char*>(p), strnlen(reinterpret_cast<const char*>(p), (size_t)most));
    }

    static Symbol symbol(const u8* p, bool wide) {
        Symbol s;
        std::memcpy(&s.name, p, 4);
        if (wide) {
            s.info = p[4];
            std::memcpy(&s.section, p + 6, 2);
            std::memcpy(&s.value, p + 8, 8);
            std::memcpy(&s.size, p + 16, 8);
        } else {
            std::memcpy(&s.value, p + 4, 4);
            std::memcpy(&s.size, p + 8, 4);
            s.info = p[12];
            std::memcpy(&s.section, p + 14, 2);
        }
        return s;
    }
    u64 symbolStep() const { return x64 ? 24 : 16; }
    Symbol dynSymbol(u64 i) const {
        const u8* p = dyn.symbols ? mem(dyn.symbols + i * symbolStep(), symbolStep()) : nullptr;
        return p ? symbol(p, x64) : Symbol{};
    }
    u64 dynCount() const {
        for (const Sec& s : secs) if (s.type == kDynamicSymbols && s.at == dyn.symbols) return s.size / symbolStep();
        if (dyn.hash) return load<u32>(dyn.hash + 4);
        if (!dyn.gnuHash) return 0;
        const u32 buckets = load<u32>(dyn.gnuHash), first = load<u32>(dyn.gnuHash + 4), bloom = load<u32>(dyn.gnuHash + 8);
        const u64 table = dyn.gnuHash + 16 + (u64)bloom * ptr, chains = table + 4ull * buckets;
        u32 last = 0;
        for (u32 i = 0; i < buckets && mem(table + 4ull * i, 4); ++i) last = std::max(last, load<u32>(table + 4ull * i));
        if (last < first) return first;
        while (mem(chains + 4ull * (last - first), 4) && !(load<u32>(chains + 4ull * (last - first)) & 1)) ++last;
        return (u64)last + 1;
    }

    u32 externOf(const std::string& name, const std::string& lib) {
        const auto [it, fresh] = extOf.try_emplace(name, (u32)ext.size());
        if (fresh) ext.push_back({name, lib});
        return it->second;
    }

    void relocate(u64 at, u32 kind, u32 index, i64 addend, bool given) {
        const Fix fix = fixOf(x64, kind);
        const u64 bytes = fix == Fix::Near || fix == Fix::Short ? 4 : (u64)ptr;
        if (fix == Fix::None || !mem(at, bytes)) return;
        const u32 rva = (u32)(at - base);
        if (!given) addend = fix == Fix::Slot ? 0 : bytes == 8 ? load<i64>(at) : load<i32>(at);
        if (fix == Fix::Relative || fix == Fix::Resolver) {
            store(at, (u64)addend);
            img.relocs_.push_back(rva);
            if (fix == Fix::Resolver && (u64)addend >= base) inner[rva] = (u32)((u64)addend - base);
            return;
        }
        const Symbol s = dynSymbol(index);
        const std::string name = dynText(s.name);
        if (!index || s.section) {
            const u64 to = s.value + (u64)addend;
            if (fix == Fix::Near || fix == Fix::Short) {
                const u32 v = (u32)(fix == Fix::Near ? to - at : to);
                std::memcpy(mem(at, 4), &v, 4);
                return;
            }
            store(at, to);
            if (s.section == 0xFFF1) return;
            img.relocs_.push_back(rva);
            if (fix == Fix::Slot && !name.empty() && to >= base) {
                inner[rva] = (u32)(to - base);
                innerName[rva] = name;
                made.push_back({rva, name + "_ptr"});
            }
            return;
        }
        if (name.empty() || fix == Fix::Short || s.kind() == kThreadData) return;
        const auto lib = versionLib.find(dyn.versions ? load<u16>(dyn.versions + 2ull * index) & 0x7FFF : 0);
        const u32 e = externOf(name, lib == versionLib.end() ? "" : lib->second);
        bound.push_back({rva, e, addend, fix == Fix::Near});
        if (fix != Fix::Slot) return;
        slots[rva] = e;
        if (!ext[e].slot) ext[e].slot = rva;
        made.push_back({rva, name + "_ptr"});
    }

    void table(u64 at, u64 bytes, bool given) {
        const u64 step = (given ? 3ull : 2ull) * ptr;
        for (u64 i = 0; i + step <= bytes && mem(at + i, step); i += step) {
            const u64 info = loadPtr(at + i + (u64)ptr);
            const i64 addend = !given ? 0 : x64 ? load<i64>(at + i + 16) : load<i32>(at + i + 8);
            relocate(loadPtr(at + i), x64 ? (u32)info : (u32)(info & 0xFF), (u32)(x64 ? info >> 32 : info >> 8), addend, given);
        }
    }

    void relocations() {
        if (dyn.relr) {
            u64 where = 0;
            const u32 kind = 8;
            for (u64 i = 0; i + (u64)ptr <= dyn.relrSize && mem(dyn.relr + i, (u64)ptr); i += (u64)ptr) {
                const u64 v = loadPtr(dyn.relr + i);
                if (!(v & 1)) { relocate(v, kind, 0, 0, false); where = v + (u64)ptr; continue; }
                for (int k = 1; k < 8 * ptr; ++k) if (v >> k & 1) relocate(where + (u64)(k - 1) * ptr, kind, 0, 0, false);
                where += (u64)(8 * ptr - 1) * ptr;
            }
        }
        if (dyn.rela) table(dyn.rela, dyn.relaSize, true);
        if (dyn.rel) table(dyn.rel, dyn.relSize, false);
        const u64 a = dyn.pltKind == 7 ? dyn.rela : dyn.rel, n = dyn.pltKind == 7 ? dyn.relaSize : dyn.relSize;
        if (dyn.plt && !(a && dyn.plt >= a && dyn.plt < a + n)) table(dyn.plt, dyn.pltSize, dyn.pltKind == 7);
        if (!dyn.symbols) for (const Sec& s : secs) if ((s.type == kRela || s.type == kRel) && (s.flags & kAlloc)) table(s.at, s.size, s.type == kRela);
    }

    void stubs() {
        const u8* const m = img.mapped_.data();
        const auto word32 = [&](u64 at) { u32 v; std::memcpy(&v, m + at, 4); return v; };
        for (const Section& s : img.sections_) {
            const bool own = s.name.rfind(".plt", 0) == 0 || s.name == ".iplt";
            if (!s.executable || !(own || headless)) continue;
            const u64 end = std::min<u64>(s.rva + s.rawSize, img.mapped_.size());
            u64 done = s.rva;
            for (u64 at = s.rva; at + 6 <= end; ++at) {
                if (m[at] != 0xFF || (m[at + 1] != 0x25 && (x64 || m[at + 1] != 0xA3))) continue;
                const u32 d = word32(at + 2);
                const u32 slot = x64 ? (u32)(at + 6 + d) : m[at + 1] == 0x25 ? d - (u32)base : img.got_ + d;
                const auto e = slots.find(slot);
                const auto i = inner.find(slot);
                if (e == slots.end() && i == inner.end()) continue;
                u64 from = at;
                if (from > done && m[from - 1] == 0xF2) --from;
                if (from >= done + 4 && m[from - 4] == 0xF3 && m[from - 3] == 0x0F && m[from - 2] == 0x1E && (m[from - 1] == 0xFA || m[from - 1] == 0xFB)) from -= 4;
                img.starts_.push_back((u32)from);
                img.stubs_.push_back({(u32)from, (u32)at, slot, i == inner.end() ? 0 : i->second});
                if (from != at && m[at - 1] == 0xF2) img.stubs_.back().jump = (u32)at - 1;
                if (e != slots.end()) { made.push_back({(u32)from, ext[e->second].name}); ext[e->second].stub = true; }
                else if (const auto n = innerName.find(slot); n != innerName.end()) made.push_back({(u32)from, n->second});
                else unnamed.push_back({(u32)from, i->second});
                at += 5;
                done = at + 1;
            }
            if (!own) continue;
            for (u64 at = s.rva; at + 16 <= end; at += 16) {
                const u64 p = at + (word32(at) == 0xFA1E0FF3u || word32(at) == 0xFB1E0FF3u ? 4 : 0);
                if (m[p] == 0x68 || (m[p] == 0xFF && (m[p + 1] == 0x35 || m[p + 1] == 0xB3))) img.starts_.push_back((u32)at);
            }
        }
        std::sort(img.stubs_.begin(), img.stubs_.end(), [](const Image::Stub& a, const Image::Stub& b) { return a.jump < b.jump; });
    }
    std::vector<std::pair<u32, u32>> unnamed;

    void undefined() {
        if (ext.empty()) return;
        for (const Bound& b : bound) if (b.addend > 0 && b.addend < 0x1000) ext[b.ext].room = std::max(ext[b.ext].room, (u32)(b.addend + 15) & ~7u);
        const u64 start = (img.mapped_.size() + 15) & ~15ull;
        u64 at = start;
        for (Extern& e : ext) { e.rva = (u32)at; at += e.room; }
        if (at > 600ull << 20) return;
        img.mapped_.resize((size_t)at, 0);
        Section s;
        s.name = "extern";
        s.rva = start;
        s.virtualSize = (u32)(at - start);
        s.readable = true;
        img.sections_.push_back(s);
        for (const Bound& b : bound) {
            const u64 to = base + ext[b.ext].rva;
            if (b.near) {
                const u32 rel = (u32)(to + (u64)b.addend - (base + b.rva));
                std::memcpy(img.mapped_.data() + b.rva, &rel, 4);
                continue;
            }
            const u64 v = to + (b.addend > 0 && b.addend < 0x1000 ? (u64)b.addend : 0);
            std::memcpy(img.mapped_.data() + b.rva, &v, (size_t)ptr);
            img.relocs_.push_back(b.rva);
        }
        for (const Extern& e : ext) {
            made.push_back({e.rva, (e.stub ? "__imp_" : "") + e.name});
            ImportedSymbol i;
            i.dll = e.lib;
            i.name = e.name;
            i.iatVA = base + (e.slot ? e.slot : e.rva);
            img.imports_.push_back(std::move(i));
        }
        img.externs_ = {(u32)start, (u32)at};
    }

    struct Named { u32 rva; u32 length; const char* name; u8 rank; };
    std::vector<Named>           named;
    std::unordered_map<u32, u64> sizes;
    std::unordered_set<u32>      cold;
    std::vector<u32>             loners;

    static u8 rankOf(const Symbol& s, std::string_view name) {
        const u8 bind = s.bind() == 1 ? 0 : s.bind() == 0 ? 2 : 1;
        const u8 lead = (u8)std::min<size_t>(name.substr(0, 2) == "_Z" ? 0 : name.find_first_not_of('_') == std::string_view::npos ? 3 : name.find_first_not_of('_'), 3);
        return (u8)((s.kind() == kNoType ? 64 : 0) + bind * 8 + lead);
    }

    void take(const u8* from, u64 count, const char* strings, u64 room, bool shared) {
        for (u64 i = 1; i < count; ++i) {
            const Symbol s = symbol(from + i * symbolStep(), x64);
            const u8 kind = s.kind();
            if (!s.section || s.section == 0xFFF1 || kind == kSectionName || kind == kFileName || kind == kThreadData || s.name >= room || !strings[s.name]) continue;
            if (s.value < base || s.value - base >= img.externs_.first + (img.externs_.first ? 0 : img.mapped_.size())) continue;
            const std::string_view name(strings + s.name, strnlen(strings + s.name, (size_t)(room - s.name)));
            const u32 rva = (u32)(s.value - base);
            const bool runs = code(s.value);
            if (runs && (kind == kFunction || kind == kResolver)) {
                if (const size_t at = name.rfind(".cold"); at != std::string_view::npos && at && (at + 5 == name.size() || name[at + 5] == '.')) { cold.insert(rva); continue; }
                u64& n = sizes[rva];
                n = std::max(n, s.size);
            } else if (runs && kind == kNoType) {
                if (name[0] == '$' || name.substr(0, 2) == ".L") continue;
                if (s.bind()) loners.push_back(rva);
            }
            if (kind == kData && s.size) img.setSize(rva, (u32)std::min<u64>(s.size, 0xFFFFFFFF));
            named.push_back({rva, (u32)name.size(), name.data(), rankOf(s, name)});
            if (shared && s.bind()) {
                ExportedSymbol e;
                e.name = std::string(name);
                e.ordinal = (u32)img.exports_.size();
                e.va = s.value;
                img.exports_.push_back(std::move(e));
            }
        }
    }

    void symbols() {
        for (const Sec& s : secs) {
            if (s.type != kSymbols || s.link >= secs.size() || s.offset >= size || s.step < symbolStep()) continue;
            const Sec& t = secs[s.link];
            if (t.offset >= size) continue;
            take(file + s.offset, std::min(s.size, size - s.offset) / symbolStep(), reinterpret_cast<const char*>(file + t.offset), std::min(t.size, size - t.offset), false);
        }
        if (dyn.symbols && dyn.strings) {
            const u8 *table = mem(dyn.symbols, 1), *strings = mem(dyn.strings, 1);
            if (table && strings) {
                const u8* const end = img.mapped_.data() + img.mapped_.size();
                take(table, std::min<u64>(dynCount(), (u64)(end - table) / symbolStep()), reinterpret_cast<const char*>(strings), std::min<u64>(dyn.stringsSize, (u64)(end - strings)), true);
            }
        }
        std::stable_sort(named.begin(), named.end(), [](const Named& a, const Named& b) {
            return a.rva != b.rva ? a.rva < b.rva : a.rank != b.rank ? a.rank < b.rank : a.length < b.length;
        });
        named.erase(std::unique(named.begin(), named.end(), [](const Named& a, const Named& b) { return a.rva == b.rva; }), named.end());
    }

    void names() {
        auto& pool = img.pool_;
        size_t bytes = 0;
        for (const Named& s : named) bytes += s.length + 1;
        if (bytes > 0xF0000000ull) return;
        pool.reserve(bytes);
        img.syms_.reserve(named.size() + made.size());
        for (const Named& s : named) {
            img.syms_.push_back({s.rva, (u32)pool.size()});
            const std::string_view name(s.name, s.length);
            const bool plain = name.substr(0, 2) != "_Z";
            const size_t version = plain ? name.find('@') : std::string_view::npos;
            const size_t at = pool.size();
            pool.insert(pool.end(), s.name, s.name + (version && version != std::string_view::npos ? version : name.size()));
            if (plain) std::replace(pool.begin() + (ptrdiff_t)at, pool.end(), '.', '_');
            pool.push_back(0);
        }
        img.addSymbols(made, false);
        std::vector<std::pair<u32, std::string>> more;
        for (const auto& [stub, to] : unnamed) if (const char* n = img.symbolForVA(base + to)) more.push_back({stub, std::string("j_") + n});
        if (dyn.init) more.push_back({(u32)(dyn.init - base), "init_proc"});
        if (dyn.fini) more.push_back({(u32)(dyn.fini - base), "term_proc"});
        if (const u32 at = mainAt()) { more.push_back({at, "main"}); img.starts_.push_back(at); }
        std::erase_if(more, [&](const auto& x) { return x.first >= img.mapped_.size(); });
        img.addSymbols(more, false);
    }

    u32 mainAt() const {
        if (!img.entryRVA_ || (img.characteristics_ & 0x2000)) return 0;
        const u8* const m = img.mapped_.data();
        const u64 from = img.entryRVA_, end = std::min<u64>(from + 0x50, img.mapped_.size());
        u64 at = from;
        if (at + 4 <= end && m[at] == 0xF3 && m[at + 1] == 0x0F && m[at + 2] == 0x1E) at += 4;
        if (at + 2 > end || m[at] != 0x31 || m[at + 1] != 0xED) return 0;
        const auto word32 = [&](u64 i) { u32 v; std::memcpy(&v, m + i, 4); return v; };
        const auto good = [&](u64 va) { return code(va) && va - base != from ? (u32)(va - base) : 0; };
        u32 best = 0;
        for (; at + 7 <= end; ++at) {
            if (x64) {
                if (m[at] == 0x48 && m[at + 1] == 0x8D && m[at + 2] == 0x3D) return good(base + at + 7 + (u64)(i64)(i32)word32(at + 3));
                if (m[at] == 0x48 && m[at + 1] == 0xC7 && m[at + 2] == 0xC7) return good(word32(at + 3));
                if (m[at] == 0x48 && m[at + 1] == 0x8B && m[at + 2] == 0x3D) return good(loadPtr(base + at + 7 + (u64)(i64)(i32)word32(at + 3)));
                if (m[at] == 0xE8 || (m[at] == 0xFF && m[at + 1] == 0x15)) return 0;
                continue;
            }
            if (m[at] == 0x68) { if (const u32 v = good(word32(at + 1))) best = v; at += 4; }
            else if (m[at] == 0xFF && m[at + 1] == 0xB3 && img.got_) { if (const u32 v = good(loadPtr(base + img.got_ + word32(at + 2)))) best = v; at += 5; }
            else if (m[at] == 0x8D && m[at + 1] == 0x83 && img.got_) { if (const u32 v = good(base + img.got_ + (u64)(i64)(i32)word32(at + 2))) best = v; at += 5; }
            else if (m[at] == 0xF4) break;
        }
        return best;
    }

    std::pair<u64, u64> frameTable(const unwind::Memory& m) const {
        for (const Section& s : img.sections_) if (s.name == ".eh_frame" && s.rawSize) return {s.rva, s.rva + s.rawSize};
        for (const Part& p : parts) {
            if (p.type != kFrameHeader || p.at < base || !mem(p.at, 8)) continue;
            const u8* at = img.mapped_.data() + (p.at - base);
            if (*at++ != 1) continue;
            const u8 how = *at;
            at += 3;
            const u64 from = unwind::value(m, at, how);
            for (const Part& q : parts)
                if (q.type == kLoad && from >= q.at && from < q.at + q.fileSize) return {from - base, std::min<u64>(q.at + q.fileSize - base, img.mapped_.size())};
        }
        return {0, 0};
    }

    void functions() {
        const unwind::Memory m{img.mapped_.data(), img.mapped_.size(), base, ptr};
        std::vector<unwind::Frame> frames;
        if (const auto [from, to] = frameTable(m); to) unwind::frames(m, from, to, frames);
        const auto stub = [&](u32 rva) {
            const Section* s = img.sectionForVA(base + rva);
            return !s || s->name.rfind(".plt", 0) == 0 || s->name == ".iplt";
        };
        std::unordered_set<u32> framed;
        std::vector<u32> pads;
        size_t all = 0, even = 0;
        for (const unwind::Frame& f : frames) if (!f.middle) { ++all; even += !(f.begin & 15); }
        const bool tidy = even * 4 >= all * 3;
        for (const unwind::Frame& f : frames) {
            if (!code(f.begin)) continue;
            const u32 rva = (u32)(f.begin - base), end = (u32)std::min<u64>(rva + f.size, img.mapped_.size());
            if (stub(rva)) continue;
            const bool piece = cold.count(rva) || ((f.middle || (tidy && cold.empty() && (rva & 15) && code(f.begin - 1))) && !sizes.count(rva) && f.begin != entry);
            (piece ? img.pieces_ : img.ranges_).push_back({rva, end});
            if (!piece) { img.starts_.push_back(rva); framed.insert(rva); }
            if (!f.table) continue;
            pads.clear();
            unwind::landingPads(m, f.begin, f.table, pads);
            for (const u32 to : pads) if (code(base + to)) img.pads_.push_back({rva, to});
            if (!pads.empty() && f.table >= base && f.table - base < img.mapped_.size()) img.tables_.push_back({rva, (u32)(f.table - base)});
        }
        const auto order = [](auto& v) { std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); };
        order(img.ranges_);
        order(img.pieces_);
        const auto within = [&](u32 rva) {
            auto it = std::upper_bound(img.ranges_.begin(), img.ranges_.end(), std::pair<u32, u32>(rva, ~0u));
            return it != img.ranges_.begin() && rva < std::prev(it)->second;
        };
        std::vector<std::pair<u32, u32>> more;
        for (const auto& [rva, n] : sizes) {
            img.starts_.push_back(rva);
            if (n && !framed.count(rva) && !within(rva) && rva + n <= img.mapped_.size()) more.push_back({rva, (u32)(rva + n)});
        }
        for (const u32 rva : loners) if (!within(rva) && !stub(rva)) img.starts_.push_back(rva);
        img.ranges_.insert(img.ranges_.end(), more.begin(), more.end());
        order(img.ranges_);
        for (const u64 va : {dyn.init, dyn.fini}) if (code(va)) img.starts_.push_back((u32)(va - base));
        for (const auto& [at, n] : {std::pair(dyn.inits, dyn.initsSize), std::pair(dyn.finis, dyn.finisSize)})
            for (u64 i = 0; at && i + (u64)ptr <= n && mem(at + i, (u64)ptr); i += (u64)ptr) if (const u64 va = loadPtr(at + i); code(va)) img.starts_.push_back((u32)(va - base));
        order(img.pads_);
        order(img.tables_);
        order(img.starts_);
        if (!x64) {
            static const char* const kRegisters[] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};
            std::vector<std::pair<u32, std::string>> thunks;
            for (const u32 rva : img.starts_) if (const int r = img.pcThunk(base + rva); r >= 0) thunks.push_back({rva, std::string("__x86_get_pc_thunk_") + kRegisters[r]});
            img.addSymbols(thunks, false);
        }
        std::erase_if(img.starts_, [&](u32 rva) { return std::binary_search(img.pieces_.begin(), img.pieces_.end(), std::pair<u32, u32>(rva, 0), [](const auto& a, const auto& b) { return a.first < b.first; }); });
    }

    bool run() {
        if (!header() || !layout()) return false;
        dynamic();
        relocations();
        stubs();
        undefined();
        symbols();
        std::sort(img.relocs_.begin(), img.relocs_.end());
        img.relocs_.erase(std::unique(img.relocs_.begin(), img.relocs_.end()), img.relocs_.end());
        names();
        functions();
        img.sizeOfImage_ = (u32)img.mapped_.size();
        return true;
    }
};

bool Image::parseElf(std::string& err) { return ElfReader{*this, err, raw_.data(), raw_.size()}.run(); }

}
