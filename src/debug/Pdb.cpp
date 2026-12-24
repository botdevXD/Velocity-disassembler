#include "core/MappedFile.h"
#include "debug/CodeView.h"
#include "debug/DebugInfo.h"
#include "image/Image.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <string_view>
#include <unordered_map>

namespace velocity_dism {

using namespace cv;

namespace {

constexpr u64 kMaxStream = 2ull << 30;

class Msf {
public:
    Msf(const u8* data, u64 size) : d_(data), n_(size) {}

    bool open(std::string& err) {
        static const char kMagic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0";
        const auto starts = [&](const char* s) { return n_ >= std::strlen(s) && !std::memcmp(d_, s, std::strlen(s)); };
        if (n_ < 56 || std::memcmp(d_, kMagic, 32)) {
            err = starts("BSJB") ? "this is a .NET (portable) PDB, it only describes managed code" :
                  starts("Microsoft MSFZ") ? "this PDB is compressed (MSFZ), which is not supported" :
                  starts("Microsoft C/C++ program database 2") ? "this PDB is from before Visual Studio 7, which is not supported" : "not a PDB file";
            return false;
        }
        block_ = get<u32>(d_ + 32);
        const u32 dirBytes = get<u32>(d_ + 44), mapAt = get<u32>(d_ + 52);
        if (block_ < 512 || block_ > 65536 || block_ & (block_ - 1)) { err = "damaged PDB (block size)"; return false; }
        const u64 dirBlocks = blocks(dirBytes);
        const u64 at = (u64)mapAt * block_;
        std::vector<u8> dir;
        if (dirBytes < 4 || at + dirBlocks * 4 > n_ || !gather(d_ + at, dirBytes, dir)) { err = "damaged PDB (directory)"; return false; }
        dir_ = std::move(dir);
        const u32 count = get<u32>(dir_.data());
        u64 pos = 4 + 4ull * count;
        if (pos > dir_.size()) { err = "damaged PDB (directory)"; return false; }
        for (u32 i = 0; i < count; ++i) {
            u32 size = get<u32>(dir_.data() + 4 + 4ull * i);
            if (size == ~0u) size = 0;
            const u64 list = blocks(size) * 4;
            if (pos + list > dir_.size()) { err = "damaged PDB (streams)"; return false; }
            streams_.push_back({size, (u32)pos});
            pos += list;
        }
        return true;
    }
    u32  size(u32 stream) const { return stream < streams_.size() ? streams_[stream].size : 0; }
    std::vector<u8> read(u32 stream, u64 most = kMaxStream) const {
        std::vector<u8> out;
        if (stream < streams_.size()) gather(dir_.data() + streams_[stream].at, std::min<u64>(streams_[stream].size, most), out);
        return out;
    }

private:
    struct Stream { u32 size, at; };
    u64 blocks(u64 bytes) const { return (bytes + block_ - 1) / block_; }
    bool gather(const u8* list, u64 bytes, std::vector<u8>& out) const {
        if (bytes > n_) return false;
        out.resize((size_t)bytes);
        for (u64 i = 0, done = 0; done < bytes; ++i) {
            const u64 at = (u64)get<u32>(list + i * 4) * block_, part = std::min<u64>(block_, bytes - done);
            if (at + part > n_) { out.clear(); return false; }
            std::memcpy(out.data() + done, d_ + at, (size_t)part);
            done += part;
        }
        return true;
    }

    const u8* d_;
    u64 n_;
    u32 block_ = 0;
    std::vector<u8> dir_;
    std::vector<Stream> streams_;
};

struct Dbi {
    u32 age = 0;
    u16 symRecords = 0xFFFF;
    struct Module { u16 stream = 0xFFFF; u32 symBytes = 0; };
    std::vector<Module> modules;
    u16 extra[11];

    bool read(const std::vector<u8>& d, bool all) {
        std::fill(std::begin(extra), std::end(extra), (u16)0xFFFF);
        if (d.size() < 64) return false;
        const u8* p = d.data();
        age = get<u32>(p + 8);
        symRecords = get<u16>(p + 20);
        if (!all) return true;
        u32 part[7];
        for (int i = 0; i < 5; ++i) part[i] = get<u32>(p + 24 + 4 * i);
        part[5] = get<u32>(p + 48);
        part[6] = get<u32>(p + 52);
        u64 at = 64;
        const u64 modulesEnd = at + part[0];
        if (modulesEnd > d.size()) return false;
        Cursor c{p + at, p + modulesEnd};
        while (c.end - c.p >= 64) {
            const u8* const start = c.p;
            Module m;
            m.stream = get<u16>(start + 34);
            m.symBytes = get<u32>(start + 36);
            c.p = start + 64;
            c.text();
            c.text();
            if (c.bad) break;
            c.p += (4 - (c.p - start) % 4) % 4;
            if (c.p > c.end) c.p = c.end;
            modules.push_back(m);
        }
        at = modulesEnd;
        for (const int i : {1, 2, 3, 4, 6}) at += part[i];
        for (u32 i = 0; i < 11 && i * 2 + 2 <= part[5] && at + i * 2 + 2 <= d.size(); ++i) extra[i] = get<u16>(p + at + i * 2);
        return true;
    }
};

struct Info { u32 age = 0; u8 guid[16] = {}; };
bool readInfo(const Msf& msf, Info& out) {
    const std::vector<u8> s = msf.read(1, 28);
    if (s.size() < 28 || get<u32>(s.data()) < 20000404) return false;
    out.age = get<u32>(s.data() + 8);
    std::memcpy(out.guid, s.data() + 12, 16);
    return true;
}

struct Layout {
    std::vector<std::pair<u32, u32>> sections;
    std::vector<std::pair<u32, u32>> moved;
    std::optional<u32> rva(u32 seg, u32 off) const {
        if (!seg || seg > sections.size()) return std::nullopt;
        const u32 r = sections[seg - 1].first + off;
        if (moved.empty()) return r;
        auto it = std::upper_bound(moved.begin(), moved.end(), std::pair<u32, u32>{r, ~0u});
        if (it == moved.begin() || !(--it)->second) return std::nullopt;
        return it->second + (r - it->first);
    }
};

}

class PdbReader {
public:
    PdbReader(const Msf& msf, const Image& image, ThreadPool& pool) : msf_(msf), img_(image), pool_(pool) {}

    std::shared_ptr<DebugInfo> run(std::string& err) {
        auto d = std::make_shared<DebugInfo>();
        Dbi dbi;
        if (!dbi.read(msf_.read(3), true)) { err = "the PDB has no debug information"; return nullptr; }
        if (!layout(dbi, err) || !types(*d, err)) return nullptr;
        ids();
        modules(*d, dbi);
        records(*d, msf_.read(dbi.symRecords));
        sortAll(*d);
        if (d->funcs_.empty() && d->publics_.empty()) { err = "the PDB says nothing about functions"; return nullptr; }
        return d;
    }

private:
    bool layout(const Dbi& dbi, std::string& err) {
        const std::vector<u8> headers = msf_.read(dbi.extra[10] != 0xFFFF ? dbi.extra[10] : dbi.extra[5]);
        for (size_t i = 0; i + 40 <= headers.size(); i += 40) at_.sections.push_back({get<u32>(headers.data() + i + 12), get<u32>(headers.data() + i + 8)});
        if (at_.sections.empty()) for (const Section& s : img_.sections()) at_.sections.push_back({(u32)s.rva, s.virtualSize});
        if (dbi.extra[10] != 0xFFFF && dbi.extra[4] != 0xFFFF) {
            const std::vector<u8> map = msf_.read(dbi.extra[4]);
            for (size_t i = 0; i + 8 <= map.size(); i += 8) at_.moved.push_back({get<u32>(map.data() + i), get<u32>(map.data() + i + 4)});
            std::sort(at_.moved.begin(), at_.moved.end());
        }
        if (at_.sections.empty()) { err = "the PDB has no section table"; return false; }
        return true;
    }

    static bool typeRecords(std::vector<u8> s, std::vector<u8>& out, u32& first) {
        if (s.size() < 56) return false;
        const u32 header = get<u32>(s.data() + 4), bytes = get<u32>(s.data() + 16);
        first = get<u32>(s.data() + 8);
        if (header < 56 || header > s.size() || bytes > s.size() - header) return false;
        s.resize(header + (size_t)bytes);
        s.erase(s.begin(), s.begin() + header);
        out = std::move(s);
        return true;
    }

    bool types(DebugInfo& d, std::string& err) {
        const std::vector<u8> s = msf_.read(2);
        if (s.empty()) return true;
        if (!typeRecords(s, d.types_, d.first_)) { err = "the PDB's types are damaged"; return false; }
        return d.index(err);
    }

    void ids() {
        std::vector<u8> r;
        u32 first = 0;
        if (!typeRecords(msf_.read(4), r, first)) return;
        firstId_ = first;
        for (size_t i = 0; i + 4 <= r.size();) {
            const u16 n = get<u16>(r.data() + i), leaf = get<u16>(r.data() + i + 2);
            if (n < 2 || i + 2 + n > r.size()) break;
            idType_.push_back((leaf == LF_FUNC_ID || leaf == LF_MFUNC_ID) && n >= 10 ? get<u32>(r.data() + i + 8) : 0);
            i += 2 + (size_t)n;
        }
    }

    struct Part {
        std::vector<DebugInfo::Function> funcs;
        std::vector<DebugInfo::Global>   globals;
        std::vector<DebugInfo::Public>   publics;
        std::vector<DebugInfo::Local>    locals;
        std::vector<char>                pool{0};
        std::unordered_map<std::string_view, u32> known;

        u32 name(const char* s) {
            const std::string_view v(s);
            if (v.empty()) return 0;
            auto [it, isNew] = known.try_emplace(v, (u32)pool.size());
            if (isNew) pool.insert(pool.end(), s, s + v.size() + 1);
            return it->second;
        }
    };

    void merge(DebugInfo& d, Part& p) {
        const u32 names = (u32)d.pool_.size() - 1, locals = (u32)d.locals_.size();
        const auto fix = [&](u32 n) { return n ? n + names : 0; };
        d.pool_.insert(d.pool_.end(), p.pool.begin() + 1, p.pool.end());
        for (auto& f : p.funcs) { f.name = fix(f.name); f.firstLocal += locals; d.funcs_.push_back(f); }
        for (auto& g : p.globals) { g.name = fix(g.name); d.globals_.push_back(g); }
        for (auto& q : p.publics) { q.name = fix(q.name); d.publics_.push_back(q); }
        for (auto& l : p.locals) { l.name = fix(l.name); d.locals_.push_back(l); }
        p = Part();
    }

    void modules(DebugInfo& d, const Dbi& dbi) {
        constexpr size_t kBatch = 512;
        for (size_t from = 0; from < dbi.modules.size(); from += kBatch) {
            const size_t n = std::min(kBatch, dbi.modules.size() - from);
            std::vector<Part> parts(n);
            pool_.parallelFor(0, n, [&](size_t i) {
                const Dbi::Module& m = dbi.modules[from + i];
                if (m.stream == 0xFFFF || m.symBytes <= 4) return;
                const std::vector<u8> s = msf_.read(m.stream, m.symBytes);
                if (s.size() > 4) module(s.data() + 4, s.data() + s.size(), parts[i], d);
                parts[i].known.clear();
            });
            for (Part& p : parts) merge(d, p);
        }
    }

    void data(Part& out, Cursor& c) {
        DebugInfo::Global g;
        g.type = c.get<u32>();
        const u32 off = c.get<u32>(), seg = c.get<u16>();
        const char* name = c.text();
        const auto rva = at_.rva(seg, off);
        if (c.bad || !rva) return;
        g.rva = *rva;
        g.name = out.name(name);
        out.globals.push_back(g);
    }

    void module(const u8* p, const u8* end, Part& out, const DebugInfo& d) {
        int depth = 0, inlined = 0;
        DebugInfo::Function f;
        bool in = false, counted = false;
        size_t params = 0;
        i32 last = -1;
        bool assembler = false;
        u32 frame = 0;
        const auto addLocal = [&](u32 type, const char* name, i32 off, u16 reg, bool param) {
            out.locals.push_back({out.name(name), type, off, reg, param});
            ++f.locals;
        };
        const auto close = [&] {
            static const u16 kBase[2][4] = {{0, kRegVFrame, kRegEbp, kRegEbx}, {0, kRegRsp, kRegRbp, kRegR13}};
            for (u32 i = f.firstLocal; i < f.firstLocal + f.locals; ++i) {
                DebugInfo::Local& l = out.locals[i];
                if (l.reg == kRegFrame) l.reg = kBase[img_.is64()][frame >> (l.param ? 16 : 14) & 3];
            }
            out.funcs.push_back(f);
        };
        while (end - p >= 4) {
            const u16 n = get<u16>(p), kind = get<u16>(p + 2);
            if (n < 2 || n + 2 > end - p) break;
            Cursor c{p + 4, p + 2 + n};
            p += 2 + n;
            switch (kind) {
                case S_COMPILE2: case S_COMPILE3: assembler = (c.get<u32>() & 0xFF) == 3; break;
                case S_FRAMEPROC:
                    if (depth != 1) break;
                    c.get<u64>(); c.get<u64>(); c.get<u32>(); c.get<u16>();
                    frame = c.get<u32>();
                    break;
                case S_GPROC32: case S_LPROC32: case S_GPROC32_ID: case S_LPROC32_ID: case S_LPROC32_DPC: case S_LPROC32_DPC_ID: {
                    ++depth;
                    c.get<u32>(); c.get<u32>(); c.get<u32>();
                    f = {};
                    f.size = c.get<u32>();
                    c.get<u32>(); c.get<u32>();
                    f.type = c.get<u32>();
                    const u32 off = c.get<u32>(), seg = c.get<u16>();
                    c.get<u8>();
                    const char* name = c.text();
                    const auto rva = at_.rva(seg, off);
                    if (c.bad || !rva || depth != 1) break;
                    if (kind == S_GPROC32_ID || kind == S_LPROC32_ID || kind == S_LPROC32_DPC_ID) f.type = f.type >= firstId_ && f.type - firstId_ < idType_.size() ? idType_[f.type - firstId_] : 0;
                    f.rva = *rva;
                    f.name = out.name(name);
                    f.firstLocal = (u32)out.locals.size();
                    in = true;
                    counted = false;
                    frame = 0;
                    last = -1;
                    params = 0;
                    if (const auto t = d.prototype(f.type)) params = t->args.size() + (t->self != 0);
                    else f.type = 0;
                    if (assembler) f.type = 0;
                    break;
                }
                case S_THUNK32: case S_BLOCK32: case S_WITH32: case S_SEPCODE: ++depth; break;
                case S_INLINESITE: case S_INLINESITE2: ++depth; ++inlined; break;
                case S_INLINESITE_END: --depth; --inlined; break;
                case S_END: case S_PROC_ID_END:
                    if (--depth <= 0) {
                        if (in) close();
                        in = false;
                        depth = inlined = 0;
                    }
                    break;
                case S_LOCAL: {
                    last = -1;
                    if (!in || inlined) break;
                    const u32 type = c.get<u32>();
                    const u16 flags = c.get<u16>();
                    const char* name = c.text();
                    if (c.bad) break;
                    last = (i32)out.locals.size();
                    counted = true;
                    addLocal(type, name, 0, 0, flags & 1);
                    break;
                }
                case S_DEFRANGE_FRAMEPOINTER_REL: case S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE:
                    if (last < 0) break;
                    out.locals[last].offset = c.get<i32>();
                    out.locals[last].reg = kRegFrame;
                    break;
                case S_DEFRANGE_REGISTER_REL: {
                    if (last < 0) break;
                    const u16 reg = c.get<u16>(), flags = c.get<u16>();
                    if (flags & 0xFFF1) break;
                    out.locals[last].offset = c.get<i32>();
                    out.locals[last].reg = reg;
                    break;
                }
                case S_REGREL32: {
                    if (!in || inlined) break;
                    const i32 off = c.get<i32>();
                    const u32 type = c.get<u32>();
                    const u16 reg = c.get<u16>();
                    const char* name = c.text();
                    if (c.bad) break;
                    if (counted) {
                        bool known = false;
                        for (u32 i = f.firstLocal; i < f.firstLocal + f.locals && !known; ++i) {
                            DebugInfo::Local& l = out.locals[i];
                            if (l.type != type || std::strcmp(out.pool.data() + l.name, name)) continue;
                            if (!l.reg) { l.reg = reg; l.offset = off; }
                            known = true;
                        }
                        if (known) break;
                    }
                    addLocal(type, name, off, reg, !counted && depth == 1 && f.locals < params);
                    break;
                }
                case S_BPREL32: {
                    if (!in || inlined) break;
                    const i32 off = c.get<i32>();
                    const u32 type = c.get<u32>();
                    const char* name = c.text();
                    if (!c.bad) addLocal(type, name, off, kRegEbp, !counted && depth == 1 && off > 0);
                    break;
                }
                case S_REGISTER: {
                    if (!in || inlined || depth != 1 || counted) break;
                    const u32 type = c.get<u32>();
                    c.get<u16>();
                    const char* name = c.text();
                    if (!c.bad && f.locals < params) addLocal(type, name, 0, 0, true);
                    break;
                }
                case S_LDATA32: case S_GDATA32: data(out, c); break;
                default: break;
            }
        }
        if (in) close();
    }

    void records(DebugInfo& d, const std::vector<u8>& s) {
        Part out;
        const u8* p = s.data();
        const u8* const end = p + s.size();
        while (end - p >= 4) {
            const u16 n = get<u16>(p), kind = get<u16>(p + 2);
            if (n < 2 || n + 2 > end - p) break;
            Cursor c{p + 4, p + 2 + n};
            p += 2 + n;
            if (kind == S_LDATA32 || kind == S_GDATA32) data(out, c);
            if (kind == S_PUB32) {
                const u32 flags = c.get<u32>(), off = c.get<u32>(), seg = c.get<u16>();
                const char* name = c.text();
                const auto rva = at_.rva(seg, off);
                if (!c.bad && rva && *name) out.publics.push_back({*rva, out.name(name), (flags & 2) != 0});
            }
        }
        merge(d, out);
    }

    template <class T, class Better>
    static void sortOne(std::vector<T>& v, Better better) {
        std::stable_sort(v.begin(), v.end(), [&](const T& a, const T& b) { return a.rva != b.rva ? a.rva < b.rva : better(a, b); });
        v.erase(std::unique(v.begin(), v.end(), [](const T& a, const T& b) { return a.rva == b.rva; }), v.end());
        v.shrink_to_fit();
    }
    void sortAll(DebugInfo& d) {
        const auto name = [&](u32 n) { return std::string_view(d.pool_.data() + n); };
        sortOne(d.publics_, [&](const DebugInfo::Public& a, const DebugInfo::Public& b) {
            if (a.function != b.function) return a.function;
            const size_t x = name(a.name).size(), y = name(b.name).size();
            return x != y ? x < y : name(a.name) < name(b.name);
        });
        const auto fits = [&](const DebugInfo::Function& f) {
            auto it = std::lower_bound(d.publics_.begin(), d.publics_.end(), f.rva, [](const DebugInfo::Public& p, u32 r) { return p.rva < r; });
            if (it == d.publics_.end() || it->rva != f.rva) return false;
            const std::string_view full = name(f.name);
            const size_t colon = full.rfind("::");
            const std::string_view last = colon == std::string_view::npos ? full : full.substr(colon + 2);
            return name(it->name).find(last) != std::string_view::npos;
        };
        sortOne(d.funcs_, [&](const DebugInfo::Function& a, const DebugInfo::Function& b) {
            const bool x = fits(a), y = fits(b);
            if (x != y) return x;
            if ((a.type != 0) != (b.type != 0)) return a.type != 0;
            return name(a.name) < name(b.name);
        });
        sortOne(d.globals_, [&](const DebugInfo::Global& a, const DebugInfo::Global& b) { return (a.type != 0) > (b.type != 0); });
        d.pool_.shrink_to_fit();
        d.locals_.shrink_to_fit();
    }

    const Msf&       msf_;
    const Image&     img_;
    ThreadPool&      pool_;
    Layout           at_;
    u32              firstId_ = 0;
    std::vector<u32> idType_;
};

namespace pdb {

std::optional<Id> idOf(const std::string& program) {
    const MappedFile f(program);
    const u8* const d = f.data();
    const u64 n = f.size();
    if (!f || n < 0x100 || get<u16>(d) != 0x5A4D) return std::nullopt;
    const u64 pe = get<u32>(d + 60);
    if (pe + 24 + 240 > n || get<u32>(d + pe) != 0x4550) return std::nullopt;
    const u16 sections = get<u16>(d + pe + 6), optional = get<u16>(d + pe + 20), magic = get<u16>(d + pe + 24);
    const u64 dirs = pe + 24 + (magic == 0x20B ? 112 : 96), table = pe + 24 + optional;
    if (dirs + 7 * 8 > n || get<u32>(d + dirs - 4) < 7 || table + sections * 40ull > n) return std::nullopt;
    const u32 rva = get<u32>(d + dirs + 48), size = get<u32>(d + dirs + 52);
    for (u16 i = 0; i < sections; ++i) {
        const u8* s = d + table + i * 40ull;
        const u32 at = get<u32>(s + 12), raw = get<u32>(s + 16), from = get<u32>(s + 20);
        if (rva < at || rva - at >= raw) continue;
        for (u64 e = (u64)from + (rva - at); size >= 28 && e + 28 <= n && e < (u64)from + (rva - at) + size; e += 28) {
            if (get<u32>(d + e + 12) != 2) continue;
            const u64 len = get<u32>(d + e + 16), cv = get<u32>(d + e + 24);
            if (len < 25 || cv + len > n || get<u32>(d + cv) != 0x53445352) continue;
            Id id;
            std::memcpy(id.guid, d + cv + 4, 16);
            id.age = get<u32>(d + cv + 20);
            const char* const path = reinterpret_cast<const char*>(d + cv + 24);
            id.path.assign(path, strnlen(path, (size_t)len - 24));
            return id;
        }
        break;
    }
    return std::nullopt;
}

bool matches(const std::string& path, const Id& id) {
    const MappedFile f(path);
    if (!f) return false;
    Msf msf(f.data(), f.size());
    std::string err;
    Info info;
    Dbi dbi;
    if (!msf.open(err) || !readInfo(msf, info) || std::memcmp(info.guid, id.guid, 16)) return false;
    return !dbi.read(msf.read(3, 64), false) || dbi.age == id.age || info.age == id.age;
}

std::string findFor(const std::string& program) {
    const auto id = idOf(program);
    if (!id) return {};
    namespace fs = std::filesystem;
    std::vector<fs::path> where;
    std::error_code ec;
    const fs::path exe(program), made(id->path);
    if (const std::string name = id->path.substr(id->path.find_last_of("\\/") + 1); !name.empty()) where.push_back(exe.parent_path() / name);
    where.push_back(fs::path(exe).replace_extension(".pdb"));
    const std::string root = made.root_name().string();
    if (made.is_absolute() && root.size() == 2 && root[1] == ':') where.push_back(made);
    for (const fs::path& p : where) if (fs::is_regular_file(p, ec) && matches(p.string(), *id)) return p.string();
    return {};
}

std::shared_ptr<DebugInfo> read(const std::string& path, const Image& image, ThreadPool& pool, std::string& err) {
    const MappedFile f(path);
    if (!f) { err = "cannot open file: " + path; return nullptr; }
    Msf msf(f.data(), f.size());
    if (!msf.open(err)) return nullptr;
    auto d = PdbReader(msf, image, pool).run(err);
    if (d) d->source_ = path;
    return d;
}

}
}
