#include "analysis/Database.h"
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#include <compressapi.h>
#else
#include "core/Xpress.h"
#endif

namespace velocity_dism::analysis {

static constexpr char kMagic[8]   = {'V', 'D', 'I', 'S', 'M', 'D', 'B', 0x1A};
static constexpr char kOldMagic[8] = {'C', 'I', 'D', 'A', 'D', 'B', 0x1A, '\n'};
static constexpr u32  kVersion    = 1;
static constexpr u64  kMaxSection = 1ull << 30;
static constexpr u32  kFile = 0x454C4946, kEdits = 0x54494445, kDebug = 0x20474244, kNotes = 0x45544F4E, kItems = 0x4D455449, kPoints = 0x504B5242, kEnd = 0x20444E45;

static u64 hashOf(const void* data, size_t n) {
    const u8* p = static_cast<const u8*>(data);
    u64 h = 0xCBF29CE484222325ull ^ n;
    for (; n >= 8; n -= 8, p += 8) {
        u64 v;
        std::memcpy(&v, p, 8);
        h = (h ^ v) * 0x100000001B3ull;
        h ^= h >> 32;
    }
    for (; n; --n, ++p) h = (h ^ *p) * 0x100000001B3ull;
    return h;
}

#ifdef _WIN32

static bool packBlock(std::span<const u8> raw, std::vector<u8>& out) {
    COMPRESSOR_HANDLE h = nullptr;
    if (!CreateCompressor(COMPRESS_ALGORITHM_XPRESS_HUFF, nullptr, &h)) return false;
    std::vector<u8> buf(raw.size() + 0x10000);
    SIZE_T got = 0;
    BOOL done = Compress(h, raw.data(), raw.size(), buf.data(), buf.size(), &got);
    if (!done && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        buf.resize(got);
        done = Compress(h, raw.data(), raw.size(), buf.data(), buf.size(), &got);
    }
    CloseCompressor(h);
    if (done) out.assign(buf.begin(), buf.begin() + got);
    return done;
}

static bool unpackBlock(const std::vector<u8>& packed, u8* out, size_t size) {
    DECOMPRESSOR_HANDLE h = nullptr;
    if (!CreateDecompressor(COMPRESS_ALGORITHM_XPRESS_HUFF, nullptr, &h)) return false;
    SIZE_T got = 0;
    const bool done = Decompress(h, packed.data(), packed.size(), out, size, &got) && got == size;
    CloseDecompressor(h);
    return done;
}

static bool replaceFile(const std::string& from, const std::string& to, std::string& why) {
    if (MoveFileExA(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
    why = "error " + std::to_string(GetLastError());
    return false;
}

#else

static bool packBlock(std::span<const u8> raw, std::vector<u8>& out) {
    const std::vector<u8> packed = xpress::pack(raw);
    out.assign(packed.begin(), packed.end());
    return true;
}

static bool unpackBlock(const std::vector<u8>& packed, u8* out, size_t size) { return xpress::unpack(packed, out, size); }

static bool replaceFile(const std::string& from, const std::string& to, std::string& why) {
    std::error_code ec;
    std::filesystem::rename(from, to, ec);
    if (ec) why = ec.message();
    return !ec;
}

#endif

bool packFile(std::span<const u8> raw, PackedFile& out, ThreadPool& pool, std::string& err) {
    out.size = raw.size();
    out.blocks.assign((raw.size() + PackedFile::kBlock - 1) / PackedFile::kBlock, {});
    std::atomic<bool> ok{true};
    pool.parallelFor(0, out.blocks.size(), [&](size_t i) {
        const u8* p = raw.data() + i * PackedFile::kBlock;
        const size_t n = std::min(PackedFile::kBlock, raw.size() - i * PackedFile::kBlock);
        PackedFile::Block& b = out.blocks[i];
        b.hash = hashOf(p, n);
        if (!packBlock({p, n}, b.data)) ok = false;
    });
    if (!ok) { err = "could not compress the file"; out = {}; }
    return ok;
}

bool unpackFile(const PackedFile& in, FileBytes& raw, ThreadPool& pool, std::string& err) {
    raw.resize(in.size);
    std::atomic<bool> ok{true};
    pool.parallelFor(0, in.blocks.size(), [&](size_t i) {
        u8* p = raw.data() + i * PackedFile::kBlock;
        const size_t n = std::min<size_t>(PackedFile::kBlock, raw.size() - i * PackedFile::kBlock);
        const PackedFile::Block& b = in.blocks[i];
        if (!unpackBlock(b.data, p, n) || hashOf(p, n) != b.hash) ok = false;
    });
    if (!ok) { err = "the database is damaged (the stored file does not unpack)"; raw = {}; }
    return ok;
}

namespace {

struct Writer {
    std::string out;
    template <class T> void num(T v) { out.append(reinterpret_cast<const char*>(&v), sizeof v); }
    void str(const std::string& s) { num<u32>((u32)s.size()); out += s; }
};

struct Reader {
    const u8* p;
    const u8* end;
    bool ok = true;
    template <class T> T num() {
        T v{};
        if ((size_t)(end - p) < sizeof v) { ok = false; p = end; return v; }
        std::memcpy(&v, p, sizeof v);
        p += sizeof v;
        return v;
    }
    std::string str() {
        const u32 n = num<u32>();
        if (n > (size_t)(end - p)) { ok = false; p = end; return {}; }
        std::string s(reinterpret_cast<const char*>(p), n);
        p += n;
        return s;
    }
};

void put(Writer& w, const std::vector<Database::Number>& v) {
    w.num<u32>((u32)v.size());
    for (const auto& n : v) { w.num(n.at); w.num(n.index); w.num<u8>(n.hex); w.num(n.value); }
}

void get(Reader& r, std::vector<Database::Number>& v) {
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        Database::Number x;
        x.at = r.num<u64>(); x.index = r.num<u32>(); x.hex = r.num<u8>() != 0; x.value = r.num<u64>();
        if (r.ok) v.push_back(x);
    }
}

}

static std::string writeEdits(const Database& db) {
    Writer w;
    w.str(db.source);
    w.num(db.base);
    w.num(db.cursor);
    w.num<u32>((u32)db.names.size());
    for (const auto& [rva, name] : db.names) { w.num(rva); w.str(name); }
    w.num<u32>((u32)db.functions.size());
    for (const auto& [rva, f] : db.functions) {
        w.num(rva);
        w.num<u32>((u32)f.plain.size());
        for (const auto& s : f.plain) w.str(s);
        put(w, f.numbers);
    }
    put(w, db.numbers);
    u32 named = 0;
    for (const auto& [rva, f] : db.functions) named += !f.variables.empty();
    w.num(named);
    for (const auto& [rva, f] : db.functions) {
        if (f.variables.empty()) continue;
        w.num(rva);
        w.num<u32>((u32)f.variables.size());
        for (const auto& [key, name] : f.variables) { w.str(key); w.str(name); }
    }
    return std::move(w.out);
}

static bool readEdits(Reader r, Database& db) {
    db.source = r.str();
    db.base   = r.num<u64>();
    db.cursor = r.num<u64>();
    for (u32 n = r.num<u32>(); n && r.ok; --n) { const RVA rva = r.num<u64>(); db.names[rva] = r.str(); }
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        Database::FunctionEdits& f = db.functions[r.num<u64>()];
        for (u32 k = r.num<u32>(); k && r.ok; --k) f.plain.push_back(r.str());
        get(r, f.numbers);
    }
    get(r, db.numbers);
    if (r.ok && r.p == r.end) return true;
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        auto& of = db.functions[r.num<u64>()].variables;
        for (u32 k = r.num<u32>(); k && r.ok; --k) { std::string key = r.str(); of[std::move(key)] = r.str(); }
    }
    return r.ok;
}

static std::string writeNotes(const Database& db) {
    u32 noted = 0;
    for (const auto& [rva, f] : db.functions) noted += !f.notes.empty();
    if (db.comments.empty() && !noted) return {};
    Writer w;
    w.num<u32>((u32)db.comments.size());
    for (const auto& [rva, text] : db.comments) { w.num(rva); w.str(text); }
    w.num(noted);
    for (const auto& [rva, f] : db.functions) {
        if (f.notes.empty()) continue;
        w.num(rva);
        w.num<u32>((u32)f.notes.size());
        for (const auto& [key, text] : f.notes) { w.str(key); w.str(text); }
    }
    return std::move(w.out);
}

static bool readNotes(Reader r, Database& db) {
    for (u32 n = r.num<u32>(); n && r.ok; --n) { const RVA rva = r.num<u64>(); db.comments[rva] = r.str(); }
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        auto& of = db.functions[r.num<u64>()].notes;
        for (u32 k = r.num<u32>(); k && r.ok; --k) { std::string key = r.str(); of[std::move(key)] = r.str(); }
    }
    return r.ok;
}

static std::string writeItems(const Database& db) {
    if (db.strings.empty()) return {};
    Writer w;
    w.num<u32>((u32)db.strings.size());
    for (const auto& [rva, s] : db.strings) { w.num(rva); w.num(s.bytes); w.num<u8>(s.wide); }
    return std::move(w.out);
}

static bool readItems(Reader r, Database& db) {
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        const RVA rva = r.num<u64>();
        const u32 bytes = r.num<u32>();
        const bool wide = r.num<u8>() != 0;
        if (r.ok) db.strings[rva] = {bytes, wide};
    }
    return r.ok;
}

static std::string writePoints(const Database& db) {
    if (db.points.empty()) return {};
    Writer w;
    w.num<u32>((u32)db.points.size());
    for (const auto& p : db.points) { w.str(p.module); w.num(p.at); w.num(p.kind); w.num(p.size); w.num<u8>(p.on); }
    return std::move(w.out);
}

static bool readPoints(Reader r, Database& db) {
    for (u32 n = r.num<u32>(); n && r.ok; --n) {
        Database::Point p;
        p.module = r.str(); p.at = r.num<u64>(); p.kind = r.num<u8>(); p.size = r.num<u8>(); p.on = r.num<u8>() != 0;
        if (r.ok && p.kind < 4 && (p.size == 1 || p.size == 2 || p.size == 4 || p.size == 8)) db.points.push_back(std::move(p));
    }
    return r.ok;
}

static bool isMagic(const char* m) { return std::memcmp(m, kMagic, sizeof kMagic) == 0 || std::memcmp(m, kOldMagic, sizeof kOldMagic) == 0; }

bool isDatabase(const std::string& path) {
    char m[sizeof kMagic] = {};
    std::ifstream f(path, std::ios::binary);
    return f.read(m, sizeof m) && isMagic(m);
}

bool saveDatabase(const std::string& path, const Database& db, const PackedFile& file, const PackedFile& debug, std::string& err) {
    std::error_code ec;
    if (std::filesystem::exists(path, ec) && !isDatabase(path)) { err = path + " is not a Velocity Dism database, not overwriting it"; return false; }
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) { err = "cannot write to " + tmp; return false; }
        auto raw = [&](const void* p, size_t n) { f.write(static_cast<const char*>(p), (std::streamsize)n); };
        auto num = [&](auto v) { raw(&v, sizeof v); };
        raw(kMagic, sizeof kMagic);
        num(kVersion);

        const std::string edits = writeEdits(db);
        num(kEdits); num((u64)edits.size()); num(hashOf(edits.data(), edits.size()));
        raw(edits.data(), edits.size());
        if (const std::string notes = writeNotes(db); !notes.empty()) {
            num(kNotes); num((u64)notes.size()); num(hashOf(notes.data(), notes.size()));
            raw(notes.data(), notes.size());
        }
        if (const std::string items = writeItems(db); !items.empty()) {
            num(kItems); num((u64)items.size()); num(hashOf(items.data(), items.size()));
            raw(items.data(), items.size());
        }
        if (const std::string points = writePoints(db); !points.empty()) {
            num(kPoints); num((u64)points.size()); num(hashOf(points.data(), points.size()));
            raw(points.data(), points.size());
        }

        auto pack = [&](u32 tag, const PackedFile& p) {
            Writer head;
            head.num(p.size);
            head.num<u32>((u32)p.blocks.size());
            u64 total = 0;
            for (const auto& b : p.blocks) { head.num(b.hash); head.num<u32>((u32)b.data.size()); total += b.data.size(); }
            num(tag); num((u64)(head.out.size() + total)); num(hashOf(head.out.data(), head.out.size()));
            raw(head.out.data(), head.out.size());
            for (const auto& b : p.blocks) raw(b.data.data(), b.data.size());
        };
        pack(kFile, file);
        if (debug.size) pack(kDebug, debug);
        num(kEnd); num((u64)0); num((u64)0);
        f.close();
        if (!f) {
            err = "writing " + tmp + " failed (disk full?)";
            std::filesystem::remove(tmp, ec);
            return false;
        }
    }
    if (std::string why; !replaceFile(tmp, path, why)) {
        err = "cannot replace " + path + " (" + why + ")";
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

bool loadDatabase(const std::string& path, Database& db, PackedFile& file, PackedFile& debug, std::string& err) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { err = "cannot open file: " + path; return false; }
    u64 left = (u64)f.tellg();
    f.seekg(0);
    auto raw = [&](void* p, size_t n) {
        if (n > left || !f.read(static_cast<char*>(p), (std::streamsize)n)) return false;
        left -= n;
        return true;
    };
    const auto damaged = [&](const char* what) { err = std::string("the database is damaged (") + what + ")"; return false; };
    char magic[sizeof kMagic];
    u32 version = 0;
    if (!raw(magic, sizeof magic) || !isMagic(magic)) { err = "not a Velocity Dism database"; return false; }
    if (!raw(&version, 4)) return damaged("no version");
    if (version > kVersion) { err = "the database was made by a newer version of Velocity Dism"; return false; }

    bool haveEdits = false, haveFile = false;
    for (;;) {
        u32 tag = 0;
        u64 size = 0, hash = 0;
        if (!raw(&tag, 4) || !raw(&size, 8) || !raw(&hash, 8)) return damaged("it ends too early");
        if (tag == kEnd) break;
        if (size > left || size > kMaxSection) return damaged("it ends too early");
        if (tag == kEdits) {
            std::vector<u8> buf((size_t)size);
            if (!raw(buf.data(), buf.size())) return damaged("it ends too early");
            if (hashOf(buf.data(), buf.size()) != hash || !readEdits({buf.data(), buf.data() + buf.size()}, db)) return damaged("names and changes");
            haveEdits = true;
        } else if (tag == kNotes || tag == kItems || tag == kPoints) {
            std::vector<u8> buf((size_t)size);
            if (!raw(buf.data(), buf.size())) return damaged("it ends too early");
            const Reader r{buf.data(), buf.data() + buf.size()};
            if (hashOf(buf.data(), buf.size()) != hash || !(tag == kNotes ? readNotes(r, db) : tag == kItems ? readItems(r, db) : readPoints(r, db))) return damaged(tag == kNotes ? "comments" : tag == kItems ? "strings" : "breakpoints");
        } else if (tag == kFile || tag == kDebug) {
            PackedFile& to = tag == kFile ? file : debug;
            const char* what = tag == kFile ? "stored file" : "stored debug information";
            u8 top[12];
            if (size < sizeof top || !raw(top, sizeof top)) return damaged(what);
            u32 count = 0;
            std::memcpy(&to.size, top, 8);
            std::memcpy(&count, top + 8, 4);
            if (!count || to.size > (u64)count * PackedFile::kBlock || to.size <= (u64)(count - 1) * PackedFile::kBlock ||
                (size - sizeof top) / 12 < count) return damaged(what);
            std::vector<u8> head(sizeof top + (size_t)count * 12);
            std::memcpy(head.data(), top, sizeof top);
            if (!raw(head.data() + sizeof top, head.size() - sizeof top) || hashOf(head.data(), head.size()) != hash) return damaged(what);
            to.blocks.assign(count, {});
            u64 total = head.size();
            for (u32 i = 0; i < count; ++i) {
                u32 n = 0;
                std::memcpy(&to.blocks[i].hash, head.data() + sizeof top + (size_t)i * 12, 8);
                std::memcpy(&n, head.data() + sizeof top + (size_t)i * 12 + 8, 4);
                total += n;
                if (total > size) return damaged(what);
                to.blocks[i].data.resize(n);
                if (!raw(to.blocks[i].data.data(), n)) return damaged("it ends too early");
            }
            if (total != size) return damaged(what);
            haveFile |= tag == kFile;
        } else {
            f.seekg((std::streamoff)size, std::ios::cur);
            left -= size;
        }
    }
    return haveEdits && haveFile ? true : damaged("a part is missing");
}

}
