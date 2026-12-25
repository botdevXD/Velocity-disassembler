#include "image/Image.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace velocity_dism {

static constexpr size_t kMaxFileSize = 1024u * 1024 * 1024;

namespace {

#ifdef _WIN32

struct Handle {
    HANDLE h;
    explicit Handle(HANDLE handle) : h(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
    ~Handle() { if (h) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

class Source {
public:
    explicit Source(const std::string& path) : file_(CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr)) {}
    explicit operator bool() const { return file_.h != nullptr; }
    i64 size() const { LARGE_INTEGER n; return GetFileSizeEx(file_.h, &n) ? n.QuadPart : 0; }
    bool read(u64 at, u8* to, size_t want) const {
        const Handle event(CreateEventA(nullptr, TRUE, FALSE, nullptr));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(at);
        ov.OffsetHigh = static_cast<DWORD>(at >> 32);
        ov.hEvent = event.h;
        DWORD got = 0;
        const bool began = event.h && (ReadFile(file_.h, to, static_cast<DWORD>(want), nullptr, &ov) || GetLastError() == ERROR_IO_PENDING);
        return began && GetOverlappedResult(file_.h, &ov, &got, TRUE) && got == want;
    }

private:
    Handle file_;
};

#else

class Source {
public:
    explicit Source(const std::string& path) : file_(open(path.c_str(), O_RDONLY | O_CLOEXEC)) {}
    ~Source() { if (file_ >= 0) close(file_); }
    Source(const Source&) = delete;
    Source& operator=(const Source&) = delete;
    explicit operator bool() const { return file_ >= 0; }
    i64 size() const { struct stat info {}; return !fstat(file_, &info) && S_ISREG(info.st_mode) ? static_cast<i64>(info.st_size) : 0; }
    bool read(u64 at, u8* to, size_t want) const {
        while (want) {
            const ssize_t got = pread(file_, to, want, static_cast<off_t>(at));
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) return false;
            at += static_cast<u64>(got);
            to += got;
            want -= static_cast<size_t>(got);
        }
        return true;
    }

private:
    int file_;
};

#endif

}

FileBytes readFile(const std::string& path, std::string& err, ThreadPool* pool) {
    const Source file(path);
    if (!file) { err = "cannot open file: " + path; return {}; }
    const i64 size = file.size();
    if (size <= 0) { err = "empty or unreadable file"; return {}; }
    if (static_cast<u64>(size) > kMaxFileSize) { err = "file too large (max 1 GB)"; return {}; }

    constexpr size_t kPiece = 4u << 20;
    FileBytes buf(static_cast<size_t>(size));
    std::atomic<bool> ok{true};
    const auto piece = [&](size_t i, unsigned) {
        const u64 at = static_cast<u64>(i) * kPiece;
        if (!file.read(at, buf.data() + at, static_cast<size_t>(std::min<u64>(kPiece, buf.size() - at)))) ok = false;
    };
    const size_t pieces = (buf.size() + kPiece - 1) / kPiece;
    if (pool) pool->parallelWork(0, pieces, 1, piece);
    else for (size_t i = 0; i < pieces; ++i) piece(i, 0);
    if (!ok) { err = "read error"; return {}; }
    return buf;
}

std::unique_ptr<Image> Image::load(const std::string& path, std::string& err) {
    const FileBytes raw = readFile(path, err);
    return raw.empty() ? nullptr : fromBytes(raw, path, err);
}

std::unique_ptr<Image> Image::fromBytes(std::span<const u8> raw, const std::string& path, std::string& err, ThreadPool* pool) {
    if (raw.size() > kMaxFileSize) { err = "file too large (max 1 GB)"; return nullptr; }
    auto img = std::unique_ptr<Image>(new Image());
    img->path_ = path;
    img->raw_ = raw;
    const u8* p = img->raw_.data();
    const u32 magic = img->raw_.size() < 4 ? 0 : p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24;
    const bool mach = magic == 0xFEEDFACF || magic == 0xFEEDFACE || magic == 0xCFFAEDFE || magic == 0xCEFAEDFE ||
                      magic == 0xBEBAFECA || magic == 0xBFBAFECA;
    const bool elf = magic == 0x464C457F;
    if (mach ? !img->parseMachO(err) : elf ? !img->parseElf(err) : !img->parse(err, pool)) return nullptr;
    img->raw_ = {};
    return img;
}

bool Image::vaInImage(VA va, size_t n) const {
    if (va < imageBase_) return false;
    const RVA rva = va - imageBase_;
    return rva <= mapped_.size() && n <= mapped_.size() - rva;
}

const u8* Image::ptrFromRVA(RVA rva) const {
    if (rva >= mapped_.size()) return nullptr;
    return mapped_.data() + rva;
}

const u8* Image::ptrFromVA(VA va) const {
    if (!vaInImage(va)) return nullptr;
    return mapped_.data() + (va - imageBase_);
}

bool Image::readBytes(VA va, void* out, size_t n) const {
    if (!vaInImage(va, n)) return false;
    std::memcpy(out, mapped_.data() + (va - imageBase_), n);
    return true;
}

int Image::signLane(VA mask, bool flips) const {
    u64 m = 0;
    if (!readBytes(mask, &m, sizeof m)) return 0;
    if (m == (flips ? 1ull << 63 : ~0ull >> 1)) return 8;
    return static_cast<u32>(m) == (flips ? 1u << 31 : ~0u >> 1) ? 4 : 0;
}

const Section* Image::sectionForVA(VA va) const {
    if (va < imageBase_) return nullptr;
    RVA rva = va - imageBase_;
    for (const auto& s : sections_) {
        u32 vsz = s.virtualSize ? s.virtualSize : s.rawSize;
        if (rva >= s.rva && rva < s.rva + vsz) return &s;
    }
    return nullptr;
}

bool Image::isExecutableVA(VA va) const {
    const Section* s = sectionForVA(va);
    return s && s->executable;
}

std::string Image::cstrAtRVA(RVA rva) const {
    const u8* p = ptrFromRVA(rva);
    if (!p) return {};
    const u8* end = mapped_.data() + mapped_.size();
    std::string out;
    while (p < end && *p) { out.push_back(static_cast<char>(*p)); ++p; }
    return out;
}

bool Image::isCodeSection(VA va) const {
    const Section* s = sectionForVA(va);
    return s && codeSection_ >= 0 && s == &sections_[codeSection_];
}

std::optional<VA> Image::absToVA(RVA at, u64 raw, int size) const {
    if (raw < origBase_ || raw - origBase_ >= mapped_.size()) return std::nullopt;
    if (exactPointers() && size == (is64() ? 8 : 4)) {
        if (!std::binary_search(relocs_.begin(), relocs_.end(), static_cast<u32>(at))) return std::nullopt;
    } else if (origBase_ < 0x10000) {
        return std::nullopt;
    }
    return raw - origBase_ + imageBase_;
}

void Image::setImageBase(VA newBase) {
    const u64 delta = newBase - imageBase_;
    imageBase_ = newBase;
    for (auto& s : imports_) s.iatVA += delta;
    for (auto& s : exports_) if (s.va) s.va += delta;
}

int Image::pcThunk(VA function) const {
    if (is64() || !isUnix() || !isExecutableVA(function)) return -1;
    const u8* p = ptrFromVA(function);
    return p && vaInImage(function, 4) && p[0] == 0x8B && (p[1] & 0xC7) == 0x04 && p[2] == 0x24 && p[3] == 0xC3 && p[1] >> 3 != 4 ? p[1] >> 3 : -1;
}

const Image::Based* Image::basedAt(VA insn) const {
    if (based_.empty() || !vaInImage(insn)) return nullptr;
    const u32 rva = static_cast<u32>(insn - imageBase_);
    const auto it = std::lower_bound(based_.begin(), based_.end(), rva, [](const Based& b, u32 r) { return b.at < r; });
    return it != based_.end() && it->at == rva ? &*it : nullptr;
}

const char* Image::kind() const {
    if (format_ == Format::MachO) return is64() ? "Mach-O x86-64" : "Mach-O x86";
    if (format_ == Format::Elf) return is64() ? "ELF x86-64" : "ELF x86";
    return is64() ? "PE32+ x86-64" : "PE32 x86";
}

size_t Image::symbolFrom(u32 rva) const {
    return static_cast<size_t>(std::lower_bound(syms_.begin(), syms_.end(), rva, [](const Sym& s, u32 r) { return s.rva < r; }) - syms_.begin());
}

const char* Image::symbolForVA(VA va) const {
    if (!vaInImage(va)) return nullptr;
    const u32 rva = static_cast<u32>(va - imageBase_);
    auto it = std::lower_bound(syms_.begin(), syms_.end(), rva, [](const Sym& s, u32 r) { return s.rva < r; });
    return it != syms_.end() && it->rva == rva ? pool_.data() + it->name : nullptr;
}

const char* Image::importAt(VA va, u32* addend) const {
    if (addend) *addend = 0;
    if (format_ == Format::PE) return symbolForVA(va);
    if (!isExtern(va)) {
        const u32 rva = static_cast<u32>(va - imageBase_);
        if (!vaInImage(va, is64() ? 8 : 4) || !std::binary_search(relocs_.begin(), relocs_.end(), rva)) return nullptr;
        u64 v = 0;
        std::memcpy(&v, mapped_.data() + rva, is64() ? 8 : 4);
        va = v - origBase_ + imageBase_;
        if (!isExtern(va)) return nullptr;
    }
    const u32 rva = static_cast<u32>(va - imageBase_);
    auto it = std::upper_bound(syms_.begin(), syms_.end(), rva, [](u32 v, const Sym& s) { return v < s.rva; });
    if (it == syms_.begin() || (--it)->rva < externs_.first) return nullptr;
    if (addend) *addend = rva - it->rva;
    const char* s = pool_.data() + it->name;
    return std::strncmp(s, "__imp_", 6) == 0 ? s + 6 : s;
}

std::optional<VA> Image::slotValue(VA va) const {
    if (format_ == Format::PE || !vaInImage(va, is64() ? 8 : 4)) return std::nullopt;
    const Section* s = sectionForVA(va);
    if (!s || s->executable || !s->rawSize) return std::nullopt;
    if (format_ == Format::Elf) {
        if (s->name.rfind(".got", 0) != 0 && s->name != "LOAD") return std::nullopt;
        const u32 rva = static_cast<u32>(va - imageBase_);
        if (!std::binary_search(relocs_.begin(), relocs_.end(), rva)) return std::nullopt;
        if (s->name == "LOAD" && !importAt(va)) return std::nullopt;
        u64 v = 0;
        std::memcpy(&v, mapped_.data() + rva, is64() ? 8 : 4);
        v = v - origBase_ + imageBase_;
        return vaInImage(v) ? std::optional<VA>(v) : std::nullopt;
    }
    const u32 type = s->characteristics & 0xFF;
    if (type != 6 && type != 7 && s->name != "__got" && s->name.rfind("__objc_selrefs", 0) != 0 && s->name.rfind("__objc_classrefs", 0) != 0 &&
        s->name.rfind("__objc_superrefs", 0) != 0) return std::nullopt;
    const u32 rva = static_cast<u32>(va - imageBase_);
    if (!std::binary_search(relocs_.begin(), relocs_.end(), rva)) return std::nullopt;
    u64 v = 0;
    std::memcpy(&v, mapped_.data() + rva, is64() ? 8 : 4);
    v = v - origBase_ + imageBase_;
    return vaInImage(v) ? std::optional<VA>(v) : std::nullopt;
}

std::optional<VA> Image::symbolNamed(const std::string& name) const {
    std::optional<VA> stub;
    for (const Sym& s : syms_) {
        if (name != pool_.data() + s.name) continue;
        if (std::none_of(stubs_.begin(), stubs_.end(), [&](const Stub& x) { return x.start == s.rva && x.inner; })) return imageBase_ + s.rva;
        stub = imageBase_ + s.rva;
    }
    return stub;
}

const Image::Stub* Image::stubAt(VA jump) const {
    if (stubs_.empty() || jump < imageBase_) return nullptr;
    const u64 rva = jump - imageBase_;
    const auto it = std::lower_bound(stubs_.begin(), stubs_.end(), rva, [](const Stub& s, u64 v) { return s.jump < v; });
    return it != stubs_.end() && it->jump == rva ? &*it : nullptr;
}

void Image::addFunctionStarts(const std::vector<u32>& more) {
    starts_.insert(starts_.end(), more.begin(), more.end());
    std::sort(starts_.begin(), starts_.end());
    starts_.erase(std::unique(starts_.begin(), starts_.end()), starts_.end());
}

void Image::addSymbols(const std::vector<std::pair<u32, std::string>>& add, bool replace) {
    std::vector<std::pair<u32, u32>> order;
    size_t bytes = pool_.size();
    for (u32 i = 0; i < add.size(); ++i)
        if (add[i].first < mapped_.size() && !add[i].second.empty()) { order.push_back({add[i].first, i}); bytes += add[i].second.size() + 1; }
    if (order.empty()) return;
    if (!std::is_sorted(order.begin(), order.end())) std::sort(order.begin(), order.end());
    pool_.reserve(bytes);
    std::vector<Sym> out;
    out.reserve(syms_.size() + order.size());
    size_t old = 0;
    for (size_t i = 0; i < order.size(); ++i) {
        const u32 rva = order[i].first;
        while (i + 1 < order.size() && order[i + 1].first == rva && replace) ++i;
        while (old < syms_.size() && syms_[old].rva < rva) out.push_back(syms_[old++]);
        const bool taken = old < syms_.size() && syms_[old].rva == rva;
        if (taken && !replace) out.push_back(syms_[old]);
        else {
            const std::string& name = add[order[i].second].second;
            out.push_back({rva, static_cast<u32>(pool_.size())});
            pool_.insert(pool_.end(), name.c_str(), name.c_str() + name.size() + 1);
        }
        if (taken) ++old;
        while (i + 1 < order.size() && order[i + 1].first == rva) ++i;
    }
    out.insert(out.end(), syms_.begin() + old, syms_.end());
    syms_.swap(out);
    static std::atomic<u64> next{0};
    symbolsId_ = ++next;
}

}
