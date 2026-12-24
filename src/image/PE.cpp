#include "image/Image.h"
#include "core/Log.h"
#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace velocity_dism {

using namespace pe;

template <class T>
static bool rawGet(std::span<const u8> raw, size_t off, T& out) {
    if (off + sizeof(T) > raw.size()) return false;
    std::memcpy(&out, raw.data() + off, sizeof(T));
    return true;
}

bool Image::parse(std::string& err, ThreadPool* pool) {
    DosHeader dos;
    if (!rawGet(raw_, 0, dos) || dos.e_magic != kDosMagic) {
        err = "this is not a Windows, Linux or Mac program";
        return false;
    }
    if (dos.e_lfanew < 0 ||
        static_cast<size_t>(dos.e_lfanew) + 4 + sizeof(FileHeader) > raw_.size()) {
        err = "bad e_lfanew";
        return false;
    }
    fileHdrOffset_ = static_cast<u32>(dos.e_lfanew);

    u32 sig;
    if (!rawGet(raw_, fileHdrOffset_, sig) || sig != kPeSignature) {
        err = "missing PE signature";
        return false;
    }

    FileHeader fh;
    size_t fhOff = fileHdrOffset_ + 4;
    if (!rawGet(raw_, fhOff, fh)) { err = "truncated file header"; return false; }
    machine_         = fh.Machine;
    characteristics_ = fh.Characteristics;
    numSections_     = fh.NumberOfSections;

    size_t optOff = fhOff + sizeof(FileHeader);
    u16 optMagic;
    if (!rawGet(raw_, optOff, optMagic)) { err = "truncated optional header"; return false; }

    if (optMagic == kOptMagic64) {
        OptionalHeader64 oh;
        if (!rawGet(raw_, optOff, oh)) { err = "truncated PE32+ header"; return false; }
        bitness_       = Bitness::Bits64;
        imageBase_     = oh.ImageBase;
        entryRVA_      = oh.AddressOfEntryPoint;
        subsystem_     = oh.Subsystem;
        sizeOfImage_   = oh.SizeOfImage;
        sizeOfHeaders_ = oh.SizeOfHeaders;
        u32 n = oh.NumberOfRvaAndSizes;
        for (u32 i = 0; i < kNumDirectoryEntries; ++i)
            dirs_[i] = (i < n) ? oh.DataDirectory[i] : DataDirectory{0, 0};
    } else if (optMagic == kOptMagic32) {
        OptionalHeader32 oh;
        if (!rawGet(raw_, optOff, oh)) { err = "truncated PE32 header"; return false; }
        bitness_       = Bitness::Bits32;
        imageBase_     = oh.ImageBase;
        entryRVA_      = oh.AddressOfEntryPoint;
        subsystem_     = oh.Subsystem;
        sizeOfImage_   = oh.SizeOfImage;
        sizeOfHeaders_ = oh.SizeOfHeaders;
        u32 n = oh.NumberOfRvaAndSizes;
        for (u32 i = 0; i < kNumDirectoryEntries; ++i)
            dirs_[i] = (i < n) ? oh.DataDirectory[i] : DataDirectory{0, 0};
    } else {
        err = "unknown optional header magic";
        return false;
    }

    size_t secOff = optOff + fh.SizeOfOptionalHeader;
    sections_.reserve(numSections_);
    for (u16 i = 0; i < numSections_; ++i) {
        SectionHeader sh;
        if (!rawGet(raw_, secOff + i * sizeof(SectionHeader), sh)) {
            err = "truncated section headers";
            return false;
        }
        Section s;
        char nameBuf[9] = {0};
        std::memcpy(nameBuf, sh.Name, 8);
        s.name            = nameBuf;
        s.rva             = sh.VirtualAddress;
        s.virtualSize     = sh.VirtualSize;
        s.rawSize         = sh.SizeOfRawData;
        s.characteristics = sh.Characteristics;
        s.executable      = (sh.Characteristics & kSCN_MEM_EXECUTE) != 0;
        s.readable        = (sh.Characteristics & kSCN_MEM_READ) != 0;
        s.writable        = (sh.Characteristics & kSCN_MEM_WRITE) != 0;
        s.code            = (sh.Characteristics & kSCN_CNT_CODE) != 0;
        sections_.push_back(std::move(s));
    }

    if (sizeOfImage_ == 0 || sizeOfImage_ > 512u * 1024 * 1024) {
        err = "implausible SizeOfImage";
        return false;
    }

    origBase_ = imageBase_;
    buildMappedImage(pool);
    parseImports();
    parseExports();
    parseRelocs();
    parseLoadConfig();
    if (entryRVA_)
        for (size_t i = 0; i < sections_.size(); ++i)
            if (&sections_[i] == sectionForVA(entryPoint())) codeSection_ = static_cast<int>(i);
    return true;
}

void Image::buildMappedImage(ThreadPool* pool) {
    struct Part { size_t to, from, size; };
    std::vector<Part> parts{{0, 0, std::min<size_t>({sizeOfHeaders_, raw_.size(), sizeOfImage_})}};

    size_t fhOff  = fileHdrOffset_ + 4;
    FileHeader fh;
    const bool known = rawGet(raw_, fhOff, fh);
    size_t secOff = fhOff + sizeof(FileHeader) + (known ? fh.SizeOfOptionalHeader : 0);
    for (u16 i = 0; known && i < numSections_; ++i) {
        SectionHeader sh;
        if (!rawGet(raw_, secOff + i * sizeof(SectionHeader), sh)) break;
        if (sh.VirtualAddress >= sizeOfImage_) continue;
        size_t copySize = std::min<size_t>(sh.SizeOfRawData, sh.VirtualSize ? sh.VirtualSize : sh.SizeOfRawData);
        copySize = std::min<size_t>(copySize, sizeOfImage_ - sh.VirtualAddress);
        if (sh.PointerToRawData == 0 || sh.SizeOfRawData == 0) continue;
        if (sh.PointerToRawData + copySize > raw_.size())
            copySize = (sh.PointerToRawData < raw_.size())
                           ? raw_.size() - sh.PointerToRawData : 0;
        if (copySize) parts.push_back({sh.VirtualAddress, sh.PointerToRawData, copySize});
    }

    constexpr size_t kPiece = 4u << 20;
    mapped_.resize(sizeOfImage_);
    const auto piece = [&](size_t i, unsigned) {
        const size_t from = i * kPiece, to = std::min<size_t>(from + kPiece, mapped_.size());
        size_t covered = 0;
        for (const Part& p : parts) covered = std::max(covered, p.to <= from && p.to + p.size >= to ? to - from : 0);
        if (!covered) std::memset(mapped_.data() + from, 0, to - from);
        for (const Part& p : parts) {
            const size_t a = std::max(from, p.to), b = std::min(to, p.to + p.size);
            if (a < b) std::memcpy(mapped_.data() + a, raw_.data() + p.from + (a - p.to), b - a);
        }
    };
    const size_t pieces = (mapped_.size() + kPiece - 1) / kPiece;
    if (pool) pool->parallelWork(0, pieces, 1, piece);
    else for (size_t i = 0; i < pieces; ++i) piece(i, 0);
}

void Image::parseImports() {
    const auto& dir = dirs_[DIR_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;
    const size_t thunkSize = is64() ? 8 : 4;
    std::vector<std::pair<u32, std::string>> names;
    const u64 ordinalFlag  = is64() ? 0x8000000000000000ull : 0x80000000ull;

    RVA descRVA = dir.VirtualAddress;
    for (;; descRVA += sizeof(ImportDescriptor)) {
        ImportDescriptor desc;
        const u8* dp = ptrFromRVA(descRVA);
        if (!dp || descRVA + sizeof(ImportDescriptor) > mapped_.size()) break;
        std::memcpy(&desc, dp, sizeof(desc));
        if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0)
            break;
        if (desc.Name == 0) break;

        std::string dll = cstrAtRVA(desc.Name);
        RVA lookup = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        RVA iat    = desc.FirstThunk;
        if (lookup == 0) continue;

        for (size_t idx = 0;; ++idx) {
            RVA thunkRVA = lookup + idx * thunkSize;
            const u8* tp = ptrFromRVA(thunkRVA);
            if (!tp || thunkRVA + thunkSize > mapped_.size()) break;
            u64 val = 0;
            std::memcpy(&val, tp, thunkSize);
            if (val == 0) break;

            ImportedSymbol sym;
            sym.dll   = dll;
            sym.iatVA = imageBase_ + iat + idx * thunkSize;
            if (val & ordinalFlag) {
                sym.byOrdinal = true;
                sym.ordinal   = static_cast<u16>(val & 0xFFFF);
                sym.name      = dll + "#" + std::to_string(sym.ordinal);
            } else {
                RVA nameRVA = static_cast<RVA>(val & 0x7FFFFFFF);
                sym.name = cstrAtRVA(nameRVA + 2);
                if (sym.name.empty()) sym.name = dll + "#?";
            }
            names.push_back({static_cast<u32>(iat + idx * thunkSize), sym.name});
            imports_.push_back(std::move(sym));
        }
    }
    addSymbols(names, true);
    VELOCITY_DISM_DBG("parsed %zu imported symbols", imports_.size());
}

void Image::parseExports() {
    const auto& dir = dirs_[DIR_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;
    const u8* ep = ptrFromRVA(dir.VirtualAddress);
    if (!ep) return;
    ExportDirectory ed;
    std::memcpy(&ed, ep, sizeof(ed));

    const u32* funcs    = reinterpret_cast<const u32*>(ptrFromRVA(ed.AddressOfFunctions));
    const u32* names    = reinterpret_cast<const u32*>(ptrFromRVA(ed.AddressOfNames));
    const u16* nameOrds = reinterpret_cast<const u16*>(ptrFromRVA(ed.AddressOfNameOrdinals));

    std::vector<std::pair<u32, std::string>> known;
    const auto fits = [&](RVA at, u64 count, u64 size) {
        return at < mapped_.size() ? static_cast<u32>(std::min<u64>(count, (mapped_.size() - at) / size)) : 0u;
    };
    ed.NumberOfFunctions = fits(ed.AddressOfFunctions, ed.NumberOfFunctions, 4);
    ed.NumberOfNames = std::min(fits(ed.AddressOfNames, ed.NumberOfNames, 4), fits(ed.AddressOfNameOrdinals, ed.NumberOfNames, 2));
    RVA dirStart = dir.VirtualAddress;
    RVA dirEnd   = dir.VirtualAddress + dir.Size;

    std::unordered_map<u32, std::string> ordName;
    if (names && nameOrds) {
        for (u32 i = 0; i < ed.NumberOfNames; ++i) {
            RVA nr = names[i];
            std::string nm = cstrAtRVA(nr);
            ordName[nameOrds[i]] = nm;
        }
    }

    if (!funcs) return;
    for (u32 i = 0; i < ed.NumberOfFunctions; ++i) {
        RVA funcRVA = funcs[i];
        if (funcRVA == 0) continue;
        ExportedSymbol sym;
        sym.ordinal = ed.Base + i;
        auto it = ordName.find(i);
        if (it != ordName.end()) sym.name = it->second;
        if (funcRVA >= dirStart && funcRVA < dirEnd) {
            sym.isForwarder = true;
            sym.forwarder   = cstrAtRVA(funcRVA);
        } else {
            sym.va = imageBase_ + funcRVA;
            if (!sym.name.empty()) known.push_back({static_cast<u32>(funcRVA), sym.name});
        }
        exports_.push_back(std::move(sym));
    }
    addSymbols(known, true);
    VELOCITY_DISM_DBG("parsed %zu exported symbols", exports_.size());
}

void Image::parseRelocs() {
    const auto& dir = dirs_[DIR_BASERELOC];
    if (is64() || dir.VirtualAddress == 0) return;
    RVA pos = dir.VirtualAddress, end = pos + dir.Size;
    while (pos + sizeof(BaseRelocationBlock) <= end && pos + sizeof(BaseRelocationBlock) <= mapped_.size()) {
        BaseRelocationBlock b;
        std::memcpy(&b, mapped_.data() + pos, sizeof(b));
        if (b.SizeOfBlock < sizeof(b) || pos + b.SizeOfBlock > mapped_.size()) break;
        for (RVA e = pos + sizeof(b); e + 2 <= pos + b.SizeOfBlock; e += 2) {
            u16 v;
            std::memcpy(&v, mapped_.data() + e, 2);
            if ((v >> 12) == 3) relocs_.push_back(b.VirtualAddress + (v & 0xFFF));
        }
        pos += b.SizeOfBlock;
    }
    std::sort(relocs_.begin(), relocs_.end());
}

void Image::parseLoadConfig() {
    const auto& dir = dirs_[DIR_LOAD_CONFIG];
    const RVA at = dir.VirtualAddress;
    const size_t field = is64() ? 0x70 : 0x48, n = is64() ? 8 : 4;
    if (!at || at + field + 2 * n > mapped_.size()) return;
    u32 size;
    std::memcpy(&size, mapped_.data() + at, 4);
    if (size < field + 2 * n) return;
    auto slot = [&](size_t off) -> RVA {
        u64 v = 0;
        std::memcpy(&v, mapped_.data() + at + off, n);
        return v > origBase_ && v - origBase_ < mapped_.size() ? v - origBase_ : 0;
    };
    guardCheck_ = slot(field);
    guardCall_  = slot(field + n);

    const size_t flagsAt = field + 4 * n;
    u32 flags = 0;
    if (size >= flagsAt + 4 && at + flagsAt + 4 <= mapped_.size()) std::memcpy(&flags, mapped_.data() + at + flagsAt, 4);
    const u32 stride = 4 + (flags >> 28);
    auto table = [&](size_t off, u32 step, bool functions) {
        if (size < off + 2 * n || at + off + 2 * n > mapped_.size()) return;
        const RVA t = slot(off);
        u64 count = 0;
        std::memcpy(&count, mapped_.data() + at + off + n, n);
        if (t && count && count <= mapped_.size() && t + count * step <= mapped_.size())
            rvaTables_.push_back({static_cast<u32>(t), static_cast<u32>(count), step, functions});
    };
    if (!is64()) table(0x40, 4, true);
    table(field + 2 * n, stride, true);
    table(is64() ? 0xA0 : 0x68, stride, false);
    table(is64() ? 0xB0 : 0x70, stride, false);
    if (is64()) table(0x108, stride, false);
}

int Image::guardSlot(VA slot) const {
    if (format_ != Format::PE) return 0;
    if (!vaInImage(slot, 8)) return 0;
    const RVA r = vaToRVA(slot);
    if (guardCheck_ && r == guardCheck_) return 1;
    if (guardCall_ && r == guardCall_) return 2;
    if (!is64()) return 0;
    u64 v;
    std::memcpy(&v, mapped_.data() + r, 8);
    if (v <= origBase_ || v - origBase_ + 3 > mapped_.size()) return 0;
    const u8* p = mapped_.data() + (v - origBase_);
    return (p[0] == 0xFF && p[1] == 0xE0) || (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0xE0) ? 2 : 0;
}

}
