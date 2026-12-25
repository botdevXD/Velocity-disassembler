#pragma once
#include "core/Raw.h"
#include "core/ThreadPool.h"
#include "core/Types.h"
#include "pe/PEFormat.h"
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <unordered_map>
#include <vector>

namespace velocity_dism {

enum class Format : u8 { PE, MachO, Elf };

struct Section {
    std::string name;
    RVA  rva          = 0;
    u32  virtualSize  = 0;
    u32  rawSize      = 0;
    u32  characteristics = 0;
    bool executable   = false;
    bool readable     = false;
    bool writable     = false;
    bool code         = false;
};

struct ImportedSymbol {
    std::string dll;
    std::string name;
    u16  ordinal   = 0;
    bool byOrdinal = false;
    VA   iatVA     = 0;
};

struct ExportedSymbol {
    std::string name;
    u32  ordinal = 0;
    VA   va      = 0;
    std::string forwarder;
    bool isForwarder = false;
};

using FileBytes = RawVector<u8>;

FileBytes readFile(const std::string& path, std::string& err, ThreadPool* pool = nullptr);

class Image {
public:
    static std::unique_ptr<Image> load(const std::string& path, std::string& err);
    static std::unique_ptr<Image> fromBytes(std::span<const u8> raw, const std::string& path, std::string& err, ThreadPool* pool = nullptr);

    Format  format()      const { return format_; }
    bool    isUnix()        const { return format_ != Format::PE; }
    bool    sysv()        const { return isUnix() && is64(); }
    bool    underscored() const { return format_ == Format::MachO; }
    const char* kind()    const;
    Bitness bitness()     const { return bitness_; }
    bool    is64()        const { return bitness_ == Bitness::Bits64; }
    VA      imageBase()   const { return imageBase_; }
    VA      entryPoint()  const { return entryRVA_ ? imageBase_ + entryRVA_ : 0; }
    RVA     entryRVA()    const { return entryRVA_; }
    u16     machine()     const { return machine_; }
    u16     subsystem()   const { return subsystem_; }
    bool    isDll()       const { return (characteristics_ & 0x2000) != 0; }
    u32     sizeOfImage() const { return sizeOfImage_; }
    const std::string& path() const { return path_; }
    void setImageBase(VA newBase);

    std::optional<VA> absToVA(RVA at, u64 raw, int size) const;

    u64 storedAddress(VA va) const { return va - imageBase_ + origBase_; }
    const std::vector<u32>& relocs() const { return relocs_; }
    bool exactPointers() const { return !loose_ && !relocs_.empty(); }
    bool lowAddresses() const { return loose_ && is64() && imageBase_ >= 0x10000 && imageBase_ + mapped_.size() < 0x80000000ull; }

    struct RvaTable {
        u32  rva = 0, count = 0, stride = 4;
        bool functions = false;
        u32  end() const { return rva + count * stride; }
    };
    const std::vector<RvaTable>& rvaTables() const { return rvaTables_; }

    int guardSlot(VA slot) const;

    const std::vector<Section>&        sections() const { return sections_; }
    const std::vector<ImportedSymbol>& imports()  const { return imports_;  }
    const std::vector<ExportedSymbol>& exports()  const { return exports_;  }
    const pe::DataDirectory& directory(int i) const { return dirs_[i]; }

    const u8* imageData() const { return mapped_.data(); }
    size_t    imageSize() const { return mapped_.size(); }

    bool      vaInImage(VA va, size_t n = 1) const;
    const u8* ptrFromVA(VA va) const;
    const u8* ptrFromRVA(RVA rva) const;
    bool      readBytes(VA va, void* out, size_t n) const;
    int       signLane(VA mask, bool flips) const;

    template <class T>
    std::optional<T> read(VA va) const {
        T v{};
        if (!readBytes(va, &v, sizeof(T))) return std::nullopt;
        return v;
    }

    const Section* sectionForVA(VA va) const;
    bool isExecutableVA(VA va) const;
    bool isCodeSection(VA va) const;

    RVA vaToRVA(VA va) const { return va - imageBase_; }
    VA  rvaToVA(RVA rva) const { return imageBase_ + rva; }

    const char* symbolForVA(VA va) const;
    void setSize(u32 rva, u32 size) { sizes_[rva] = size; }
    u32  sizeAt(VA va) const { const auto it = sizes_.find(static_cast<u32>(va - imageBase_)); return it == sizes_.end() ? 0 : it->second; }
    struct Symbol { u32 rva = 0; const char* name = nullptr; };
    size_t symbolCount() const { return syms_.size(); }
    size_t symbolFrom(u32 rva) const;
    u32    symbolRva(size_t i) const { return syms_[i].rva; }
    Symbol symbol(size_t i) const { return {syms_[i].rva, pool_.data() + syms_[i].name}; }
    std::optional<VA> symbolNamed(const std::string& name) const;
    void addSymbols(const std::vector<std::pair<u32, std::string>>& add, bool replace);
    u64  symbolsId() const { return symbolsId_; }

    const std::vector<u32>& functionStarts() const { return starts_; }
    void addFunctionStarts(const std::vector<u32>& more);
    const char* importAt(VA va, u32* addend = nullptr) const;
    std::optional<VA> slotValue(VA va) const;
    bool isExtern(VA va) const { return va - imageBase_ >= externs_.first && va - imageBase_ < externs_.second; }
    const std::vector<std::pair<u32, u32>>& landingPads() const { return pads_; }
    const std::vector<std::pair<u32, u32>>& exceptionTables() const { return tables_; }

    const std::vector<std::pair<u32, u32>>& functionRanges() const { return ranges_; }
    const std::vector<std::pair<u32, u32>>& pieces() const { return pieces_; }
    struct Stub { u32 start = 0, jump = 0, slot = 0, inner = 0; };
    const Stub* stubAt(VA jump) const;
    u32 got() const { return got_; }
    int pcThunk(VA function) const;

    struct Based { u32 at = 0, to = 0; bool index = false; };
    const Based* basedAt(VA insn) const;
    bool hasBased() const { return !based_.empty(); }
    void setBased(std::vector<Based> sorted) { based_ = std::move(sorted); }

private:
    bool parse(std::string& err, ThreadPool* pool);
    bool parseMachO(std::string& err);
    bool parseElf(std::string& err);
    friend struct MachOReader;
    friend struct ElfReader;
    void buildMappedImage(ThreadPool* pool);
    void parseImports();
    void parseExports();
    void parseRelocs();
    void parseLoadConfig();
    std::string cstrAtRVA(RVA rva) const;

    std::string      path_;
    std::span<const u8> raw_;
    RawVector<u8>    mapped_;

    Format  format_        = Format::PE;
    Bitness bitness_       = Bitness::Bits64;
    VA      imageBase_     = 0;
    VA      origBase_      = 0;
    RVA     entryRVA_      = 0;
    u16     machine_       = 0;
    u16     subsystem_     = 0;
    u16     characteristics_ = 0;
    u32     sizeOfImage_   = 0;
    u32     sizeOfHeaders_ = 0;
    u32     fileHdrOffset_ = 0;
    u16     numSections_   = 0;
    pe::DataDirectory dirs_[pe::kNumDirectoryEntries]{};

    RVA guardCheck_ = 0, guardCall_ = 0;
    std::vector<RvaTable> rvaTables_;
    std::vector<u32>            relocs_;
    std::vector<Section>        sections_;
    std::vector<ImportedSymbol> imports_;
    std::vector<ExportedSymbol> exports_;

    struct Sym { u32 rva, name; };
    std::vector<Sym>  syms_;
    std::unordered_map<u32, u32> sizes_;
    std::vector<char> pool_;
    u64               symbolsId_ = 0;
    std::vector<u32>  starts_;
    std::vector<std::pair<u32, u32>> pads_, tables_;
    std::pair<u32, u32> externs_{};
    std::vector<std::pair<u32, u32>> ranges_, pieces_;
    std::vector<Stub> stubs_;
    std::vector<Based> based_;
    u32  got_ = 0;
    bool loose_ = false;
    int codeSection_ = -1;
};

}
