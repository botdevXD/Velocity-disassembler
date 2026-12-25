#pragma once
#include "analysis/AsmPrinter.h"
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include <iosfwd>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::analysis {

class Listing {
public:
    explicit Listing(const Program& prog, ThreadPool* pool = nullptr);

    i64         rowCount() const { return rows_; }
    std::string row(i64 r) const;
    std::string markedRow(i64 r) const;
    i64         rowForVA(VA va) const;
    std::optional<VA> addressOf(i64 r) const;
    std::string textAt(VA va) const;
    i64         itemRow(VA va) const;
    static size_t textFrom(const std::string& row);

    struct RowInfo {
        u32  rva  = 0;
        u32  size = 0;
        const disasm::Instruction* insn = nullptr;
        bool item = false;
        bool number = false;
        bool explored = false;
        bool stray = false;
        u32  end = 0;
    };
    RowInfo info(i64 r) const;

    struct Moved {
        i64 row = 0, before = 0, after = 0;
        i64 at(i64 r) const { return r < row ? r : r >= row + before ? r + after - before : std::min(r, row + std::max<i64>(after, 1) - 1); }
    };
    std::optional<Moved> remake(RVA from, RVA to, ThreadPool* pool = nullptr);
    std::optional<Moved> labelled(VA va);
    size_t      memoryBytes() const;
    void        write(std::ostream& out, ThreadPool& pool) const;

private:
    enum class BlockKind : u8 { Section, Code, Data };
    enum class Item : u32 { Q, D, W, B, X, Str, WStr, Fill };

    struct Block {
        i64       row   = 0;
        u32       rva   = 0;
        u32       end   = 0;
        u32       index = 0;
        u32       count = 0;
        BlockKind kind  = BlockKind::Data;
    };

    using Part = std::vector<Block>;

    template <class Body>
    static void spread(ThreadPool* pool, size_t n, size_t step, Body&& body);
    void addFunctions(size_t from, size_t to, RVA at, RVA end, u32 section, Part& out) const;
    void addGap(RVA from, RVA to, u32 section, Part& out) const;
    RVA  addData(RVA from, RVA to, RVA stop, const Section& sec, std::vector<u32>& out, const std::vector<u32>* meet = nullptr) const;
    void addItems(ThreadPool* pool);
    void addPointed(u64 rva, std::vector<u32>& out) const;
    void addPointedInString(u64 from, u64 to, std::vector<u32>& out) const;
    void findPointed(ThreadPool* pool);
    std::string sectionRow(const Section& s, i64 r) const;
    std::string codeRow(const Function& fn, i64 r) const;
    std::string refsOf(const Function& fn, const BasicBlock& b) const;
    const Block* blockAt(i64 r) const;
    i64 findRow(VA va, bool heading) const;
    static std::pair<const BasicBlock*, i64> insnAt(const Function& fn, i64 r);
    std::string dataRow(const Block& b, i64 r) const;
    std::string dataText(const Block& b, i64 r) const;
    std::string prefix(VA va) const;
    std::string noteAt(VA va) const;
    std::string name(VA va) const;
    std::string ref(VA va) const;
    size_t itemSize(const Block& b, size_t i) const;
    void findRuntimeFunctions();
    bool isRuntimeFunction(u32 rva) const;
    bool inUnwindInfo(u32 rva) const;
    const Image::RvaTable* rvaTableAt(u32 rva) const;
    bool isCodeRva(u32 rva) const;
    std::string runtimeFunction(const u8* p) const;

    const Program&               prog_;
    AsmPrinter                   asm_;
    std::vector<const Function*> fns_;
    std::vector<Block>           blocks_;
    RawVector<u32>               items_;
    std::vector<u32>             unwind_;
    std::vector<u32>             parents_;
    std::vector<u32>             handlers_;
    std::vector<u32>             pointed_;
    u32                          rtFrom_ = 0, rtTo_ = 0;
    i64                          rows_ = 0;
};

}
