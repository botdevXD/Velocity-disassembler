#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include "disasm/Disassembler.h"
#include <unordered_set>
#include <unordered_map>
#include <vector>

namespace velocity_dism::analysis {

struct AnalyzerStats {
    size_t   functions    = 0;
    size_t   instructions = 0;
    size_t   basicBlocks  = 0;
    size_t   rounds       = 0;
    double   seconds      = 0;
    unsigned threads      = 0;
};

struct RaxWay {
    enum : u8 { kTested = 1, kRead = 2, kStored = 4, kNothing = 8,
                kBehind = 16 };
    VA callee = 0;
    u8 how = 0;
    bool operator==(const RaxWay& o) const { return callee == o.callee && how == o.how; }
};

class Analyzer {
public:
    Analyzer(Program& prog, ThreadPool& pool) : prog_(prog), pool_(pool) {}

    AnalyzerStats run();

private:
    struct FnResult {
        Function          fn;
        std::vector<VA>   calls;
        std::vector<XrefRec> xrefs;
        std::vector<DataItem> data;
        std::vector<std::pair<VA, u16>> passes;
        std::vector<RaxWay> ways;
        std::vector<VA>   used;
        bool              ok = false;
    };

    std::vector<VA> collectSeeds() const;
    std::vector<VA> pointerSeeds(const std::vector<DataItem>& refs,
                                 const std::unordered_set<VA>& known);
    std::vector<VA> gapSeeds(const std::vector<DataItem>& refs, const std::unordered_set<VA>& known) const;
    bool            looksLikeCode(VA va, const disasm::Disassembler& dis) const;
    u32             ownerOf(u32 rva) const;
    static void     sortXrefs(std::vector<XrefRec>& x, u32 imageSize, ThreadPool& pool);
    void            findNoReturn();
    void            findEmptyReturns(const std::unordered_map<VA, std::vector<RaxWay>>& ways, std::vector<VA>& used);
    void            countStackArgs();
    struct Pass { VA from, to; u16 mask; };
    void            spreadFacts(const std::vector<Pass>& passes);
    void            machoRanges() const;
    void            collectPdataSeeds(std::vector<VA>& seeds,
                                      std::unordered_set<VA>& seen) const;
    FnResult        analyzeOne(VA entry,
                               const std::unordered_set<VA>& funcStarts) const;

    struct Range { u32 begin, end, owner; };
    mutable std::vector<Range> ranges_;
    mutable std::unordered_map<VA, std::vector<VA>> extra_;
    Program&    prog_;
    ThreadPool& pool_;
};

}
