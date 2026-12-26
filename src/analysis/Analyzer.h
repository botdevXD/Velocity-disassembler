#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include "disasm/Disassembler.h"
#include <memory>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace velocity_dism::analysis {

struct AnalyzerStats {
    size_t   functions    = 0;
    size_t   instructions = 0;
    size_t   basicBlocks  = 0;
    size_t   rounds       = 0;
    size_t   classes      = 0;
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
    Analyzer(Program& prog, ThreadPool& pool);
    ~Analyzer();

    AnalyzerStats run();

private:
    class Marks {
    public:
        void reset(VA base, u64 size) { base_ = base; bits_.reset(size / 64 + 1); size_ = size; }
        bool has(VA va) const {
            const u64 at = va - base_;
            return at < size_ ? bits_[at >> 6] >> (at & 63) & 1 : !far_.empty() && far_.count(va) != 0;
        }
        bool add(VA va) {
            const u64 at = va - base_;
            if (at >= size_) return far_.insert(va).second;
            const u64 bit = 1ull << (at & 63);
            if (bits_[at >> 6] & bit) return false;
            bits_[at >> 6] |= bit;
            return true;
        }

    private:
        ZeroVector<u64> bits_;
        std::unordered_set<VA> far_;
        VA  base_ = 0;
        u64 size_ = 0;
    };

    struct Pass { VA from, to; u16 mask; };
    struct Item {
        u32 worker = 0;
        u32 fresh = 0, freshCount = 0;
        u32 data = 0, dataCount = 0;
        u32 ways = 0, waysCount = 0;
        u32 refs = 0, refsCount = 0;
        u32 passes = 0, passesCount = 0;
        u32 used = 0, usedCount = 0;
        u32 tails = 0, tailsCount = 0;
        u32 handed = 0, handedCount = 0;
        u32 goes = 0, path = 0, calls = 0, jumps = 0, assumed = 0;
        u32 low = 0, high = 0;
        u32 sites = 0, sitesCount = 0;
    };
    struct Site { u32 insn, target; };
    struct Seeds { std::vector<VA> list; Marks seen; };
    struct Worker;
    using Items = std::vector<std::pair<const FunctionMap::Entry*, std::vector<Item>>>;

    Seeds           startSeeds() const;
    std::vector<VA> collectSeeds(Seeds seeds, const std::vector<u32>& callees) const;
    void                     settle(Items& items);
    std::vector<const Item*> itemsOf(const Items& items);
    std::vector<VA> pointerSeeds(const Items& items);
    std::vector<VA> gapSeeds(bool first);
    std::vector<VA> sweep(bool first);
    std::vector<std::pair<RVA, RVA>> gaps_;
    bool            looksLikeCode(VA va, const disasm::Disassembler& dis, bool after = false) const;
    u32             ownerOf(u32 rva) const;
    bool            covered() const;
    void            keepRefs();
    void            label(Function& fn, size_t symbol) const;
    void            discover(std::vector<VA> batch, Items& items, AnalyzerStats& stats, bool again);
    void            findThrows();
    void            findExits(const std::vector<const Item*>& home);
    std::vector<VA> lastCalls() const;
    void            peek(std::vector<VA>& batch, Items& items);
    VA              slotOf(const disasm::Instruction& in, const disasm::Disassembler& dis) const;
    bool            endsItself(const disasm::Instruction* insns, size_t at, const disasm::Disassembler& dis) const;
    bool            findNoReturn(const std::vector<u32>& changed, size_t known, const Items& items);
    std::vector<u32> stale(bool jumps, const Items& items);
    std::vector<VA> rebuild(const std::vector<u32>& which, Items& items);
    void            findEmptyReturns(const std::vector<const Item*>& home);
    using Tails = std::vector<std::pair<VA, VA>>;
    void            countStackArgs();
    void            passStackArgs(Tails tails);
    void            spreadFacts(const std::vector<const Item*>& home);
    void            findHanded();
    std::pair<u16, u16> givenAt(const Function& f, size_t call, Worker& w) const;
    void            unixRanges() const;
    void            guardRanges();
    void            settleGuards();
    void            collectPdataSeeds(std::vector<VA>& seeds, Marks& seen) const;
    Item            analyzeOne(Function& fn, Worker& w);
    void            findBased(const Function& fn, Worker& w);
    void            findHidden(const Function& fn, Worker& w);
    void            touch(u32 rva);
    bool            isDead(VA va) const;

    struct Range { u32 begin, end, owner; };
    mutable std::vector<Range> ranges_;
    mutable std::unordered_map<VA, std::vector<VA>> extra_;
    std::unordered_map<u32, u32> anchors_;
    std::vector<Guarded>         anchored_;
    std::vector<VA>              cleanups_;
    std::unordered_set<VA>       deadSlots_, throwSlots_, selfSlots_, endSlots_;
    std::vector<VA>              throws_, exits_;
    std::vector<u32>             throwSites_;
    bool                         throwsKnown_ = false;
    std::unordered_set<VA>       atExit_;
    std::vector<u32>             writes_;
    Marks                        dead_;
    std::vector<u64>             deadPages_;
    std::vector<VA>              made_;
    VA                           leaver_ = 0;
    Program&    prog_;
    ThreadPool& pool_;
    Marks       known_;
    u64         reach_ = 0;
    bool        apart_ = true, retired_ = false, spread_ = false, settled_ = false;
    ZeroVector<u64> touched_;
    std::vector<std::unique_ptr<Worker>> workers_;
};

}
