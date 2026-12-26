#pragma once
#include "core/Types.h"
#include "disasm/Instruction.h"
#include <algorithm>
#include <cstddef>
#include <span>
#include <string>
#include <vector>

namespace velocity_dism::analysis {

enum class XrefKind : u8 { Call, Jump, Branch, Offset, Read, Write };

inline const char* xrefLetter(XrefKind k) {
    switch (k) {
        case XrefKind::Call:   return "p";
        case XrefKind::Read:   return "r";
        case XrefKind::Write:  return "w";
        case XrefKind::Offset: return "o";
        default:               return "j";
    }
}

struct Xref {
    VA       from = 0;
    VA       to   = 0;
    XrefKind kind = XrefKind::Call;
};

struct XrefRec {
    u32      to   = 0;
    u32      from = 0;
    XrefKind kind = XrefKind::Call;
};

struct BasicBlock {
    VA  start     = 0;
    VA  end       = 0;
    u32 firstInsn = 0;
    u32 insnCount = 0;
    disasm::FlowKind term = disasm::FlowKind::Normal;
    bool label  = false;
    u32  labels = 0;

    std::span<VA> succs;
    std::span<VA> preds;
};

struct SwitchTable {
    VA            jmp   = 0;
    VA            idxAt = 0;
    ZydisRegister idxReg = ZYDIS_REGISTER_NONE;
    bool          wide  = false;
    std::vector<std::pair<u32, VA>> cases;
};

struct Function {
    VA entry = 0;
    VA end   = 0;
    std::span<VA>         callees;
    std::span<BasicBlock> blocks;

    bool hasUnresolvedIndirect = false;
    bool cut = false;
    bool thunk = false;
    bool noreturn = false;
    bool emptyRax = false;
    bool funclet  = false;
    bool bareRax = false;
    bool returns = false;
    bool leads   = false;
    u16  argMask = 0;

    std::span<disasm::Instruction> insns;
    VA          slot = 0;
    std::string name;
    std::vector<SwitchTable> switches;

    const disasm::Instruction& jump() const { return insns.back(); }
    const SwitchTable* switchAt(VA jmp) const {
        for (const auto& s : switches) if (s.jmp == jmp) return &s;
        return nullptr;
    }

    u16 argPass = 0;
    u32 inMask = 0;
    u32 outMask = 0;
    u32 savedMask = 0;
    u32 clobbers = 0;
    int fixedArgs = -1;
    u8 stackArgs = 0;
    u8 floatRet = 0;
    u16 retPop = 0;

    static constexpr size_t kNoBlock = ~size_t(0);

    size_t blockIndex(VA start) const {
        const auto it = std::lower_bound(blocks.begin(), blocks.end(), start, [](const BasicBlock& b, VA v) { return b.start < v; });
        return it != blocks.end() && it->start == start ? static_cast<size_t>(it - blocks.begin()) : kNoBlock;
    }
    const BasicBlock* block(VA start) const {
        const size_t i = blockIndex(start);
        return i == kNoBlock ? nullptr : &blocks[i];
    }
    size_t instructionCount() const { return insns.size(); }
    size_t labelCount() const { return blocks.empty() ? 0 : blocks.back().labels + blocks.back().label; }
};

}
