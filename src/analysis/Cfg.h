#pragma once
#include "core/Types.h"
#include "disasm/Instruction.h"
#include <cstddef>
#include <string>
#include <unordered_map>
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
    VA     start     = 0;
    VA     end       = 0;
    size_t firstInsn = 0;
    size_t insnCount = 0;
    disasm::FlowKind term = disasm::FlowKind::Normal;

    std::vector<VA> succs;
    std::vector<VA> preds;
};

struct SwitchTable {
    VA            jmp   = 0;
    VA            idxAt = 0;
    ZydisRegister idxReg = ZYDIS_REGISTER_NONE;
    std::vector<std::pair<u32, VA>> cases;
};

struct Function {
    VA          entry = 0;
    VA          end   = 0;
    std::string name;

    std::vector<disasm::Instruction> insns;
    std::vector<BasicBlock>          blocks;
    std::unordered_map<VA, size_t>   blockAt;

    std::vector<VA> callees;
    bool hasUnresolvedIndirect = false;
    bool thunk = false;
    bool noreturn = false;
    bool emptyRax = false;
    bool bareRax = false;
    VA   slot = 0;

    std::vector<SwitchTable> switches;

    const SwitchTable* switchAt(VA jmp) const {
        for (const auto& s : switches) if (s.jmp == jmp) return &s;
        return nullptr;
    }

    u16 argMask = 0;
    u16 argPass = 0;
    u32 clobbers = 0;
    int fixedArgs = -1;
    u8 stackArgs = 0;
    u16 retPop = 0;

    const BasicBlock* block(VA start) const {
        auto it = blockAt.find(start);
        return it == blockAt.end() ? nullptr : &blocks[it->second];
    }
    size_t instructionCount() const { return insns.size(); }
};

}
