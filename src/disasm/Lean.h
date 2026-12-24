#pragma once
#include "core/Types.h"
#include <Zydis/Zydis.h>

namespace velocity_dism::disasm {

struct Lean {
    struct Meta {
        ZydisInstructionCategory category : 16;
        ZydisBranchType          branch_type : 16;
    };
    struct Disp {
        i64 value;
        u8  size, offset;
    };
    struct Imm {
        union { u64 u; i64 s; } value;
        bool is_signed, is_relative;
        u8   size, offset;
    };
    struct Raw {
        Disp disp;
        Imm  imm[1];
    };

    ZydisMnemonic mnemonic : 16;
    unsigned      length : 8;
    unsigned      opcode : 8;
    u8            operand_count, operand_count_visible, operand_width, address_width;
    Meta          meta;
    ZydisInstructionEncoding encoding;
    u64           attributes;
    const ZydisAccessedFlags* cpu_flags;
    Raw           raw;
};
static_assert(sizeof(void*) != 8 || sizeof(Lean) == 64);

struct LeanOperand {
    struct Reg { ZydisRegister value; };
    struct Mem {
        ZydisMemoryOperandType type : 8;
        unsigned      scale : 7;
        unsigned      displaced : 1;
        ZydisRegister segment : 16;
        ZydisRegister base : 16;
        ZydisRegister index : 16;
        struct { i64 value; } disp;
    };
    struct Imm {
        union { u64 u; i64 s; } value;
        bool is_signed, is_relative;
    };

    ZydisOperandType type : 8;
    unsigned         actions : 8;
    unsigned         size : 16;
    union {
        Reg reg;
        Mem mem;
        Imm imm;
    };
};
static_assert(sizeof(LeanOperand) == 24);

void lean(const ZydisDecodedInstruction& from, Lean& to);
void lean(const ZydisDecodedOperand& from, LeanOperand& to);

inline bool displaced(const ZydisDecodedOperand& o) { return o.mem.disp.has_displacement != 0; }
inline bool displaced(const LeanOperand& o) { return o.mem.displaced; }

}
