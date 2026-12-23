#pragma once
#include "core/Types.h"
#include <Zydis/Zydis.h>

namespace velocity_dism::disasm {

enum class FlowKind : u8 {
    Normal,
    Call,
    Jump,
    CondJump,
    Return,
    Interrupt,
    Invalid
};

struct Instruction {
    VA address = 0;
    VA target  = 0;

    ZydisMnemonic            mnemonic : 16 = ZYDIS_MNEMONIC_INVALID;
    ZydisInstructionCategory category : 16 = ZYDIS_CATEGORY_INVALID;

    u8       length         = 0;
    FlowKind flow           = FlowKind::Normal;
    bool     hasTarget      = false;
    bool     targetIndirect = false;

    u8 bytes[ZYDIS_MAX_INSTRUCTION_LENGTH] = {0};

    static constexpr u8 kAlways = 1, kNever = 2, kFake = 4;
    u8 way = 0;

    bool valid()        const { return flow != FlowKind::Invalid && length != 0; }
    bool isCall()       const { return flow == FlowKind::Call; }
    bool isReturn()     const { return flow == FlowKind::Return; }
    bool isCondJump()   const { return flow == FlowKind::CondJump; }
    bool alwaysJumps()  const { return (way & kAlways) != 0; }
    bool neverJumps()   const { return (way & kNever) != 0; }
    bool skipsNext()    const { return (way & (kAlways | kFake)) == (kAlways | kFake); }
    bool skipsTarget()  const { return (way & (kNever | kFake)) == (kNever | kFake); }
    bool isUncondJump() const { return flow == FlowKind::Jump; }
    bool endsBlock()    const {
        return flow == FlowKind::Jump || flow == FlowKind::CondJump ||
               flow == FlowKind::Return || flow == FlowKind::Invalid;
    }
    VA fallthrough() const { return address + length; }
};
static_assert(sizeof(Instruction) == 40);

}
