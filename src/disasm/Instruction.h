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
    VA       address = 0;
    u32      length  = 0;
    FlowKind flow    = FlowKind::Normal;

    VA   target         = 0;
    bool hasTarget      = false;
    bool targetIndirect = false;

    ZydisMnemonic            mnemonic = ZYDIS_MNEMONIC_INVALID;
    ZydisInstructionCategory category = ZYDIS_CATEGORY_INVALID;

    u8 bytes[ZYDIS_MAX_INSTRUCTION_LENGTH] = {0};

    bool valid()        const { return flow != FlowKind::Invalid && length != 0; }
    bool isCall()       const { return flow == FlowKind::Call; }
    bool isReturn()     const { return flow == FlowKind::Return; }
    bool isCondJump()   const { return flow == FlowKind::CondJump; }
    bool isUncondJump() const { return flow == FlowKind::Jump; }
    bool endsBlock()    const {
        return flow == FlowKind::Jump || flow == FlowKind::CondJump ||
               flow == FlowKind::Return || flow == FlowKind::Invalid;
    }
    VA fallthrough() const { return address + length; }
};

}
