#pragma once
#include "core/Types.h"
#include "disasm/Instruction.h"
#include <string>

namespace velocity_dism::disasm {

class Disassembler {
public:
    explicit Disassembler(Bitness bits);

    Bitness bitness() const { return bitness_; }

    bool decode(VA va, const u8* data, size_t avail, Instruction& out) const;

    bool decode(VA va, const u8* data, size_t avail, Instruction& out,
                ZydisDecodedInstruction& decoded, ZydisDecodedOperand* operands) const;

    bool reDecode(const Instruction& insn, ZydisDecodedInstruction& decoded,
                  ZydisDecodedOperand* operands) const;

    std::string format(const Instruction& insn) const;

private:
    void classify(const ZydisDecodedInstruction& decoded,
                  const ZydisDecodedOperand* operands, Instruction& out) const;

    Bitness         bitness_;
    ZydisDecoder    decoder_;
    ZydisFormatter  formatter_;
};

}
