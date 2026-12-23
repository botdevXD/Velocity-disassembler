#include "disasm/Disassembler.h"
#include <cstring>

namespace velocity_dism::disasm {

Disassembler::Disassembler(Bitness bits) : bitness_(bits) {
    if (bits == Bitness::Bits64)
        ZydisDecoderInit(&decoder_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    else
        ZydisDecoderInit(&decoder_, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);

    ZydisFormatterInit(&formatter_, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&formatter_, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT, ZYAN_FALSE);
    ZydisFormatterSetProperty(&formatter_, ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE,
                              ZYDIS_PADDING_DISABLED);
}

bool Disassembler::decode(VA va, const u8* data, size_t avail, Instruction& out) const {
    ZydisDecodedInstruction decoded;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    return decode(va, data, avail, out, decoded, operands);
}

bool Disassembler::decode(VA va, const u8* data, size_t avail, Instruction& out,
                          ZydisDecodedInstruction& decoded, ZydisDecodedOperand* operands) const {
    out = Instruction{};
    out.address = va;

    ZyanStatus st = ZydisDecoderDecodeFull(&decoder_, data, avail, &decoded, operands);
    if (!ZYAN_SUCCESS(st)) {
        out.flow   = FlowKind::Invalid;
        out.length = 0;
        return false;
    }

    out.length   = decoded.length;
    out.mnemonic = decoded.mnemonic;
    out.category = decoded.meta.category;
    size_t n = out.length < ZYDIS_MAX_INSTRUCTION_LENGTH ? out.length : ZYDIS_MAX_INSTRUCTION_LENGTH;
    std::memcpy(out.bytes, data, n);

    classify(decoded, operands, out);
    return true;
}

bool Disassembler::reDecode(const Instruction& insn, ZydisDecodedInstruction& decoded,
                            ZydisDecodedOperand* operands) const {
    if (insn.length == 0) return false;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder_, insn.bytes, insn.length,
                                               &decoded, operands));
}

void Disassembler::classify(const ZydisDecodedInstruction& insn,
                            const ZydisDecodedOperand* operands, Instruction& out) const {
    switch (insn.mnemonic) {
        case ZYDIS_MNEMONIC_CALL: out.flow = FlowKind::Call; break;
        case ZYDIS_MNEMONIC_JMP:  out.flow = FlowKind::Jump; break;
        case ZYDIS_MNEMONIC_RET:
        case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_IRETQ:
            out.flow = FlowKind::Return; break;
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_INT:
        case ZYDIS_MNEMONIC_UD2:
            out.flow = FlowKind::Interrupt; break;
        default:
            if (insn.meta.category == ZYDIS_CATEGORY_COND_BR)
                out.flow = FlowKind::CondJump;
            else
                out.flow = FlowKind::Normal;
            break;
    }

    if (out.flow == FlowKind::Call || out.flow == FlowKind::Jump ||
        out.flow == FlowKind::CondJump) {
        if (insn.operand_count_visible > 0) {
            const ZydisDecodedOperand& op = operands[0];
            if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 abs = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, out.address, &abs))) {
                    out.target    = abs;
                    out.hasTarget = true;
                }
            } else {
                out.targetIndirect = true;
            }
        }
    }
}

std::string Disassembler::format(const Instruction& insn) const {
    ZydisDecodedInstruction decoded;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!reDecode(insn, decoded, operands)) return "(bad)";

    char buf[256];
    if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
            &formatter_, &decoded, operands, decoded.operand_count_visible,
            buf, sizeof(buf), insn.address, nullptr))) {
        return buf;
    }
    return "(bad)";
}

}
