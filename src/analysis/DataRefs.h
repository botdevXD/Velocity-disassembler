#pragma once
#include "analysis/Program.h"
#include "image/Image.h"
#include <Zydis/Zydis.h>
#include <optional>

namespace velocity_dism::analysis {

inline std::optional<VA> memTarget(const Image& img, VA insnVA,
                                   const ZydisDecodedInstruction& d,
                                   const ZydisDecodedOperand& op) {
    const auto& m = op.mem;
    if (m.base == ZYDIS_REGISTER_RIP || m.base == ZYDIS_REGISTER_EIP)
        return insnVA + d.length + static_cast<u64>(m.disp.value);
    if (!m.disp.has_displacement || m.segment == ZYDIS_REGISTER_FS || m.segment == ZYDIS_REGISTER_GS)
        return std::nullopt;
    RVA at = img.vaToRVA(insnVA) + d.raw.disp.offset;
    if (!img.is64()) return img.absToVA(at, static_cast<u32>(m.disp.value), 4);
    if (m.base == ZYDIS_REGISTER_NONE && m.index == ZYDIS_REGISTER_NONE)
        return img.absToVA(at, static_cast<u64>(m.disp.value), 8);
    return std::nullopt;
}

inline std::optional<VA> immTarget(const Image& img, VA insnVA,
                                   const ZydisDecodedInstruction& d,
                                   const ZydisDecodedOperand& op) {
    if (op.imm.is_relative) return std::nullopt;
    RVA at = img.vaToRVA(insnVA) + d.raw.imm[0].offset;
    if (!img.is64() && d.raw.imm[0].size == 32)
        return img.absToVA(at, static_cast<u32>(op.imm.value.u), 4);
    if (img.is64() && d.raw.imm[0].size == 64)
        return img.absToVA(at, op.imm.value.u, 8);
    return std::nullopt;
}

inline u8 accessBit(int bits) {
    return bits == 8 ? kAcc1 : bits == 16 ? kAcc2 : bits == 32 ? kAcc4 : bits == 64 ? kAcc8
         : bits >= 128 ? kAcc16 : 0;
}

template <class F>
void forEachDataRef(const Image& img, VA insnVA, const ZydisDecodedInstruction& d,
                    const ZydisDecodedOperand* ops, F&& f) {
    for (int i = 0; i < d.operand_count_visible; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (auto va = memTarget(img, insnVA, d, op); va && img.vaInImage(*va))
                f(*va, op.mem.type == ZYDIS_MEMOP_TYPE_AGEN ? static_cast<u8>(kAccAddr)
                       : static_cast<u8>(accessBit(op.size) | (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ? kAccWrite : 0)));
        } else if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            if (auto va = immTarget(img, insnVA, d, op); va && img.vaInImage(*va))
                f(*va, static_cast<u8>(kAccAddr));
        }
    }
}

}
