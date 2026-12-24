#include "disasm/Shapes.h"
#include <array>

namespace velocity_dism::disasm {

namespace {

enum : u8 { kBad, kPlain, kByte, kWord, kSized, kWide, kOffset, kNear, kFar, kGroup, kPrefix, kKind = 15, kModrm = 16 };

using Map = std::array<u8, 256>;

constexpr Map oneByte(bool x64) {
    Map m{};
    const auto fill = [&](int from, int to, int what) { for (int i = from; i <= to; ++i) m[static_cast<size_t>(i)] = static_cast<u8>(what); };
    for (int row = 0; row < 0x40; row += 8) {
        fill(row, row + 3, kModrm | kPlain);
        fill(row + 4, row + 4, kByte);
        fill(row + 5, row + 5, kSized);
        if (!x64) fill(row + 6, row + 7, kPlain);
    }
    fill(0x0F, 0x0F, kBad);
    for (const int p : {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0xF0, 0xF2, 0xF3}) fill(p, p, kPrefix);
    if (!x64) { fill(0x40, 0x4F, kPlain); fill(0x60, 0x61, kPlain); fill(0x82, 0x82, kModrm | kByte); fill(0xCE, 0xCE, kPlain); }
    fill(0x50, 0x5F, kPlain);
    fill(0x63, 0x63, kModrm | kPlain);
    fill(0x68, 0x68, kSized);
    fill(0x69, 0x69, kModrm | kSized);
    fill(0x6A, 0x6A, kByte);
    fill(0x6B, 0x6B, kModrm | kByte);
    fill(0x6C, 0x6F, kPlain);
    fill(0x70, 0x7F, kNear);
    fill(0x80, 0x80, kModrm | kByte);
    fill(0x81, 0x81, kModrm | kSized);
    fill(0x83, 0x83, kModrm | kByte);
    fill(0x84, 0x8E, kModrm | kPlain);
    fill(0x90, 0x99, kPlain);
    fill(0x9B, 0x9F, kPlain);
    fill(0xA0, 0xA3, kOffset);
    fill(0xA4, 0xA7, kPlain);
    fill(0xA8, 0xA8, kByte);
    fill(0xA9, 0xA9, kSized);
    fill(0xAA, 0xAF, kPlain);
    fill(0xB0, 0xB7, kByte);
    fill(0xB8, 0xBF, kWide);
    fill(0xC0, 0xC1, kModrm | kByte);
    fill(0xC2, 0xC2, kWord);
    fill(0xC3, 0xC3, kPlain);
    fill(0xC6, 0xC6, kModrm | kByte);
    fill(0xC7, 0xC7, kModrm | kSized);
    fill(0xC9, 0xC9, kPlain);
    fill(0xCA, 0xCA, kWord);
    fill(0xCB, 0xCC, kPlain);
    fill(0xCD, 0xCD, kByte);
    fill(0xCF, 0xCF, kPlain);
    fill(0xD0, 0xD3, kModrm | kPlain);
    fill(0xD7, 0xD7, kPlain);
    fill(0xD8, 0xDF, kModrm | kPlain);
    fill(0xE0, 0xE3, kNear);
    fill(0xE4, 0xE7, kByte);
    fill(0xE8, 0xE9, kFar);
    fill(0xEB, 0xEB, kNear);
    fill(0xEC, 0xEF, kPlain);
    fill(0xF1, 0xF1, kPlain);
    fill(0xF4, 0xF5, kPlain);
    fill(0xF6, 0xF7, kModrm | kGroup);
    fill(0xF8, 0xFD, kPlain);
    fill(0xFE, 0xFF, kModrm | kPlain);
    return m;
}

constexpr Map twoByte() {
    Map m{};
    const auto fill = [&](int from, int to, int what) { for (int i = from; i <= to; ++i) m[static_cast<size_t>(i)] = static_cast<u8>(what); };
    fill(0x00, 0x03, kModrm | kPlain);
    fill(0x05, 0x09, kPlain);
    fill(0x0B, 0x0B, kPlain);
    fill(0x0D, 0x0D, kModrm | kPlain);
    fill(0x10, 0x1F, kModrm | kPlain);
    fill(0x28, 0x2F, kModrm | kPlain);
    fill(0x30, 0x35, kPlain);
    fill(0x40, 0x6F, kModrm | kPlain);
    fill(0x70, 0x73, kModrm | kByte);
    fill(0x74, 0x76, kModrm | kPlain);
    fill(0x77, 0x77, kPlain);
    fill(0x7C, 0x7F, kModrm | kPlain);
    fill(0x80, 0x8F, kFar);
    fill(0x90, 0x9F, kModrm | kPlain);
    fill(0xA0, 0xA2, kPlain);
    fill(0xA3, 0xA3, kModrm | kPlain);
    fill(0xA4, 0xA4, kModrm | kByte);
    fill(0xA5, 0xA5, kModrm | kPlain);
    fill(0xA8, 0xAA, kPlain);
    fill(0xAB, 0xAB, kModrm | kPlain);
    fill(0xAC, 0xAC, kModrm | kByte);
    fill(0xAD, 0xB9, kModrm | kPlain);
    fill(0xBA, 0xBA, kModrm | kByte);
    fill(0xBB, 0xC1, kModrm | kPlain);
    fill(0xC2, 0xC2, kModrm | kByte);
    fill(0xC3, 0xC3, kModrm | kPlain);
    fill(0xC4, 0xC6, kModrm | kByte);
    fill(0xC7, 0xC7, kModrm | kPlain);
    fill(0xC8, 0xCF, kPlain);
    fill(0xD0, 0xFF, kModrm | kPlain);
    return m;
}

constexpr Map kOne[2] = {oneByte(false), oneByte(true)};
constexpr Map kTwo = twoByte();

}

const u64 kFirstBytes[16][2] = {
    {0, 0}, {0xFF, 0}, {0xFFFF, 0}, {0xFFFFFF, 0}, {0xFFFFFFFF, 0}, {0xFFFFFFFFFF, 0}, {0xFFFFFFFFFFFF, 0}, {0xFFFFFFFFFFFFFF, 0},
    {~0ull, 0}, {~0ull, 0xFF}, {~0ull, 0xFFFF}, {~0ull, 0xFFFFFF}, {~0ull, 0xFFFFFFFF}, {~0ull, 0xFFFFFFFFFF}, {~0ull, 0xFFFFFFFFFFFF}, {~0ull, 0xFFFFFFFFFFFFFF},
};

void lean(const ZydisDecodedInstruction& from, Lean& to) {
    to.mnemonic = from.mnemonic;
    to.length = from.length;
    to.opcode = from.opcode;
    to.operand_count = from.operand_count;
    to.operand_count_visible = from.operand_count_visible;
    to.operand_width = from.operand_width;
    to.address_width = from.address_width;
    to.meta = {from.meta.category, from.meta.branch_type};
    to.encoding = from.encoding;
    to.attributes = from.attributes;
    to.cpu_flags = from.cpu_flags;
    to.raw.disp = {from.raw.disp.value, from.raw.disp.size, from.raw.disp.offset};
    const auto& imm = from.raw.imm[0];
    to.raw.imm[0] = {{imm.value.u}, imm.is_signed != 0, imm.is_relative != 0, imm.size, imm.offset};
}

void lean(const ZydisDecodedOperand& from, LeanOperand& to) {
    std::memset(&to, 0, sizeof to);
    to.type = from.type;
    to.actions = from.actions;
    to.size = from.size;
    switch (from.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: to.reg = {from.reg.value}; break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            to.mem = {from.mem.type, from.mem.scale, from.mem.disp.has_displacement != 0, from.mem.segment, from.mem.base, from.mem.index, {from.mem.disp.value}};
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: to.imm = {{from.imm.value.u}, from.imm.is_signed != 0, from.imm.is_relative != 0}; break;
        default: break;
    }
}

Head headOf(const u8* code, bool x64) {
    const Map& one = kOne[x64];
    size_t i = 0;
    bool half = false, wide = false;
    for (; one[code[i]] == kPrefix; ++i) {
        if (i == 3) return {};
        half |= code[i] == 0x66;
    }
    if (x64 && (code[i] & 0xF0) == 0x40) wide = code[i++] & 8;
    u8 op = code[i++], what;
    if (op != 0x0F) what = one[op];
    else {
        op = code[i++];
        if (op == 0x38) { ++i; what = kModrm | kPlain; }
        else if (op == 0x3A) { ++i; what = kModrm | kByte; }
        else what = kTwo[op];
    }
    Head h;
    int kind = what & kKind;
    if (what & kModrm) {
        const u8 m = code[i++], mode = m >> 6, rm = m & 7;
        if (mode != 3) {
            const bool none = rm == 4 ? (code[i++] & 7) == 5 : rm == 5;
            h.disp = mode == 1 ? 1 : mode == 2 || none ? 4 : 0;
        }
        if (kind == kGroup) kind = m & 0x30 ? kPlain : op == 0xF6 ? kByte : kSized;
    }
    switch (kind) {
        case kPlain:  break;
        case kByte:   h.imm = 1; break;
        case kWord:   h.imm = 2; break;
        case kSized:  h.imm = half && !wide ? 2 : 4; break;
        case kWide:   h.imm = wide ? 8 : half ? 2 : 4; break;
        case kOffset: h.disp = x64 ? 8 : 4; break;
        case kNear:   if (half) return {}; h.imm = 1; break;
        case kFar:    if (half) return {}; h.imm = 4; break;
        default:      return {};
    }
    if (i > 7) return {};
    h.length = static_cast<u8>(i);
    return h;
}

bool fieldsOf(Head head, const ZydisDecodedInstruction& d, const ZydisDecodedOperand* operands, Fields& out) {
    const auto& raw = d.raw;
    if (d.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY || d.length != head.length + head.disp + head.imm || raw.imm[1].size) return false;
    if (raw.disp.size != head.disp * 8 || (head.disp && raw.disp.offset != head.length)) return false;
    if (raw.imm[0].size != head.imm * 8 || (head.imm && raw.imm[0].offset != head.length + head.disp)) return false;
    out = {};
    out.head = head;
    out.isSigned = raw.imm[0].is_signed;
    for (u8 i = 0; i < d.operand_count; ++i) {
        const ZydisDecodedOperand& o = operands[i];
        if (o.type == ZYDIS_OPERAND_TYPE_POINTER) return false;
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.disp.has_displacement) {
            if (!head.disp || out.dispAt != Fields::kNone || o.mem.disp.value != raw.disp.value) return false;
            out.dispAt = i;
        }
        if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && head.imm) {
            if (out.immAt != Fields::kNone || o.imm.value.u != raw.imm[0].value.u) return false;
            out.immAt = i;
        }
    }
    return true;
}

}
