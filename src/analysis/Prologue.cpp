#include "analysis/Prologue.h"
#include "disasm/Disassembler.h"
#include <algorithm>
#include <cstring>
#include <iterator>
#include <map>

namespace velocity_dism::analysis {

namespace {

enum class Kind : u8 { Unknown, Number, Stack, Frame, Start, Back, OldFrame };

struct Value {
    Kind kind = Kind::Unknown;
    i32  v = 0;
    bool operator<(const Value& o) const { return kind != o.kind ? kind < o.kind : v < o.v; }
};

int regOf(ZydisRegister r) { return r >= ZYDIS_REGISTER_EAX && r <= ZYDIS_REGISTER_EDI ? r - ZYDIS_REGISTER_EAX : -1; }

}

bool stackProbe(const Image& img, VA target) {
    const auto code = [&](VA va) { return img.isExecutableVA(va) && img.isExecutableVA(va + 24) ? img.ptrFromRVA(img.vaToRVA(va)) : nullptr; };
    const u8* p = code(target);
    if (p && p[0] == 0xE9) p = code(img.is64() ? target + 5 + static_cast<i64>(*reinterpret_cast<const i32*>(p + 1)) : static_cast<u32>(target + 5 + *reinterpret_cast<const i32*>(p + 1)));
    if (!p) return false;
    if (img.is64()) {
        static constexpr u8 kWide[] = {0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24, 0x4C, 0x89, 0x5C, 0x24, 0x08, 0x4D, 0x33, 0xDB};
        static constexpr u8 kGcc[] = {0x51, 0x50, 0x48, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x48, 0x8D, 0x4C, 0x24, 0x18, 0x72};
        return std::equal(std::begin(kWide), std::end(kWide), p) || std::equal(std::begin(kGcc), std::end(kGcc), p);
    }
    static constexpr u8 kNew[] = {0x51, 0x8D, 0x4C, 0x24, 0x04, 0x2B, 0xC8, 0x1B, 0xC0, 0xF7, 0xD0, 0x23, 0xC8};
    static constexpr u8 kAligned[] = {0x51, 0x8D, 0x4C, 0x24, 0x08, 0x2B, 0xC8, 0x83, 0xE1};
    static constexpr u8 kOld[] = {0x51, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x8D, 0x4C, 0x24, 0x08, 0x72};
    static constexpr u8 kOlder[] = {0x3D, 0x00, 0x10, 0x00, 0x00, 0x73, 0x0E, 0xF7, 0xD8, 0x03, 0xC4};
    const auto is = [&](const auto& bytes) { return std::equal(std::begin(bytes), std::end(bytes), p); };
    return is(kNew) || is(kAligned) || is(kOld) || is(kOlder);
}

bool stackCheck(const Image& img, VA target) {
    if (img.is64() || !img.vaInImage(target, 12)) return false;
    const u8* p = img.ptrFromVA(target);
    if (p[0] != 0x3B || p[1] != 0x0D) return false;
    p += 6;
    if (*p == 0xF2) ++p;
    if (*p != 0x75) return false;
    p += 2;
    return p[0] == 0xC3 || (p[0] == 0xF2 && p[1] == 0xC3);
}

static bool callsHelper(const Image& img, VA va) {
    if (!img.vaInImage(va, 16)) return false;
    const u8* p = img.ptrFromVA(va);
    const size_t at = p[0] == 0x6A && p[2] == 0x68 ? 7 : p[0] == 0x68 && p[5] == 0x68 ? 10 : 0;
    if (!at || p[at] != 0xE8) return false;
    i32 by;
    std::memcpy(&by, p + at + 1, 4);
    const VA helper = static_cast<u32>(va + at + 5 + static_cast<u32>(by));
    static constexpr u8 kLink[] = {0x64, 0xFF, 0x35, 0, 0, 0, 0};
    return img.vaInImage(helper, 12) && *img.ptrFromVA(helper) == 0x68 && !std::memcmp(img.ptrFromVA(helper) + 5, kLink, sizeof kLink);
}

bool startsFunction(const Image& img, VA va) {
    const u64 rva = img.vaToRVA(va);
    if (img.is64() || rva < 3 || !img.vaInImage(va, 5)) return false;
    const u8* const p = img.ptrFromVA(va);
    const bool hot = p[0] == 0x8B && p[1] == 0xFF && p[2] == 0x55 && p[3] == 0x8B && p[4] == 0xEC;
    const bool frame = hot || (p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5)));
    const u8* const before = img.imageData() + rva;
    const bool after = before[-1] == 0xCC || before[-1] == 0xC3 || (before[-3] == 0xC2 && !before[-1]);
    return frame ? hot || after || !(va & 15) : after && callsHelper(img, va);
}

bool followsPadding(const Image& img, VA va) {
    const u64 rva = img.vaToRVA(va);
    if (img.is64() || va & 15 || rva < 32 || !img.vaInImage(va, 5)) return false;
    const u8* const at = img.imageData() + rva;
    int n = 0;
    while (n < 15 && at[-1 - n] == 0xCC) ++n;
    const u8* const p = at - n;
    return n >= 2 && !(p[-2] == 0xEB && p[-1] == n);
}

std::optional<FrameEffect> frameEffect(const Image& img, const disasm::Instruction* first, const disasm::Instruction* call) {
    if (img.is64() || !call->hasTarget) return std::nullopt;
    const u8* at = img.ptrFromRVA(img.vaToRVA(call->target));
    if (!at || !img.isExecutableVA(call->target) || !img.isExecutableVA(call->target + 24)) return std::nullopt;
    const bool enters = at[0] == 0x68 || at[0] == 0x6A || at[0] == 0x50;
    if (!enters && !(at[0] == 0x8B && at[1] == 0x4D)) return std::nullopt;
    bool linked = false;
    for (int i = 0; i < 16 && !linked; ++i) linked = at[i] == 0x64;
    if (!linked) return std::nullopt;

    static const disasm::Disassembler dis(Bitness::Bits32);
    ZydisDecodedInstruction d;
    ZydisDecodedOperand     o[ZYDIS_MAX_OPERAND_COUNT];
    Value regs[8];
    std::map<Value, Value> mem;
    regs[4] = {Kind::Stack, -4};
    regs[5] = {enters ? Kind::Start : Kind::Frame, 0};
    mem[regs[4]] = {Kind::Back, 0};
    if (!enters) mem[regs[5]] = {Kind::OldFrame, 0};
    int pushed = 0;
    for (const disasm::Instruction* p = call; enters && p > first && call - p < 4;) {
        --p;
        if (!dis.reDecode(*p, d, o)) break;
        if (d.mnemonic == ZYDIS_MNEMONIC_PUSH) mem[{Kind::Stack, 4 * pushed++}] = o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? Value{Kind::Number, (i32)o[0].imm.value.s} : Value{};
        else if (d.mnemonic != ZYDIS_MNEMONIC_MOV || o[0].type != ZYDIS_OPERAND_TYPE_REGISTER) break;
    }

    const auto place = [&](const ZydisDecodedOperand& m) -> Value {
        const int base = regOf(m.mem.base);
        if (m.mem.segment == ZYDIS_REGISTER_FS || base < 0 || m.mem.index != ZYDIS_REGISTER_NONE || (regs[base].kind != Kind::Stack && regs[base].kind != Kind::Frame)) return {};
        return {regs[base].kind, regs[base].v + (i32)m.mem.disp.value};
    };
    const auto load = [&](const Value& where) { const auto it = where.kind == Kind::Unknown ? mem.end() : mem.find(where); return it == mem.end() ? Value{} : it->second; };
    const auto read = [&](const ZydisDecodedOperand& x) -> Value {
        if (x.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return {Kind::Number, (i32)x.imm.value.s};
        if (x.type == ZYDIS_OPERAND_TYPE_REGISTER) { const int r = regOf(x.reg.value); return r >= 0 ? regs[r] : Value{}; }
        return x.type == ZYDIS_OPERAND_TYPE_MEMORY ? load(place(x)) : Value{};
    };
    const auto write = [&](const ZydisDecodedOperand& x, const Value& v) {
        if (x.type == ZYDIS_OPERAND_TYPE_REGISTER) { if (const int r = regOf(x.reg.value); r >= 0) regs[r] = v; }
        else if (x.type == ZYDIS_OPERAND_TYPE_MEMORY) if (const Value where = place(x); where.kind != Kind::Unknown) mem[where] = v;
    };

    VA va = call->target;
    for (int n = 0; n < 48; ++n) {
        const u8* p = img.ptrFromRVA(img.vaToRVA(va));
        disasm::Instruction raw;
        if (!p || !img.isExecutableVA(va + 15) || !dis.decode(va, p, 15, raw, d, o)) return std::nullopt;
        va += raw.length;
        switch (d.mnemonic) {
            case ZYDIS_MNEMONIC_PUSH: { const Value v = read(o[0]); regs[4].v -= 4; mem[regs[4]] = v; break; }
            case ZYDIS_MNEMONIC_POP: { const Value v = load(regs[4]); regs[4].v += 4; write(o[0], v); break; }
            case ZYDIS_MNEMONIC_MOV: write(o[0], read(o[1])); break;
            case ZYDIS_MNEMONIC_LEA: write(o[0], place(o[1])); break;
            case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: {
                Value a = read(o[0]);
                const Value b = read(o[1]);
                if (b.kind == Kind::Number && a.kind != Kind::Unknown) a.v += d.mnemonic == ZYDIS_MNEMONIC_ADD ? b.v : -b.v; else a = {};
                write(o[0], a);
                break;
            }
            case ZYDIS_MNEMONIC_XOR: write(o[0], {}); break;
            case ZYDIS_MNEMONIC_NOP: break;
            case ZYDIS_MNEMONIC_RET: {
                if (d.operand_count_visible || load(regs[4]).kind != Kind::Back) return std::nullopt;
                regs[4].v += 4;
                FrameEffect e;
                e.enters = enters;
                e.stack = regs[4].v;
                if (!enters) return regs[4].kind == Kind::Frame && regs[5].kind == Kind::OldFrame ? std::optional(e) : std::nullopt;
                if (regs[4].kind != Kind::Stack || regs[5].kind != Kind::Stack || load(regs[5]).kind != Kind::Start || e.stack < -0x100000) return std::nullopt;
                e.frame = regs[5].v;
                for (const i32 slot : {-0x10, -0x18})
                    if (const Value s = load({Kind::Stack, e.frame + slot}); s.kind == Kind::Stack && !e.slot) { e.slot = slot; e.saved = s.v; }
                return e;
            }
            default: return std::nullopt;
        }
        if (regs[4].kind != Kind::Stack && regs[4].kind != Kind::Frame) return std::nullopt;
    }
    return std::nullopt;
}

}
