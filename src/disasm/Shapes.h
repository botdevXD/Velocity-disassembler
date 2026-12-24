#pragma once
#include "disasm/Disassembler.h"
#include "disasm/Lean.h"
#include <cstddef>
#include <cstring>
#include <vector>

namespace velocity_dism::disasm {

struct Head { u8 length = 0, disp = 0, imm = 0; };
Head headOf(const u8* code, bool x64);

struct Fields {
    static constexpr u8 kNone = 0xFF;
    Head head;
    u8   dispAt = kNone, immAt = kNone;
    bool isSigned = false;
};
bool fieldsOf(Head head, const ZydisDecodedInstruction& d, const ZydisDecodedOperand* operands, Fields& out);

extern const u64 kFirstBytes[16][2];

template <class Extra>
class Shapes {
public:
    struct Shape {
        const Lean*        d = nullptr;
        const LeanOperand* operands = nullptr;
        Extra*             extra = nullptr;
        bool               fresh = false;
        explicit operator bool() const { return d != nullptr; }
    };

    explicit Shapes(const Disassembler& dis) : dis_(dis), x64_(dis.bitness() == Bitness::Bits64), cells_(kCells) {}

    Shape decode(VA va, const u8* code, size_t avail, Instruction& out) {
        if (avail < kRoom) return slow(va, code, avail, out, {}, 0);
        const Head head = headOf(code, x64_);
        if (!head.length) return slow(va, code, avail, out, {}, 0);
        const u64 key = (read(code) & (1ull << head.length * 8) - 1) | static_cast<u64>(head.length) << 56;
        Cell& c = cells_[place(key)];
        if (c.key != key) return slow(va, code, avail, out, head, key);

        const u8* at = code + head.length;
        if (head.disp) {
            const int drop = 64 - head.disp * 8;
            const i64 v = static_cast<i64>(read(at) << drop) >> drop;
            c.d.raw.disp.value = v;
            if (c.fields.dispAt != Fields::kNone) c.operands[c.fields.dispAt].mem.disp.value = v;
            at += head.disp;
        }
        out.address = va;
        out.target = 0;
        std::memcpy(reinterpret_cast<u8*>(&out) + kPlain, &c.plain, 8);
        if (head.imm) {
            const int drop = 64 - head.imm * 8;
            const u64 raw = read(at) << drop, v = c.fields.isSigned ? static_cast<u64>(static_cast<i64>(raw) >> drop) : raw >> drop;
            c.d.raw.imm[0].value.u = v;
            if (c.fields.immAt != Fields::kNone) c.operands[c.fields.immAt].imm.value.u = v;
            if (out.hasTarget) out.target = va + out.length + v;
        }
        const u64 bytes[2] = {read(code) & kFirstBytes[out.length][0], read(code + 8) & kFirstBytes[out.length][1]};
        std::memcpy(out.bytes, bytes, 16);
        return {&c.d, c.operands, &c.extra, false};
    }

private:
    static constexpr int    kBits = 13, kOperands = 5;
    static constexpr size_t kCells = size_t(1) << kBits, kRoom = 24, kPlain = 16;
    static_assert(offsetof(Instruction, bytes) == kPlain + 8 && offsetof(Instruction, way) == kPlain + 23 && sizeof(Instruction) == kPlain + 24);

    struct alignas(64) Cell {
        u64         key = 0, plain = 0;
        Fields      fields;
        Extra       extra{};
        Lean        d;
        LeanOperand operands[kOperands];
    };

    static u64 read(const u8* p) { u64 v; std::memcpy(&v, p, 8); return v; }
    static size_t place(u64 key) { return static_cast<size_t>(key * 0x9E3779B97F4A7C15ull >> (64 - kBits)); }

    Shape slow(VA va, const u8* code, size_t avail, Instruction& out, Head head, u64 key) {
        ZydisDecodedInstruction d;
        ZydisDecodedOperand     all[ZYDIS_MAX_OPERAND_COUNT];
        if (!dis_.decode(va, code, avail, out, d, all)) return {};
        Fields f;
        if (key && d.operand_count <= kOperands && fieldsOf(head, d, all, f)) {
            Cell& c = cells_[place(key)];
            c.key = key;
            c.fields = f;
            std::memcpy(&c.plain, reinterpret_cast<const u8*>(&out) + kPlain, 8);
            lean(d, c.d);
            for (int i = 0; i < kOperands; ++i) lean(all[i], c.operands[i]);
            return {&c.d, c.operands, &c.extra, true};
        }
        lean(d, d_);
        for (int i = 0; i < ZYDIS_MAX_OPERAND_COUNT; ++i) lean(all[i], operands_[i]);
        return {&d_, operands_, &extra_, true};
    }

    const Disassembler& dis_;
    bool                x64_;
    std::vector<Cell>   cells_;
    Lean                d_;
    LeanOperand         operands_[ZYDIS_MAX_OPERAND_COUNT];
    Extra               extra_{};
};

}
