#pragma once
#include "core/Types.h"
#include "disasm/Lean.h"
#include <optional>

namespace velocity_dism::analysis {

using disasm::Lean;
using disasm::LeanOperand;

class Constants {
public:
    struct Step {
        enum : u8 { kFull, kPlain, kCompares, kLogic };
        u16  holds = 0, loses = 0;
        u8   kind = kFull, bits = 0;
        bool maker = true;
    };
    static Step stepOf(const Lean& d, const LeanOperand* o);

    Constants(bool x64, bool windows) : x64_(x64), windows_(windows && x64) {}

    void reset() { regs_ = 0; slots_ = 0; flags_ = {}; }
    void step(const Lean& d, const LeanOperand* o, u32 index, u32 written, bool absolute = false);
    void step(const Step& s, const Lean& d, const LeanOperand* o, u32 index, u32 written, bool absolute) {
        if (!regs_ && !slots_ && !flags_.k && !flags_.stepping && !s.maker) return;
        if (!s.kind || slots_ || regs_ & s.holds || (s.bits && !(d.raw.imm[0].value.u & mask(s.bits)))) return step(d, o, index, written, absolute);
        regs_ &= ~static_cast<u32>(s.loses);
        if (s.kind >= Step::kCompares) flags_ = {};
        if (s.kind == Step::kLogic) { index_ = index; setFlags(kCarry | kOverflow, 0, index); }
    }

    struct Answer { bool taken; u32 since; bool stepping = false; };
    std::optional<Answer> jump(const Lean& d) const;
    bool fills(const Lean& d, const LeanOperand* o) const;

private:
    enum Kind : u8 { kPlain, kTeb, kPeb, kStatus };
    struct Bits { u64 v = 0, k = 0; u32 since = ~0u; Kind kind = kPlain; };
    struct Flags { u8 v = 0, k = 0; u32 since = ~0u; bool stepping = false; };
    static constexpr u64 kStepping = 0x100;
    struct Slot { i64 at; int base; int size; Bits bits; };
    struct Place { int base; i64 at; bool known; };
    enum : u8 { kCarry = 1, kParity = 2, kZero = 4, kSign = 8, kOverflow = 16, kLess = 32 };
    static constexpr int kSlots = 12, kAbsolute = 16;

    static u64  mask(int bits) { return bits >= 64 ? ~0ull : (1ull << bits) - 1; }
    static bool full(const Bits& b, int w) { return (b.k & mask(w)) == mask(w); }
    static Bits cut(Bits b, int w);
    static Bits sum(const Bits& a, const Bits& b, int w, bool minus);
    static Bits product(const Bits& a, const Bits& b, int w);
    static Bits shifted(ZydisMnemonic m, const Bits& a, const Bits& n, int w);

    bool  plain(const Lean& d, const LeanOperand* o);
    int   number(ZydisRegister r) const;
    Bits  reg(ZydisRegister r) const;
    void  setReg(ZydisRegister r, const Bits& b);
    void  forget(int r);
    void  move(int r, i64 by);
    Place place(const LeanOperand& op) const;
    Bits  address(const LeanOperand& op) const;
    Bits  load(const LeanOperand& op, u32 index) const;
    Bits  loadAt(int base, i64 at, int size) const;
    void  storeAt(int base, i64 at, int size, const Bits& b, bool others);
    void  store(const LeanOperand& op, const Bits& b);
    Bits  read(const LeanOperand& op, int w, u32 index) const;
    void  write(const LeanOperand& op, const Bits& b);
    void  setFlags(u8 known, u8 value, u32 since) { flags_ = {static_cast<u8>(value & known), known, since < index_ ? since : index_, false}; }
    void  result(const Bits& r, int w, u8 more = 0, u8 moreValue = 0);
    void  compare(const Bits& a, const Bits& b, int w);
    std::optional<bool> condition(int cc) const;
    static int conditionOf(ZydisMnemonic m);

    bool  x64_, windows_;
    u32   regs_ = 0;
    int   slots_ = 0;
    u32   index_ = 0;
    bool  address_ = false;
    Bits  reg_[16];
    Slot  slot_[kSlots];
    Flags flags_;
};

}
