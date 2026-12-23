#pragma once
#include "core/Types.h"
#include <Zydis/Zydis.h>
#include <optional>

namespace velocity_dism::analysis {

class Constants {
public:
    Constants(bool x64, bool windows) : x64_(x64), windows_(windows && x64) {}

    void reset() { regs_ = 0; slots_ = 0; flags_ = {}; }
    void step(const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o, u32 index, u32 written, bool absolute = false);

    struct Answer { bool taken; u32 since; bool stepping = false; };
    std::optional<Answer> jump(const ZydisDecodedInstruction& d) const;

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

    bool  plain(const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o);
    int   number(ZydisRegister r) const;
    Bits  reg(ZydisRegister r) const;
    void  setReg(ZydisRegister r, const Bits& b);
    void  forget(int r);
    void  move(int r, i64 by);
    Place place(const ZydisDecodedOperand& op) const;
    Bits  address(const ZydisDecodedOperand& op) const;
    Bits  load(const ZydisDecodedOperand& op, u32 index) const;
    Bits  loadAt(int base, i64 at, int size) const;
    void  storeAt(int base, i64 at, int size, const Bits& b, bool others);
    void  store(const ZydisDecodedOperand& op, const Bits& b);
    Bits  read(const ZydisDecodedOperand& op, int w, u32 index) const;
    void  write(const ZydisDecodedOperand& op, const Bits& b);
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
