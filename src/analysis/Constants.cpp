#include "analysis/Constants.h"
#include <algorithm>
#include <bit>

namespace velocity_dism::analysis {

enum { kO, kNO, kB, kNB, kZ, kNZ, kBE, kNBE, kS, kNS, kP, kNP, kL, kNL, kLE, kNLE, kNoCondition };

int Constants::conditionOf(ZydisMnemonic m) {
    switch (m) {
#define CC3(X) case ZYDIS_MNEMONIC_J##X: case ZYDIS_MNEMONIC_SET##X: case ZYDIS_MNEMONIC_CMOV##X: return k##X;
        CC3(O) CC3(NO) CC3(B) CC3(NB) CC3(Z) CC3(NZ) CC3(BE) CC3(NBE)
        CC3(S) CC3(NS) CC3(P) CC3(NP) CC3(L) CC3(NL) CC3(LE) CC3(NLE)
#undef CC3
        default: return kNoCondition;
    }
}

Constants::Bits Constants::cut(Bits b, int w) {
    if (w >= 64) return b;
    b.v &= mask(w);
    b.k |= ~mask(w);
    if (b.kind != kStatus || w < 16) b.kind = kPlain;
    return b;
}

Constants::Bits Constants::sum(const Bits& a, const Bits& b, int w, bool minus) {
    const int low = std::min(std::countr_one(a.k & b.k), w);
    Bits r;
    r.v = (minus ? a.v - b.v : a.v + b.v) & mask(low);
    r.k = mask(low);
    r.since = std::min(a.since, b.since);
    return cut(r, w);
}

Constants::Bits Constants::product(const Bits& a, const Bits& b, int w) {
    const int low = std::min(std::countr_one(a.k & b.k), w);
    const int zeros = std::min(std::countr_one(a.k & ~a.v) + std::countr_one(b.k & ~b.v), w);
    Bits r;
    r.k = mask(std::max(low, zeros));
    r.v = zeros >= low ? 0 : (a.v * b.v) & mask(low);
    r.since = std::min(a.since, b.since);
    return cut(r, w);
}

Constants::Bits Constants::shifted(ZydisMnemonic m, const Bits& a, const Bits& n, int w) {
    if (!full(n, 8)) return cut({}, w);
    const int by = static_cast<int>(n.v & (w == 64 ? 63 : 31));
    Bits r;
    r.since = std::min(a.since, n.since);
    const u64 all = mask(w), v = a.v & all, k = a.k & all;
    switch (m) {
        case ZYDIS_MNEMONIC_SHL:
            if (by < w) { r.v = v << by; r.k = k << by | mask(by); } else r.k = all;
            break;
        case ZYDIS_MNEMONIC_SHR:
            if (by < w) { r.v = v >> by; r.k = k >> by | (all & ~(all >> by)); } else r.k = all;
            break;
        case ZYDIS_MNEMONIC_SAR: {
            const int s = std::min(by, w - 1);
            const u64 top = all & ~(all >> s), sign = 1ull << (w - 1);
            r.v = v >> s;
            r.k = k >> s;
            if (k & sign) { r.k |= top; if (v & sign) r.v |= top; } else r.k &= ~top;
            break;
        }
        default: {
            const int s = m == ZYDIS_MNEMONIC_ROL ? by % w : (w - by % w) % w;
            r.v = s ? v << s | v >> (w - s) : v;
            r.k = s ? k << s | k >> (w - s) : k;
            break;
        }
    }
    r.v &= r.k & all;
    return cut(r, w);
}

namespace {

struct Registers {
    i8 number[ZYDIS_REGISTER_MAX_VALUE + 1];
    u8 width[ZYDIS_REGISTER_MAX_VALUE + 1];
    Registers() {
        for (int i = 0; i <= ZYDIS_REGISTER_MAX_VALUE; ++i) {
            const auto r = static_cast<ZydisRegister>(i);
            const auto c = ZydisRegisterGetClass(r);
            const bool gpr = c == ZYDIS_REGCLASS_GPR8 || c == ZYDIS_REGCLASS_GPR16 || c == ZYDIS_REGCLASS_GPR32 || c == ZYDIS_REGCLASS_GPR64;
            number[i] = gpr ? ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r)) : -1;
            width[i] = gpr ? static_cast<u8>(ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, r)) : 0;
        }
    }
};
const Registers kRegisters;

struct Makers {
    bool any[ZYDIS_MNEMONIC_MAX_VALUE + 1] = {};
    Makers() {
        for (const auto m : {ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_MOVZX, ZYDIS_MNEMONIC_AND, ZYDIS_MNEMONIC_OR, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_TEST, ZYDIS_MNEMONIC_CMP, ZYDIS_MNEMONIC_SUB, ZYDIS_MNEMONIC_IMUL,
                             ZYDIS_MNEMONIC_SHL, ZYDIS_MNEMONIC_SHR, ZYDIS_MNEMONIC_LEA, ZYDIS_MNEMONIC_PUSH, ZYDIS_MNEMONIC_PUSHFQ, ZYDIS_MNEMONIC_PUSHFD}) any[m] = true;
    }
};
const Makers kMakers;

}

int Constants::number(ZydisRegister r) const { return kRegisters.number[r]; }

static bool high(ZydisRegister r) { return r >= ZYDIS_REGISTER_AH && r <= ZYDIS_REGISTER_BH; }

Constants::Bits Constants::reg(ZydisRegister r) const {
    const int n = number(r);
    if (n < 0) return {};
    const int w = kRegisters.width[r];
    Bits b = regs_ >> n & 1 ? reg_[n] : Bits{};
    if (high(r)) { b.v >>= 8; b.k >>= 8; }
    return cut(b, w);
}

bool Constants::fills(const Lean& d, const LeanOperand* o) const {
    if (d.mnemonic != ZYDIS_MNEMONIC_OR || o[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o[0].reg.value == o[1].reg.value) return false;
    const Bits b = reg(o[1].reg.value);
    const u64 all = mask(kRegisters.width[o[1].reg.value]);
    return full(b, kRegisters.width[o[1].reg.value]) && (b.v & all) == all;
}

void Constants::forget(int r) {
    regs_ &= ~(1u << r);
    for (int i = 0; i < slots_;) if (slot_[i].base == r) slot_[i] = slot_[--slots_]; else ++i;
}

void Constants::move(int r, i64 by) {
    for (int i = 0; i < slots_; ++i) if (slot_[i].base == r) slot_[i].at -= by;
}

void Constants::setReg(ZydisRegister r, const Bits& b) {
    const int n = number(r);
    if (n < 0) return;
    const int w = kRegisters.width[r];
    Bits x = cut(b, w);
    if (w < 32) {
        const Bits old = regs_ >> n & 1 ? reg_[n] : Bits{};
        const int  up = high(r) ? 8 : 0;
        const u64  m = mask(w) << up;
        x.v = (old.v & ~m) | (x.v << up & m);
        x.k = (old.k & ~m) | (x.k << up & m);
        x.since = std::min(old.since, b.since);
    }
    if (!(x.k & mask(w < 32 ? 64 : w)) && x.kind == kPlain) x.k = 0;
    forget(n);
    x.v &= x.k;
    if (!x.k && x.kind == kPlain) return;
    x.since = std::min(x.since, index_);
    reg_[n] = x;
    regs_ |= 1u << n;
}

Constants::Bits Constants::address(const LeanOperand& op) const {
    const auto& m = op.mem;
    if (m.base == ZYDIS_REGISTER_RIP || m.base == ZYDIS_REGISTER_EIP) return {};
    Bits r;
    if (!address_) { r.k = ~0ull; r.v = static_cast<u64>(m.disp.value); }
    if (m.base != ZYDIS_REGISTER_NONE) r = sum(r, reg(m.base), 64, false);
    if (m.index != ZYDIS_REGISTER_NONE) {
        Bits scale;
        scale.k = ~0ull;
        scale.v = m.scale ? m.scale : 1;
        r = sum(r, product(reg(m.index), scale, 64), 64, false);
    }
    return x64_ ? r : cut(r, 32);
}

Constants::Place Constants::place(const LeanOperand& op) const {
    const auto& m = op.mem;
    if (m.index != ZYDIS_REGISTER_NONE || m.base == ZYDIS_REGISTER_RIP || m.base == ZYDIS_REGISTER_EIP) return {0, 0, false};
    if (m.base == ZYDIS_REGISTER_NONE) return {kAbsolute, m.disp.value, true};
    const int n = number(m.base);
    return {n, m.disp.value, n >= 0 && kRegisters.width[m.base] == (x64_ ? 64 : 32)};
}

Constants::Bits Constants::loadAt(int base, i64 at, int size) const {
    for (int i = 0; i < slots_; ++i) {
        const Slot& s = slot_[i];
        if (s.base != base || at < s.at || at + size > s.at + s.size) continue;
        Bits b = s.bits;
        const int by = static_cast<int>(at - s.at) * 8;
        if (by) { b.v >>= by; b.k >>= by; b.kind = kPlain; }
        return cut(b, size * 8);
    }
    return cut({}, size * 8);
}

Constants::Bits Constants::load(const LeanOperand& op, u32 index) const {
    const int size = op.size / 8;
    if (op.mem.segment == ZYDIS_REGISTER_GS || op.mem.segment == ZYDIS_REGISTER_FS || windows_) {
        const bool segment = op.mem.segment == ZYDIS_REGISTER_GS;
        Bits pointer;
        pointer.k = ~0x00007FFFFFFFFFFFull | 7;
        pointer.since = index;
        if (windows_ && size == 8 && segment) {
            const Bits at = address(op);
            if (full(at, 64) && (at.v == 0x30 || at.v == 0x60)) {
                pointer.kind = at.v == 0x30 ? kTeb : kPeb;
                pointer.since = std::min(index, at.since);
                return pointer;
            }
        } else if (windows_ && size == 8 && op.mem.index == ZYDIS_REGISTER_NONE && op.mem.base != ZYDIS_REGISTER_NONE && op.mem.segment != ZYDIS_REGISTER_FS) {
            const Bits base = reg(op.mem.base);
            const i64  at = op.mem.disp.value;
            pointer.since = base.since;
            if (base.kind == kTeb && (at == 0x30 || at == 0x60)) { pointer.kind = at == 0x30 ? kTeb : kPeb; return pointer; }
            if (base.kind == kPeb && (at == 0x10 || at == 0x18)) return pointer;
        }
        if (segment || op.mem.segment == ZYDIS_REGISTER_FS) return cut({}, op.size);
    }
    if (size > 8) return {};
    const Place p = place(op);
    return p.known ? loadAt(p.base, p.at, size) : cut({}, op.size);
}

void Constants::storeAt(int base, i64 at, int size, const Bits& b, bool others) {
    for (int i = 0; i < slots_;) {
        Slot& s = slot_[i];
        if (s.base == base && at >= s.at && at + size <= s.at + s.size && size < s.size) {
            const int by = static_cast<int>(at - s.at) * 8;
            const u64 m = mask(size * 8) << by;
            s.bits.v = (s.bits.v & ~m) | (b.v << by & m);
            s.bits.k = (s.bits.k & ~m) | (b.k << by & m);
            s.bits.v &= s.bits.k;
            s.bits.since = std::min(s.bits.since, b.since);
            s.bits.kind = kPlain;
            if (others) for (int k = 0; k < slots_;) if (slot_[k].base != base) slot_[k] = slot_[--slots_]; else ++k;
            return;
        }
        const bool hit = s.base == base ? at < s.at + s.size && s.at < at + size : others;
        if (hit) s = slot_[--slots_]; else ++i;
    }
    if (size > 8 || (!(b.k & mask(size * 8)) && b.kind == kPlain)) return;
    if (slots_ == kSlots) { std::copy(slot_ + 1, slot_ + kSlots, slot_); --slots_; }
    Slot& s = slot_[slots_++] = {at, base, size, cut(b, size * 8)};
    s.bits.since = std::min(s.bits.since, index_);
    if (size == 8) s.bits.kind = b.kind;
}

void Constants::store(const LeanOperand& op, const Bits& b) {
    if (op.mem.segment == ZYDIS_REGISTER_GS || op.mem.segment == ZYDIS_REGISTER_FS) return;
    const Place p = place(op);
    if (p.known) storeAt(p.base, p.at, op.size / 8, b, true);
    else slots_ = 0;
}

Constants::Bits Constants::read(const LeanOperand& op, int w, u32 index) const {
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: return reg(op.reg.value);
        case ZYDIS_OPERAND_TYPE_MEMORY:   return load(op, index);
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            if (address_) return {};
            Bits b;
            b.k = ~0ull;
            b.v = op.imm.value.u & mask(w);
            b.since = index;
            return b;
        }
        default: return {};
    }
}

void Constants::write(const LeanOperand& op, const Bits& b) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) setReg(op.reg.value, b);
    else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) store(op, b);
}

void Constants::result(const Bits& r, int w, u8 more, u8 moreValue) {
    u8 k = more, v = moreValue;
    const u64 m = mask(w), sign = 1ull << (w - 1);
    if (r.v & r.k & m) k |= kZero;
    else if (full(r, w)) { k |= kZero; v |= kZero; }
    if (r.k & sign) { k |= kSign; if (r.v & sign) v |= kSign; }
    if ((r.k & 0xFF) == 0xFF) { k |= kParity; if (!(std::popcount(r.v & 0xFF) & 1)) v |= kParity; }
    if ((k & kSign) && (more & kOverflow)) { k |= kLess; if (!(v & kSign) != !(v & kOverflow)) v |= kLess; }
    setFlags(k, v, r.since);
}

void Constants::compare(const Bits& x, const Bits& y, int w) {
    const u64 m = mask(w), sign = 1ull << (w - 1);
    const Bits a = cut(x, w), b = cut(y, w), r = sum(a, b, w, true);
    u8 k = 0, v = 0;
    const u64 lowA = a.v, highA = a.v | (~a.k & m), lowB = b.v, highB = b.v | (~b.k & m);
    if (highA < lowB) { k |= kCarry; v |= kCarry; }
    else if (lowA >= highB) k |= kCarry;
    if (((a.v ^ b.v) & a.k & b.k) || highA < lowB || lowA > highB) k |= kZero;
    else if (full(a, w) && full(b, w)) { k |= kZero; v |= kZero; }
    if (r.k & sign) { k |= kSign; if (r.v & sign) v |= kSign; }
    if ((r.k & 0xFF) == 0xFF) { k |= kParity; if (!(std::popcount(r.v & 0xFF) & 1)) v |= kParity; }
    if (a.k & b.k & sign) {
        if ((highA ^ sign) < (lowB ^ sign)) { k |= kLess; v |= kLess; }
        else if ((lowA ^ sign) >= (highB ^ sign)) k |= kLess;
    }
    if (full(a, w) && full(b, w)) { k |= kOverflow; if ((a.v ^ b.v) & (a.v ^ r.v) & sign) v |= kOverflow; }
    setFlags(k, v, std::min(a.since, b.since));
}

std::optional<bool> Constants::condition(int cc) const {
    const auto one = [&](u8 f) -> std::optional<bool> { if (flags_.k & f) return (flags_.v & f) != 0; return std::nullopt; };
    const auto either = [&](u8 a, u8 b) -> std::optional<bool> {
        const auto x = one(a), y = one(b);
        if ((x && *x) || (y && *y)) return true;
        if (x && y) return false;
        return std::nullopt;
    };
    std::optional<bool> r;
    switch (cc & ~1) {
        case kO:  r = one(kOverflow); break;
        case kB:  r = one(kCarry); break;
        case kZ:  r = one(kZero); break;
        case kBE: r = either(kCarry, kZero); break;
        case kS:  r = one(kSign); break;
        case kP:  r = one(kParity); break;
        case kL:  r = one(kLess); break;
        case kLE: r = either(kLess, kZero); break;
        default:  return std::nullopt;
    }
    if (r && (cc & 1)) r = !*r;
    return r;
}

std::optional<Constants::Answer> Constants::jump(const Lean& d) const {
    if (d.mnemonic == ZYDIS_MNEMONIC_JRCXZ || d.mnemonic == ZYDIS_MNEMONIC_JECXZ) {
        const int  w = d.mnemonic == ZYDIS_MNEMONIC_JRCXZ ? 64 : 32;
        const Bits c = reg(w == 64 ? ZYDIS_REGISTER_RCX : ZYDIS_REGISTER_ECX);
        if (c.v & mask(w)) return Answer{false, c.since};
        if (full(c, w)) return Answer{true, c.since};
        return std::nullopt;
    }
    const int cc = conditionOf(d.mnemonic);
    if (cc == kNoCondition) return std::nullopt;
    if (flags_.stepping && (cc == kZ || cc == kNZ)) return Answer{cc == kZ, flags_.since, true};
    if (!flags_.k) return std::nullopt;
    const auto r = condition(cc);
    if (!r) return std::nullopt;
    return Answer{*r, flags_.since};
}

bool Constants::plain(const Lean& d, const LeanOperand* o) {
    const auto held = [&](ZydisRegister r) { const int n = kRegisters.number[r]; return n >= 0 && (regs_ >> n & 1); };
    const auto open = [&](const LeanOperand& op) {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) return !held(op.reg.value);
        return op.type == ZYDIS_OPERAND_TYPE_MEMORY && !slots_ && op.mem.segment != ZYDIS_REGISTER_GS && !held(op.mem.base);
    };
    const auto lose = [&](const LeanOperand& op) {
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER) return op.type == ZYDIS_OPERAND_TYPE_MEMORY && !slots_;
        const int n = kRegisters.number[op.reg.value];
        if (n < 0 || slots_ || (kRegisters.width[op.reg.value] < 32 && (regs_ >> n & 1))) return false;
        regs_ &= ~(1u << n);
        return true;
    };
    const bool two = d.operand_count_visible == 2;
    switch (d.mnemonic) {
        case ZYDIS_MNEMONIC_MOV: return two && open(o[1]) && lose(o[0]);
        case ZYDIS_MNEMONIC_LEA:
            return (o[1].mem.base == ZYDIS_REGISTER_RIP || (o[1].mem.base != ZYDIS_REGISTER_NONE && !held(o[1].mem.base) && (o[1].mem.index == ZYDIS_REGISTER_NONE || (!held(o[1].mem.index) && o[1].mem.scale < 2)))) && lose(o[0]);
        case ZYDIS_MNEMONIC_PUSH:
            if (slots_ || o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE || !open(o[0])) return false;
            regs_ &= ~(1u << 4);
            return true;
        case ZYDIS_MNEMONIC_POP:
            if (slots_ || !lose(o[0])) return false;
            regs_ &= ~(1u << 4);
            return true;
        case ZYDIS_MNEMONIC_TEST: case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: {
            if (!two || !open(o[0])) return false;
            const auto m = d.mnemonic;
            const bool logic = m != ZYDIS_MNEMONIC_CMP && m != ZYDIS_MNEMONIC_ADD && m != ZYDIS_MNEMONIC_SUB, imm = o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
            if (imm ? logic || !(o[1].imm.value.u & mask(o[0].size)) : !open(o[1])) return false;
            if ((m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_SUB) && o[0].type == o[1].type && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value) return false;
            if (m != ZYDIS_MNEMONIC_TEST && m != ZYDIS_MNEMONIC_CMP && !lose(o[0])) return false;
            flags_ = {};
            if (logic) setFlags(kCarry | kOverflow, 0, index_);
            return true;
        }
        default: return false;
    }
}

Constants::Step Constants::stepOf(const Lean& d, const LeanOperand* o) {
    Step s;
    s.maker = kMakers.any[d.mnemonic];
    bool ok = true;
    const auto holds = [&](ZydisRegister r) { if (const int n = kRegisters.number[r]; n >= 0) s.holds |= static_cast<u16>(1u << n); };
    const auto opens = [&](const LeanOperand& op) {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) holds(op.reg.value);
        else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.segment != ZYDIS_REGISTER_GS) holds(op.mem.base);
        else ok = false;
    };
    const auto loses = [&](const LeanOperand& op) {
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER) { ok &= op.type == ZYDIS_OPERAND_TYPE_MEMORY; return; }
        const int n = kRegisters.number[op.reg.value];
        if (n < 0) { ok = false; return; }
        if (kRegisters.width[op.reg.value] < 32) s.holds |= static_cast<u16>(1u << n);
        s.loses |= static_cast<u16>(1u << n);
    };
    const bool two = d.operand_count_visible == 2;
    const auto m = d.mnemonic;
    u8 kind = Step::kPlain;
    switch (m) {
        case ZYDIS_MNEMONIC_MOV: ok = two; if (ok) { opens(o[1]); loses(o[0]); } break;
        case ZYDIS_MNEMONIC_LEA:
            if (o[1].mem.base != ZYDIS_REGISTER_RIP) {
                ok = o[1].mem.base != ZYDIS_REGISTER_NONE && (o[1].mem.index == ZYDIS_REGISTER_NONE || o[1].mem.scale < 2);
                holds(o[1].mem.base);
                holds(o[1].mem.index);
            }
            loses(o[0]);
            break;
        case ZYDIS_MNEMONIC_PUSH: opens(o[0]); s.loses |= 1u << 4; break;
        case ZYDIS_MNEMONIC_POP:  loses(o[0]); s.loses |= 1u << 4; break;
        case ZYDIS_MNEMONIC_TEST: case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: {
            const bool logic = m != ZYDIS_MNEMONIC_CMP && m != ZYDIS_MNEMONIC_ADD && m != ZYDIS_MNEMONIC_SUB;
            ok = two;
            if (!ok) break;
            opens(o[0]);
            if (o[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) opens(o[1]);
            else if (logic || !d.raw.imm[0].size) ok = false;
            else s.bits = static_cast<u8>(o[0].size);
            if ((m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_SUB) && o[0].type == o[1].type && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value) ok = false;
            if (m != ZYDIS_MNEMONIC_TEST && m != ZYDIS_MNEMONIC_CMP) loses(o[0]);
            kind = logic ? Step::kLogic : Step::kCompares;
            break;
        }
        default: ok = false; break;
    }
    s.kind = ok ? kind : static_cast<u8>(Step::kFull);
    return s;
}

void Constants::step(const Lean& d, const LeanOperand* o, u32 index, u32 written, bool absolute) {
    if (!regs_ && !slots_ && !flags_.k && !flags_.stepping && !kMakers.any[d.mnemonic]) return;
    index_ = index;
    address_ = absolute;
    if (plain(d, o)) return;
    const int  w = o[0].size;
    const auto m = d.mnemonic;
    const bool gpr = d.operand_count_visible > 0 && w <= 64 && (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY || (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && number(o[0].reg.value) >= 0));
    const auto same = [&] { return o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value; };
    const auto zero = [&] { Bits b; b.k = ~0ull; b.since = index; return b; };

    if (gpr) switch (m) {
        case ZYDIS_MNEMONIC_NOP: return;
        case ZYDIS_MNEMONIC_MOV: write(o[0], read(o[1], w, index)); return;
        case ZYDIS_MNEMONIC_MOVZX: write(o[0], cut(read(o[1], w, index), o[1].size)); return;
        case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD: {
            Bits b = read(o[1], w, index);
            const u64 low = mask(o[1].size), sign = 1ull << (o[1].size - 1);
            b.k &= low;
            if (b.k & sign) { b.k |= ~low; if (b.v & sign) b.v |= ~low; }
            b.kind = kPlain;
            write(o[0], b);
            return;
        }
        case ZYDIS_MNEMONIC_LEA: {
            const int to = number(o[0].reg.value);
            if (to >= 0 && number(o[1].mem.base) == to && o[1].mem.index == ZYDIS_REGISTER_NONE && w == (x64_ ? 64 : 32)) {
                const Bits b = address(o[1]);
                move(to, o[1].mem.disp.value);
                if (regs_ >> to & 1) reg_[to] = cut(b, w);
                return;
            }
            write(o[0], address(o[1]));
            return;
        }
        case ZYDIS_MNEMONIC_XCHG: {
            const Bits a = read(o[0], w, index), b = read(o[1], w, index);
            write(o[0], b);
            write(o[1], a);
            return;
        }
        case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_TEST: {
            Bits r;
            bool stepping = false;
            if (m == ZYDIS_MNEMONIC_XOR && same()) r = zero();
            else {
                const Bits a = cut(read(o[0], w, index), w), b = cut(read(o[1], w, index), w);
                stepping = (m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_TEST) && ((a.kind == kStatus && full(b, w) && b.v == kStepping) || (b.kind == kStatus && full(a, w) && a.v == kStepping));
                r.since = std::min(a.since, b.since);
                if (m == ZYDIS_MNEMONIC_OR)       { r.k = (a.k & b.k) | (a.k & a.v) | (b.k & b.v); r.v = (a.v | b.v) & r.k; }
                else if (m == ZYDIS_MNEMONIC_XOR) { r.k = a.k & b.k; r.v = (a.v ^ b.v) & r.k; }
                else                              { r.k = (a.k & b.k) | (a.k & ~a.v) | (b.k & ~b.v); r.v = a.v & b.v & r.k; }
            }
            if (m != ZYDIS_MNEMONIC_TEST) write(o[0], r);
            result(r, w, kCarry | kOverflow, 0);
            flags_.stepping = stepping;
            return;
        }
        case ZYDIS_MNEMONIC_NOT: {
            Bits a = cut(read(o[0], w, index), w);
            a.v = ~a.v & a.k & mask(w);
            write(o[0], a);
            return;
        }
        case ZYDIS_MNEMONIC_CMP: compare(read(o[0], w, index), read(o[1], w, index), w); return;
        case ZYDIS_MNEMONIC_NEG: {
            const Bits a = read(o[0], w, index);
            Bits none;
            none.k = ~0ull;
            compare(none, a, w);
            write(o[0], sum(none, a, w, true));
            return;
        }
        case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_ADD: {
            const bool minus = m == ZYDIS_MNEMONIC_SUB;
            if (minus && same()) { const Bits r = zero(); compare(r, r, w); write(o[0], r); return; }
            const Bits a = read(o[0], w, index), b = read(o[1], w, index), r = sum(cut(a, w), cut(b, w), w, minus);
            if (minus) compare(a, b, w);
            else if (full(a, w) && full(b, w)) {
                const u64 x = a.v & mask(w), y = b.v & mask(w), sign = 1ull << (w - 1);
                result(r, w, kCarry | kOverflow, static_cast<u8>((r.v < x ? kCarry : 0) | (~(x ^ y) & (x ^ r.v) & sign ? kOverflow : 0)));
            } else result(r, w);
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !absolute && w == (x64_ ? 64 : 32)) {
                const int n = number(o[0].reg.value);
                move(n, minus ? -o[1].imm.value.s : o[1].imm.value.s);
                if (r.k & mask(w)) { reg_[n] = r; reg_[n].since = std::min(r.since, index); regs_ |= 1u << n; } else regs_ &= ~(1u << n);
            } else write(o[0], r);
            return;
        }
        case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC: {
            Bits one;
            one.k = ~0ull;
            one.v = 1;
            const Bits r = sum(cut(read(o[0], w, index), w), one, w, m == ZYDIS_MNEMONIC_DEC);
            const Flags old = flags_;
            result(r, w);
            if (old.k & kCarry) { flags_.k |= kCarry; flags_.v |= old.v & kCarry; flags_.since = std::min(flags_.since, old.since); }
            write(o[0], r);
            return;
        }
        case ZYDIS_MNEMONIC_IMUL:
            if (d.operand_count_visible >= 2) {
                const bool three = d.operand_count_visible == 3;
                const Bits r = product(cut(read(o[three ? 1 : 0], w, index), w), cut(read(o[three ? 2 : 1], w, index), w), w);
                flags_ = {};
                write(o[0], r);
                return;
            }
            break;
        case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR: case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR: {
            const Bits n = read(o[1], 8, index), r = shifted(m, read(o[0], w, index), n, w);
            if (!full(n, 8)) flags_ = {};
            else if (n.v & (w == 64 ? 63 : 31)) { if (m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR) flags_ = {}; else result(r, w); }
            write(o[0], r);
            return;
        }
        case ZYDIS_MNEMONIC_BSWAP: {
            const Bits a = read(o[0], w, index);
            if (w < 32) break;
            Bits r;
            r.since = a.since;
            for (int i = 0; i < w; i += 8) { r.v |= (a.v >> i & 0xFF) << (w - 8 - i); r.k |= (a.k >> i & 0xFF) << (w - 8 - i); }
            write(o[0], r);
            return;
        }
        case ZYDIS_MNEMONIC_PUSH: {
            const int  size = x64_ ? 8 : 4;
            if (w != size * 8) break;
            const Bits b = read(o[0], w, index);
            move(4, -size);
            regs_ &= ~(1u << 4);
            storeAt(4, 0, size, b, false);
            return;
        }
        case ZYDIS_MNEMONIC_POP: {
            const int  size = x64_ ? 8 : 4;
            if (w != size * 8) break;
            const Bits b = loadAt(4, 0, size);
            move(4, size);
            regs_ &= ~(1u << 4);
            write(o[0], b);
            return;
        }
        default: {
            const int cc = conditionOf(m);
            if (cc == kNoCondition) break;
            const auto known = condition(cc);
            if (d.meta.category == ZYDIS_CATEGORY_SETCC) {
                Bits b;
                b.k = known ? ~0ull : ~1ull;
                b.v = known && *known;
                b.since = known ? flags_.since : index;
                write(o[0], b);
                return;
            }
            if (d.meta.category != ZYDIS_CATEGORY_CMOV) break;
            const Bits a = cut(read(o[0], w, index), w), b = cut(read(o[1], w, index), w);
            Bits r = known && *known ? b : a;
            if (known) r.since = std::min(r.since, flags_.since);
            else { r.k = a.k & b.k & ~(a.v ^ b.v); r.v = a.v & r.k; r.since = std::min(a.since, b.since); r.kind = kPlain; }
            write(o[0], r);
            return;
        }
    } else if (m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_PUSHFQ || m == ZYDIS_MNEMONIC_PUSHFD) {
        const int size = x64_ ? 8 : 4;
        Bits b;
        if (m == ZYDIS_MNEMONIC_PUSH && o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !absolute) {
            b.k = ~0ull;
            b.v = static_cast<u64>(static_cast<i64>(static_cast<i32>(o[0].imm.value.u)));
            b.since = index;
        }
        if (m != ZYDIS_MNEMONIC_PUSH) { b.kind = kStatus; b.since = index; }
        move(4, -size);
        regs_ &= ~(1u << 4);
        storeAt(4, 0, size, b, false);
        return;
    } else if (m == ZYDIS_MNEMONIC_POPFQ || m == ZYDIS_MNEMONIC_POPFD) {
        move(4, x64_ ? 8 : 4);
        regs_ &= ~(1u << 4);
        flags_ = {};
        return;
    }

    if (m == ZYDIS_MNEMONIC_CDQE) { const Bits a = reg(ZYDIS_REGISTER_EAX); Bits r = a; r.k &= mask(32); if (a.k & 1u << 31) { r.k = a.k | ~mask(32); if (a.v & 1u << 31) r.v |= ~mask(32); } setReg(ZYDIS_REGISTER_RAX, r); return; }

    for (u32 left = written & 0xFFFF; left; left &= left - 1) forget(std::countr_zero(left));
    for (int i = 0; i < d.operand_count; ++i)
        if (o[i].type == ZYDIS_OPERAND_TYPE_MEMORY && (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            if (i < d.operand_count_visible && !(d.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE))) store(o[i], {});
            else slots_ = 0;
        }
    if (d.cpu_flags && (d.cpu_flags->modified | d.cpu_flags->set_0 | d.cpu_flags->set_1 | d.cpu_flags->undefined)) flags_ = {};
}

}
