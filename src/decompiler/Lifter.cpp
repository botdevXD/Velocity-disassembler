#include "decompiler/Lifter.h"
#include "analysis/Abi.h"
#include "analysis/DataRefs.h"
#include "analysis/Prologue.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <optional>
#include <utility>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

Lifter::Lifter(const analysis::Program& prog, const analysis::Function& fn, std::function<int()> newTemp)
    : prog_(prog), fn_(fn), dis_(prog.image()->bitness()), newTemp_(std::move(newTemp)) {
    const bool x64 = prog.image()->is64();
    mode_ = x64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LONG_COMPAT_32;
    ptr_  = x64 ? 8 : 4;
    if (!x64) x87Depths(fn, fpuAt_);
}

Stmt& Lifter::push(SK k) {
    out_.push_back(std::make_unique<Stmt>());
    out_.back()->k = k;
    out_.back()->ea = ea_;
    return *out_.back();
}
void Lifter::assign(int loc, E v) {
    Stmt& s = push(SK::Assign);
    s.def = loc;
    s.e = std::move(v);
}
void Lifter::store(E addr, E v) {
    Stmt& s = push(SK::Store);
    s.w = v->w;
    s.addr = std::move(addr);
    s.e = std::move(v);
}

static bool isGpr(ZydisRegister r) {
    switch (ZydisRegisterGetClass(r)) {
        case ZYDIS_REGCLASS_GPR8: case ZYDIS_REGCLASS_GPR16:
        case ZYDIS_REGCLASS_GPR32: case ZYDIS_REGCLASS_GPR64: return true;
        default: return false;
    }
}
static bool isVec(ZydisRegister r) {
    switch (ZydisRegisterGetClass(r)) {
        case ZYDIS_REGCLASS_XMM: case ZYDIS_REGCLASS_YMM: case ZYDIS_REGCLASS_ZMM: return true;
        default: return false;
    }
}
static bool isHigh8(ZydisRegister r) {
    return r == ZYDIS_REGISTER_AH || r == ZYDIS_REGISTER_BH || r == ZYDIS_REGISTER_CH || r == ZYDIS_REGISTER_DH;
}

ExprPtr Lifter::reg(ZydisRegister r) const {
    if (isGpr(r)) {
        int loc = ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, r));
        if (isHigh8(r)) return mkCast(mkBin(Op::Shr, mkVar(loc, 2), mkConst(8, 1), 2), 1, false);
        return mkVar(loc, ZydisRegisterGetWidth(mode_, r) / 8);
    }
    if (isVec(r)) return mkVar(kXmm0 + ZydisRegisterGetId(r), 16);
    const char* s = ZydisRegisterGetString(r);
    return mkIntrin(std::string("__read_") + (s ? s : "reg"), {}, ptr_);
}

void Lifter::setReg(ZydisRegister r, E v) {
    if (isGpr(r)) {
        int loc = ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, r));
        int w = ZydisRegisterGetWidth(mode_, r) / 8;
        v = mkCast(std::move(v), w, false);
        if (w < 4) {
            auto ins = std::make_shared<Expr>();
            ins->k = EK::Insert;
            ins->w = (u8)ptr_;
            ins->imm = isHigh8(r) ? 1 : 0;
            ins->a = {mkVar(loc, ptr_), std::move(v)};
            ins->a[0]->tied = true;
            v = ins;
        }
        assign(loc, std::move(v));
    } else if (isVec(r)) {
        assign(kXmm0 + ZydisRegisterGetId(r), std::move(v));
    }
}

ExprPtr Lifter::address(const Insn& in, const ZydisDecodedOperand& op) const {
    const auto& m = op.mem;
    E e;
    auto target = analysis::memTarget(*prog_.image(), in.raw->address, in.d, op);
    const bool rip = m.base == ZYDIS_REGISTER_RIP || m.base == ZYDIS_REGISTER_EIP;
    const Image::Based* based = target ? prog_.image()->basedAt(in.raw->address) : nullptr;
    const bool stub = target && m.base == ZYDIS_REGISTER_EBX && prog_.image()->stubAt(in.raw->address);
    if (m.base != ZYDIS_REGISTER_NONE && !rip && !stub && !(based && !based->index)) e = mkCast(reg(m.base), ptr_, false);
    if (m.index != ZYDIS_REGISTER_NONE && !(based && based->index)) {
        E x = mkCast(reg(m.index), ptr_, false);
        if (m.scale > 1) x = mkBin(Op::Mul, x, mkConst(m.scale, ptr_), ptr_);
        e = e ? mkBin(Op::Add, e, x, ptr_) : x;
    }
    if (target) {
        E t = mkConst(*target, ptr_, prog_.image()->vaInImage(*target));
        return e ? mkBin(Op::Add, e, t, ptr_) : t;
    }
    if (m.disp.has_displacement && m.disp.value)
        e = e ? mkBin(Op::Add, e, mkConst((u64)m.disp.value, ptr_), ptr_) : mkConst((u64)m.disp.value, ptr_);
    return e ? e : mkConst(0, ptr_);
}

ExprPtr Lifter::segmentLoad(const Insn& in, const ZydisDecodedOperand& op, int w) const {
    E at = simplify(address(in, op));
    if (at->k == EK::Const && !prog_.image()->isUnix()) {
        struct Field { u64 off64, off32; const char* text; };
        static const Field f[] = {
            {0x00, 0x00, "NtCurrentTeb()->NtTib.ExceptionList"}, {0x08, 0x04, "NtCurrentTeb()->NtTib.StackBase"},
            {0x10, 0x08, "NtCurrentTeb()->NtTib.StackLimit"},    {0x30, 0x18, "NtCurrentTeb()"},
            {0x40, 0x20, "NtCurrentTeb()->ClientId.UniqueProcess"}, {0x48, 0x24, "NtCurrentTeb()->ClientId.UniqueThread"},
            {0x58, 0x2C, "NtCurrentTeb()->ThreadLocalStoragePointer"},
            {0x60, 0x30, "NtCurrentTeb()->ProcessEnvironmentBlock"}, {0x68, 0x34, "NtCurrentTeb()->LastErrorValue"}};
        for (const auto& x : f)
            if (at->imm == (ptr_ == 8 ? x.off64 : x.off32)) {
                E r = mkIntrin(x.text, {}, w);
                r->isAddr = true;
                return r;
            }
    }
    const char* sfx = w == 1 ? "byte" : w == 2 ? "word" : w == 8 ? "qword" : "dword";
    return mkIntrin(std::string(op.mem.segment == ZYDIS_REGISTER_GS ? "__readgs" : "__readfs") + sfx, {at}, w);
}

ExprPtr Lifter::read(const Insn& in, const ZydisDecodedOperand& op, int w, bool fp) const {
    if (!w) w = op.size / 8;
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            E r = reg(op.reg.value);
            if (isVec(op.reg.value)) { r->w = (u8)w; r->fp = fp; return r; }
            return mkCast(r, w, false);
        }
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            if (auto t = analysis::immTarget(*prog_.image(), in.raw->address, in.d, op)) return mkConst(*t, w, true);
            return mkConst(op.imm.value.u, w);
        }
        case ZYDIS_OPERAND_TYPE_MEMORY:
            if (op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS)
                return segmentLoad(in, op, w);
        {
            E at = address(in, op);
            if (w == ptr_ && !fp && at->k == EK::Const)
                if (const auto to = prog_.image()->slotValue(at->imm)) return mkConst(*to, w, true);
            return mkLoad(at, w, fp);
        }
        default: return mkIntrin("__operand", {}, w);
    }
}

void Lifter::write(const Insn& in, const ZydisDecodedOperand& op, E v) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) { setReg(op.reg.value, std::move(v)); return; }
    if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) return;
    if (op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS) {
        Stmt& s = push(SK::Call);
        const char* sfx = v->w == 1 ? "byte" : v->w == 2 ? "word" : v->w == 8 ? "qword" : "dword";
        s.e = mkIntrin(std::string(op.mem.segment == ZYDIS_REGISTER_GS ? "__writegs" : "__writefs") + sfx,
                       {address(in, op), v}, ptr_);
        return;
    }
    store(address(in, op), std::move(v));
}

static bool ccOf(ZydisMnemonic m, CC& cc) {
    switch (m) {
#define CC3(X, C) case ZYDIS_MNEMONIC_J##X: case ZYDIS_MNEMONIC_SET##X: case ZYDIS_MNEMONIC_CMOV##X: cc = CC::C; return true;
        CC3(O, O) CC3(NO, NO) CC3(B, B) CC3(NB, NB) CC3(Z, Z) CC3(NZ, NZ) CC3(BE, BE) CC3(NBE, NBE)
        CC3(S, S) CC3(NS, NS) CC3(P, P) CC3(NP, NP) CC3(L, L) CC3(NL, NL) CC3(LE, LE) CC3(NLE, NLE)
#undef CC3
        default: return false;
    }
}

static bool writesFlags(const ZydisDecodedInstruction& d) {
    if (!d.cpu_flags) return false;
    auto all = d.cpu_flags->modified | d.cpu_flags->set_0 | d.cpu_flags->set_1 | d.cpu_flags->undefined;
    return (all & (ZYDIS_CPUFLAG_ZF | ZYDIS_CPUFLAG_CF)) != 0;
}

static bool fcmovOf(ZydisMnemonic m, CC& cc) {
    switch (m) {
        case ZYDIS_MNEMONIC_FCMOVB:   cc = CC::B; return true;
        case ZYDIS_MNEMONIC_FCMOVNB:  cc = CC::NB; return true;
        case ZYDIS_MNEMONIC_FCMOVE:   cc = CC::Z; return true;
        case ZYDIS_MNEMONIC_FCMOVNE:  cc = CC::NZ; return true;
        case ZYDIS_MNEMONIC_FCMOVBE:  cc = CC::BE; return true;
        case ZYDIS_MNEMONIC_FCMOVNBE: cc = CC::NBE; return true;
        case ZYDIS_MNEMONIC_FCMOVU:   cc = CC::P; return true;
        case ZYDIS_MNEMONIC_FCMOVNU:  cc = CC::NP; return true;
        default: return false;
    }
}

size_t Lifter::probes(size_t i) const {
    if (!insns_[i].raw->isCall() || !insns_[i].raw->hasTarget) return 0;
    const ZydisRegister top = ptr_ == 8 ? ZYDIS_REGISTER_RSP : ZYDIS_REGISTER_ESP, size = ptr_ == 8 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX;
    const bool known = ptr_ == 8 && analysis::stackProbe(*prog_.image(), insns_[i].raw->target);
    const size_t most = known ? 8 : 1;
    ZydisRegister same = size;
    if (known && i) if (const Insn& before = insns_[i - 1]; before.d.mnemonic == ZYDIS_MNEMONIC_MOV && before.o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && before.o[0].reg.value == size && before.o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) same = before.o[1].reg.value;
    for (size_t k = i + 1; k <= i + most && k < insns_.size(); ++k) {
        const Insn& next = insns_[k];
        if (insns_[k - 1].raw->fallthrough() != next.raw->address || next.raw->isCall()) return 0;
        if (next.d.mnemonic == ZYDIS_MNEMONIC_SUB && next.o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && next.o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && next.o[0].reg.value == top && (next.o[1].reg.value == size || next.o[1].reg.value == same)) return k;
        for (int o = 0; o < next.d.operand_count; ++o)
            if (next.o[o].type == ZYDIS_OPERAND_TYPE_REGISTER && next.o[o].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                if (const ZydisRegister r = ZydisRegisterGetLargestEnclosing(mode_, next.o[o].reg.value); r == top || r == size || r == same) return 0;
    }
    return 0;
}

void Lifter::grow(size_t i, size_t after) {
    const auto isRax = [&](const ZydisDecodedOperand& op) { return op.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetLargestEnclosing(mode_, op.reg.value) == (ptr_ == 8 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX); };
    const auto touches = [&](const Insn& in, ZydisOperandActions how) {
        for (int k = 0; k < in.d.operand_count; ++k) {
            if (isRax(in.o[k]) && in.o[k].actions & how) return true;
            if (how & ZYDIS_OPERAND_ACTION_MASK_READ && in.o[k].type == ZYDIS_OPERAND_TYPE_MEMORY)
                for (const ZydisRegister r : {in.o[k].mem.base, in.o[k].mem.index}) if (r != ZYDIS_REGISTER_NONE && ZydisRegisterGetLargestEnclosing(mode_, r) == (ptr_ == 8 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX)) return true;
        }
        return false;
    };
    std::optional<i64> size;
    for (size_t k = i; k-- > 0;) {
        const Insn& in = insns_[k];
        if (in.raw->isCall()) break;
        if (!touches(in, ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        if (in.d.mnemonic == ZYDIS_MNEMONIC_MOV && in.o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) size = static_cast<i64>(in.o[1].imm.value.u & ir::maskOf(in.o[0].size / 8));
        break;
    }
    if (size) assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst((u64)-*size & ir::maskOf(ptr_), ptr_), ptr_));
    else {
        const ZydisRegister top = ptr_ == 8 ? ZYDIS_REGISTER_RSP : ZYDIS_REGISTER_ESP;
        std::optional<i64> above;
        tops_.clear();
        for (size_t k = after; k < insns_.size() && !insns_[k].raw->isCall() && insns_[k].d.mnemonic != ZYDIS_MNEMONIC_PUSH; ++k) {
            const Insn& in = insns_[k];
            const bool lea = in.d.mnemonic == ZYDIS_MNEMONIC_LEA && in.o[1].mem.base == top && in.o[1].mem.index == ZYDIS_REGISTER_NONE;
            const bool mov = in.d.mnemonic == ZYDIS_MNEMONIC_MOV && in.o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && in.o[1].reg.value == top;
            if (!lea && !mov) continue;
            const i64 at = lea ? in.o[1].mem.disp.value : 0;
            if (above && *above != at) continue;
            above = at;
            tops_.push_back(k);
        }
        room_ = newTemp_();
        Stmt& s = push(SK::Call);
        s.e = mkIntrin("alloca", {mkVar(kRax, ptr_)}, ptr_);
        s.def = room_;
    }
    bool read = false;
    for (size_t k = after; k < insns_.size() && !read; ++k) {
        read = insns_[k].raw->isCall() ? false : touches(insns_[k], ZYDIS_OPERAND_ACTION_MASK_READ) && insns_[k].d.mnemonic != ZYDIS_MNEMONIC_RET;
        if (insns_[k].raw->isCall() || touches(insns_[k], ZYDIS_OPERAND_ACTION_MASK_WRITE)) break;
    }
    if (!read) assign(kRax, mkVar(newTemp_(), ptr_));
}

bool Lifter::needsOldFlags(size_t i) const {
    for (size_t k = i + 1; k < insns_.size(); ++k) {
        CC cc;
        const auto m = insns_[k].d.mnemonic;
        if ((ccOf(m, cc) || fcmovOf(m, cc)) && cc != CC::Z && cc != CC::NZ && cc != CC::S && cc != CC::NS) return true;
        if (m == ZYDIS_MNEMONIC_ADC || m == ZYDIS_MNEMONIC_SBB || m == ZYDIS_MNEMONIC_RCL ||
            m == ZYDIS_MNEMONIC_RCR || m == ZYDIS_MNEMONIC_CMC) return true;
        if (writesFlags(insns_[k].d) || insns_[k].raw->isCall()) return false;
    }
    return false;
}

bool Lifter::carryUsed(size_t i) const {
    for (size_t k = i + 1; k < insns_.size(); ++k) {
        CC cc;
        const auto m = insns_[k].d.mnemonic;
        if (m == ZYDIS_MNEMONIC_ADC || m == ZYDIS_MNEMONIC_SBB || m == ZYDIS_MNEMONIC_RCL || m == ZYDIS_MNEMONIC_RCR || m == ZYDIS_MNEMONIC_CMC) return true;
        if ((ccOf(m, cc) || fcmovOf(m, cc)) && (cc == CC::B || cc == CC::NB || cc == CC::BE || cc == CC::NBE)) return true;
        if (m == ZYDIS_MNEMONIC_INC || m == ZYDIS_MNEMONIC_DEC) continue;
        if (writesFlags(insns_[k].d) || insns_[k].raw->isCall()) return false;
    }
    return false;
}

bool Lifter::flagsUsed(size_t i) const {
    for (size_t k = i + 1; k < insns_.size(); ++k) {
        const auto& d = insns_[k].d;
        if (d.cpu_flags && (d.cpu_flags->tested & (ZYDIS_CPUFLAG_ZF | ZYDIS_CPUFLAG_CF | ZYDIS_CPUFLAG_SF |
                                                   ZYDIS_CPUFLAG_OF | ZYDIS_CPUFLAG_PF))) return true;
        if (writesFlags(d) || insns_[k].raw->isCall()) return false;
    }
    return true;
}

std::vector<StmtPtr> Lifter::lift(const analysis::BasicBlock& b) {
    out_.clear();
    insns_.clear();
    grows_ = {SIZE_MAX, SIZE_MAX};
    tops_.clear();
    insns_.reserve(b.insnCount);
    for (size_t i = 0; i < b.insnCount; ++i) {
        Insn in;
        in.raw = &fn_.insns[b.firstInsn + i];
        if (!dis_.reDecode(*in.raw, in.d, in.o)) continue;
        insns_.push_back(in);
    }
    auto depth = fpuAt_.find(b.start);
    fpu_ = depth == fpuAt_.end() ? 0 : depth->second;
    afterCall_ = false;
    cmpA_ = -1;
    ahAt_ = SIZE_MAX;
    for (size_t i = 0; i < insns_.size(); ++i) {
        ea_ = insns_[i].raw->address;
        for (const auto& sw : fn_.switches)
            if (sw.idxAt == ea_) {
                if (sw.jmp == ea_) break;
                assign(kFirstFree + (int)(&sw - fn_.switches.data()), sw.wide ? reg(sw.idxReg) : mkCast(reg(sw.idxReg), 4, false));
            }
        now_ = i;
        one(i);
    }
    return std::move(out_);
}

void Lifter::one(size_t i) {
    const Insn& in = insns_[i];
    const auto* o = in.o;
    const int w = o[0].size / 8;
    const auto m = in.d.mnemonic;

    auto arith = [&](Op op, E a, E b) {
        const bool cmp = op == Op::Sub && needsOldFlags(i), carry = op == Op::Add && needsOldFlags(i);
        if ((cmp || carry) && b->k == EK::Load) {
            const int t = newTemp_(), bw = b->w;
            assign(t, b);
            b = mkVar(t, bw);
        }
        if (cmp)   setFlags(mkFlags(FK::Cmp, clone(a), clone(b)));
        if (carry) setFlags(mkFlags(FK::Add, clone(a), clone(b)));
        E r = op == Op::Sub || b->k == EK::Const ? mkBin(op, a, b, w) : mkBin(op, b, a, w);
        const bool res = !cmp && !carry && flagsUsed(i);
        if (res && op == Op::Mul) {
            const bool fixed = b->k == EK::Const;
            const int x = newTemp_(), y = newTemp_();
            assign(x, a);
            assign(y, b);
            write(in, o[0], mkBin(Op::Mul, mkVar(fixed ? x : y, w), mkVar(fixed ? y : x, w), w));
            setFlags(mkFlags(FK::Bit, mkIntrin("__OFMUL__", {mkVar(x, w), mkVar(y, w)}, 1)));
            return;
        }
        if (res && o[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            int t = newTemp_();
            assign(t, r);
            r = mkVar(t, w);
        }
        write(in, o[0], clone(r));
        if (res) setFlags(mkFlags(FK::Res, o[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? clone(r) : read(in, o[0])));
    };

    if (in.raw->way) {
        if (in.raw->alwaysJumps()) push(SK::Jump).target = in.raw->target;
        return;
    }

    if (std::find(tops_.begin(), tops_.end(), i) != tops_.end()) { write(in, o[0], mkVar(room_, ptr_)); return; }
    if (const size_t at = probes(i)) { grows_ = {i, at}; return; }
    if (grows_.second == i) { grow(grows_.first, i + 1); return; }
    if (ptr_ == 4 && in.raw->isCall() && in.raw->hasTarget && analysis::stackProbe(*prog_.image(), in.raw->target)) { grow(i, i + 1); return; }

    if (in.d.attributes & ZYDIS_ATTRIB_HAS_LOCK) if (lockedOp(in)) return;

    CC cc;
    if (ccOf(m, cc)) {
        if (in.raw->isCondJump()) {
            Stmt& s = push(SK::Branch);
            s.e = cond(cc);
            s.target = in.raw->target;
        } else if (in.d.meta.category == ZYDIS_CATEGORY_CMOV) {
            auto sel = std::make_shared<Expr>();
            sel->k = EK::Select;
            sel->w = (u8)w;
            E old = read(in, o[0]);
            old->tied = true;
            sel->a = {cond(cc), read(in, o[1]), old};
            write(in, o[0], sel);
        } else {
            write(in, o[0], cond(cc));
        }
        return;
    }

    switch (m) {
        case ZYDIS_MNEMONIC_NOP: case ZYDIS_MNEMONIC_ENDBR32: case ZYDIS_MNEMONIC_ENDBR64: case ZYDIS_MNEMONIC_PAUSE:
        case ZYDIS_MNEMONIC_PREFETCHNTA: case ZYDIS_MNEMONIC_PREFETCHT0: case ZYDIS_MNEMONIC_PREFETCHT1:
        case ZYDIS_MNEMONIC_PREFETCHT2: case ZYDIS_MNEMONIC_PREFETCHW: case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_CLD:
            return;
        case ZYDIS_MNEMONIC_INT3: case ZYDIS_MNEMONIC_UD2: {
            Stmt& s = push(SK::Call);
            s.e = mkIntrin(m == ZYDIS_MNEMONIC_INT3 ? "__debugbreak" : "__ud2", {}, ptr_);
            return;
        }
        case ZYDIS_MNEMONIC_INT:
            if (o[0].imm.value.u == 0x29) {
                Stmt& s = push(SK::Call);
                s.e = mkIntrin("__fastfail", {mkVar(kRcx, 4)}, ptr_);
                return;
            }
            break;

        case ZYDIS_MNEMONIC_MOV:
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                !isGpr(o[1].reg.value)) break;
            if (ptr_ == 8 && w == 4 && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                if (const auto t = analysis::immTarget(*prog_.image(), in.raw->address, in.d, o[1])) {
                    assign(ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, o[0].reg.value)), mkConst(*t, 8, true));
                    return;
                }
            write(in, o[0], read(in, o[1], w));
            return;
        case ZYDIS_MNEMONIC_MOVZX: write(in, o[0], mkCast(read(in, o[1]), w, false)); return;
        case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD: write(in, o[0], mkCast(read(in, o[1]), w, true)); return;
        case ZYDIS_MNEMONIC_CBW:  assign(kRax, mkCast(mkVar(kRax, 1), 2, true)); return;
        case ZYDIS_MNEMONIC_CWD:  setReg(ZYDIS_REGISTER_DX, mkBin(Op::Sar, mkVar(kRax, 2), mkConst(15, 1), 2)); return;
        case ZYDIS_MNEMONIC_CWDE: assign(kRax, mkCast(mkVar(kRax, 2), 4, true)); return;
        case ZYDIS_MNEMONIC_CDQE: assign(kRax, mkCast(mkVar(kRax, 4), 8, true)); return;
        case ZYDIS_MNEMONIC_CDQ:  assign(kRdx, mkBin(Op::Sar, mkVar(kRax, 4), mkConst(31, 1), 4)); return;
        case ZYDIS_MNEMONIC_CQO:  assign(kRdx, mkBin(Op::Sar, mkVar(kRax, 8), mkConst(63, 1), 8)); return;
        case ZYDIS_MNEMONIC_LEA:  write(in, o[0], mkCast(address(in, o[1]), w, false)); return;

        case ZYDIS_MNEMONIC_PUSH: {
            E v = o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? read(in, o[0], ptr_) : mkCast(read(in, o[0]), ptr_, false);
            if (o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !v->isAddr)
                v = mkConst((u64)signedOf(o[0].imm.value.u, 8), ptr_);
            const bool usesSp = o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && isGpr(o[0].reg.value) && ZydisRegisterGetId(o[0].reg.value) == kRsp;
            if (usesSp || o[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                int t = newTemp_();
                assign(t, v);
                v = mkVar(t, ptr_);
            }
            assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst((u64)-ptr_, ptr_), ptr_));
            store(mkVar(kRsp, ptr_), v);
            return;
        }
        case ZYDIS_MNEMONIC_POP:
            if (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                const int t = newTemp_();
                assign(t, mkLoad(mkVar(kRsp, ptr_), ptr_));
                assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst(ptr_, ptr_), ptr_));
                write(in, o[0], mkVar(t, ptr_));
                return;
            }
            write(in, o[0], mkLoad(mkVar(kRsp, ptr_), ptr_));
            if (!out_.empty() && out_.back()->k == SK::Assign) out_.back()->popped = !i || insns_[i - 1].d.mnemonic != ZYDIS_MNEMONIC_PUSH;
            if (!(o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && isGpr(o[0].reg.value) &&
                  ZydisRegisterGetId(o[0].reg.value) == kRsp))
                assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst(ptr_, ptr_), ptr_));
            return;
        case ZYDIS_MNEMONIC_PUSHFQ: case ZYDIS_MNEMONIC_PUSHFD: {
            const int t = newTemp_();
            Stmt& s = push(SK::Call);
            s.e = mkOnce("__readeflags", ptr_);
            s.def = t;
            assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst((u64)-ptr_, ptr_), ptr_));
            store(mkVar(kRsp, ptr_), mkVar(t, ptr_));
            return;
        }
        case ZYDIS_MNEMONIC_RDTSC: {
            const int t = newTemp_();
            Stmt& s = push(SK::Call);
            s.e = mkOnce("__rdtsc", 8);
            s.def = t;
            setReg(ZYDIS_REGISTER_EAX, mkCast(mkVar(t, 8), 4, false));
            setReg(ZYDIS_REGISTER_EDX, mkCast(mkBin(Op::Shr, mkVar(t, 8), mkConst(32, 1), 8), 4, false));
            return;
        }
        case ZYDIS_MNEMONIC_POPFQ: case ZYDIS_MNEMONIC_POPFD: {
            Stmt& s = push(SK::Call);
            s.e = mkIntrin("__writeeflags", {mkLoad(mkVar(kRsp, ptr_), ptr_)}, ptr_);
            assign(kRsp, mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst(ptr_, ptr_), ptr_));
            setFlags(mkFlags(FK::Res, mkIntrin("__flags_popf", {}, 4)));
            return;
        }
        case ZYDIS_MNEMONIC_LEAVE:
            assign(kRsp, mkBin(Op::Add, mkVar(kRbp, ptr_), mkConst(ptr_, ptr_), ptr_));
            assign(kRbp, mkLoad(mkBin(Op::Add, mkVar(kRsp, ptr_), mkConst((u64)-ptr_, ptr_), ptr_), ptr_));
            return;

        case ZYDIS_MNEMONIC_ADD: arith(Op::Add, read(in, o[0]), read(in, o[1], w)); return;
        case ZYDIS_MNEMONIC_SUB:
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                o[0].reg.value == o[1].reg.value) {
                write(in, o[0], mkConst(0, w));
                setFlags(mkFlags(FK::Res, mkConst(0, w)));
                return;
            }
            arith(Op::Sub, read(in, o[0]), read(in, o[1], w));
            return;
        case ZYDIS_MNEMONIC_INC: arith(Op::Add, read(in, o[0]), mkConst(1, w)); return;
        case ZYDIS_MNEMONIC_DEC: arith(Op::Sub, read(in, o[0]), mkConst(1, w)); return;
        case ZYDIS_MNEMONIC_AND: arith(Op::And, read(in, o[0]), read(in, o[1], w)); return;
        case ZYDIS_MNEMONIC_OR:  arith(Op::Or,  read(in, o[0]), read(in, o[1], w)); return;
        case ZYDIS_MNEMONIC_XOR:
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                o[0].reg.value == o[1].reg.value) {
                write(in, o[0], mkConst(0, w));
                setFlags(mkFlags(FK::Res, mkConst(0, w)));
                return;
            }
            arith(Op::Xor, read(in, o[0]), read(in, o[1], w));
            return;
        case ZYDIS_MNEMONIC_NEG:
            if (needsOldFlags(i)) {
                setFlags(mkFlags(FK::Cmp, mkConst(0, w), read(in, o[0])));
                write(in, o[0], mkUn(UOp::Neg, read(in, o[0]), w));
            } else {
                write(in, o[0], mkUn(UOp::Neg, read(in, o[0]), w));
                setFlags(mkFlags(FK::Res, read(in, o[0])));
            }
            return;
        case ZYDIS_MNEMONIC_NOT: write(in, o[0], mkUn(UOp::Not, read(in, o[0]), w)); return;

        case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB: {
            const bool sbb = m == ZYDIS_MNEMONIC_SBB;
            E carry = mkCast(cond(CC::B), w, false);
            if (sbb && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                o[0].reg.value == o[1].reg.value) {
                if (carryUsed(i)) {
                    const int was = newTemp_();
                    assign(was, carry);
                    write(in, o[0], mkUn(UOp::Neg, mkVar(was, w), w));
                    setFlags(mkFlags(FK::Cmp, mkConst(0, w), mkVar(was, w)));
                    return;
                }
                write(in, o[0], mkUn(UOp::Neg, carry, w));
            } else {
                if (!sbb && carryUsed(i)) {
                    const int was = newTemp_(), by = newTemp_(), now = newTemp_();
                    assign(was, read(in, o[0]));
                    assign(by, carry);
                    assign(now, mkBin(Op::Add, mkBin(Op::Add, mkVar(was, w), read(in, o[1], w), w), mkVar(by, w), w));
                    write(in, o[0], mkVar(now, w));
                    E flags = mkFlags(FK::Carry, mkVar(now, w), mkVar(was, w));
                    flags->a.push_back(mkBin(Op::Ne, mkVar(by, w), mkConst(0, w), 1));
                    setFlags(flags);
                    return;
                }
                if (sbb && ((w == 4 && ptr_ == 4 && comparesWide(i) && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER) || carryUsed(i))) {
                    bool nested = false;
                    for (size_t k = i; k-- > 0;)
                        if (writesFlags(insns_[k].d)) { nested = insns_[k].d.mnemonic == ZYDIS_MNEMONIC_SBB; break; }
                    E less = cond(CC::B);
                    if (nested) {
                        const int was = newTemp_();
                        assign(was, carry);
                        carry = mkVar(was, w);
                        less = mkBin(Op::Ne, mkVar(was, w), mkConst(0, w), 1);
                    }
                    const int hi = newTemp_(), by = newTemp_();
                    assign(hi, read(in, o[0]));
                    assign(by, read(in, o[1], w));
                    write(in, o[0], mkBin(Op::Sub, mkBin(Op::Sub, mkVar(hi, w), mkVar(by, w), w), carry, w));
                    E flags = mkFlags(FK::Borrow, mkVar(hi, w), mkVar(by, w));
                    flags->a.push_back(less);
                    setFlags(flags);
                    return;
                }
                E r = mkBin(sbb ? Op::Sub : Op::Add, mkBin(sbb ? Op::Sub : Op::Add, read(in, o[0]), read(in, o[1], w), w), carry, w);
                write(in, o[0], r);
            }
            setFlags(mkFlags(FK::Res, read(in, o[0])));
            return;
        }
        case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR:
        case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR: {
            E n = read(in, o[1], 1), v = read(in, o[0]);
            const int mask = w == 8 ? 63 : 31;
            if (n->k == EK::Const) n = mkConst(n->imm & mask, 1);
            const Op op = m == ZYDIS_MNEMONIC_SHL ? Op::Shl : m == ZYDIS_MNEMONIC_SHR ? Op::Shr
                        : m == ZYDIS_MNEMONIC_SAR ? Op::Sar : m == ZYDIS_MNEMONIC_ROL ? Op::Rol : Op::Ror;
            if (needsOldFlags(i) && n->k == EK::Const && n->imm && op != Op::Rol && op != Op::Ror) {
                u64 bit = op == Op::Shl ? w * 8 - n->imm : n->imm - 1;
                setFlags(mkFlags(FK::Bit, mkBin(Op::And, clone(v), mkConst(1ull << (bit & 63), w), w)));
                write(in, o[0], mkBin(op, v, n, w));
            } else {
                write(in, o[0], mkBin(op, v, n, w));
                if (op != Op::Rol && op != Op::Ror) setFlags(mkFlags(FK::Res, read(in, o[0])));
            }
            return;
        }
        case ZYDIS_MNEMONIC_SHLD: case ZYDIS_MNEMONIC_SHRD:
            if (w == 4) {
                const bool left = m == ZYDIS_MNEMONIC_SHLD;
                E n = read(in, o[2], 1);
                if (n->k == EK::Const) n = mkConst(n->imm & 31, 1);
                if (n->k == EK::Const && !n->imm) return;
                E v = mkIntrin("__PAIR64__", {read(in, o[left ? 0 : 1]), read(in, o[left ? 1 : 0])}, 8);
                if (left && n->k == EK::Const) v = mkBin(Op::Shr, v, mkConst(32 - n->imm, 1), 8);
                else if (left) v = mkBin(Op::Shr, mkBin(Op::Shl, v, n, 8), mkConst(32, 1), 8);
                else v = mkBin(Op::Shr, v, n, 8);
                write(in, o[0], mkCast(v, 4, false));
                return;
            }
            write(in, o[0], mkIntrin(m == ZYDIS_MNEMONIC_SHLD ? "__SHLD__" : "__SHRD__",
                                     {read(in, o[0]), read(in, o[1]), read(in, o[2], 1)}, w));
            return;
        case ZYDIS_MNEMONIC_CMP:
            setFlags(mkFlags(FK::Cmp, read(in, o[0]), read(in, o[1], w)));
            return;
        case ZYDIS_MNEMONIC_LAHF:
            if (cmpA_ >= 0) ahAt_ = i;
            break;
        case ZYDIS_MNEMONIC_SAHF:
            if (ahAt_ != SIZE_MAX) { setFlags(mkFlags(FK::Fp, mkVar(cmpA_, cmpW_, true), mkVar(cmpB_, cmpW_, true))); return; }
            break;
        case ZYDIS_MNEMONIC_TEST:
            if (ahAt_ != SIZE_MAX && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == ZYDIS_REGISTER_AH &&
                o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                bool kept = true;
                for (size_t k = ahAt_ + 1; k < i; ++k)
                    for (int j = 0; j < insns_[k].d.operand_count; ++j) {
                        const auto& q = insns_[k].o[j];
                        if (q.type == ZYDIS_OPERAND_TYPE_REGISTER && (q.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && isGpr(q.reg.value) &&
                            ZydisRegisterGetLargestEnclosing(mode_, q.reg.value) == ZydisRegisterGetLargestEnclosing(mode_, ZYDIS_REGISTER_EAX)) kept = false;
                    }
                if (kept) {
                    E f = mkFlags(FK::Ah, mkVar(cmpA_, cmpW_, true), mkVar(cmpB_, cmpW_, true));
                    f->imm = o[1].imm.value.u & 0xFF;
                    setFlags(f);
                    return;
                }
            }
            setFlags(mkFlags(FK::Test, read(in, o[0]), read(in, o[1], w)));
            return;
        case ZYDIS_MNEMONIC_BT: case ZYDIS_MNEMONIC_BTS: case ZYDIS_MNEMONIC_BTR: case ZYDIS_MNEMONIC_BTC: {
            if (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && o[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) break;
            E n = simplify(mkCast(read(in, o[1]), w, false)), v = read(in, o[0]);
            const u64 mask = w * 8 - 1;
            E one = n->k == EK::Const ? mkConst(1ull << (n->imm & mask), w)
                                      : mkBin(Op::Shl, mkConst(1, w), mkCast(mkBin(Op::And, clone(n), mkConst(mask, w), w), 1, false), w);
            if (n->k == EK::Const) setFlags(mkFlags(FK::Bit, mkBin(Op::And, clone(v), clone(one), w)));
            else setFlags(mkFlags(FK::Bit, mkIntrin(w == 8 ? "_bittest64" : "_bittest", {clone(v), clone(n)}, 1)));
            if (m == ZYDIS_MNEMONIC_BTS) write(in, o[0], mkBin(Op::Or, v, one, w));
            if (m == ZYDIS_MNEMONIC_BTC) write(in, o[0], mkBin(Op::Xor, v, one, w));
            if (m == ZYDIS_MNEMONIC_BTR)
                write(in, o[0], mkBin(Op::And, v, one->k == EK::Const ? mkConst(~one->imm, w) : mkUn(UOp::Not, one, w), w));
            return;
        }

        case ZYDIS_MNEMONIC_IMUL:
            if (in.d.operand_count_visible == 2) { arith(Op::Mul, read(in, o[0]), read(in, o[1], w)); return; }
            if (in.d.operand_count_visible == 3) { arith(Op::Mul, read(in, o[1]), read(in, o[2], w)); return; }
            [[fallthrough]];
        case ZYDIS_MNEMONIC_MUL: {
            const bool s = m == ZYDIS_MNEMONIC_IMUL;
            if (w == 1) {
                assign(kRax, mkBin(Op::Mul, mkCast(mkVar(kRax, 1), 2, s), mkCast(read(in, o[0]), 2, s), 2));
                return;
            }
            int a = newTemp_(), b = newTemp_();
            assign(a, mkVar(kRax, w));
            assign(b, read(in, o[0]));
            if (w == 2) {
                setReg(ZYDIS_REGISTER_AX, mkBin(Op::Mul, mkVar(a, 2), mkVar(b, 2), 2));
                setReg(ZYDIS_REGISTER_DX, mkCast(mkBin(Op::Shr, mkBin(Op::Mul, mkCast(mkVar(a, 2), 4, s), mkCast(mkVar(b, 2), 4, s), 4), mkConst(16, 1), 4), 2, false));
                out_.back()->side = true;
                return;
            }
            assign(kRax, mkBin(Op::Mul, mkVar(a, w), mkVar(b, w), w));
            if (w == 8) assign(kRdx, mkIntrin(s ? "__mulh" : "__umulh", {mkVar(a, 8), mkVar(b, 8)}, 8));
            else assign(kRdx, mkCast(mkBin(Op::Shr, mkBin(Op::Mul, mkCast(mkVar(a, 4), 8, s), mkCast(mkVar(b, 4), 8, s), 8),
                                           mkConst(32, 1), 8), 4, false));
            out_.back()->side = ptr_ == 8;
            if (flagsUsed(i)) setFlags(mkFlags(FK::Bit, s ? mkIntrin("__OFMUL__", {mkVar(a, w), mkVar(b, w)}, 1) : mkUn(UOp::LNot, mkIntrin("is_mul_ok", {mkVar(a, w), mkVar(b, w)}, 1), 1)));
            return;
        }
        case ZYDIS_MNEMONIC_DIV: case ZYDIS_MNEMONIC_IDIV: {
            const bool s = m == ZYDIS_MNEMONIC_IDIV;
            int a = newTemp_(), b = newTemp_();
            if (w < 4) {
                assign(a, mkVar(kRax, 2));
                assign(b, w == 1 ? mkCast(read(in, o[0]), 2, s) : read(in, o[0]));
                setReg(w == 1 ? ZYDIS_REGISTER_AL : ZYDIS_REGISTER_AX, mkBin(s ? Op::SDiv : Op::UDiv, mkVar(a, 2), mkVar(b, 2), 2));
                setReg(w == 1 ? ZYDIS_REGISTER_AH : ZYDIS_REGISTER_DX, mkBin(s ? Op::SMod : Op::UMod, mkVar(a, 2), mkVar(b, 2), 2));
                out_.back()->side = true;
                return;
            }
            assign(a, mkVar(kRax, w));
            assign(b, read(in, o[0]));
            assign(kRax, mkBin(s ? Op::SDiv : Op::UDiv, mkVar(a, w), mkVar(b, w), w));
            assign(kRdx, mkBin(s ? Op::SMod : Op::UMod, mkVar(a, w), mkVar(b, w), w));
            out_.back()->side = true;
            return;
        }
        case ZYDIS_MNEMONIC_BSWAP:
            write(in, o[0], mkIntrin(w == 8 ? "_byteswap_uint64" : "_byteswap_ulong", {read(in, o[0])}, w));
            return;
        case ZYDIS_MNEMONIC_XCHG:
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                int t = newTemp_();
                assign(t, read(in, o[0]));
                write(in, o[0], read(in, o[1]));
                write(in, o[1], mkVar(t, w));
                return;
            }
            if (lockedOp(in)) return;
            break;

        case ZYDIS_MNEMONIC_CALL: {
            if (ptr_ == 4 && in.raw->hasTarget && prog_.image()->isUnix()) {
                const E next = mkConst(in.raw->fallthrough(), 4, true);
                if (in.raw->target == in.raw->fallthrough()) {
                    assign(kRsp, mkBin(Op::Add, mkVar(kRsp, 4), mkConst((u32)-4, 4), 4));
                    store(mkVar(kRsp, 4), next);
                    return;
                }
                if (const int r = prog_.image()->pcThunk(in.raw->target); r >= 0) { assign(r, next); return; }
            }
            if (const auto h = wideHelper(in); h != analysis::Helper::None) { wideOp(h, in, false); return; }
            if (const int sh = ptr_ == 4 && in.raw->hasTarget ? shiftHelper(in.raw->target) : 0) {
                const int t = newTemp_();
                assign(t, mkBin(sh == 1 ? Op::Shl : sh == 2 ? Op::Shr : Op::Sar, mkIntrin("__PAIR64__", {mkVar(kRdx, 4), mkVar(kRax, 4)}, 8), mkVar(kRcx, 1), 8));
                assign(kRax, mkVar(t, 4));
                assign(kRdx, mkCast(mkBin(Op::Shr, mkVar(t, 8), mkConst(32, 1), 8), 4, false));
                return;
            }
            if (const auto e = ptr_ == 4 ? analysis::frameEffect(*prog_.image(), &fn_.insns[0], in.raw) : std::nullopt) {
                const auto by = [](int loc, i32 n) { return mkBin(Op::Add, mkVar(loc, 4), mkConst((u32)n, 4), 4); };
                if (e->enters) {
                    store(by(kRsp, e->frame), mkVar(kRbp, 4));
                    assign(kRbp, by(kRsp, e->frame));
                    assign(kRsp, by(kRsp, e->stack));
                    if (e->slot) store(by(kRbp, e->slot), e->saved == e->stack ? mkVar(kRsp, 4) : by(kRsp, e->saved - e->stack));
                } else {
                    assign(kRsp, by(kRbp, e->stack));
                    assign(kRbp, mkLoad(by(kRsp, -e->stack), 4));
                }
                return;
            }
            Stmt& s = push(SK::Call);
            auto c = std::make_shared<Expr>();
            c->k = EK::Call;
            c->w = (u8)ptr_;
            if (in.raw->hasTarget) c->target = in.raw->target;
            else if (E to = read(in, o[0]); to->k == EK::Const && to->isAddr) c->target = to->imm;
            else c->tgt = std::move(to);
            s.e = c;
            s.def = kRax;
            if (ptr_ == 8) {
                const u32 scratch = analysis::abiOf(*prog_.image()).scratch;
                for (int r = 1; r < 32; ++r) if (scratch >> r & 1) s.clob.push_back(r);
                s.clob.push_back(kFlags);
            }
            else s.clob = {kSt0 + std::min(fpu_, 7), kRcx, kRdx, kXmm0, kXmm0 + 1, kXmm0 + 2, kXmm0 + 3, kXmm0 + 4, kXmm0 + 5, kXmm0 + 6, kXmm0 + 7, kFlags};
            if (ptr_ == 4) x87Effect(in, fpu_, afterCall_);
            return;
        }
        case ZYDIS_MNEMONIC_RET: {
            Stmt& s = push(SK::Ret);
            if (fpu_ > 0) s.addr = mkVar(kSt0 + fpu_ - 1, 8, true);
            return;
        }
        case ZYDIS_MNEMONIC_JMP: {
            if (const auto* sw = fn_.switchAt(ea_)) {
                Stmt& s = push(SK::Switch);
                s.e = sw->idxAt == sw->jmp ? reg(sw->idxReg) : mkVar(kFirstFree + (int)(sw - fn_.switches.data()), sw->wide ? 8 : 4);
                s.target = ea_;
                return;
            }
            if (const auto h = wideHelper(in); h != analysis::Helper::None) {
                wideOp(h, in, true);
                push(SK::Ret);
                return;
            }
            Stmt& s = push(SK::Jump);
            s.target = in.raw->hasTarget ? in.raw->target : 0;
            if (!in.raw->hasTarget) {
                s.e = read(in, o[0]);
                if (s.e->k == EK::Const && s.e->isAddr) { s.target = s.e->imm; s.e = nullptr; }
            }
            return;
        }
        default: break;
    }
    if (stringOp(in) || sse(in, i) || (ptr_ == 4 && x87(in))) return;
    generic(in);
}

bool Lifter::lockedOp(const Insn& in) {
    const auto* o = in.o;
    const int w = o[0].size / 8;
    if (o[0].type != ZYDIS_OPERAND_TYPE_MEMORY) return false;
    const std::string sfx = w == 8 ? "64" : w == 2 ? "16" : w == 1 ? "8" : "";
    auto call = [&](const std::string& name, std::vector<E> args) {
        int t = newTemp_();
        Stmt& s = push(SK::Call);
        args.insert(args.begin(), address(in, o[0]));
        s.e = mkIntrin(name + sfx, std::move(args), w);
        s.def = t;
        return mkVar(t, w);
    };
    switch (in.d.mnemonic) {
        case ZYDIS_MNEMONIC_INC: setFlags(mkFlags(FK::Res, call("_InterlockedIncrement", {}))); return true;
        case ZYDIS_MNEMONIC_DEC: setFlags(mkFlags(FK::Res, call("_InterlockedDecrement", {}))); return true;
        case ZYDIS_MNEMONIC_ADD: {
            E old = call("_InterlockedExchangeAdd", {read(in, o[1], w)});
            setFlags(mkFlags(FK::Res, mkBin(Op::Add, old, read(in, o[1], w), w)));
            return true;
        }
        case ZYDIS_MNEMONIC_SUB: {
            E old = call("_InterlockedExchangeAdd", {simplify(mkUn(UOp::Neg, read(in, o[1], w), w))});
            setFlags(mkFlags(FK::Cmp, old, read(in, o[1], w)));
            return true;
        }
        case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: {
            const auto m = in.d.mnemonic;
            E old = call(m == ZYDIS_MNEMONIC_AND ? "_InterlockedAnd" : m == ZYDIS_MNEMONIC_OR ? "_InterlockedOr" : "_InterlockedXor",
                         {read(in, o[1], w)});
            setFlags(mkFlags(FK::Res, mkBin(m == ZYDIS_MNEMONIC_AND ? Op::And : m == ZYDIS_MNEMONIC_OR ? Op::Or : Op::Xor,
                                            old, read(in, o[1], w), w)));
            return true;
        }
        case ZYDIS_MNEMONIC_XADD: {
            int k = newTemp_();
            assign(k, read(in, o[1]));
            E old = call("_InterlockedExchangeAdd", {mkVar(k, w)});
            write(in, o[1], old);
            setFlags(mkFlags(FK::Res, mkBin(Op::Add, clone(old), mkVar(k, w), w)));
            return true;
        }
        case ZYDIS_MNEMONIC_XCHG: write(in, o[1], call("_InterlockedExchange", {read(in, o[1])})); return true;
        case ZYDIS_MNEMONIC_CMPXCHG: {
            int k = newTemp_();
            assign(k, mkVar(kRax, w));
            E old = call("_InterlockedCompareExchange", {read(in, o[1]), mkVar(k, w)});
            setFlags(mkFlags(FK::Cmp, mkVar(k, w), clone(old)));
            setReg(w == 8 ? ZYDIS_REGISTER_RAX : w == 4 ? ZYDIS_REGISTER_EAX : w == 2 ? ZYDIS_REGISTER_AX : ZYDIS_REGISTER_AL, old);
            return true;
        }
        default: return false;
    }
}

bool Lifter::stringOp(const Insn& in) {
    int w = 0;
    bool movs = false;
    switch (in.d.mnemonic) {
        case ZYDIS_MNEMONIC_MOVSB: w = 1; movs = true; break;
        case ZYDIS_MNEMONIC_MOVSW: w = 2; movs = true; break;
        case ZYDIS_MNEMONIC_MOVSD: if (in.d.meta.category != ZYDIS_CATEGORY_STRINGOP) return false; w = 4; movs = true; break;
        case ZYDIS_MNEMONIC_MOVSQ: w = 8; movs = true; break;
        case ZYDIS_MNEMONIC_STOSB: w = 1; break;
        case ZYDIS_MNEMONIC_STOSW: w = 2; break;
        case ZYDIS_MNEMONIC_STOSD: w = 4; break;
        case ZYDIS_MNEMONIC_STOSQ: w = 8; break;
        default: return false;
    }
    const bool rep = in.d.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE);
    E n = rep ? mkBin(Op::Mul, mkVar(kRcx, ptr_), mkConst(w, ptr_), ptr_) : mkConst(w, ptr_);
    if (!rep) {
        store(mkVar(kRdi, ptr_), movs ? mkLoad(mkVar(kRsi, ptr_), w) : mkVar(kRax, w));
    } else {
        Stmt& s = push(SK::Call);
        if (movs) s.e = mkIntrin("qmemcpy", {mkVar(kRdi, ptr_), mkVar(kRsi, ptr_), clone(n)}, ptr_);
        else if (w == 1) s.e = mkIntrin("memset", {mkVar(kRdi, ptr_), mkVar(kRax, 1), mkVar(kRcx, ptr_)}, ptr_);
        else s.e = mkIntrin(w == 8 ? "memset64" : w == 4 ? "memset32" : "memset16",
                            {mkVar(kRdi, ptr_), mkVar(kRax, w), mkVar(kRcx, ptr_)}, ptr_);
    }
    assign(kRdi, mkBin(Op::Add, mkVar(kRdi, ptr_), clone(n), ptr_));
    if (movs) assign(kRsi, mkBin(Op::Add, mkVar(kRsi, ptr_), clone(n), ptr_));
    if (rep) assign(kRcx, mkConst(0, ptr_));
    return true;
}

bool Lifter::sse(const Insn& in, size_t) {
    const auto* o = in.o;
    const int n = in.d.operand_count_visible;
    auto bin = [&](Op op, int w) {
        const bool v3 = n == 3;
        write(in, o[0], mkBin(op, read(in, o[v3 ? 1 : 0], w, true), read(in, o[v3 ? 2 : 1], w, true), w, true));
    };
    auto fn2 = [&](const char* name, int w) {
        const bool v3 = n == 3;
        write(in, o[0], mkIntrin(name, {read(in, o[v3 ? 1 : 0], w, true), read(in, o[v3 ? 2 : 1], w, true)}, w, true));
    };
    auto move = [&](int w, bool fp) {
        if (n == 3) return false;
        if (fp && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            write(in, o[0], mkIntrin(w == 4 ? "_mm_move_ss" : "_mm_move_sd", {read(in, o[0], 16), read(in, o[1], 16)}, 16));
            return true;
        }
        E v = read(in, o[1], w, fp);
        if (fp && (v->k == EK::Load || v->k == EK::Var)) { v = std::make_shared<Expr>(*v); v->plain = true; }
        write(in, o[0], v);
        return true;
    };
    auto compare = [&](int w) {
        bool saved = false;
        for (size_t k = now_ + 1; k < insns_.size() && !saved; ++k) {
            saved = insns_[k].d.mnemonic == ZYDIS_MNEMONIC_LAHF;
            if (writesFlags(insns_[k].d)) break;
        }
        E a = read(in, o[0], w, true), b = read(in, o[1], w, true);
        if (saved) {
            cmpA_ = newTemp_();
            cmpB_ = newTemp_();
            cmpW_ = w;
            assign(cmpA_, a);
            assign(cmpB_, b);
            a = mkVar(cmpA_, w, true);
            b = mkVar(cmpB_, w, true);
        }
        setFlags(mkFlags(FK::Fp, a, b));
        return true;
    };
    switch (in.d.mnemonic) {
        case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_VMOVSS: return move(4, true);
        case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_VMOVSD: return move(8, true);
        case ZYDIS_MNEMONIC_MOVLPD: case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_VMOVLPD: case ZYDIS_MNEMONIC_VMOVLPS:
            if (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY) return move(8, false);
            if (n != 2) return false;
            write(in, o[0], mkIntrin("_mm_move_sd", {read(in, o[0], 16), read(in, o[1], 8)}, 16));
            return true;
        case ZYDIS_MNEMONIC_MOVHPD: case ZYDIS_MNEMONIC_MOVHPS:
            if (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY) write(in, o[0], resize(mkIntrin("_mm_unpackhi_pd", {read(in, o[1], 16), read(in, o[1], 16)}, 16), 8, false));
            else write(in, o[0], mkIntrin("_mm_unpacklo_pd", {read(in, o[0], 16), read(in, o[1], 8)}, 16));
            return true;
        case ZYDIS_MNEMONIC_MOVD: case ZYDIS_MNEMONIC_VMOVD: case ZYDIS_MNEMONIC_MOVQ: case ZYDIS_MNEMONIC_VMOVQ: {
            if (n != 2) return false;
            const int w = in.d.mnemonic == ZYDIS_MNEMONIC_MOVD || in.d.mnemonic == ZYDIS_MNEMONIC_VMOVD
                              ? (o[0].size == 64 || o[1].size == 64 ? 8 : 4) : 8;
            write(in, o[0], read(in, o[1], w, false));
            return true;
        }
        case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVUPD:
        case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVDQU: case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVUPS:
        case ZYDIS_MNEMONIC_VMOVAPD: case ZYDIS_MNEMONIC_VMOVUPD: case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
            if (o[0].size > 128 || o[1].size > 128) return false;
            return move(16, false);
        case ZYDIS_MNEMONIC_ADDSS: case ZYDIS_MNEMONIC_VADDSS: bin(Op::Add, 4); return true;
        case ZYDIS_MNEMONIC_ADDSD: case ZYDIS_MNEMONIC_VADDSD: bin(Op::Add, 8); return true;
        case ZYDIS_MNEMONIC_SUBSS: case ZYDIS_MNEMONIC_VSUBSS: bin(Op::Sub, 4); return true;
        case ZYDIS_MNEMONIC_SUBSD: case ZYDIS_MNEMONIC_VSUBSD: bin(Op::Sub, 8); return true;
        case ZYDIS_MNEMONIC_MULSS: case ZYDIS_MNEMONIC_VMULSS: bin(Op::Mul, 4); return true;
        case ZYDIS_MNEMONIC_MULSD: case ZYDIS_MNEMONIC_VMULSD: bin(Op::Mul, 8); return true;
        case ZYDIS_MNEMONIC_DIVSS: case ZYDIS_MNEMONIC_VDIVSS: bin(Op::SDiv, 4); return true;
        case ZYDIS_MNEMONIC_DIVSD: case ZYDIS_MNEMONIC_VDIVSD: bin(Op::SDiv, 8); return true;
        case ZYDIS_MNEMONIC_MINSS: case ZYDIS_MNEMONIC_VMINSS: fn2("fminf", 4); return true;
        case ZYDIS_MNEMONIC_MAXSS: case ZYDIS_MNEMONIC_VMAXSS: fn2("fmaxf", 4); return true;
        case ZYDIS_MNEMONIC_MINSD: case ZYDIS_MNEMONIC_VMINSD: fn2("fmin", 8); return true;
        case ZYDIS_MNEMONIC_MAXSD: case ZYDIS_MNEMONIC_VMAXSD: fn2("fmax", 8); return true;
        case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_VSQRTSS:
            write(in, o[0], mkIntrin("sqrtf", {read(in, o[n - 1], 4, true)}, 4, true)); return true;
        case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_VSQRTSD:
            write(in, o[0], mkIntrin("sqrt", {read(in, o[n - 1], 8, true)}, 8, true)); return true;
        case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SS:
            write(in, o[0], mkCast(read(in, o[n - 1]), 4, true, true)); return true;
        case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_VCVTSI2SD:
            write(in, o[0], mkCast(read(in, o[n - 1]), 8, true, true)); return true;
        case ZYDIS_MNEMONIC_CVTTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
            write(in, o[0], mkCast(read(in, o[1], 4, true), o[0].size / 8, true, false)); return true;
        case ZYDIS_MNEMONIC_CVTTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
            write(in, o[0], mkCast(read(in, o[1], 8, true), o[0].size / 8, true, false)); return true;
        case ZYDIS_MNEMONIC_CVTSS2SI:
            write(in, o[0], mkIntrin("lrintf", {read(in, o[1], 4, true)}, o[0].size / 8)); return true;
        case ZYDIS_MNEMONIC_CVTSD2SI:
            write(in, o[0], mkIntrin("lrint", {read(in, o[1], 8, true)}, o[0].size / 8)); return true;
        case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_VCVTSS2SD:
            write(in, o[0], mkCast(read(in, o[n - 1], 4, true), 8, true, true)); return true;
        case ZYDIS_MNEMONIC_CVTSD2SS: case ZYDIS_MNEMONIC_VCVTSD2SS:
            write(in, o[0], mkCast(read(in, o[n - 1], 8, true), 4, true, true)); return true;
        case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VCOMISS:
            return compare(4);
        case ZYDIS_MNEMONIC_UCOMISD: case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_VUCOMISD: case ZYDIS_MNEMONIC_VCOMISD:
            return compare(8);
        case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_PCMPEQW: case ZYDIS_MNEMONIC_PCMPEQD:
            if (n != 2 || o[0].type != ZYDIS_OPERAND_TYPE_REGISTER || !isVec(o[0].reg.value) || ZydisRegisterGetClass(o[0].reg.value) != ZYDIS_REGCLASS_XMM || o[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o[0].reg.value != o[1].reg.value) return false;
            write(in, o[0], mkIntrin("_mm_set1_epi32", {mkConst(0xFFFFFFFF, 4)}, 16));
            return true;
        case ZYDIS_MNEMONIC_CMPSS: case ZYDIS_MNEMONIC_CMPSD: case ZYDIS_MNEMONIC_CMPPS: case ZYDIS_MNEMONIC_CMPPD: {
            static const char* const kHow[] = {"eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"};
            const auto m = in.d.mnemonic;
            if (n != 3 || o[0].type != ZYDIS_OPERAND_TYPE_REGISTER || !isVec(o[0].reg.value) || ZydisRegisterGetClass(o[0].reg.value) != ZYDIS_REGCLASS_XMM || o[2].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || o[2].imm.value.u > 7) return false;
            const bool one = m == ZYDIS_MNEMONIC_CMPSS || m == ZYDIS_MNEMONIC_CMPSD, single = m == ZYDIS_MNEMONIC_CMPSS || m == ZYDIS_MNEMONIC_CMPPS;
            const bool load = one && o[1].type == ZYDIS_OPERAND_TYPE_MEMORY;
            write(in, o[0], mkIntrin(std::string("_mm_cmp") + kHow[o[2].imm.value.u] + (one ? single ? "_ss" : "_sd" : single ? "_ps" : "_pd"),
                                     {read(in, o[0], 16), load ? read(in, o[1], single ? 4 : 8, true) : read(in, o[1], 16)}, 16));
            return true;
        }
        case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
            if (o[n - 1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[n - 2].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                o[n - 1].reg.value == o[n - 2].reg.value) {
                write(in, o[0], mkConst(0, 16));
                return true;
            }
            return false;
        default: return false;
    }
}

int Lifter::x87Effect(const Insn& in, int& depth, bool& afterCall) {
    int need = 0, move = 0;
    switch (in.d.mnemonic) {
        case ZYDIS_MNEMONIC_FLD:
            move = 1;
            for (int i = 0; i < in.d.operand_count_visible; ++i)
                if (in.o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(in.o[i].reg.value) == ZYDIS_REGCLASS_X87)
                    need = std::max(need, (int)ZydisRegisterGetId(in.o[i].reg.value));
            break;
        case ZYDIS_MNEMONIC_FILD: case ZYDIS_MNEMONIC_FLD1: case ZYDIS_MNEMONIC_FLDZ: case ZYDIS_MNEMONIC_FLDPI:
        case ZYDIS_MNEMONIC_FLDL2E: case ZYDIS_MNEMONIC_FLDLN2: case ZYDIS_MNEMONIC_FLDLG2: case ZYDIS_MNEMONIC_FLDL2T:
            move = 1; break;
        case ZYDIS_MNEMONIC_FST: case ZYDIS_MNEMONIC_FIST: case ZYDIS_MNEMONIC_FCHS: case ZYDIS_MNEMONIC_FABS:
        case ZYDIS_MNEMONIC_FSQRT: case ZYDIS_MNEMONIC_FSIN: case ZYDIS_MNEMONIC_FCOS: case ZYDIS_MNEMONIC_FRNDINT:
        case ZYDIS_MNEMONIC_FADD: case ZYDIS_MNEMONIC_FSUB: case ZYDIS_MNEMONIC_FSUBR: case ZYDIS_MNEMONIC_FMUL:
        case ZYDIS_MNEMONIC_FDIV: case ZYDIS_MNEMONIC_FDIVR: case ZYDIS_MNEMONIC_FIADD: case ZYDIS_MNEMONIC_FISUB:
        case ZYDIS_MNEMONIC_FISUBR: case ZYDIS_MNEMONIC_FIMUL: case ZYDIS_MNEMONIC_FIDIV: case ZYDIS_MNEMONIC_FIDIVR:
        case ZYDIS_MNEMONIC_FCOM: case ZYDIS_MNEMONIC_FUCOM: case ZYDIS_MNEMONIC_FCOMI: case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FXCH:
            need = 1; break;
        case ZYDIS_MNEMONIC_FCMOVB: case ZYDIS_MNEMONIC_FCMOVNB: case ZYDIS_MNEMONIC_FCMOVE: case ZYDIS_MNEMONIC_FCMOVNE:
        case ZYDIS_MNEMONIC_FCMOVBE: case ZYDIS_MNEMONIC_FCMOVNBE: case ZYDIS_MNEMONIC_FCMOVU: case ZYDIS_MNEMONIC_FCMOVNU:
            need = 1; break;
        case ZYDIS_MNEMONIC_FSTP: case ZYDIS_MNEMONIC_FISTP: case ZYDIS_MNEMONIC_FISTTP: case ZYDIS_MNEMONIC_FCOMP:
        case ZYDIS_MNEMONIC_FUCOMP: case ZYDIS_MNEMONIC_FCOMIP: case ZYDIS_MNEMONIC_FUCOMIP:
            need = 1; move = -1; break;
        case ZYDIS_MNEMONIC_FADDP: case ZYDIS_MNEMONIC_FSUBP: case ZYDIS_MNEMONIC_FSUBRP: case ZYDIS_MNEMONIC_FMULP:
        case ZYDIS_MNEMONIC_FDIVP: case ZYDIS_MNEMONIC_FDIVRP: case ZYDIS_MNEMONIC_FPATAN: case ZYDIS_MNEMONIC_FYL2X:
            need = 2; move = -1; break;
        case ZYDIS_MNEMONIC_FCOMPP: case ZYDIS_MNEMONIC_FUCOMPP: need = 2; move = -2; break;
        case ZYDIS_MNEMONIC_CALL: {
            if (const auto h = wideHelper(in); h == analysis::Helper::FromReal || h == analysis::Helper::NarrowFromReal) { depth = std::max(depth, 1) - 1; afterCall = false; return 1; }
            const int f = callGives(in);
            afterCall = f < 0;
            if (f > 0) depth = std::min(7, depth + 1);
            return 0;
        }
        default: return 0;
    }
    if (depth < need) { depth = need; afterCall = false; }
    depth = std::max(0, std::min(7, depth + move));
    return need;
}

int Lifter::x87Depths(const analysis::Function& fn, std::unordered_map<VA, int>& depthAt) {
    bool any = false;
    int atRet = 0;
    for (const auto& i : fn.insns) {
        size_t p = 0;
        while (p + 1 < i.length && (i.bytes[p] == 0x9B || i.bytes[p] == 0x66 || i.bytes[p] == 0x67 || i.bytes[p] == 0x2E || i.bytes[p] == 0x3E || i.bytes[p] == 0x36)) ++p;
        if (i.bytes[p] >= 0xD8 && i.bytes[p] <= 0xDF) { any = true; break; }
    }
    const auto leaves = [&](const analysis::BasicBlock& b) {
        const auto& last = fn.insns[b.firstInsn + b.insnCount - 1];
        return last.isUncondJump() && b.succs.empty() && last.hasTarget && last.target != fn.entry ? givesFloat(last.target) > 0 : false;
    };
    for (const auto& b : fn.blocks) {
        if (any || !b.insnCount) break;
        if (leaves(b)) { any = true; break; }
        if (!nest_)
            for (size_t i = 0; i < b.insnCount && !any; ++i) {
                const auto& x = fn.insns[b.firstInsn + i];
                if (!x.isCall()) continue;
                Insn in;
                in.raw = &x;
                any = dis_.reDecode(x, in.d, in.o) && callGives(in) > 0;
            }
        if (!fn.insns[b.firstInsn + b.insnCount - 1].isReturn()) continue;
        for (size_t i = b.insnCount - 1; i-- > 0;) {
            const auto& x = fn.insns[b.firstInsn + i];
            if (x.isCall()) { Insn in; in.raw = &x; any = dis_.reDecode(x, in.d, in.o) && callGives(in) > 0; break; }
            if (x.mnemonic != ZYDIS_MNEMONIC_ADD && x.mnemonic != ZYDIS_MNEMONIC_POP && x.mnemonic != ZYDIS_MNEMONIC_LEAVE && x.mnemonic != ZYDIS_MNEMONIC_MOV && x.mnemonic != ZYDIS_MNEMONIC_LEA) break;
        }
    }
    if (!any) return 0;
    std::vector<VA> todo{fn.entry};
    depthAt[fn.entry] = 0;
    while (!todo.empty()) {
        const analysis::BasicBlock* bb = fn.block(todo.back());
        todo.pop_back();
        if (!bb) continue;
        const auto& b = *bb;
        int depth = depthAt[b.start];
        bool call = false;
        for (size_t i = 0; i < b.insnCount; ++i) {
            Insn in;
            in.raw = &fn.insns[b.firstInsn + i];
            if (!dis_.reDecode(*in.raw, in.d, in.o)) continue;
            x87Effect(in, depth, call);
            if (in.d.mnemonic == ZYDIS_MNEMONIC_RET) atRet = std::max(atRet, depth);
        }
        if (b.insnCount && leaves(b)) atRet = std::max(atRet, 1);
        for (VA s : b.succs) if (depthAt.try_emplace(s, depth).second) todo.push_back(s);
    }
    return atRet;
}

int Lifter::shiftHelper(VA callee) const {
    const analysis::Function* f = prog_.function(callee);
    if (!f || f->insns.size() < 14 || f->insns.size() > 18 || f->insns[0].length != 3 || f->insns[0].bytes[0] != 0x80 ||
        f->insns[0].bytes[1] != 0xF9 || f->insns[0].bytes[2] != 0x40) return 0;
    int left = 0, right = 0, sar = 0;
    for (const auto& i : f->insns) {
        if (i.mnemonic == ZYDIS_MNEMONIC_SHLD) ++left;
        else if (i.mnemonic == ZYDIS_MNEMONIC_SHRD) ++right;
        else if (i.mnemonic == ZYDIS_MNEMONIC_SAR) ++sar;
        else if (i.mnemonic != ZYDIS_MNEMONIC_CMP && i.mnemonic != ZYDIS_MNEMONIC_JNB && i.mnemonic != ZYDIS_MNEMONIC_MOV && i.mnemonic != ZYDIS_MNEMONIC_XOR &&
                 i.mnemonic != ZYDIS_MNEMONIC_AND && i.mnemonic != ZYDIS_MNEMONIC_SHL && i.mnemonic != ZYDIS_MNEMONIC_SHR && i.mnemonic != ZYDIS_MNEMONIC_RET) return 0;
    }
    if (left + right != 1) return 0;
    return left ? 1 : sar ? 3 : 2;
}

analysis::Helper Lifter::wideHelper(const Insn& in) const {
    if (ptr_ != 4 || !in.raw->hasTarget) return analysis::Helper::None;
    if (const auto h = analysis::helperAt(*prog_.image(), in.raw->target); h.kind != analysis::Helper::None) return h.kind;
    return prog_.image()->isUnix() ? analysis::helperNamed(prog_.image()->symbolForVA(in.raw->target)) : analysis::Helper::None;
}

void Lifter::wideOp(analysis::Helper h, const Insn& in, bool tail) {
    using H = analysis::Helper;
    const auto pair = [](E hi, E lo) { return mkIntrin("__PAIR64__", {std::move(hi), std::move(lo)}, 8); };
    const auto give = [&](E v, int lo, int hi) {
        const int t = newTemp_();
        assign(t, std::move(v));
        assign(lo, mkVar(t, 4));
        assign(hi, mkCast(mkBin(Op::Shr, mkVar(t, 8), mkConst(32, 1), 8), 4, false));
    };
    const auto real = [&](int w) { return mkVar(kXmm0, w, true); };
    if (h >= H::Mul && h <= H::UDivMod) {
        const auto arg = [&](int k) { return mkLoad(mkBin(Op::Add, mkVar(kRsp, 4), mkConst((u32)(k * 4 + (tail ? 4 : 0)), 4), 4), 4); };
        const bool both = h == H::SDivMod || h == H::UDivMod;
        const Op op = h == H::Mul ? Op::Mul : h == H::SDiv || h == H::SDivMod ? Op::SDiv : h == H::UDiv || h == H::UDivMod ? Op::UDiv : h == H::SMod ? Op::SMod : Op::UMod;
        const int a = newTemp_(), b = newTemp_();
        assign(a, pair(arg(1), arg(0)));
        assign(b, pair(arg(3), arg(2)));
        give(mkBin(op, mkVar(a, 8), mkVar(b, 8), 8), kRax, kRdx);
        if (both) give(mkBin(h == H::SDivMod ? Op::SMod : Op::UMod, mkVar(a, 8), mkVar(b, 8), 8), kRcx, kRbx);
        if (tail || prog_.image()->isUnix()) return;
        assign(kRsp, mkBin(Op::Add, mkVar(kRsp, 4), mkConst(16, 4), 4));
        out_.back()->pops = 4;
        return;
    }
    if (h == H::Shl || h == H::Sar || h == H::Shr)
        return give(mkBin(h == H::Shl ? Op::Shl : h == H::Shr ? Op::Shr : Op::Sar, pair(mkVar(kRdx, 4), mkVar(kRax, 4)), mkVar(kRcx, 1), 8), kRax, kRdx);
    if (h >= H::ToDouble && h <= H::UToFloat)
        return assign(kXmm0, mkCast(pair(mkVar(kRdx, 4), mkVar(kRcx, 4)), h == H::ToDouble || h == H::UToDouble ? 8 : 4, h == H::ToDouble || h == H::ToFloat, true));
    if (h == H::NarrowFromDouble || h == H::NarrowFromFloat) return assign(kRax, mkCast(real(h == H::NarrowFromDouble ? 8 : 4), 4, false, false));
    if (h == H::FromReal || h == H::NarrowFromReal) {
        const int top = std::max(fpu_, 1);
        const E value = mkVar(kSt0 + top - 1, 8, true);
        if (h == H::NarrowFromReal) assign(kRax, mkCast(value, 4, true, false));
        else give(mkCast(value, 8, true, false), kRax, kRdx);
        x87Effect(in, fpu_, afterCall_);
        return;
    }
    give(mkCast(real(h == H::FromDouble || h == H::UFromDouble ? 8 : 4), 8, h == H::FromDouble || h == H::FromFloat, false), kRax, kRdx);
}

int Lifter::callGives(const Insn& in) {
    VA at = in.raw->hasTarget ? in.raw->target : 0;
    if (!at && in.o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && in.o[0].mem.base == ZYDIS_REGISTER_NONE && in.o[0].mem.index == ZYDIS_REGISTER_NONE) at = static_cast<u32>(in.o[0].mem.disp.value);
    if (!at) return -1;
    if (const char kind = prog_.returnKind(at); kind && kind != 'v') return kind == 'f' || kind == 'd';
    return in.raw->hasTarget ? givesFloat(at) : -1;
}

int Lifter::givesFloat(VA callee) {
    const analysis::Function* f = prog_.function(callee);
    if (!f || f->thunk || nest_ > 2) return -1;
    if (f == &fn_) return -1;
    auto it = givesFloat_.find(callee);
    if (it != givesFloat_.end()) return it->second;
    ++nest_;
    std::unordered_map<VA, int> at;
    const int r = x87Depths(*f, at) > 0;
    --nest_;
    return givesFloat_[callee] = r;
}

bool Lifter::comparesWide(size_t i) const {
    for (size_t k = i + 1; k < insns_.size(); ++k) {
        CC cc;
        if (ccOf(insns_[k].d.mnemonic, cc)) return cc == CC::L || cc == CC::NL || cc == CC::B || cc == CC::NB;
        if (writesFlags(insns_[k].d) || insns_[k].raw->isCall()) return false;
    }
    return false;
}

bool Lifter::rounds(const Insn& in, ZydisMnemonic m, int within, bool after) const {
    const ptrdiff_t at = &in - insns_.data();
    for (int k = 1; k <= within; ++k) {
        const ptrdiff_t i = after ? at + k : at - k;
        if (i < 0 || i >= (ptrdiff_t)insns_.size()) return false;
        if (insns_[(size_t)i].d.mnemonic == m) return true;
    }
    return false;
}

bool Lifter::x87(const Insn& in) {
    const auto m = in.d.mnemonic;
    const ZydisDecodedOperand* mem = nullptr;
    int r[2] = {0, 0}, nr = 0;
    for (int i = 0; i < in.d.operand_count; ++i) {
        const auto& q = in.o[i];
        if (q.type == ZYDIS_OPERAND_TYPE_MEMORY) mem = &q;
        if (q.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(q.reg.value) == ZYDIS_REGCLASS_X87 && nr < 2) r[nr++] = ZydisRegisterGetId(q.reg.value);
    }
    if (m == ZYDIS_MNEMONIC_FNSTSW) {
        if (in.o[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        setReg(ZYDIS_REGISTER_AX, mkIntrin("__fnstsw", {}, 2));
        if (cmpA_ >= 0) ahAt_ = now_;
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FNSTCW) {
        if (!mem || std::none_of(fn_.insns.begin(), fn_.insns.end(), [](const auto& i) { return i.mnemonic == ZYDIS_MNEMONIC_FISTP; })) return false;
        store(address(in, *mem), mkIntrin("__fnstcw", {}, 2));
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FLDCW) return rounds(in, ZYDIS_MNEMONIC_FISTP, 6, true) || rounds(in, ZYDIS_MNEMONIC_FISTP, 6, false);
    int after = fpu_, was = fpu_;
    const int need = x87Effect(in, after, afterCall_);
    const bool grew = was < need && need > 0 && (after - was) != 0;
    if (after == was && !need && m != ZYDIS_MNEMONIC_FLD) return false;
    if (grew && was < need) {
        int probe = was;
        bool call = true;
        x87Effect(in, probe, call);
        if (probe == after) ++was;
    }
    was = std::min(was, 7);
    auto slot = [&](int i) { return kSt0 + std::max(0, was - 1 - i); };
    auto st = [&](int i) { return mkVar(slot(i), 8, true); };
    const int top = kSt0 + std::min(7, was);
    auto real = [&]() -> E {
        const int w = mem->size / 8;
        if (w > 8) return mkIntrin("__ldtbyte", {address(in, *mem)}, 8, true);
        return mkCast(read(in, *mem, w, true), 8, true, true);
    };
    auto whole = [&] { return mkCast(read(in, *mem), 8, true, true); };
    auto keep = [&](E a, E b) {
        cmpA_ = newTemp_();
        cmpB_ = newTemp_();
        cmpW_ = 8;
        assign(cmpA_, a);
        assign(cmpB_, b);
    };
    auto op2 = [&](Op op, bool rev, bool integer) {
        const int d = mem ? 0 : r[0];
        E a = st(d), b = mem ? (integer ? whole() : real()) : st(nr > 1 ? r[1] : 0);
        if (rev) std::swap(a, b);
        assign(slot(d), mkBin(op, a, b, 8, true));
    };
    switch (m) {
        case ZYDIS_MNEMONIC_FLD: {
            int from = 0;
            for (int i = 0; i < in.d.operand_count_visible; ++i)
                if (in.o[i].type == ZYDIS_OPERAND_TYPE_REGISTER) from = ZydisRegisterGetId(in.o[i].reg.value);
            assign(top, mem ? real() : st(from));
            break;
        }
        case ZYDIS_MNEMONIC_FILD: assign(top, whole()); break;
        case ZYDIS_MNEMONIC_FLD1: case ZYDIS_MNEMONIC_FLDZ: case ZYDIS_MNEMONIC_FLDPI: case ZYDIS_MNEMONIC_FLDL2E:
        case ZYDIS_MNEMONIC_FLDLN2: case ZYDIS_MNEMONIC_FLDLG2: case ZYDIS_MNEMONIC_FLDL2T: {
            const double v = m == ZYDIS_MNEMONIC_FLD1 ? 1.0 : m == ZYDIS_MNEMONIC_FLDZ ? 0.0 : m == ZYDIS_MNEMONIC_FLDPI ? 3.14159265358979323846
                           : m == ZYDIS_MNEMONIC_FLDL2E ? 1.44269504088896340736 : m == ZYDIS_MNEMONIC_FLDLN2 ? 0.69314718055994530942
                           : m == ZYDIS_MNEMONIC_FLDLG2 ? 0.30102999566398119521 : 3.32192809488736234787;
            u64 bits;
            std::memcpy(&bits, &v, 8);
            E c = mkConst(bits, 8);
            c->fp = true;
            assign(top, c);
            break;
        }
        case ZYDIS_MNEMONIC_FST: case ZYDIS_MNEMONIC_FSTP:
            if (!mem) { const int to = nr ? r[0] : 0; if (to || m == ZYDIS_MNEMONIC_FST) assign(slot(to), st(0)); }
            else if (mem->size > 64) { Stmt& s = push(SK::Call); s.e = mkIntrin("__sttbyte", {address(in, *mem), st(0)}, ptr_); }
            else store(address(in, *mem), mkCast(st(0), mem->size / 8, true, true));
            break;
        case ZYDIS_MNEMONIC_FIST: case ZYDIS_MNEMONIC_FISTP:
            if (rounds(in, ZYDIS_MNEMONIC_FLDCW, 6, true) && rounds(in, ZYDIS_MNEMONIC_FLDCW, 6, false)) { store(address(in, *mem), mkCast(st(0), mem->size / 8, true, false)); break; }
            store(address(in, *mem), mkIntrin(mem->size == 64 ? "llrint" : "lrint", {st(0)}, mem->size / 8)); break;
        case ZYDIS_MNEMONIC_FISTTP: store(address(in, *mem), mkCast(st(0), mem->size / 8, true, false)); break;
        case ZYDIS_MNEMONIC_FADD: case ZYDIS_MNEMONIC_FADDP: op2(Op::Add, false, false); break;
        case ZYDIS_MNEMONIC_FMUL: case ZYDIS_MNEMONIC_FMULP: op2(Op::Mul, false, false); break;
        case ZYDIS_MNEMONIC_FSUB: case ZYDIS_MNEMONIC_FSUBP: op2(Op::Sub, false, false); break;
        case ZYDIS_MNEMONIC_FSUBR: case ZYDIS_MNEMONIC_FSUBRP: op2(Op::Sub, true, false); break;
        case ZYDIS_MNEMONIC_FDIV: case ZYDIS_MNEMONIC_FDIVP: op2(Op::SDiv, false, false); break;
        case ZYDIS_MNEMONIC_FDIVR: case ZYDIS_MNEMONIC_FDIVRP: op2(Op::SDiv, true, false); break;
        case ZYDIS_MNEMONIC_FIADD: op2(Op::Add, false, true); break;
        case ZYDIS_MNEMONIC_FIMUL: op2(Op::Mul, false, true); break;
        case ZYDIS_MNEMONIC_FISUB: op2(Op::Sub, false, true); break;
        case ZYDIS_MNEMONIC_FISUBR: op2(Op::Sub, true, true); break;
        case ZYDIS_MNEMONIC_FIDIV: op2(Op::SDiv, false, true); break;
        case ZYDIS_MNEMONIC_FIDIVR: op2(Op::SDiv, true, true); break;
        case ZYDIS_MNEMONIC_FCHS: { E n = mkUn(UOp::Neg, st(0), 8); n->fp = true; assign(slot(0), n); break; }
        case ZYDIS_MNEMONIC_FABS:  assign(slot(0), mkIntrin("fabs", {st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FSQRT: assign(slot(0), mkIntrin("sqrt", {st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FSIN:  assign(slot(0), mkIntrin("sin", {st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FCOS:  assign(slot(0), mkIntrin("cos", {st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FRNDINT: assign(slot(0), mkIntrin("rint", {st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FPATAN: assign(slot(1), mkIntrin("atan2", {st(1), st(0)}, 8, true)); break;
        case ZYDIS_MNEMONIC_FYL2X: assign(slot(1), mkBin(Op::Mul, st(1), mkIntrin("log2", {st(0)}, 8, true), 8, true)); break;
        case ZYDIS_MNEMONIC_FXCH: {
            const int k = nr > 1 ? std::max(r[0], r[1]) : nr ? std::max(1, r[0]) : 1, t = newTemp_();
            assign(t, st(0));
            assign(slot(0), st(k));
            assign(slot(k), mkVar(t, 8, true));
            break;
        }
        case ZYDIS_MNEMONIC_FCOMI: case ZYDIS_MNEMONIC_FCOMIP: case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FUCOMIP:
            keep(st(0), st(nr > 1 ? std::max(r[0], r[1]) : 1));
            setFlags(mkFlags(FK::Fp, mkVar(cmpA_, 8, true), mkVar(cmpB_, 8, true)));
            break;
        case ZYDIS_MNEMONIC_FCOM: case ZYDIS_MNEMONIC_FCOMP: case ZYDIS_MNEMONIC_FUCOM: case ZYDIS_MNEMONIC_FUCOMP:
            keep(st(0), mem ? real() : st(nr > 1 ? std::max(r[0], r[1]) : nr ? r[0] : 1));
            break;
        case ZYDIS_MNEMONIC_FCMOVB: case ZYDIS_MNEMONIC_FCMOVNB: case ZYDIS_MNEMONIC_FCMOVE: case ZYDIS_MNEMONIC_FCMOVNE:
        case ZYDIS_MNEMONIC_FCMOVBE: case ZYDIS_MNEMONIC_FCMOVNBE: case ZYDIS_MNEMONIC_FCMOVU: case ZYDIS_MNEMONIC_FCMOVNU: {
            CC cc = CC::B;
            fcmovOf(in.d.mnemonic, cc);
            auto pick = std::make_shared<Expr>();
            pick->k = EK::Select;
            pick->w = 8;
            pick->fp = true;
            E old = st(0);
            old->tied = true;
            pick->a = {cond(cc), st(nr > 1 ? std::max(r[0], r[1]) : nr ? r[0] : 1), old};
            assign(slot(0), pick);
            break;
        }
        case ZYDIS_MNEMONIC_FCOMPP: case ZYDIS_MNEMONIC_FUCOMPP: keep(st(0), st(1)); break;
        default: return false;
    }
    fpu_ = after;
    return true;
}

void Lifter::generic(const Insn& in) {
    static const struct { ZydisMnemonic m; const char* name; } kNames[] = {
        {ZYDIS_MNEMONIC_POPCNT, "__popcnt"}, {ZYDIS_MNEMONIC_LZCNT, "__lzcnt"}, {ZYDIS_MNEMONIC_TZCNT, "_tzcnt"},
        {ZYDIS_MNEMONIC_ANDPS, "_mm_and_ps"}, {ZYDIS_MNEMONIC_ANDPD, "_mm_and_pd"}, {ZYDIS_MNEMONIC_ORPS, "_mm_or_ps"},
        {ZYDIS_MNEMONIC_ANDNPS, "_mm_andnot_ps"}, {ZYDIS_MNEMONIC_XORPS, "_mm_xor_ps"}, {ZYDIS_MNEMONIC_XORPD, "_mm_xor_pd"},
        {ZYDIS_MNEMONIC_ADDPS, "_mm_add_ps"}, {ZYDIS_MNEMONIC_SUBPS, "_mm_sub_ps"}, {ZYDIS_MNEMONIC_MULPS, "_mm_mul_ps"},
        {ZYDIS_MNEMONIC_DIVPS, "_mm_div_ps"}, {ZYDIS_MNEMONIC_MINPS, "_mm_min_ps"}, {ZYDIS_MNEMONIC_MAXPS, "_mm_max_ps"},
        {ZYDIS_MNEMONIC_SHUFPS, "_mm_shuffle_ps"}, {ZYDIS_MNEMONIC_UNPCKLPS, "_mm_unpacklo_ps"},
        {ZYDIS_MNEMONIC_UNPCKHPS, "_mm_unpackhi_ps"}, {ZYDIS_MNEMONIC_UNPCKLPD, "_mm_unpacklo_pd"},
        {ZYDIS_MNEMONIC_MOVLHPS, "_mm_movelh_ps"}, {ZYDIS_MNEMONIC_MOVHLPS, "_mm_movehl_ps"},
        {ZYDIS_MNEMONIC_CVTDQ2PS, "_mm_cvtepi32_ps"}, {ZYDIS_MNEMONIC_CVTDQ2PD, "_mm_cvtepi32_pd"},
        {ZYDIS_MNEMONIC_CVTPS2PD, "_mm_cvtps_pd"}, {ZYDIS_MNEMONIC_CVTPD2PS, "_mm_cvtpd_ps"},
        {ZYDIS_MNEMONIC_PSHUFD, "_mm_shuffle_epi32"}, {ZYDIS_MNEMONIC_PSHUFB, "_mm_shuffle_epi8"},
        {ZYDIS_MNEMONIC_PADDD, "_mm_add_epi32"}, {ZYDIS_MNEMONIC_PADDQ, "_mm_add_epi64"}, {ZYDIS_MNEMONIC_PSUBD, "_mm_sub_epi32"},
        {ZYDIS_MNEMONIC_PAND, "_mm_and_si128"}, {ZYDIS_MNEMONIC_POR, "_mm_or_si128"}, {ZYDIS_MNEMONIC_PXOR, "_mm_xor_si128"},
        {ZYDIS_MNEMONIC_PANDN, "_mm_andnot_si128"}, {ZYDIS_MNEMONIC_PCMPEQB, "_mm_cmpeq_epi8"},
        {ZYDIS_MNEMONIC_PCMPEQD, "_mm_cmpeq_epi32"}, {ZYDIS_MNEMONIC_PMOVMSKB, "_mm_movemask_epi8"},
        {ZYDIS_MNEMONIC_MOVMSKPS, "_mm_movemask_ps"}, {ZYDIS_MNEMONIC_PUNPCKLQDQ, "_mm_unpacklo_epi64"},
        {ZYDIS_MNEMONIC_PUNPCKLDQ, "_mm_unpacklo_epi32"}, {ZYDIS_MNEMONIC_PSRLDQ, "_mm_srli_si128"},
        {ZYDIS_MNEMONIC_PSLLDQ, "_mm_slli_si128"}, {ZYDIS_MNEMONIC_RCPSS, "_mm_rcp_ss"}, {ZYDIS_MNEMONIC_RSQRTSS, "_mm_rsqrt_ss"},
        {ZYDIS_MNEMONIC_ADDPD, "_mm_add_pd"}, {ZYDIS_MNEMONIC_SUBPD, "_mm_sub_pd"}, {ZYDIS_MNEMONIC_MULPD, "_mm_mul_pd"}, {ZYDIS_MNEMONIC_DIVPD, "_mm_div_pd"},
        {ZYDIS_MNEMONIC_MINPD, "_mm_min_pd"}, {ZYDIS_MNEMONIC_MAXPD, "_mm_max_pd"}, {ZYDIS_MNEMONIC_ORPD, "_mm_or_pd"}, {ZYDIS_MNEMONIC_ANDNPD, "_mm_andnot_pd"},
        {ZYDIS_MNEMONIC_SQRTPS, "_mm_sqrt_ps"}, {ZYDIS_MNEMONIC_SQRTPD, "_mm_sqrt_pd"}, {ZYDIS_MNEMONIC_RCPPS, "_mm_rcp_ps"}, {ZYDIS_MNEMONIC_RSQRTPS, "_mm_rsqrt_ps"},
        {ZYDIS_MNEMONIC_UNPCKHPD, "_mm_unpackhi_pd"}, {ZYDIS_MNEMONIC_SHUFPD, "_mm_shuffle_pd"}, {ZYDIS_MNEMONIC_HADDPS, "_mm_hadd_ps"}, {ZYDIS_MNEMONIC_HADDPD, "_mm_hadd_pd"},
        {ZYDIS_MNEMONIC_ADDSUBPS, "_mm_addsub_ps"}, {ZYDIS_MNEMONIC_ADDSUBPD, "_mm_addsub_pd"}, {ZYDIS_MNEMONIC_MOVMSKPD, "_mm_movemask_pd"}, {ZYDIS_MNEMONIC_MOVSHDUP, "_mm_movehdup_ps"},
        {ZYDIS_MNEMONIC_MOVSLDUP, "_mm_moveldup_ps"}, {ZYDIS_MNEMONIC_MOVDDUP, "_mm_movedup_pd"},
        {ZYDIS_MNEMONIC_BLENDPS, "_mm_blend_ps"}, {ZYDIS_MNEMONIC_BLENDPD, "_mm_blend_pd"}, {ZYDIS_MNEMONIC_INSERTPS, "_mm_insert_ps"}, {ZYDIS_MNEMONIC_DPPS, "_mm_dp_ps"},
        {ZYDIS_MNEMONIC_DPPD, "_mm_dp_pd"}, {ZYDIS_MNEMONIC_ROUNDPS, "_mm_round_ps"}, {ZYDIS_MNEMONIC_ROUNDPD, "_mm_round_pd"},
        {ZYDIS_MNEMONIC_CVTTPS2DQ, "_mm_cvttps_epi32"}, {ZYDIS_MNEMONIC_CVTPS2DQ, "_mm_cvtps_epi32"}, {ZYDIS_MNEMONIC_CVTTPD2DQ, "_mm_cvttpd_epi32"}, {ZYDIS_MNEMONIC_CVTPD2DQ, "_mm_cvtpd_epi32"},
        {ZYDIS_MNEMONIC_PADDB, "_mm_add_epi8"}, {ZYDIS_MNEMONIC_PADDW, "_mm_add_epi16"}, {ZYDIS_MNEMONIC_PSUBB, "_mm_sub_epi8"}, {ZYDIS_MNEMONIC_PSUBW, "_mm_sub_epi16"},
        {ZYDIS_MNEMONIC_PSUBQ, "_mm_sub_epi64"}, {ZYDIS_MNEMONIC_PADDSB, "_mm_adds_epi8"}, {ZYDIS_MNEMONIC_PADDSW, "_mm_adds_epi16"}, {ZYDIS_MNEMONIC_PADDUSB, "_mm_adds_epu8"},
        {ZYDIS_MNEMONIC_PADDUSW, "_mm_adds_epu16"}, {ZYDIS_MNEMONIC_PSUBSB, "_mm_subs_epi8"}, {ZYDIS_MNEMONIC_PSUBSW, "_mm_subs_epi16"}, {ZYDIS_MNEMONIC_PSUBUSB, "_mm_subs_epu8"},
        {ZYDIS_MNEMONIC_PSUBUSW, "_mm_subs_epu16"},
        {ZYDIS_MNEMONIC_PMULLW, "_mm_mullo_epi16"}, {ZYDIS_MNEMONIC_PMULHW, "_mm_mulhi_epi16"}, {ZYDIS_MNEMONIC_PMULHUW, "_mm_mulhi_epu16"}, {ZYDIS_MNEMONIC_PMULLD, "_mm_mullo_epi32"},
        {ZYDIS_MNEMONIC_PMULUDQ, "_mm_mul_epu32"}, {ZYDIS_MNEMONIC_PMULDQ, "_mm_mul_epi32"}, {ZYDIS_MNEMONIC_PMADDWD, "_mm_madd_epi16"}, {ZYDIS_MNEMONIC_PMADDUBSW, "_mm_maddubs_epi16"},
        {ZYDIS_MNEMONIC_PMULHRSW, "_mm_mulhrs_epi16"},
        {ZYDIS_MNEMONIC_PCMPEQW, "_mm_cmpeq_epi16"}, {ZYDIS_MNEMONIC_PCMPEQQ, "_mm_cmpeq_epi64"}, {ZYDIS_MNEMONIC_PCMPGTB, "_mm_cmpgt_epi8"}, {ZYDIS_MNEMONIC_PCMPGTW, "_mm_cmpgt_epi16"},
        {ZYDIS_MNEMONIC_PCMPGTD, "_mm_cmpgt_epi32"}, {ZYDIS_MNEMONIC_PCMPGTQ, "_mm_cmpgt_epi64"},
        {ZYDIS_MNEMONIC_PUNPCKLBW, "_mm_unpacklo_epi8"}, {ZYDIS_MNEMONIC_PUNPCKLWD, "_mm_unpacklo_epi16"}, {ZYDIS_MNEMONIC_PUNPCKHBW, "_mm_unpackhi_epi8"}, {ZYDIS_MNEMONIC_PUNPCKHWD, "_mm_unpackhi_epi16"},
        {ZYDIS_MNEMONIC_PUNPCKHDQ, "_mm_unpackhi_epi32"}, {ZYDIS_MNEMONIC_PUNPCKHQDQ, "_mm_unpackhi_epi64"},
        {ZYDIS_MNEMONIC_PACKSSWB, "_mm_packs_epi16"}, {ZYDIS_MNEMONIC_PACKSSDW, "_mm_packs_epi32"}, {ZYDIS_MNEMONIC_PACKUSWB, "_mm_packus_epi16"}, {ZYDIS_MNEMONIC_PACKUSDW, "_mm_packus_epi32"},
        {ZYDIS_MNEMONIC_PMINUB, "_mm_min_epu8"}, {ZYDIS_MNEMONIC_PMINSW, "_mm_min_epi16"}, {ZYDIS_MNEMONIC_PMAXUB, "_mm_max_epu8"}, {ZYDIS_MNEMONIC_PMAXSW, "_mm_max_epi16"},
        {ZYDIS_MNEMONIC_PMINSB, "_mm_min_epi8"}, {ZYDIS_MNEMONIC_PMINUW, "_mm_min_epu16"}, {ZYDIS_MNEMONIC_PMINSD, "_mm_min_epi32"}, {ZYDIS_MNEMONIC_PMINUD, "_mm_min_epu32"},
        {ZYDIS_MNEMONIC_PMAXSB, "_mm_max_epi8"}, {ZYDIS_MNEMONIC_PMAXUW, "_mm_max_epu16"}, {ZYDIS_MNEMONIC_PMAXSD, "_mm_max_epi32"}, {ZYDIS_MNEMONIC_PMAXUD, "_mm_max_epu32"},
        {ZYDIS_MNEMONIC_PAVGB, "_mm_avg_epu8"}, {ZYDIS_MNEMONIC_PAVGW, "_mm_avg_epu16"}, {ZYDIS_MNEMONIC_PSADBW, "_mm_sad_epu8"}, {ZYDIS_MNEMONIC_PABSB, "_mm_abs_epi8"},
        {ZYDIS_MNEMONIC_PABSW, "_mm_abs_epi16"}, {ZYDIS_MNEMONIC_PABSD, "_mm_abs_epi32"}, {ZYDIS_MNEMONIC_PHADDD, "_mm_hadd_epi32"}, {ZYDIS_MNEMONIC_PHADDW, "_mm_hadd_epi16"},
        {ZYDIS_MNEMONIC_PSHUFLW, "_mm_shufflelo_epi16"}, {ZYDIS_MNEMONIC_PSHUFHW, "_mm_shufflehi_epi16"}, {ZYDIS_MNEMONIC_PALIGNR, "_mm_alignr_epi8"}, {ZYDIS_MNEMONIC_PBLENDW, "_mm_blend_epi16"},
        {ZYDIS_MNEMONIC_PMOVZXBW, "_mm_cvtepu8_epi16"}, {ZYDIS_MNEMONIC_PMOVZXBD, "_mm_cvtepu8_epi32"}, {ZYDIS_MNEMONIC_PMOVZXBQ, "_mm_cvtepu8_epi64"}, {ZYDIS_MNEMONIC_PMOVZXWD, "_mm_cvtepu16_epi32"},
        {ZYDIS_MNEMONIC_PMOVZXWQ, "_mm_cvtepu16_epi64"}, {ZYDIS_MNEMONIC_PMOVZXDQ, "_mm_cvtepu32_epi64"},
        {ZYDIS_MNEMONIC_PMOVSXBW, "_mm_cvtepi8_epi16"}, {ZYDIS_MNEMONIC_PMOVSXBD, "_mm_cvtepi8_epi32"}, {ZYDIS_MNEMONIC_PMOVSXBQ, "_mm_cvtepi8_epi64"}, {ZYDIS_MNEMONIC_PMOVSXWD, "_mm_cvtepi16_epi32"},
        {ZYDIS_MNEMONIC_PMOVSXWQ, "_mm_cvtepi16_epi64"}, {ZYDIS_MNEMONIC_PMOVSXDQ, "_mm_cvtepi32_epi64"},
        {ZYDIS_MNEMONIC_PINSRB, "_mm_insert_epi8"}, {ZYDIS_MNEMONIC_PINSRW, "_mm_insert_epi16"}, {ZYDIS_MNEMONIC_PINSRD, "_mm_insert_epi32"}, {ZYDIS_MNEMONIC_PINSRQ, "_mm_insert_epi64"},
        {ZYDIS_MNEMONIC_PEXTRB, "_mm_extract_epi8"}, {ZYDIS_MNEMONIC_PEXTRW, "_mm_extract_epi16"}, {ZYDIS_MNEMONIC_PEXTRD, "_mm_extract_epi32"}, {ZYDIS_MNEMONIC_PEXTRQ, "_mm_extract_epi64"},
        {ZYDIS_MNEMONIC_AESENC, "_mm_aesenc_si128"}, {ZYDIS_MNEMONIC_AESENCLAST, "_mm_aesenclast_si128"}, {ZYDIS_MNEMONIC_AESDEC, "_mm_aesdec_si128"}, {ZYDIS_MNEMONIC_AESDECLAST, "_mm_aesdeclast_si128"},
        {ZYDIS_MNEMONIC_AESIMC, "_mm_aesimc_si128"}, {ZYDIS_MNEMONIC_AESKEYGENASSIST, "_mm_aeskeygenassist_si128"}, {ZYDIS_MNEMONIC_PCLMULQDQ, "_mm_clmulepi64_si128"},
    };
    static const struct { ZydisMnemonic m; const char *fixed, *by; } kShifts[] = {
        {ZYDIS_MNEMONIC_PSLLW, "_mm_slli_epi16", "_mm_sll_epi16"}, {ZYDIS_MNEMONIC_PSLLD, "_mm_slli_epi32", "_mm_sll_epi32"}, {ZYDIS_MNEMONIC_PSLLQ, "_mm_slli_epi64", "_mm_sll_epi64"},
        {ZYDIS_MNEMONIC_PSRLW, "_mm_srli_epi16", "_mm_srl_epi16"}, {ZYDIS_MNEMONIC_PSRLD, "_mm_srli_epi32", "_mm_srl_epi32"}, {ZYDIS_MNEMONIC_PSRLQ, "_mm_srli_epi64", "_mm_srl_epi64"},
        {ZYDIS_MNEMONIC_PSRAW, "_mm_srai_epi16", "_mm_sra_epi16"}, {ZYDIS_MNEMONIC_PSRAD, "_mm_srai_epi32", "_mm_sra_epi32"},
    };
    const char* mn = ZydisMnemonicGetString(in.d.mnemonic);
    std::string name = std::string("__") + (mn ? mn : "insn");
    for (const auto& k : kNames) if (k.m == in.d.mnemonic) name = k.name;
    for (const auto& k : kShifts) if (k.m == in.d.mnemonic) name = in.o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? k.fixed : k.by;

    const bool upper = name.rfind("_mm_unpackhi_", 0) == 0 || name == "_mm_movehl_ps";
    const ZydisDecodedOperand* dst = nullptr;
    int writes = 0;
    std::vector<E> args;
    for (int i = 0; i < in.d.operand_count; ++i) {
        const auto& op = in.o[i];
        const bool wr = op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE, rd = op.actions & ZYDIS_OPERAND_ACTION_MASK_READ;
        const bool flagReg = op.type == ZYDIS_OPERAND_TYPE_REGISTER && !isGpr(op.reg.value) && !isVec(op.reg.value);
        if (flagReg && op.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN) continue;
        if (wr) { ++writes; if (!dst && !flagReg) dst = &op; }
        if (rd && op.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN && !flagReg) args.push_back(read(in, op, upper && op.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(op.reg.value) == ZYDIS_REGCLASS_XMM ? 16 : 0));
        else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.type == ZYDIS_MEMOP_TYPE_AGEN) args.push_back(address(in, op));
    }
    if (writes == 1 && dst) {
        write(in, *dst, mkIntrin(name, std::move(args), std::max(1, (int)dst->size / 8)));
        if (writesFlags(in.d)) setFlags(mkFlags(FK::Res, mkIntrin("__flags_" + std::string(mn ? mn : ""), {}, 4)));
        return;
    }
    raw(in, std::move(args), name);
}

bool Lifter::asksSubleaf() const {
    std::optional<u64> leaf;
    bool leafSet = false, subSet = false;
    for (size_t k = now_; k-- > 0 && !insns_[k].raw->isCall();) {
        const Insn& in = insns_[k];
        for (int i = 0; i < in.d.operand_count; ++i) {
            const auto& op = in.o[i];
            if (op.type != ZYDIS_OPERAND_TYPE_REGISTER || !isGpr(op.reg.value) || !(op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
            const int loc = ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, op.reg.value));
            subSet |= loc == kRcx;
            if (loc != kRax || std::exchange(leafSet, true)) continue;
            const auto& by = in.o[1];
            if (in.d.mnemonic == ZYDIS_MNEMONIC_MOV && by.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) leaf = by.imm.value.u & 0xFFFFFFFF;
            else if (in.d.mnemonic == ZYDIS_MNEMONIC_XOR && by.type == ZYDIS_OPERAND_TYPE_REGISTER && by.reg.value == op.reg.value) leaf = 0;
        }
    }
    if (!subSet || !leaf) return subSet;
    for (const u64 n : {4ull, 7ull, 0xBull, 0xDull, 0xFull, 0x10ull, 0x12ull, 0x14ull, 0x17ull, 0x18ull, 0x1Aull, 0x1Bull, 0x1Dull, 0x1Eull, 0x1Full, 0x20ull, 0x23ull, 0x24ull, 0x8000001Dull, 0x80000026ull})
        if (*leaf == n) return true;
    return false;
}

void Lifter::raw(const Insn& in, std::vector<E> args, const std::string& name) {
    struct Reg { int loc, w; };
    std::vector<Reg> given, taken;
    const auto add = [&](std::vector<Reg>& to, ZydisRegister r, int least) {
        if (!isGpr(r)) return;
        const int loc = ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, r)), w = std::max(least, ZydisRegisterGetWidth(mode_, r) / 8);
        if (loc == kRsp) return;
        const auto same = std::find_if(to.begin(), to.end(), [&](const Reg& x) { return x.loc == loc; });
        if (same == to.end()) to.push_back({loc, w}); else same->w = std::max(same->w, w);
    };
    const auto m = in.d.mnemonic;
    const bool system = m == ZYDIS_MNEMONIC_SYSCALL || m == ZYDIS_MNEMONIC_SYSENTER || (m == ZYDIS_MNEMONIC_INT && (in.o[0].imm.value.u == 0x2E || in.o[0].imm.value.u == 0x80));
    if (system) { add(given, ZYDIS_REGISTER_EAX, 4); add(taken, ptr_ == 8 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX, ptr_); }
    std::vector<int> lost;
    for (int i = 0; i < in.d.operand_count; ++i) {
        const auto& op = in.o[i];
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            for (const ZydisRegister r : {op.mem.base, op.mem.index})
                if (r != ZYDIS_REGISTER_NONE && isGpr(r) && ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(mode_, r)) != kRbp) add(given, r, 4);
            continue;
        }
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const bool wr = op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE, part = wr && op.size < 32;
        if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ || part) && !(m == ZYDIS_MNEMONIC_CPUID && op.reg.value == ZYDIS_REGISTER_ECX && !asksSubleaf())) add(given, op.reg.value, part ? ptr_ : 1);
        if (!wr) continue;
        add(taken, op.reg.value, ptr_);
        if (isVec(op.reg.value)) lost.push_back(kXmm0 + ZydisRegisterGetId(op.reg.value));
    }
    for (const Reg& r : given) push(SK::Call).e = mkIntrin("__set" + registerName(r.loc, ptr_), {mkVar(r.loc, r.w)}, r.w);
    Stmt& s = push(SK::Asm);
    s.text = dis_.format(*in.raw);
    s.e = mkIntrin(name, std::move(args), 4);
    s.clob = std::move(lost);
    if (writesFlags(in.d)) s.clob.push_back(kFlags);
    for (const Reg& r : taken) {
        Stmt& t = push(SK::Call);
        t.e = mkResult(r.loc, ptr_);
        t.def = r.loc;
    }
}

}
