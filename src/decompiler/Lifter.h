#pragma once
#include "analysis/Program.h"
#include "analysis/Helpers.h"
#include "decompiler/Ir.h"
#include "disasm/Disassembler.h"
#include <functional>
#include <unordered_map>
#include <vector>

namespace velocity_dism::decomp {

enum : int {
    kRax = 0, kRcx, kRdx, kRbx, kRsp, kRbp, kRsi, kRdi, kR8, kR9, kR10, kR11, kR12, kR13, kR14, kR15,
    kXmm0 = 16, kSt0 = 32, kFlags = 48, kFirstFree = 49
};

class Lifter {
public:
    Lifter(const analysis::Program& prog, const analysis::Function& fn, std::function<int()> newTemp);

    std::vector<ir::StmtPtr> lift(const analysis::BasicBlock& b);

private:
    struct Insn {
        const disasm::Instruction* raw;
        ZydisDecodedInstruction    d;
        ZydisDecodedOperand        o[ZYDIS_MAX_OPERAND_COUNT];
    };
    using E = ir::ExprPtr;

    void one(size_t i);
    void generic(const Insn& in);
    void raw(const Insn& in, std::vector<E> args, const std::string& name);
    bool asksSubleaf() const;
    bool lockedOp(const Insn& in);
    bool sse(const Insn& in, size_t i);
    bool stringOp(const Insn& in);
    bool x87(const Insn& in);
    int  x87Depths(const analysis::Function& fn, std::unordered_map<VA, int>& at);
    int  shiftHelper(VA callee) const;
    size_t probes(size_t i) const;
    void grow(size_t i, size_t after);
    int  givesFloat(VA callee);
    int  callGives(const Insn& in);
    analysis::Helper wideHelper(const Insn& in) const;
    void wideOp(analysis::Helper h, const Insn& in, bool tail);
    int  x87Effect(const Insn& in, int& depth, bool& afterCall);

    bool needsOldFlags(size_t i) const;
    bool comparesWide(size_t i) const;
    bool carryUsed(size_t i) const;
    bool rounds(const Insn& in, ZydisMnemonic m, int within, bool after) const;
    bool flagsUsed(size_t i) const;

    E    reg(ZydisRegister r) const;
    void setReg(ZydisRegister r, E v);
    E    address(const Insn& in, const ZydisDecodedOperand& op) const;
    E    segmentLoad(const Insn& in, const ZydisDecodedOperand& op, int w) const;
    E    read(const Insn& in, const ZydisDecodedOperand& op, int w = 0, bool fp = false) const;
    void write(const Insn& in, const ZydisDecodedOperand& op, E v);

    ir::Stmt& push(ir::SK k);
    void assign(int loc, E v);
    void store(E addr, E v);
    void setFlags(E f) { assign(kFlags, std::move(f)); }
    E    cond(ir::CC cc) const { return ir::mkCond(cc, ir::mkVar(kFlags, 1)); }

    const analysis::Program&  prog_;
    const analysis::Function& fn_;
    disasm::Disassembler      dis_;
    std::function<int()>      newTemp_;
    ZydisMachineMode          mode_;
    int                       ptr_;
    VA                        ea_ = 0;
    std::vector<Insn>         insns_;
    std::vector<ir::StmtPtr>  out_;

    std::unordered_map<VA, int> fpuAt_;
    std::unordered_map<VA, int> givesFloat_;
    int  fpu_ = 0, nest_ = 0;
    bool afterCall_ = false;
    int  cmpA_ = -1, cmpB_ = -1, cmpW_ = 8;
    size_t ahAt_ = SIZE_MAX;
    size_t now_ = 0;
    std::vector<size_t> tops_;
    std::pair<size_t, size_t> grows_{SIZE_MAX, SIZE_MAX};
    int  room_ = -1;
};

}
