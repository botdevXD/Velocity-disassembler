#pragma once
#include "core/Types.h"
#include <memory>
#include <string>
#include <vector>

namespace velocity_dism::ir {

enum class Op : u8 {
    Add, Sub, Mul, UDiv, SDiv, UMod, SMod, And, Or, Xor, Shl, Shr, Sar, Rol, Ror,
    Eq, Ne, Slt, Sle, Sgt, Sge, Ult, Ule, Ugt, Uge,
    LAnd, LOr
};
enum class UOp : u8 { Neg, Not, LNot };

enum class EK : u8 {
    Const,
    StackAddr,
    Var,
    Load,
    Un, Bin,
    Select,
    Cast,
    Insert,
    Call,
    Intrin,
    Flags,
    Cond
};

enum class FK : u8 { Cmp, Test, Res, Add, Fp, Bit, Ah, Borrow, Carry };

enum class CC : u8 { O, NO, B, NB, Z, NZ, BE, NBE, S, NS, P, NP, L, NL, LE, NLE };

struct Expr;
using ExprPtr = std::shared_ptr<Expr>;

struct Expr {
    EK   k      = EK::Const;
    u8   w      = 4;
    bool sgn    = false;
    bool fp     = false;
    bool soft   = false;
    bool tied   = false;
    bool isAddr = false;
    bool plain  = false;
    u8   once   = 0;
    Op   op     = Op::Add;
    UOp  uop    = UOp::Neg;
    CC   cc     = CC::Z;
    FK   fk     = FK::Cmp;
    int  var    = -1;
    u64  imm    = 0;
    VA   target = 0;
    ExprPtr tgt;
    std::string name;
    std::vector<ExprPtr> a;
};

u64 maskOf(int w);
i64 signedOf(u64 v, int w);

ExprPtr mkConst(u64 v, int w, bool isAddr = false);
ExprPtr mkStack(i64 off, int w);
ExprPtr mkVar(int var, int w, bool fp = false);
ExprPtr mkLoad(ExprPtr addr, int w, bool fp = false);
ExprPtr mkBin(Op op, ExprPtr a, ExprPtr b, int w, bool fp = false);
ExprPtr mkUn(UOp op, ExprPtr a, int w);
ExprPtr mkCast(ExprPtr a, int w, bool sgn, bool fp = false);
ExprPtr mkIntrin(std::string name, std::vector<ExprPtr> a, int w, bool fp = false);
ExprPtr mkOnce(std::string name, int w);
ExprPtr mkResult(int reg, int w);
std::string registerName(int reg, int w);
ExprPtr mkFlags(FK k, ExprPtr a, ExprPtr b = nullptr);
ExprPtr mkCond(CC cc, ExprPtr flags);

ExprPtr clone(const ExprPtr& e);
bool    equal(const ExprPtr& a, const ExprPtr& b);
bool    isCompare(Op op);
bool    isBool(const ExprPtr& e);
Op      invert(Op cmp);
ExprPtr negate(const ExprPtr& cond);
ExprPtr simplify(const ExprPtr& e);
ExprPtr resize(const ExprPtr& e, int w, bool fp);
bool    hasKind(const ExprPtr& e, EK k);
int     nodeCount(const ExprPtr& e);
int     onceIn(const ExprPtr& e);
ExprPtr condOf(CC cc, const Expr& flags, bool alsoEqual = false);

template <class F> void walk(const ExprPtr& e, F&& f) {
    if (!e) return;
    f(e);
    if (e->tgt) walk(e->tgt, f);
    for (auto& x : e->a) walk(x, f);
}

enum class SK : u8 { Assign, Store, Call, Branch, Jump, Switch, Ret, Asm };

struct Stmt {
    SK      k    = SK::Assign;
    VA      ea   = 0;
    int     def  = -1;
    int     w    = 0;
    ExprPtr e;
    ExprPtr addr;
    std::vector<int> clob;
    VA      target = 0;
    std::string text;
    bool    dead  = false;
    bool    noret = false;
    bool    side  = false;
    u8      pops  = 0;
    bool    popped = false;
    int     blk = -1, idx = -1;
    std::vector<VA> from;
};
using StmtPtr = std::unique_ptr<Stmt>;

}
