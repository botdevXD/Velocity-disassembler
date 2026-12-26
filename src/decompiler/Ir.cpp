#include "decompiler/Ir.h"
#include <algorithm>

namespace velocity_dism::ir {

u64 maskOf(int w) { return w >= 8 ? ~0ull : (1ull << (w * 8)) - 1; }

i64 signedOf(u64 v, int w) {
    if (w >= 8) return (i64)v;
    u64 m = maskOf(w), s = 1ull << (w * 8 - 1);
    v &= m;
    return (v & s) ? (i64)(v | ~m) : (i64)v;
}

static ExprPtr node(EK k, int w) {
    auto e = std::make_shared<Expr>();
    e->k = k;
    e->w = (u8)w;
    return e;
}

ExprPtr mkConst(u64 v, int w, bool isAddr) {
    auto e = node(EK::Const, w);
    e->imm = v & maskOf(w);
    e->isAddr = isAddr;
    return e;
}
ExprPtr mkStack(i64 off, int w) { auto e = node(EK::StackAddr, w); e->imm = (u64)off; return e; }
ExprPtr mkVar(int var, int w, bool fp) { auto e = node(EK::Var, w); e->var = var; e->fp = fp; return e; }
ExprPtr mkLoad(ExprPtr addr, int w, bool fp) {
    auto e = node(EK::Load, w);
    e->a = {std::move(addr)};
    e->fp = fp;
    return e;
}
ExprPtr mkBin(Op op, ExprPtr a, ExprPtr b, int w, bool fp) {
    auto e = node(EK::Bin, w);
    e->op = op;
    e->a = {std::move(a), std::move(b)};
    e->fp = fp;
    return e;
}
ExprPtr mkUn(UOp op, ExprPtr a, int w) {
    auto e = node(EK::Un, w);
    e->uop = op;
    e->a = {std::move(a)};
    return e;
}
ExprPtr mkCast(ExprPtr a, int w, bool sgn, bool fp) {
    if (a->w == w && a->fp == fp) return a;
    auto e = node(EK::Cast, w);
    e->sgn = sgn;
    e->fp = fp;
    e->a = {std::move(a)};
    return e;
}
ExprPtr mkIntrin(std::string name, std::vector<ExprPtr> a, int w, bool fp) {
    auto e = node(EK::Intrin, w);
    e->name = std::move(name);
    e->a = std::move(a);
    e->fp = fp;
    return e;
}
ExprPtr mkOnce(std::string name, int w) {
    ExprPtr e = mkIntrin(std::move(name), {}, w);
    e->once = 2;
    return e;
}
std::string registerName(int reg, int w) {
    static constexpr const char* kNames[] = {"AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"};
    if (reg >= 16) return "_XMM" + std::to_string(reg - 16);
    return reg < 8 ? std::string(w == 8 ? "_R" : "_E") + kNames[reg] : "_R" + std::to_string(reg);
}
ExprPtr mkResult(int reg, int w) {
    ExprPtr e = mkIntrin(registerName(reg, w), {}, w);
    e->isAddr = true;
    e->once = 1;
    return e;
}
ExprPtr mkFlags(FK k, ExprPtr a, ExprPtr b) {
    auto e = node(EK::Flags, 1);
    e->fk = k;
    e->a.push_back(std::move(a));
    if (b) e->a.push_back(std::move(b));
    return e;
}
ExprPtr mkCond(CC cc, ExprPtr flags) {
    auto e = node(EK::Cond, 1);
    e->cc = cc;
    e->a = {std::move(flags)};
    return e;
}

ExprPtr clone(const ExprPtr& e) {
    if (!e) return e;
    auto r = std::make_shared<Expr>(*e);
    r->tgt = clone(e->tgt);
    for (auto& x : r->a) x = clone(x);
    return r;
}

bool equal(const ExprPtr& x, const ExprPtr& y) {
    if (x == y) return true;
    if (!x || !y || x->k != y->k || x->w != y->w || x->fp != y->fp || x->a.size() != y->a.size()) return false;
    switch (x->k) {
        case EK::Const: case EK::StackAddr: if (x->imm != y->imm) return false; break;
        case EK::Var:    if (x->var != y->var) return false; break;
        case EK::Un:     if (x->uop != y->uop) return false; break;
        case EK::Bin:    if (x->op != y->op) return false; break;
        case EK::Cast:   if (x->sgn != y->sgn) return false; break;
        case EK::Insert: if (x->imm != y->imm) return false; break;
        case EK::Intrin: if (x->name != y->name || x->once > 1) return false; break;
        case EK::Cond:   if (x->cc != y->cc) return false; break;
        case EK::Flags:  if (x->fk != y->fk || x->imm != y->imm) return false; break;
        case EK::Call:   return false;
        default: break;
    }
    for (size_t i = 0; i < x->a.size(); ++i) if (!equal(x->a[i], y->a[i])) return false;
    return true;
}

bool isCompare(Op op) { return op >= Op::Eq && op <= Op::Uge; }

bool isBool(const ExprPtr& e) {
    return (e->k == EK::Bin && e->op >= Op::Eq) || (e->k == EK::Un && e->uop == UOp::LNot) || e->k == EK::Cond ||
           (e->k == EK::Intrin && e->w == 1 && (e->name == "__CFADD__" || e->name == "__OFADD__" || e->name == "__OFSUB__" || e->name == "__SETP__" || e->name == "isunordered" || e->name == "is_mul_ok" || e->name == "__OFMUL__"));
}

Op invert(Op op) {
    switch (op) {
        case Op::Eq:  return Op::Ne;   case Op::Ne:  return Op::Eq;
        case Op::Slt: return Op::Sge;  case Op::Sge: return Op::Slt;
        case Op::Sle: return Op::Sgt;  case Op::Sgt: return Op::Sle;
        case Op::Ult: return Op::Uge;  case Op::Uge: return Op::Ult;
        case Op::Ule: return Op::Ugt;  case Op::Ugt: return Op::Ule;
        default: return op;
    }
}

ExprPtr negate(const ExprPtr& c) {
    if (c->k == EK::Const) return mkConst(c->imm == 0, 1);
    if (c->k == EK::Un && c->uop == UOp::LNot) {
        return isBool(c->a[0]) ? c->a[0] : mkBin(Op::Ne, c->a[0], mkConst(0, c->a[0]->w), 1);
    }
    if (c->k == EK::Bin) {
        if (isCompare(c->op) && (!c->a[0]->fp || c->op == Op::Eq || c->op == Op::Ne))
            return mkBin(invert(c->op), c->a[0], c->a[1], 1);
        if (c->op == Op::LAnd) return mkBin(Op::LOr, negate(c->a[0]), negate(c->a[1]), 1);
        if (c->op == Op::LOr)  return mkBin(Op::LAnd, negate(c->a[0]), negate(c->a[1]), 1);
    }
    return mkUn(UOp::LNot, c, 1);
}

static bool isC(const ExprPtr& e) { return e->k == EK::Const; }
static bool isC(const ExprPtr& e, u64 v) { return e->k == EK::Const && !e->isAddr && e->imm == (v & maskOf(e->w)); }

static bool commutes(Op op) {
    return op == Op::Add || op == Op::Mul || op == Op::And || op == Op::Or || op == Op::Xor;
}

static ExprPtr simpBin(ExprPtr e);

static ExprPtr simpCast(ExprPtr e) {
    if (e->k != EK::Cast) return e;
    ExprPtr x = e->a[0];
    const int w = e->w;
    if (e->fp != x->fp) return e;
    if (e->fp) return x->w == w ? x : e;
    if (x->w == w) return x;
    if (isC(x)) {
        u64 v = w > x->w && e->sgn ? (u64)signedOf(x->imm, x->w) : x->imm;
        return mkConst(v, w, x->isAddr && w >= x->w);
    }
    if (w < x->w) {
        switch (x->k) {
            case EK::Var: { auto r = std::make_shared<Expr>(*x); r->w = (u8)w; r->soft = false; return r; }
            case EK::Load: return mkLoad(x->a[0], w);
            case EK::Cast:
                if (x->a[0]->fp) return e;
                if (x->a[0]->w == w) return x->a[0];
                if (x->a[0]->w > w) return simpCast(mkCast(x->a[0], w, false));
                return simpCast(mkCast(x->a[0], w, x->sgn));
            case EK::Bin:
                switch (x->op) {
                    case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor:
                        return simpBin(mkBin(x->op, simpCast(mkCast(x->a[0], w, false)),
                                             simpCast(mkCast(x->a[1], w, false)), w));
                    case Op::Shl:
                        if (isC(x->a[1]) && x->a[1]->imm < (u64)w * 8)
                            return simpBin(mkBin(Op::Shl, simpCast(mkCast(x->a[0], w, false)), x->a[1], w));
                        return isC(x->a[1]) && x->a[1]->imm < 64 ? mkConst(0, w) : e;
                    default: return e;
                }
            case EK::Intrin: return x->w == 16 && w <= 8 ? resize(x, w, false) : e;
            case EK::Insert:
                if (x->imm ? w <= (int)x->imm : x->a[1]->w >= w) {
                    const ExprPtr& in = x->a[x->imm == 0];
                    return in->fp ? resize(in, w, false) : simpCast(mkCast(in, w, false));
                }
                if (!x->imm && !x->a[0]->fp && !x->a[1]->fp && x->a[1]->w < w) {
                    auto r = std::make_shared<Expr>(*x);
                    r->w = (u8)w;
                    r->a[0] = simpCast(mkCast(x->a[0], w, false));
                    return r;
                }
                return e;
            case EK::Un:
                if (x->uop == UOp::LNot) return e;
                return mkUn(x->uop, simpCast(mkCast(x->a[0], w, false)), w);
            default: return e;
        }
    }
    if (x->k == EK::Cast && !x->a[0]->fp && x->w > x->a[0]->w) {
        if (!x->sgn) return mkCast(x->a[0], w, false);
        if (e->sgn) return mkCast(x->a[0], w, true);
    }
    if (isBool(x)) e->sgn = false;
    return e;
}

static bool within(const ExprPtr& e, int w) {
    if (e->k == EK::Const) return !e->isAddr && !(e->imm & maskOf(e->w) & ~maskOf(w));
    if (isBool(e)) return true;
    if (e->k == EK::Cast) return !e->fp && !e->a[0]->fp && !e->sgn && (e->a[0]->w <= w || within(e->a[0], w));
    return e->k == EK::Bin && e->op == Op::And && !e->fp && (within(e->a[0], w) || within(e->a[1], w));
}

static Op mirror(Op op) {
    switch (op) {
        case Op::Slt: return Op::Sgt;  case Op::Sgt: return Op::Slt;
        case Op::Sle: return Op::Sge;  case Op::Sge: return Op::Sle;
        case Op::Ult: return Op::Ugt;  case Op::Ugt: return Op::Ult;
        case Op::Ule: return Op::Uge;  case Op::Uge: return Op::Ule;
        default: return op;
    }
}

static ExprPtr simpCompare(ExprPtr e) {
    ExprPtr &a = e->a[0], &b = e->a[1];
    if (a->fp || b->fp) {
        if (isC(a) && !isC(b)) { std::swap(a, b); e->op = mirror(e->op); }
        return e;
    }
    if (isC(a) && !isC(b)) {
        std::swap(a, b);
        e->op = mirror(e->op);
    }
    const int w = a->w;
    if (isC(a) && isC(b)) {
        u64 x = a->imm, y = b->imm;
        i64 sx = signedOf(x, w), sy = signedOf(y, w);
        bool r = false;
        switch (e->op) {
            case Op::Eq: r = x == y; break;   case Op::Ne: r = x != y; break;
            case Op::Ult: r = x < y; break;   case Op::Ule: r = x <= y; break;
            case Op::Ugt: r = x > y; break;   case Op::Uge: r = x >= y; break;
            case Op::Slt: r = sx < sy; break; case Op::Sle: r = sx <= sy; break;
            case Op::Sgt: r = sx > sy; break; default: r = sx >= sy; break;
        }
        return mkConst(r, 1);
    }
    if (isC(b, 0)) {
        if (e->op == Op::Ugt) e->op = Op::Ne;
        if (e->op == Op::Ule) e->op = Op::Eq;
    }
    if (isC(b, 1) && (e->op == Op::Ult || e->op == Op::Uge)) {
        e->op = e->op == Op::Ult ? Op::Eq : Op::Ne;
        b = mkConst(0, w);
    }
    const bool eq = e->op == Op::Eq || e->op == Op::Ne;
    if (eq && isC(b) && !b->isAddr) {
        if (b->imm <= 1) {
            ExprPtr x = a;
            while (x->k == EK::Cast && !x->a[0]->fp && x->w > x->a[0]->w) x = x->a[0];
            if (isBool(x)) return (e->op == Op::Ne) == !b->imm ? x : negate(x);
        }
        if (b->imm == 0) {
            if (a->k == EK::Bin && (a->op == Op::Sub || a->op == Op::Xor))
                return simpCompare(mkBin(e->op, a->a[0], a->a[1], 1));
            if (a->k == EK::Un && a->uop == UOp::Neg) { a = a->a[0]; return simpCompare(e); }
        }
        if (a->k == EK::Bin && a->op == Op::Add && isC(a->a[1]) && !a->a[1]->isAddr) {
            b = mkConst(b->imm - a->a[1]->imm, w);
            a = a->a[0];
            return simpCompare(e);
        }
    }
    if (isC(b) && !b->isAddr && a->k == EK::Cast && !a->a[0]->fp && a->w > a->a[0]->w) {
        const int n = a->a[0]->w;
        ExprPtr x = a->a[0];
        if (!a->sgn && b->imm <= maskOf(n)) {
            Op op = e->op;
            switch (op) {
                case Op::Slt: op = Op::Ult; break; case Op::Sle: op = Op::Ule; break;
                case Op::Sgt: op = Op::Ugt; break; case Op::Sge: op = Op::Uge; break;
                default: break;
            }
            if (signedOf(b->imm, w) >= 0) return simpCompare(mkBin(op, x, mkConst(b->imm, n), 1));
        }
        i64 s = signedOf(b->imm, w);
        if (a->sgn && s == signedOf((u64)s, n) && (eq || (e->op >= Op::Slt && e->op <= Op::Sge)))
            return simpCompare(mkBin(e->op, x, mkConst((u64)s, n), 1));
    }
    return e;
}

static ExprPtr joined(const ExprPtr& a, const ExprPtr& b) {
    const auto low = [](const ExprPtr& e) -> ExprPtr {
        const ExprPtr& x = e->k == EK::Cast && !e->sgn && !e->fp && e->a[0]->w == 4 ? e->a[0] : e;
        return x != e && x->k == EK::Cast && !x->fp && x->a[0]->w == 8 && !x->a[0]->fp ? x->a[0] : x != e && x->k == EK::Var ? x : nullptr;
    };
    const auto same = [](const ExprPtr& x, const ExprPtr& whole) {
        return whole->k == EK::Var && x->k == EK::Var && x->var == whole->var && !x->fp && !whole->fp;
    };
    for (int i = 0; i < 2; ++i) {
        const ExprPtr &p = i ? b : a, &q = i ? a : b;
        if (q->k == EK::Bin && q->op == Op::And && isC(q->a[1], 0xFFFFFFFF00000000ull) && q->a[0]->k == EK::Var && p->k == EK::Cast && !p->sgn && !p->fp && p->a[0]->w == 4 &&
            p->a[0]->k == EK::Bin && (p->a[0]->op == Op::Or || p->a[0]->op == Op::Xor || p->a[0]->op == Op::And) && isC(p->a[0]->a[1]) && !p->a[0]->a[1]->isAddr) {
            const ExprPtr l = low(mkCast(p->a[0]->a[0], 8, false));
            const u64 with = p->a[0]->a[1]->imm & 0xFFFFFFFF;
            if (l && same(l, q->a[0])) return simpBin(mkBin(p->a[0]->op, q->a[0], mkConst(p->a[0]->op == Op::And ? with | 0xFFFFFFFF00000000ull : with, 8), 8));
        }
        const ExprPtr l = low(p);
        if (!l || q->k != EK::Bin || !isC(q->a[1])) continue;
        ExprPtr h = q->a[0];
        if (q->op == Op::And && q->a[1]->imm == 0xFFFFFFFF00000000ull && h->w == 8 && same(l, h)) return h;
        if (!(q->op == Op::Shl && q->a[1]->imm == 32) && !(q->op == Op::Mul && q->a[1]->imm == 1ull << 32)) continue;
        while (h->k == EK::Cast && !h->fp && !h->a[0]->fp && h->a[0]->w >= 4) h = h->a[0];
        if (h->k == EK::Bin && h->op == Op::Shr && isC(h->a[1], 32) && h->a[0]->w == 8 && same(l, h->a[0])) return h->a[0];
    }
    return nullptr;
}

static ExprPtr simpBin(ExprPtr e) {
    ExprPtr &a = e->a[0], &b = e->a[1];
    const int w = e->w;
    if (e->op == Op::LAnd || e->op == Op::LOr) {
        bool isOr = e->op == Op::LOr;
        if (isC(a)) return (a->imm != 0) == isOr ? a : b;
        if (isC(b) && (b->imm != 0) != isOr) return a;
        return e;
    }
    if (isCompare(e->op)) return simpCompare(e);
    if (e->fp) return e;
    if (commutes(e->op) && isC(a) && !isC(b)) std::swap(a, b);

    if (isC(a) && isC(b)) {
        u64 x = a->imm, y = b->imm, r = 0;
        const u64 sh = y & (w == 8 ? 63 : 31);
        bool ok = true;
        switch (e->op) {
            case Op::Add: r = x + y; break;  case Op::Sub: r = x - y; break;
            case Op::Mul: r = x * y; break;  case Op::And: r = x & y; break;
            case Op::Or:  r = x | y; break;  case Op::Xor: r = x ^ y; break;
            case Op::Shl: r = x << sh; break;
            case Op::Shr: r = (x & maskOf(w)) >> sh; break;
            case Op::Sar: r = (u64)(signedOf(x, w) >> sh); break;
            case Op::Rol: case Op::Ror:
            {
                const unsigned bits = w * 8u, by = (unsigned)(sh % bits), left = e->op == Op::Rol ? by : (bits - by) % bits;
                ok = w <= 8 && !a->isAddr;
                x &= maskOf(w);
                r = left ? x << left | x >> (bits - left) : x;
                break;
            }
            case Op::UDiv: ok = y != 0; if (ok) r = x / y; break;
            case Op::UMod: ok = y != 0; if (ok) r = x % y; break;
            default: ok = false;
        }
        if (ok) {
            bool addr = (e->op == Op::Add && (a->isAddr != b->isAddr)) || (e->op == Op::Sub && a->isAddr && !b->isAddr);
            return mkConst(r, w, addr);
        }
    }
    if (e->op == Op::Sub && isC(b) && !b->isAddr) {
        e->op = Op::Add;
        b = mkConst(0 - b->imm, w);
    }
    if (e->op == Op::Sub && equal(a, b)) return mkConst(0, w);
    if (e->op == Op::Add) {
        for (int i = 0; i < 2; ++i) {
            const ExprPtr &x = e->a[i], &y = e->a[1 - i];
            if (y->k == EK::Bin && y->op == Op::Sub && !y->fp && y->w == w && x->k == EK::Var && equal(y->a[1], x)) return y->a[0];
        }
        if (a->k == EK::StackAddr && isC(b)) return mkStack((i64)a->imm + signedOf(b->imm, w), w);
        if (b->k == EK::StackAddr && a->k != EK::StackAddr) std::swap(a, b);
        if (isC(b, 0)) return a;
        if (isC(b) && a->k == EK::Bin && a->op == Op::Add && (isC(a->a[1]) || a->a[0]->k == EK::StackAddr)) {
            if (isC(a->a[1]))
                return simpBin(mkBin(Op::Add, a->a[0], simpBin(mkBin(Op::Add, a->a[1], b, w)), w));
            return simpBin(mkBin(Op::Add, simpBin(mkBin(Op::Add, a->a[0], b, w)), a->a[1], w));
        }
        if (a->k == EK::Bin && a->op == Op::Add && isC(a->a[1]))
            return simpBin(mkBin(Op::Add, simpBin(mkBin(Op::Add, a->a[0], b, w)), a->a[1], w));
        if (b->k == EK::Bin && b->op == Op::Add && isC(b->a[1]))
            return simpBin(mkBin(Op::Add, simpBin(mkBin(Op::Add, a, b->a[0], w)), b->a[1], w));
        auto split = [&](const ExprPtr& x, ExprPtr& base) -> u64 {
            if (x->k == EK::Bin && x->op == Op::Mul && isC(x->a[1])) { base = x->a[0]; return x->a[1]->imm; }
            base = x;
            return 1;
        };
        ExprPtr p, q;
        u64 m = split(a, p), n = split(b, q);
        if (!isC(p) && equal(p, q) && p->k != EK::Load) return simpBin(mkBin(Op::Mul, p, mkConst(m + n, w), w));
        if (b->k == EK::Un && b->uop == UOp::Neg) return simpBin(mkBin(Op::Sub, a, b->a[0], w));
    }
    if (e->op == Op::Sub && a->k == EK::Bin && a->op == Op::Add && isC(a->a[1]))
        return simpBin(mkBin(Op::Add, simpBin(mkBin(Op::Sub, a->a[0], b, w)), a->a[1], w));
    if (e->op == Op::Sub && b->k == EK::Bin && b->op == Op::Add && isC(b->a[1]) && !b->a[1]->isAddr)
        return simpBin(mkBin(Op::Add, simpBin(mkBin(Op::Sub, a, b->a[0], w)), mkConst(0 - b->a[1]->imm, w), w));
    if (e->op == Op::Sub && isC(a, 0)) return mkUn(UOp::Neg, b, w);
    if (e->op == Op::Mul) {
        if (isC(b, 0)) return b;
        if (isC(b, 1)) return a;
        if (isC(b) && a->k == EK::Bin && a->op == Op::Mul && isC(a->a[1]))
            return simpBin(mkBin(Op::Mul, a->a[0], mkConst(a->a[1]->imm * b->imm, w), w));
    }
    if (e->op == Op::Shr && isC(b, 32) && w == 8 && a->k == EK::Insert && a->imm == 4 && a->a[1]->w == 4) return simpCast(mkCast(resize(a->a[1], 4, false), 8, false));
    if (e->op == Op::Shr && isC(b, 8) && w == 2) {
        const Expr* x = a.get();
        while (x->k == EK::Cast && !x->fp && !x->a[0]->fp && x->w >= 2 && x->a[0]->w >= 2) x = x->a[0].get();
        if (x->k == EK::Insert && x->imm == 1 && x->a[1]->w == 1) return simpCast(mkCast(x->a[1], 2, false));
    }
    if (e->op == Op::Shl || e->op == Op::Shr || e->op == Op::Sar || e->op == Op::Rol || e->op == Op::Ror) {
        if (const u64 top = w == 8 ? 63 : 31; isC(b) && !b->isAddr && b->imm > top && w <= 8) return simpBin(mkBin(e->op, a, mkConst(b->imm & top, b->w), w));
        if (isC(b, 0)) return a;
        if (e->op == Op::Shl && isC(b) && a->k == EK::Bin && a->op == Op::Mul && isC(a->a[1]))
            return simpBin(mkBin(Op::Mul, a->a[0], mkConst(a->a[1]->imm << (b->imm & 63), w), w));
        if (e->op == Op::Sar && isC(b)) {
            const u64 k = b->imm;
            auto sign = [&](const ExprPtr& s, const ExprPtr& x) {
                return s->k == EK::Bin && s->op == Op::Sar && isC(s->a[1], w * 8 - 1) && equal(s->a[0], x);
            };
            if (k == 1 && a->k == EK::Bin && a->op == Op::Sub && sign(a->a[1], a->a[0]))
                return mkBin(Op::SDiv, a->a[0], mkConst(2, w), w);
            if (a->k == EK::Bin && a->op == Op::Add && k < 31)
                for (int i = 0; i < 2; ++i) {
                    const ExprPtr &x = a->a[i], &m = a->a[1 - i];
                    if (m->k == EK::Bin && m->op == Op::And && isC(m->a[1], (1ull << k) - 1) && sign(m->a[0], x))
                        return mkBin(Op::SDiv, x, mkConst(1ull << k, w), w);
                }
        }
    }
    if (e->op == Op::And) {
        if (isC(b) && a->k == EK::Bin && (a->op == Op::Or || a->op == Op::Add) && a->a[1]->k == EK::Bin && a->a[1]->op == Op::Shl && isC(a->a[1]->a[1]) &&
            a->a[1]->a[1]->imm < 64 && b->imm < 1ull << a->a[1]->a[1]->imm) return simpBin(mkBin(Op::And, a->a[0], b, w));
        if (isC(b, 0)) return b;
        if (isC(b, ~0ull) || equal(a, b)) return a;
        for (int side = 0; side < 2; ++side) {
            const ExprPtr &from = side ? b : a, &mask = side ? a : b;
            const Expr* x = from.get();
            int least = w;
            while (x->k == EK::Cast && !x->fp && !x->a[0]->fp && (x->w <= x->a[0]->w || !x->sgn)) { x = x->a[0].get(); least = std::min<int>(least, x->w); }
            if (x->k == EK::Insert && !x->imm && !x->a[1]->fp && least >= x->a[1]->w && within(mask, x->a[1]->w)) return simpBin(mkBin(Op::And, simpCast(mkCast(x->a[1], w, false)), mask, w));
        }
        if (isC(b) && a->k == EK::Bin && a->op == Op::And && isC(a->a[1]))
            return simpBin(mkBin(Op::And, a->a[0], mkConst(a->a[1]->imm & b->imm, w), w));
        if (isC(b) && a->k == EK::Cast && !a->sgn && !a->a[0]->fp && a->w > a->a[0]->w &&
            (b->imm & maskOf(a->a[0]->w)) == maskOf(a->a[0]->w)) return a;
        for (int n : {1, 2, 4})
            if (n < w && isC(b, maskOf(n))) return simpCast(mkCast(simpCast(mkCast(a, n, false)), w, false));
    }
    if (e->op == Op::Or && w == 8)
        if (const ExprPtr whole = joined(a, b)) return whole;
    if (e->op == Op::Or) {
        if (isC(b, 0) || equal(a, b)) return a;
        if (isC(b, ~0ull)) return b;
    }
    if (e->op == Op::Xor) {
        if (isC(b, 0)) return a;
        if (equal(a, b)) return mkConst(0, w);
        if (isC(b, ~0ull)) return mkUn(UOp::Not, a, w);
        if (isC(b, 1) && isBool(a)) return negate(a);
    }
    return e;
}

ExprPtr simplify(const ExprPtr& in) {
    if (!in) return in;
    if (in->k == EK::Const || in->k == EK::Var || in->k == EK::StackAddr) return in;
    auto e = std::make_shared<Expr>(*in);
    e->tgt = simplify(in->tgt);
    for (auto& x : e->a) x = simplify(x);
    switch (e->k) {
        case EK::Bin:  return simpBin(e);
        case EK::Cast: return simpCast(e);
        case EK::Un:
            if (e->uop == UOp::LNot) return e->a[0]->k == EK::Bin || e->a[0]->k == EK::Un || isC(e->a[0]) ? negate(e->a[0]) : e;
            if (isC(e->a[0]) && e->fp) {
                ExprPtr c = clone(e->a[0]);
                c->imm ^= 1ull << (c->w * 8 - 1);
                return c;
            }
            if (isC(e->a[0]))
                return mkConst(e->uop == UOp::Neg ? 0 - e->a[0]->imm : ~e->a[0]->imm, e->w);
            if (e->a[0]->k == EK::Un && e->a[0]->uop == e->uop) return e->a[0]->a[0];
            if (e->uop == UOp::Neg && !e->fp && e->a[0]->k == EK::Bin && e->a[0]->op == Op::Sub)
                return mkBin(Op::Sub, e->a[0]->a[1], e->a[0]->a[0], e->w);
            return e;
        case EK::Intrin: {
            if ((e->name == "is_mul_ok" || e->name == "__OFMUL__") && isC(e->a[0]) && !isC(e->a[1])) std::swap(e->a[0], e->a[1]);
            const int low = e->name == "_mm_move_ss" ? 4 : e->name == "_mm_move_sd" ? 8 : 0;
            return low && isC(e->a[0]) && !e->a[0]->imm ? mkIntrin(low == 4 ? "_mm_set_ss" : "_mm_set_sd", {resize(e->a[1], low, true)}, 16) : e;
        }
        case EK::Insert: {
            const ExprPtr &base = e->a[0], &v = e->a[1];
            if (e->imm == 0 && v->w >= e->w) return simpCast(mkCast(v, e->w, false));
            if (base->k != EK::Const) return e;
            const int sh = (int)e->imm * 8;
            u64 keep = base->imm & ~(maskOf(v->w) << sh);
            if (isC(v)) return mkConst(keep | (v->imm << sh), e->w);
            if (e->imm == 0 && keep == 0) return simpCast(mkCast(v, e->w, false));
            return e;
        }
        case EK::Select:
            if (isC(e->a[0])) return e->a[0]->imm ? e->a[1] : e->a[2];
            return e;
        default: return e;
    }
}

bool hasKind(const ExprPtr& e, EK k) {
    bool r = false;
    walk(e, [&](const ExprPtr& x) { r |= x->k == k; });
    return r;
}

int onceIn(const ExprPtr& e) {
    int most = 0;
    walk(e, [&](const ExprPtr& x) { most = std::max<int>(most, x->once); });
    return most;
}

int nodeCount(const ExprPtr& e) {
    int n = 0;
    walk(e, [&](const ExprPtr&) { ++n; });
    return n;
}

ExprPtr resize(const ExprPtr& e, int w, bool fp) {
    if (e->w == w && e->fp == fp) return e;
    if (e->k == EK::Intrin && e->w == w && !fp && e->a.size() == 1 && !e->a[0]->fp && e->a[0]->w == w && (e->name == "COERCE_FLOAT" || e->name == "COERCE_DOUBLE")) return e->a[0];
    if (e->k == EK::Const) {
        ExprPtr c = mkConst(e->imm, w, e->isAddr && w >= e->w);
        c->fp = fp;
        return c;
    }
    if (e->k == EK::Intrin && w <= e->w && e->a.size() == 1 && e->a[0]->w == 16 &&
        (e->name == "_mm_cvtsd_f64" || e->name == "_mm_cvtss_f32" || e->name == "_mm_cvtsi128_si64" || e->name == "_mm_cvtsi128_si32")) return resize(e->a[0], w, fp);
    if (e->k == EK::Var && w <= e->w) {
        auto r = std::make_shared<Expr>(*e);
        r->w = (u8)w; r->fp = fp; r->soft = false; r->plain &= fp;
        return r;
    }
    if (e->k == EK::Load && w <= e->w) return mkLoad(e->a[0], w, fp);
    if (!e->fp && !fp && !(e->w == 16 && w <= 8 && e->k == EK::Intrin)) return simplify(mkCast(e, w, false));
    if (e->k == EK::Intrin && fp && w <= 8 && e->a.size() == 1) {
        if (e->name == "_mm_cvtepi32_pd" && w == 8) return mkCast(resize(e->a[0], 4, false), 8, true, true);
        if (e->name == "_mm_cvtepi32_ps" && w == 4) return mkCast(resize(e->a[0], 4, false), 4, true, true);
        if (e->name == "_mm_cvtps_pd" && w == 8)    return mkCast(resize(e->a[0], 4, true), 8, true, true);
        if (e->name == "_mm_cvtpd_ps" && w == 4)    return mkCast(resize(e->a[0], 8, true), 4, true, true);
    }
    if (e->k == EK::Intrin && !fp && w == 8 && e->a.size() == 2 && e->name == "_mm_unpacklo_epi32") return simplify(mkIntrin("__PAIR64__", {resize(e->a[1], 4, false), resize(e->a[0], 4, false)}, 8));
    if (e->k == EK::Intrin && ((e->name == "_mm_move_ss" && w <= 4) || (e->name == "_mm_move_sd" && w <= 8))) return resize(e->a[1], w, fp);
    if (e->k == EK::Intrin && (e->name == "_mm_set_ss" || e->name == "_mm_set_sd") && w <= e->a[0]->w) return resize(e->a[0], w, fp);
    if (e->w == 16 && w <= 8 && (w >= 4 || !fp)) {
        if (e->k == EK::Cast && !e->fp && !e->a[0]->fp && e->a[0]->w >= w && !fp) return resize(e->a[0], w, false);
        if (e->k == EK::Cast && !e->fp && e->a[0]->w == w && fp) return resize(e->a[0], w, fp);
        const char* n = fp ? (w == 4 ? "_mm_cvtss_f32" : "_mm_cvtsd_f64") : w == 8 ? "_mm_cvtsi128_si64" : "_mm_cvtsi128_si32";
        ExprPtr r = mkIntrin(n, {e}, std::max(w, 4), fp);
        return w < 4 ? mkCast(r, w, false) : r;
    }
    if (fp && !e->fp && e->w == w && e->k == EK::Bin && e->a[1]->k == EK::Const) {
        const u64 top = 1ull << (w * 8 - 1);
        if (e->op == Op::Xor && e->a[1]->imm == top) { ExprPtr r = mkUn(UOp::Neg, resize(e->a[0], w, true), w); r->fp = true; return r; }
        if (e->op == Op::And && e->a[1]->imm == top - 1) return mkIntrin(w == 4 ? "fabsf" : "fabs", {resize(e->a[0], w, true)}, w, true);
    }
    if (e->k == EK::Call && e->fp && fp && w < e->w) { auto r = std::make_shared<Expr>(*e); r->w = (u8)w; return r; }
    if (e->fp && w > e->w) return mkIntrin(e->w == 8 ? "_mm_set_sd" : "_mm_set_ss", {e}, w);
    if (fp && !e->fp && w == 4 && e->w == 8) return resize(simplify(mkCast(e, 4, false)), 4, true);
    if (e->w == w) return mkIntrin(fp ? (w == 8 ? "COERCE_DOUBLE" : "COERCE_FLOAT")
                                      : (w == 8 ? "COERCE_UNSIGNED_INT64" : "COERCE_UNSIGNED_INT"), {e}, w, fp);
    return mkIntrin(w == 8 ? "LOQWORD" : w == 4 ? "LODWORD" : w == 2 ? "LOWORD" : "LOBYTE", {e}, w, fp);
}

ExprPtr condOf(CC cc, const Expr& f, bool alsoEqual) {
    ExprPtr a = clone(f.a[0]), b = f.a.size() > 1 ? clone(f.a[1]) : nullptr;
    auto cmp = [](Op op, ExprPtr x, ExprPtr y) { return mkBin(op, std::move(x), std::move(y), 1); };
    ExprPtr r;
    FK k = f.fk;
    if (k == FK::Cmp || k == FK::Fp) {
        const bool fp = k == FK::Fp, self = fp && equal(a, b);
        if (self && (cc == CC::Z || cc == CC::NZ)) return mkConst(cc == CC::Z, 1);
        switch (cc) {
            case CC::Z:   r = cmp(Op::Eq, a, b); break;
            case CC::NZ:  r = cmp(Op::Ne, a, b); break;
            case CC::B:   r = fp ? mkUn(UOp::LNot, cmp(Op::Sge, a, b), 1) : cmp(Op::Ult, a, b); break;
            case CC::NB:  r = cmp(fp ? Op::Sge : Op::Uge, a, b); break;
            case CC::BE:  r = fp ? mkUn(UOp::LNot, cmp(Op::Sgt, a, b), 1) : cmp(Op::Ule, a, b); break;
            case CC::NBE: r = cmp(fp ? Op::Sgt : Op::Ugt, a, b); break;
            case CC::L:   r = cmp(Op::Slt, a, b); break;
            case CC::NL:  r = cmp(Op::Sge, a, b); break;
            case CC::LE:  r = cmp(Op::Sle, a, b); break;
            case CC::NLE: r = cmp(Op::Sgt, a, b); break;
            case CC::S:   r = cmp(Op::Slt, mkBin(Op::Sub, a, b, a->w), mkConst(0, a->w)); break;
            case CC::NS:  r = cmp(Op::Sge, mkBin(Op::Sub, a, b, a->w), mkConst(0, a->w)); break;
            case CC::O:   r = mkIntrin("__OFSUB__", {a, b}, 1); break;
            case CC::NO:  r = mkUn(UOp::LNot, mkIntrin("__OFSUB__", {a, b}, 1), 1); break;
            case CC::P: case CC::NP:
                if (self) r = cmp(cc == CC::P ? Op::Ne : Op::Eq, a, b);
                else if (!fp || alsoEqual) r = mkConst(cc == CC::NP, 1);
                else if (r = mkIntrin("isunordered", {a, b}, 1); cc == CC::NP) r = mkUn(UOp::LNot, r, 1);
                break;
        }
        return simplify(r);
    }
    if (k == FK::Ah) {
        const bool set = cc == CC::NZ, clear = cc == CC::Z, even = cc == CC::P, odd = cc == CC::NP;
        auto no = [](ExprPtr e) { return mkUn(UOp::LNot, std::move(e), 1); };
        if (f.imm == 0x41 && (set || clear)) r = cmp(Op::Sgt, a, b);
        else if (f.imm == 0x01 && (set || clear)) r = cmp(Op::Sge, a, b);
        else if (f.imm == 0x41 && (even || odd)) r = cmp(Op::Sle, a, b);
        else if (f.imm == 0x05 && (even || odd)) r = cmp(Op::Slt, a, b);
        else if (f.imm == 0x44 && (even || odd)) r = cmp(Op::Eq, a, b);
        else if (f.imm == 0x40 && (set || clear)) r = cmp(Op::Ne, a, b);
        if (r) return simplify(set || even ? no(r) : r);
        return mkIntrin("__flag", {a, b}, 1);
    }
    if (k == FK::Bit) {
        const bool over = isBool(a) && (cc == CC::O || cc == CC::NO);
        if (cc == CC::B || (over && cc == CC::O))   return simplify(cmp(Op::Ne, a, mkConst(0, a->w)));
        if (cc == CC::NB || (over && cc == CC::NO)) return simplify(cmp(Op::Eq, a, mkConst(0, a->w)));
        return mkIntrin("__flag", {a}, 1);
    }
    if (k == FK::Add) {
        if (cc == CC::B)  return mkIntrin("__CFADD__", {a, b}, 1);
        if (cc == CC::NB) return mkUn(UOp::LNot, mkIntrin("__CFADD__", {a, b}, 1), 1);
        if (cc == CC::O)  return mkIntrin("__OFADD__", {a, b}, 1);
        if (cc == CC::NO) return mkUn(UOp::LNot, mkIntrin("__OFADD__", {a, b}, 1), 1);
        const bool below = cc == CC::L || cc == CC::NL, upTo = cc == CC::LE || cc == CC::NLE;
        if ((below || upTo) && b->k == EK::Const && !b->isAddr && (b->imm & maskOf(a->w)) && (b->imm & maskOf(a->w)) != 1ull << (a->w * 8 - 1))
            return simplify(cmp(cc == CC::L ? Op::Slt : cc == CC::NL ? Op::Sge : cc == CC::LE ? Op::Sle : Op::Sgt, a, mkConst(0 - b->imm, a->w)));
        a = mkBin(Op::Add, a, b, a->w);
    }
    if (k == FK::Carry && (cc == CC::B || cc == CC::NB)) {
        r = mkBin(Op::LOr, cmp(Op::Ult, a, b), mkBin(Op::LAnd, cmp(Op::Eq, clone(a), clone(b)), clone(f.a[2]), 1), 1);
        return simplify(cc == CC::B ? r : mkUn(UOp::LNot, r, 1));
    }
    if (k == FK::Borrow) {
        const ExprPtr& less = f.a[2];
        const bool wide = cc == CC::L || cc == CC::NL || cc == CC::B || cc == CC::NB || cc == CC::S || cc == CC::NS;
        const bool none = less->k == EK::Const && !less->imm, turned = less->k == EK::Bin && less->op == Op::Ugt;
        if (wide && (none || (less->k == EK::Bin && (less->op == Op::Ult || turned) && less->a[0]->w == 4))) {
            const auto pair = [](const ExprPtr& hi, const ExprPtr& lo) {
                if (hi->k == EK::Const && lo->k == EK::Const) return mkConst(hi->imm << 32 | (lo->imm & 0xFFFFFFFF), 8);
                return mkIntrin("__PAIR64__", {clone(hi), clone(lo)}, 8);
            };
            const ExprPtr x = none ? a : pair(a, less->a[turned]), y = none ? b : pair(b, less->a[!turned]);
            if (cc == CC::S || cc == CC::NS) return simplify(cmp(cc == CC::S ? Op::Slt : Op::Sge, mkBin(Op::Sub, x, y, x->w), mkConst(0, x->w)));
            return simplify(cmp(cc == CC::L ? Op::Slt : cc == CC::NL ? Op::Sge : cc == CC::B ? Op::Ult : Op::Uge, x, y));
        }
        if (wide && cc != CC::S && cc != CC::NS) {
            const Op op = cc == CC::B || cc == CC::NB ? Op::Ult : Op::Slt;
            r = mkBin(Op::LOr, cmp(op, a, b), mkBin(Op::LAnd, cmp(Op::Eq, clone(a), clone(b)), clone(less), 1), 1);
            return simplify(cc == CC::B || cc == CC::L ? r : mkUn(UOp::LNot, r, 1));
        }
        a = mkBin(Op::Sub, mkBin(Op::Sub, a, b, a->w), mkCast(clone(less), a->w, false), a->w);
    }
    if (k == FK::Test && !equal(a, b)) a = mkBin(Op::And, a, b, a->w);
    ExprPtr z = mkConst(0, a->w);
    switch (cc) {
        case CC::Z:  case CC::BE:  r = cmp(Op::Eq, a, z); break;
        case CC::NZ: case CC::NBE: r = cmp(Op::Ne, a, z); break;
        case CC::S:  case CC::L:   r = cmp(Op::Slt, a, z); break;
        case CC::NS: case CC::NL:  r = cmp(Op::Sge, a, z); break;
        case CC::LE:  r = cmp(Op::Sle, a, z); break;
        case CC::NLE: r = cmp(Op::Sgt, a, z); break;
        case CC::B:  case CC::O:   r = mkConst(0, 1); break;
        case CC::NB: case CC::NO:  r = mkConst(1, 1); break;
        case CC::P:   r = mkIntrin("__SETP__", {a}, 1); break;
        case CC::NP:  r = mkUn(UOp::LNot, mkIntrin("__SETP__", {a}, 1), 1); break;
    }
    return simplify(r);
}

}
