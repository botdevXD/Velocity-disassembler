#include "decompiler/Proto.h"
#include "analysis/Abi.h"

namespace velocity_dism::decomp {

using Kind = DebugInfo::Kind;

static bool isUdt(const DebugInfo::Type& t) { return t.kind == Kind::Struct || t.kind == Kind::Union; }
static bool isVector(const DebugInfo::Type& t) { return isUdt(t) && t.size >= 8 && t.size <= 32 && t.name.compare(0, 3, "__m") == 0; }

std::optional<Proto> protoOf(const analysis::Program& prog, DebugInfo::TypeId function) {
    const DebugInfo* d = prog.debug();
    if (!d) return std::nullopt;
    const auto p = d->prototype(function);
    if (!p) return std::nullopt;
    const Image& img = *prog.image();
    const analysis::Abi& abi = analysis::abiOf(img);
    const int ptr = img.is64() ? 8 : 4;

    Proto out;
    out.ret = p->ret;
    out.variadic = p->variadic;
    const DebugInfo::Type ret = d->type(p->ret);
    const bool small = ret.size == 1 || ret.size == 2 || ret.size == 4 || ret.size == 8;
    const bool hidden = ret.kind == Kind::Array || (isUdt(ret) && !isVector(ret) && (!small || p->self || p->cxxReturn));
    if (hidden) { out.retRef = true; out.retW = ptr; }
    else if (ret.kind == Kind::Float) { out.retW = (int)ret.size; out.retFp = true; }
    else out.retW = (int)ret.size;
    if (out.retW > 8 && !isVector(ret)) return std::nullopt;

    struct Arg { DebugInfo::TypeId type; bool result; };
    std::vector<Arg> args;
    if (p->self) args.push_back({p->self, false});
    if (hidden) args.push_back({p->ret, true});
    for (const auto a : p->args) args.push_back({a, false});

    enum : u8 { kCdecl = 0, kFast = 4, kStd = 7, kThis = 11 };
    int used = 0;
    i64 stack = abi.firstStack;
    for (size_t i = 0; i < args.size(); ++i) {
        const DebugInfo::Type t = d->type(args[i].type);
        Param q;
        q.type = args[i].type;
        q.fp = t.kind == Kind::Float;
        u64 size = args[i].result || t.kind == Kind::Array || t.kind == Kind::Function ? ptr : t.size;
        q.byRef = args[i].result;
        if (!size) return std::nullopt;
        if (ptr == 8) {
            if (q.byRef || size > 8 || (size & (size - 1))) {
                if (!q.byRef && !isUdt(t) && t.kind != Kind::Array && t.kind != Kind::Int && t.kind != Kind::Float) return std::nullopt;
                q.byRef = true;
                q.fp = false;
                size = 8;
            }
            q.w = (int)size;
            if (i < 4) q.loc = q.fp ? 16 + (int)i : abi.intReg[i];
            else q.off = abi.firstStack + 8 * (i64)(i - 4);
        } else {
            q.w = (int)size;
            const int regs = p->call == kFast ? 2 : p->call == kThis ? 1 : 0;
            const bool fits = !q.fp && size <= 4 && !isUdt(t);
            if (used < regs && fits) q.loc = abi.intReg[used++];
            else { q.off = stack; stack += ((i64)size + 3) & ~3; }
        }
        out.params.push_back(std::move(q));
    }
    if (ptr == 8) out.conv = "__fastcall";
    else switch (p->call) {
        case kCdecl: out.conv = "__cdecl"; break;
        case kFast:  out.conv = "__fastcall"; break;
        case kStd:   out.conv = "__stdcall"; break;
        case kThis:  out.conv = "__thiscall"; break;
        default: return std::nullopt;
    }
    return out;
}

std::optional<Proto> protoOf(const analysis::Program& prog, const analysis::Function& fn) {
    const DebugInfo* d = prog.debug();
    const DebugInfo::Function* f = d ? d->functionAt((u32)prog.image()->vaToRVA(fn.entry)) : nullptr;
    if (!f || !f->type) return std::nullopt;
    auto p = protoOf(prog, f->type);
    if (!p) return std::nullopt;

    if (!prog.image()->is64()) {
        i64 bytes = 0;
        for (const Param& q : p->params) if (q.loc < 0) bytes += (q.w + 3) & ~3;
        if (fn.retPop && fn.retPop != (std::string_view(p->conv) != "__cdecl" ? bytes : 4)) return std::nullopt;
    }
    std::vector<std::string> names = d->paramNames(*f);
    const bool self = d->prototype(f->type)->self != 0;
    size_t k = 0;
    for (size_t i = 0; i < p->params.size(); ++i) {
        if (p->retRef && i == (size_t)self) { p->params[i].name = "retstr"; continue; }
        if (k < names.size()) p->params[i].name = names[k];
        ++k;
    }
    return p;
}

}
