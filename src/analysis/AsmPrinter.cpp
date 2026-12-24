#include "analysis/AsmPrinter.h"
#include "analysis/DataRefs.h"
#include <Zycore/Format.h>

namespace velocity_dism::analysis {

AsmPrinter::AsmPrinter(const Program& prog) : prog_(prog), dis_(prog.image()->bitness()) {
    ZydisFormatterInit(&fmt_, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&fmt_, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT, ZYAN_FALSE);
    ZydisFormatterSetProperty(&fmt_, ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE, ZYDIS_PADDING_DISABLED);
    ZydisFormatterSetHook(&fmt_, ZYDIS_FORMATTER_FUNC_FORMAT_OPERAND_MEM,
                          (const void**)&oldMem_);
    ZydisFormatterSetHook(&fmt_, ZYDIS_FORMATTER_FUNC_FORMAT_OPERAND_IMM,
                          (const void**)&oldImm_);
    ZydisFormatterSetHook(&fmt_, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS,
                          (const void**)&oldAddr_);
}

ZyanStatus AsmPrinter::append(ZydisFormatterBuffer* buf, Ctx& ctx, std::string text) {
    ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_SYMBOL));
    ZyanString* str;
    ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &str));
    ctx.names.push_back(std::move(text));
    return ZyanStringAppendFormat(str, "%s", "\x04");
}

static const char* ptrCast(int bits) {
    switch (bits) {
        case 8:   return "byte ptr ";
        case 16:  return "word ptr ";
        case 32:  return "dword ptr ";
        case 64:  return "qword ptr ";
        case 128: return "xmmword ptr ";
        case 256: return "ymmword ptr ";
        default:  return "";
    }
}

ZyanStatus AsmPrinter::onMem(const ZydisFormatter* f, ZydisFormatterBuffer* b, ZydisFormatterContext* c) {
    auto* ctx = static_cast<Ctx*>(c->user_data);
    const Program& prog = ctx->self->prog_;
    const auto& op = *c->operand;
    auto va = memTarget(*prog.image(), ctx->insnVA, *c->instruction, op);
    if (!va || !prog.image()->vaInImage(*va)) return ctx->self->oldMem_(f, b, c);

    bool lea = op.mem.type == ZYDIS_MEMOP_TYPE_AGEN;
    std::string s;
    if (!lea) {
        if (prog.dataWidth(*va) * 8 != op.size && !prog.image()->symbolForVA(*va)) s += ptrCast(op.size);
        if (prog.image()->is64()) s += "cs:";
    }
    const std::string name = prog.marked(*va, prog.refName(*va, lea ? 0 : op.size / 8, true));
    if (prog.image()->basedAt(ctx->insnVA)) {
        char off[24];
        std::snprintf(off, sizeof off, "%llX", static_cast<unsigned long long>(static_cast<u32>(*va - static_cast<u64>(op.mem.disp.value))));
        s += "(" + name + " - " + (off[0] > '9' ? "0" : "") + off + (off[1] ? "h" : "") + ")";
    } else s += name;
    bool rip = op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP;
    if (!rip && (op.mem.base != ZYDIS_REGISTER_NONE || op.mem.index != ZYDIS_REGISTER_NONE)) {
        s += "[";
        if (op.mem.base != ZYDIS_REGISTER_NONE) s += ZydisRegisterGetString(op.mem.base);
        if (op.mem.index != ZYDIS_REGISTER_NONE) {
            if (op.mem.base != ZYDIS_REGISTER_NONE) s += "+";
            s += ZydisRegisterGetString(op.mem.index);
            if (op.mem.scale > 1) s += "*" + std::to_string(op.mem.scale);
        }
        s += "]";
    }
    return append(b, *ctx, std::move(s));
}

ZyanStatus AsmPrinter::onImm(const ZydisFormatter* f, ZydisFormatterBuffer* b, ZydisFormatterContext* c) {
    auto* ctx = static_cast<Ctx*>(c->user_data);
    const Program& prog = ctx->self->prog_;
    auto va = immTarget(*prog.image(), ctx->insnVA, *c->instruction, *c->operand);
    if (!va) return ctx->self->oldImm_(f, b, c);
    return append(b, *ctx, "offset " + prog.marked(*va, prog.refName(*va, 0, true)));
}

ZyanStatus AsmPrinter::onAddr(const ZydisFormatter* f, ZydisFormatterBuffer* b, ZydisFormatterContext* c) {
    auto* ctx = static_cast<Ctx*>(c->user_data);
    const Program& prog = ctx->self->prog_;
    ZyanU64 va = 0;
    const bool local = c->operand->type == ZYDIS_OPERAND_TYPE_MEMORY && (c->operand->mem.segment == ZYDIS_REGISTER_FS || c->operand->mem.segment == ZYDIS_REGISTER_GS);
    if (local || !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(c->instruction, c->operand, c->runtime_address, &va)) ||
        !prog.image()->vaInImage(va))
        return ctx->self->oldAddr_(f, b, c);
    return append(b, *ctx, prog.marked(va, prog.fullName(va)));
}

std::string AsmPrinter::text(const disasm::Instruction& insn) const {
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!dis_.reDecode(insn, d, ops)) return "(bad)";
    Ctx ctx{this, insn.address, {}};
    char buf[1024];
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt_, &d, ops, d.operand_count_visible,
                                                      buf, sizeof(buf), insn.address, &ctx)))
        return dis_.format(insn);
    std::string s = buf;
    size_t sp = s.find(' ');
    if (sp != std::string::npos && sp < 8) s.insert(sp, 7 - sp, ' ');
    size_t at = 0;
    for (const std::string& n : ctx.names) {
        at = s.find('\x04', at);
        if (at == std::string::npos) break;
        s.replace(at, 1, n);
        at += n.size();
    }
    return s;
}

std::string AsmPrinter::comment(const disasm::Instruction& insn) const {
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!dis_.reDecode(insn, d, ops)) return {};
    std::string out;
    forEachDataRef(*prog_.image(), insn.address, d, ops, [&](VA va, u8 access) {
        if ((!(access & kAccAddr) && !prog_.madeStringAt(va)) || !out.empty() || prog_.function(va)) return;
        out = prog_.quotedAt(va);
    });
    return out;
}

}
