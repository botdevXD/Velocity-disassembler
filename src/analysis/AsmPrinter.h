#pragma once
#include "analysis/Program.h"
#include "disasm/Disassembler.h"
#include <Zydis/Zydis.h>
#include <string>

namespace velocity_dism::analysis {

class AsmPrinter {
public:
    explicit AsmPrinter(const Program& prog);
    AsmPrinter(const AsmPrinter&) = delete;
    AsmPrinter& operator=(const AsmPrinter&) = delete;

    std::string text(const disasm::Instruction& insn) const;
    std::string comment(const disasm::Instruction& insn) const;

private:
    struct Ctx { const AsmPrinter* self; VA insnVA; std::vector<std::string> names; };
    static ZyanStatus append(ZydisFormatterBuffer* buf, Ctx& ctx, std::string text);
    static ZyanStatus onMem(const ZydisFormatter*, ZydisFormatterBuffer*, ZydisFormatterContext*);
    static ZyanStatus onImm(const ZydisFormatter*, ZydisFormatterBuffer*, ZydisFormatterContext*);
    static ZyanStatus onAddr(const ZydisFormatter*, ZydisFormatterBuffer*, ZydisFormatterContext*);

    const Program&       prog_;
    disasm::Disassembler dis_;
    ZydisFormatter       fmt_;
    ZydisFormatterFunc   oldMem_  = &AsmPrinter::onMem;
    ZydisFormatterFunc   oldImm_  = &AsmPrinter::onImm;
    ZydisFormatterFunc   oldAddr_ = &AsmPrinter::onAddr;
};

}
