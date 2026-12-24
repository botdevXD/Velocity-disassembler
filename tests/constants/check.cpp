#include "analysis/Constants.h"
#include <Zydis/Zydis.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#endif

using namespace velocity_dism;
using analysis::Constants;

static std::mt19937_64 g_rng;
static u64 roll(u64 n) { return g_rng() % n; }

struct Code {
    std::vector<u8> bytes;
    bool add(ZydisEncoderRequest q) {
        q.machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        u8 b[ZYDIS_MAX_INSTRUCTION_LENGTH];
        ZyanUSize n = sizeof b;
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&q, b, &n))) return false;
        bytes.insert(bytes.end(), b, b + n);
        return true;
    }
    void raw(std::initializer_list<u8> b) { bytes.insert(bytes.end(), b); }
};

static ZydisRegister named(int n, int w, bool high = false) {
    static const ZydisRegister k8[] = {ZYDIS_REGISTER_AL, ZYDIS_REGISTER_CL, ZYDIS_REGISTER_DL, ZYDIS_REGISTER_BL};
    static const ZydisRegister kHigh[] = {ZYDIS_REGISTER_AH, ZYDIS_REGISTER_CH, ZYDIS_REGISTER_DH, ZYDIS_REGISTER_BH};
    if (w == 8) return high ? kHigh[n] : k8[n];
    return static_cast<ZydisRegister>((w == 16 ? ZYDIS_REGISTER_AX : w == 32 ? ZYDIS_REGISTER_EAX : ZYDIS_REGISTER_RAX) + n);
}

static i64 number(int w) {
    static const u64 kOften[] = {0, 1, 2, 3, 4, 7, 8, 0xF, 0x10, 0x7F, 0x80, 0xFF, 0xF000, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, ~0ull, 1ull << 63, ~(1ull << 63)};
    u64 v = roll(3) ? kOften[roll(std::size(kOften))] : g_rng();
    const int bits = w == 64 ? 32 : w;
    return bits == 8 ? static_cast<i8>(v) : bits == 16 ? static_cast<i16>(v) : static_cast<i32>(v);
}

static ZydisEncoderOperand reg(ZydisRegister r) { ZydisEncoderOperand o{}; o.type = ZYDIS_OPERAND_TYPE_REGISTER; o.reg.value = r; return o; }
static ZydisEncoderOperand imm(i64 v) { ZydisEncoderOperand o{}; o.type = ZYDIS_OPERAND_TYPE_IMMEDIATE; o.imm.s = v; return o; }
static ZydisEncoderOperand slot(int w) {
    ZydisEncoderOperand o{};
    o.type = ZYDIS_OPERAND_TYPE_MEMORY;
    o.mem.base = roll(4) ? ZYDIS_REGISTER_RSP : ZYDIS_REGISTER_RBP;
    o.mem.displacement = static_cast<i64>(roll(6)) * 4 + (roll(6) ? 0 : static_cast<i64>(roll(4)));
    o.mem.size = static_cast<u16>(w / 8);
    return o;
}

static void instruction(Code& c, int& pushed) {
    static const int kWidths[] = {8, 16, 32, 32, 64, 64};
    static const ZydisMnemonic kTwo[] = {ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_MOV, ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_SUB, ZYDIS_MNEMONIC_AND, ZYDIS_MNEMONIC_AND, ZYDIS_MNEMONIC_OR,
                                         ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_CMP, ZYDIS_MNEMONIC_TEST, ZYDIS_MNEMONIC_XCHG, ZYDIS_MNEMONIC_ADC, ZYDIS_MNEMONIC_SBB, ZYDIS_MNEMONIC_XADD};
    static const ZydisMnemonic kOne[] = {ZYDIS_MNEMONIC_NOT, ZYDIS_MNEMONIC_NEG, ZYDIS_MNEMONIC_INC, ZYDIS_MNEMONIC_DEC};
    static const ZydisMnemonic kShift[] = {ZYDIS_MNEMONIC_SHL, ZYDIS_MNEMONIC_SHR, ZYDIS_MNEMONIC_SAR, ZYDIS_MNEMONIC_ROL, ZYDIS_MNEMONIC_ROR, ZYDIS_MNEMONIC_RCL};
    static const ZydisMnemonic kSet[] = {ZYDIS_MNEMONIC_SETZ, ZYDIS_MNEMONIC_SETNZ, ZYDIS_MNEMONIC_SETB, ZYDIS_MNEMONIC_SETL, ZYDIS_MNEMONIC_SETNLE, ZYDIS_MNEMONIC_SETS, ZYDIS_MNEMONIC_SETBE};
    static const ZydisMnemonic kMove[] = {ZYDIS_MNEMONIC_CMOVZ, ZYDIS_MNEMONIC_CMOVNZ, ZYDIS_MNEMONIC_CMOVB, ZYDIS_MNEMONIC_CMOVL, ZYDIS_MNEMONIC_CMOVNLE, ZYDIS_MNEMONIC_CMOVNS};
    const int w = kWidths[roll(std::size(kWidths))], a = static_cast<int>(roll(4)), b = static_cast<int>(roll(4));
    const auto any = [&](int n, int width) { return reg(named(n, width, width == 8 && roll(3) == 0)); };
    ZydisEncoderRequest q{};
    q.operand_count = 2;
    switch (roll(14)) {
        case 0: q.mnemonic = kOne[roll(std::size(kOne))]; q.operand_count = 1; q.operands[0] = roll(4) ? any(a, w) : slot(w); break;
        case 1: q.mnemonic = kShift[roll(std::size(kShift))]; q.operands[0] = any(a, w); q.operands[1] = roll(5) ? imm(static_cast<i64>(roll(w == 64 ? 70 : 36))) : reg(ZYDIS_REGISTER_CL); break;
        case 2: q.mnemonic = roll(2) ? ZYDIS_MNEMONIC_MOVZX : ZYDIS_MNEMONIC_MOVSX; q.operands[0] = any(a, roll(2) ? 32 : 64); q.operands[1] = roll(3) ? any(b, roll(2) ? 8 : 16) : slot(roll(2) ? 8 : 16); break;
        case 3: q.mnemonic = kSet[roll(std::size(kSet))]; q.operand_count = 1; q.operands[0] = any(a, 8); break;
        case 4: q.mnemonic = kMove[roll(std::size(kMove))]; q.operands[0] = any(a, w == 8 ? 32 : w); q.operands[1] = any(b, w == 8 ? 32 : w); break;
        case 5: q.mnemonic = ZYDIS_MNEMONIC_IMUL; q.operand_count = 3; q.operands[0] = any(a, w < 32 ? 32 : w); q.operands[1] = any(b, w < 32 ? 32 : w); q.operands[2] = imm(number(32)); break;
        case 6: {
            q.mnemonic = ZYDIS_MNEMONIC_LEA;
            q.operands[0] = any(a, w < 32 ? 32 : w);
            q.operands[1].type = ZYDIS_OPERAND_TYPE_MEMORY;
            q.operands[1].mem.base = named(b, 64);
            if (roll(2)) { q.operands[1].mem.index = named(static_cast<int>(roll(4)), 64); q.operands[1].mem.scale = static_cast<u8>(1 << roll(4)); }
            q.operands[1].mem.displacement = number(32);
            q.operands[1].mem.size = static_cast<u16>(q.operands[0].reg.value >= ZYDIS_REGISTER_RAX ? 8 : 4);
            break;
        }
        case 7:
            if (pushed < 3 && roll(2)) {
                ++pushed;
                q.mnemonic = roll(5) ? ZYDIS_MNEMONIC_PUSH : ZYDIS_MNEMONIC_PUSHFQ;
                q.operand_count = q.mnemonic == ZYDIS_MNEMONIC_PUSH;
                q.operands[0] = roll(3) ? any(a, 64) : imm(number(32));
            } else if (pushed) { --pushed; q.mnemonic = ZYDIS_MNEMONIC_POP; q.operand_count = 1; q.operands[0] = any(a, 64); }
            else { q.mnemonic = ZYDIS_MNEMONIC_BSWAP; q.operand_count = 1; q.operands[0] = any(a, roll(2) ? 32 : 64); }
            break;
        case 8:
            q.mnemonic = roll(2) ? ZYDIS_MNEMONIC_CDQE : ZYDIS_MNEMONIC_CQO;
            q.operand_count = 0;
            break;
        default:
            q.mnemonic = kTwo[roll(std::size(kTwo))];
            q.operands[0] = roll(4) ? any(a, w) : slot(w);
            q.operands[1] = roll(2) || q.mnemonic == ZYDIS_MNEMONIC_XCHG || q.mnemonic == ZYDIS_MNEMONIC_XADD ? any(b, w) : roll(5) == 0 && q.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? slot(w) : imm(number(w));
            if (roll(8) == 0 && q.mnemonic == ZYDIS_MNEMONIC_MOV) { q.operands[0] = any(a, 64); q.operands[1] = {}; q.operands[1].type = ZYDIS_OPERAND_TYPE_IMMEDIATE; q.operands[1].imm.u = g_rng(); }
            break;
    }
    const int before = pushed;
    if (!c.add(q) && before) return;
}

#ifdef _WIN32
using Run = u64 (*)(const u64* regs, u64* stack);
static void* codePage() { return VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); }
#else
using Run = u64 (__attribute__((ms_abi)) *)(const u64* regs, u64* stack);
static void* codePage() {
    void* const p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? nullptr : p;
}
#endif

int main(int argc, char** argv) {
    g_rng.seed(argc > 1 ? std::strtoull(argv[1], nullptr, 0) : 1);
    const double seconds = argc > 2 ? std::atof(argv[2]) : 10;
    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    u8* page = static_cast<u8*>(codePage());
    if (!page) return 2;
    static const u8 kJumps[] = {0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F};
    size_t programs = 0, answers = 0, wrong = 0, asked = 0;
    std::map<u8, size_t> per;
    using Clock = std::chrono::steady_clock;
    const auto end = Clock::now() + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(seconds));
    while (Clock::now() < end && wrong < 5) {
        ++programs;
        Code body;
        int pushed = 0;
        for (int n = 2 + static_cast<int>(roll(14)); n--;) {
            const size_t size = body.bytes.size();
            const int was = pushed;
            instruction(body, pushed);
            if (body.bytes.size() == size) pushed = was;
        }
        Constants known(true, false);
        known.reset();
        size_t at = 0;
        u32 index = 0;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        std::string text;
        while (at < body.bytes.size() && ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, body.bytes.data() + at, body.bytes.size() - at, &d, o))) {
            u32 written = 0;
            for (int i = 0; i < d.operand_count; ++i)
                if (o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    const auto r = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, o[i].reg.value);
                    if (r >= ZYDIS_REGISTER_RAX && r <= ZYDIS_REGISTER_R15) written |= 1u << (r - ZYDIS_REGISTER_RAX);
                }
            disasm::Lean small;
            disasm::LeanOperand parts[ZYDIS_MAX_OPERAND_COUNT];
            disasm::lean(d, small);
            for (int i = 0; i < d.operand_count; ++i) disasm::lean(o[i], parts[i]);
            known.step(small, parts, index++, written);
            at += d.length;
        }
        bool any = false;
        int says[16];
        for (int k = 0; k < 16; ++k) {
            const u8 jump[2] = {kJumps[k], 0};
            ZydisDecoderDecodeFull(&dec, jump, 2, &d, o);
            disasm::Lean branch;
            disasm::lean(d, branch);
            const auto a = known.jump(branch);
            says[k] = a ? a->taken : -1;
            ++asked;
            any |= a.has_value();
            if (a) { ++answers; ++per[static_cast<u8>(k)]; }
        }
        if (!any) continue;
        Code all;
        all.raw({0x53, 0x55, 0x49, 0x89, 0xCA, 0x49, 0x89, 0xE3, 0x48, 0x89, 0xD4, 0x49, 0x8B, 0x02, 0x49, 0x8B, 0x4A, 0x08, 0x49, 0x8B, 0x52, 0x10, 0x49, 0x8B, 0x5A, 0x18, 0x49, 0x8B, 0x6A, 0x20});
        all.bytes.insert(all.bytes.end(), body.bytes.begin(), body.bytes.end());
        all.raw({0x9C, 0x58, 0x4C, 0x89, 0xDC, 0x5D, 0x5B, 0xC3});
        std::memcpy(page, all.bytes.data(), all.bytes.size());
        for (int t = 0; t < 6; ++t) {
            alignas(16) u64 stack[128];
            for (u64& s : stack) s = roll(3) ? g_rng() : roll(4);
            u64 regs[5];
            for (u64& r : regs) r = roll(3) ? g_rng() : roll(4) ? roll(16) : ~roll(4);
            regs[4] = reinterpret_cast<u64>(stack + 64 + (roll(2) ? 0 : roll(4)));
            const u64 f = reinterpret_cast<Run>(page)(regs, stack + 64);
            const bool c = f & 1, p = f >> 2 & 1, z = f >> 6 & 1, s = f >> 7 & 1, v = f >> 11 & 1;
            const bool real[16] = {v, !v, c, !c, z, !z, c || z, !(c || z), s, !s, p, !p, s != v, s == v, z || s != v, !z && s == v};
            for (int k = 0; k < 16; ++k)
                if (says[k] >= 0 && says[k] != static_cast<int>(real[k])) {
                    ++wrong;
                    std::printf("WRONG: condition %d said %d after:\n", k, says[k]);
                    ZydisFormatter fmt;
                    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
                    for (size_t i = 0; i < body.bytes.size(); i += d.length) {
                        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, body.bytes.data() + i, body.bytes.size() - i, &d, o))) break;
                        char buf[128];
                        ZydisFormatterFormatInstruction(&fmt, &d, o, d.operand_count_visible, buf, sizeof buf, 0, nullptr);
                        std::printf("    %s\n", buf);
                    }
                    t = 6;
                    break;
                }
        }
    }
    std::printf("constants check: %zu programs, %zu of %zu conditions decided, %zu wrong\n", programs, answers, asked, wrong);
    return wrong != 0;
}
