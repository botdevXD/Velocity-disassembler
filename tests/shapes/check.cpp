#include "core/ThreadPool.h"
#include "disasm/Shapes.h"
#include "image/Image.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
#include <string>

using namespace velocity_dism;
using namespace velocity_dism::disasm;

namespace {

struct Nothing {};
std::atomic<unsigned long long> g_done{0}, g_good{0};
std::atomic<long> g_wrong{0};
std::mutex g_print;

bool same(const Lean& a, const Lean& b) {
    const auto& x = a.raw.imm[0];
    const auto& y = b.raw.imm[0];
    return a.mnemonic == b.mnemonic && a.length == b.length && a.opcode == b.opcode && a.operand_count == b.operand_count && a.operand_count_visible == b.operand_count_visible &&
           a.operand_width == b.operand_width && a.address_width == b.address_width && a.meta.category == b.meta.category && a.meta.branch_type == b.meta.branch_type &&
           a.encoding == b.encoding && a.attributes == b.attributes && a.cpu_flags == b.cpu_flags && a.raw.disp.value == b.raw.disp.value && a.raw.disp.size == b.raw.disp.size &&
           a.raw.disp.offset == b.raw.disp.offset && x.value.u == y.value.u && x.is_signed == y.is_signed && x.is_relative == y.is_relative && x.size == y.size && x.offset == y.offset;
}

bool same(const LeanOperand& a, const LeanOperand& b) {
    if (a.type != b.type || a.actions != b.actions || a.size != b.size) return false;
    if (a.type == ZYDIS_OPERAND_TYPE_REGISTER) return a.reg.value == b.reg.value;
    if (a.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return a.imm.value.u == b.imm.value.u && a.imm.is_signed == b.imm.is_signed && a.imm.is_relative == b.imm.is_relative;
    return a.type != ZYDIS_OPERAND_TYPE_MEMORY || (a.mem.type == b.mem.type && a.mem.scale == b.mem.scale && a.mem.displaced == b.mem.displaced && a.mem.segment == b.mem.segment &&
                                                   a.mem.base == b.mem.base && a.mem.index == b.mem.index && a.mem.disp.value == b.mem.disp.value);
}

bool same(const Shapes<Nothing>::Shape& s, bool ok, const Instruction& a, const Instruction& b, const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o, std::string& why) {
    if (static_cast<bool>(s) != ok) { why = "one of them can't decode it"; return false; }
    if (!ok) return true;
    if (std::memcmp(&a, &b, sizeof a)) { why = "the instruction"; return false; }
    Lean whole;
    lean(d, whole);
    if (!same(*s.d, whole)) { why = "the details"; return false; }
    for (int i = 0; i < d.operand_count; ++i) {
        LeanOperand part;
        lean(o[i], part);
        if (!same(s.operands[i], part)) { why = "operand " + std::to_string(i); return false; }
    }
    return true;
}

void compare(const Disassembler& dis, Shapes<Nothing>& shapes, VA va, const u8* p, size_t n) {
    static thread_local ZydisDecodedInstruction d;
    static thread_local ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    Instruction a, b;
    const bool ok = dis.decode(va, p, n, b, d, o);
    const auto s = shapes.decode(va, p, n, a);
    ++g_done;
    g_good += ok;
    std::string why;
    if (same(s, ok, a, b, d, o, why) || ++g_wrong > 20) return;
    const std::lock_guard<std::mutex> hold(g_print);
    std::printf("  WRONG %s:", why.c_str());
    for (size_t i = 0; i < 15 && i < n; ++i) std::printf(" %02X", p[i]);
    std::printf("  [target %llX/%llX length %d/%d flow %d/%d has %d/%d mn %d/%d]", (unsigned long long)a.target, (unsigned long long)b.target, a.length, b.length, (int)a.flow, (int)b.flow, a.hasTarget, b.hasTarget, a.mnemonic, b.mnemonic);
    std::printf("  %s\n", ok ? dis.format(b).c_str() : "(bad)");
}

void random(Bitness bits, ThreadPool& pool) {
    pool.parallelWork(0, 64, 1, [&](size_t part, unsigned) {
        const Disassembler dis(bits);
        Shapes<Nothing> shapes(dis);
        std::mt19937_64 rng(part + 1);
        static constexpr u8 kFirst[] = {0x66, 0xF2, 0xF3, 0x48, 0x41, 0x4C, 0x0F, 0x67, 0x65, 0xF0, 0xC5, 0x62};
        u8 code[64];
        for (int i = 0; i < 60000; ++i) {
            for (int k = 0; k < 64; k += 8) { const u64 v = rng(); std::memcpy(code + k, &v, 8); }
            const u64 how = rng();
            for (int k = 0; k < static_cast<int>(how & 3); ++k) code[k] = kFirst[(how >> (8 + 8 * k) & 0xFF) % sizeof kFirst];
            for (int again = 0; again < 3; ++again) {
                compare(dis, shapes, 0x140001000 + i, code, again == 2 ? 1 + how % 30 : 64);
                const u64 v = rng();
                std::memcpy(code + 4 + again, &v, 8);
            }
        }
    });
}

}

int main(int argc, char** argv) {
    ThreadPool pool;
    random(Bitness::Bits64, pool);
    random(Bitness::Bits32, pool);
    std::printf("  random bytes: %llu decoded, %llu of them valid\n", g_done.load(), g_good.load());
    for (int i = 1; i < argc; ++i) {
        std::string err;
        const auto img = Image::load(argv[i], err);
        if (!img) { std::printf("  %s: %s\n", argv[i], err.c_str()); ++g_wrong; continue; }
        const auto before = g_done.load();
        for (const auto& s : img->sections()) {
            if (!s.executable) continue;
            const size_t from = s.rva, to = static_cast<size_t>((std::min<u64>)(img->imageSize(), s.rva + static_cast<u64>(s.rawSize)));
            const size_t step = 1 << 16;
            pool.parallelWork(0, to > from ? (to - from + step - 1) / step : 0, 1, [&](size_t part, unsigned) {
                const Disassembler dis(img->bitness());
                Shapes<Nothing> shapes(dis);
                for (size_t at = from + part * step; at < std::min(to, from + (part + 1) * step); ++at) compare(dis, shapes, img->rvaToVA(at), img->imageData() + at, to - at);
            });
        }
        std::printf("  %s: %llu places\n", std::string(argv[i]).substr(std::string(argv[i]).find_last_of("/\\") + 1).c_str(), g_done.load() - before);
    }
    std::printf("shapes check: %ld wrong\n", g_wrong.load());
    return g_wrong != 0;
}
