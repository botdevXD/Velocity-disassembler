#include "debugger/Remote.h"
#include "disasm/Disassembler.h"
#include "pe/PEFormat.h"
#include <algorithm>
#include <cstring>

namespace velocity_dism::debugger {

bool readHeaders(const Reader& read, u64 base, Headers& out) {
    u8 b[0x400] = {};
    const size_t n = read(base, b, sizeof b);
    u16 mz = 0;
    u32 at = 0, sign = 0;
    std::memcpy(&mz, b, 2);
    std::memcpy(&at, b + 0x3C, 4);
    if (n < 0x200 || mz != 0x5A4D || at > n - 0x120) return false;
    std::memcpy(&sign, b + at, 4);
    if (sign != 0x4550) return false;
    const u8* coff = b + at + 4;
    const u8* opt = coff + 20;
    u16 machine = 0, magic = 0;
    std::memcpy(&machine, coff, 2);
    std::memcpy(&magic, opt, 2);
    out = {};
    out.x64 = magic == 0x20B;
    std::memcpy(&out.stamp, coff + 4, 4);
    std::memcpy(&out.entry, opt + 16, 4);
    std::memcpy(&out.size, opt + 56, 4);
    const u8* dirs = opt + (out.x64 ? 112 : 96);
    std::memcpy(&out.exports, dirs, 4);
    std::memcpy(&out.exportsSize, dirs + 4, 4);
    std::memcpy(&out.unwind, dirs + 24, 4);
    std::memcpy(&out.unwindSize, dirs + 28, 4);
    return true;
}

Names readExports(const Reader& read, u64 base, const Headers& h) {
    Names out;
    u32 e[10] = {};
    if (!h.exports || !take(read, base + h.exports, e)) return out;
    const u32 count = std::min<u32>(e[6], 200000), slots = std::min<u32>(e[5], 200000);
    if (!count || !slots) return out;
    std::vector<u32> names(count), funcs(slots);
    std::vector<u16> which(count);
    if (read(base + e[8], names.data(), count * 4ull) != count * 4ull || read(base + e[9], which.data(), count * 2ull) != count * 2ull ||
        read(base + e[7], funcs.data(), slots * 4ull) != slots * 4ull) return out;
    const auto [low, high] = std::minmax_element(names.begin(), names.end());
    std::vector<char> text((size_t)std::min<u64>((u64)*high - *low + 512, 32u << 20) + 1);
    text[read(base + *low, text.data(), text.size() - 1)] = 0;
    out.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        if (which[i] >= slots || names[i] - *low >= text.size()) continue;
        const u32 rva = funcs[which[i]];
        if (!rva || (rva >= h.exports && rva - h.exports < h.exportsSize)) continue;
        const char* s = text.data() + (names[i] - *low);
        out.push_back({rva, std::string(s, strnlen(s, std::min<size_t>(text.size() - (names[i] - *low), 512)))});
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    return out;
}

const Module* moduleAt(const std::vector<Module>& all, u64 address) {
    for (const Module& m : all) if (address >= m.base && address - m.base < m.size) return &m;
    return nullptr;
}

namespace {

struct Cpu { u64 r[16]; u64 ip; };

struct Entry { u32 begin = 0, end = 0, info = 0; };

bool findEntry(const Reader& read, u64 base, u32 rva, Entry& out) {
    Headers h;
    if (!readHeaders(read, base, h) || !h.x64 || !h.unwind) return false;
    u32 lo = 0, hi = h.unwindSize / 12;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        Entry e;
        if (!take(read, base + h.unwind + mid * 12ull, e)) return false;
        if (rva < e.begin) hi = mid;
        else if (rva >= e.end) lo = mid + 1;
        else { out = e; return true; }
    }
    return false;
}

bool popInto(const Reader& read, Cpu& c, u64& to) {
    if (!take(read, c.r[kSp], to)) return false;
    c.r[kSp] += 8;
    return true;
}

bool leaveEpilog(const Reader& read, const Cpu& now, u64 from, u64 to, Cpu& out, u64& slot) {
    u8 b[96] = {};
    const size_t n = read(now.ip, b, sizeof b);
    const disasm::Disassembler dis(Bitness::Bits64);
    Cpu c = now;
    size_t at = 0;
    for (int i = 0; i < 20 && at < n; ++i) {
        disasm::Instruction insn;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        if (!dis.decode(now.ip + at, b + at, n - at, insn, d, o)) return false;
        if (d.mnemonic == ZYDIS_MNEMONIC_RET || (d.mnemonic == ZYDIS_MNEMONIC_JMP && (!insn.hasTarget || insn.targetIndirect || insn.target < from || insn.target >= to))) {
            if (d.mnemonic == ZYDIS_MNEMONIC_JMP && !i) return false;
            slot = c.r[kSp];
            if (!popInto(read, c, c.ip)) return false;
            out = c;
            return true;
        }
        if (d.mnemonic == ZYDIS_MNEMONIC_POP && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].size == 64) {
            const int r = ZydisRegisterGetId(o[0].reg.value);
            if (r < 0 || r > 15 || !popInto(read, c, c.r[r])) return false;
        } else if (!i && d.mnemonic == ZYDIS_MNEMONIC_ADD && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == ZYDIS_REGISTER_RSP && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            c.r[kSp] += (u64)o[1].imm.value.s;
        } else if (!i && d.mnemonic == ZYDIS_MNEMONIC_LEA && o[0].reg.value == ZYDIS_REGISTER_RSP && o[1].type == ZYDIS_OPERAND_TYPE_MEMORY && o[1].mem.index == ZYDIS_REGISTER_NONE && ZydisRegisterGetId(o[1].mem.base) >= 0) {
            c.r[kSp] = c.r[ZydisRegisterGetId(o[1].mem.base)] + (u64)o[1].mem.disp.value;
        } else return false;
        at += d.length;
    }
    return false;
}

bool unwind(const Reader& read, const std::vector<Module>& modules, Cpu& c, bool top, u64& slot) {
    const Module* m = moduleAt(modules, c.ip);
    Entry e;
    const u32 rva = m ? (u32)(c.ip - m->base) - (top ? 0 : 1) : 0;
    if (!m || !findEntry(read, m->base, rva, e)) {
        if (!top) return false;
        slot = c.r[kSp];
        return popInto(read, c, c.ip);
    }
    if (top) {
        Cpu after;
        if (leaveEpilog(read, c, m->base + e.begin, m->base + e.end, after, slot)) { c = after; return true; }
    }
    for (int depth = 0; depth < 32; ++depth) {
        u8 head[4];
        if (e.info & 1) {
            if (!take(read, m->base + (e.info & ~1u), e)) return false;
            continue;
        }
        if (!take(read, m->base + e.info, head)) return false;
        const u32 count = head[2];
        const int frameReg = head[3] & 15;
        std::vector<u16> codes(count + 1);
        if (count && read(m->base + e.info + 4, codes.data(), count * 2ull) != count * 2ull) return false;
        const bool inProlog = !depth && top && rva >= e.begin && rva - e.begin < head[1];
        const auto done = [&](u16 code) { return !inProlog || (code & 0xFF) <= rva - e.begin; };
        bool framed = frameReg != 0;
        if (inProlog && framed) {
            framed = false;
            for (u32 i = 0; i < count; ++i) framed |= (codes[i] >> 8 & 15) == 3 && done(codes[i]);
        }
        const u64 frame = framed ? c.r[frameReg] - (head[3] >> 4) * 16ull : c.r[kSp];
        bool machine = false;
        for (u32 i = 0; i < count;) {
            const u16 code = codes[i];
            const int op = code >> 8 & 15, info = code >> 12;
            const auto word = [&](u32 k) { return i + k < count ? codes[i + k] : (u16)0; };
            const bool on = done(code);
            u32 used = 1;
            switch (op) {
                case 0: if (on && !popInto(read, c, c.r[info])) return false; break;
                case 1: {
                    used = info ? 3 : 2;
                    if (on) c.r[kSp] += info ? word(1) | (u32)word(2) << 16 : word(1) * 8u;
                    break;
                }
                case 2: if (on) c.r[kSp] += info * 8u + 8; break;
                case 3: if (on) c.r[kSp] = c.r[frameReg] - (head[3] >> 4) * 16ull; break;
                case 4: used = 2; if (on && !take(read, frame + word(1) * 8ull, c.r[info])) return false; break;
                case 5: used = 3; if (on && !take(read, frame + (word(1) | (u32)word(2) << 16), c.r[info])) return false; break;
                case 6: used = 2; break;
                case 7: used = 3; break;
                case 8: used = 2; break;
                case 9: used = 3; break;
                case 10: {
                    if (!on) break;
                    const u64 at = c.r[kSp] + (info ? 8 : 0);
                    slot = at;
                    if (!take(read, at, c.ip) || !take(read, at + 24, c.r[kSp])) return false;
                    machine = true;
                    break;
                }
                default: return false;
            }
            i += used;
        }
        if (machine) return true;
        if (!(head[0] >> 3 & 4)) {
            slot = c.r[kSp];
            return popInto(read, c, c.ip);
        }
        if (!take(read, m->base + e.info + 4 + 2ull * ((count + 1) & ~1u), e)) return false;
    }
    return false;
}

bool afterCall(const Reader& read, const std::vector<Module>& modules, u64 to) {
    if (!moduleAt(modules, to)) return false;
    u8 b[7] = {};
    if (read(to - 7, b, 7) != 7) return false;
    if (b[2] == 0xE8) return true;
    for (int n = 2; n <= 7; ++n) {
        if (b[7 - n] != 0xFF || (b[8 - n] >> 3 & 7) != 2) continue;
        const int mod = b[8 - n] >> 6, rm = b[8 - n] & 7;
        const int size = 2 + (mod != 3 && rm == 4) + (mod == 1 ? 1 : mod == 2 || (!mod && rm == 5) ? 4 : 0);
        if (size == n) return true;
    }
    return false;
}

bool framed(const Reader& read, u64 start) {
    u8 b[5] = {};
    read(start, b, 5);
    const u8* p = b[0] == 0x8B && b[1] == 0xFF ? b + 2 : b;
    return p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5));
}

bool runsInto(const Reader& read, u64 start, u64 ip) {
    if (start > ip || ip - start > 0x8000) return false;
    std::vector<u8> code((size_t)(ip - start) + 16);
    if (read(start, code.data(), code.size()) < ip - start) return false;
    const disasm::Disassembler dis(Bitness::Bits32);
    for (u64 at = start; at < ip;) {
        disasm::Instruction i;
        if (!dis.decode(at, code.data() + (at - start), code.size() - (size_t)(at - start), i) || i.bytes[0] == 0xCC) return false;
        at += i.length;
        if (at > ip) return false;
    }
    return true;
}

std::optional<Frame> frameless(const Reader& read, const std::vector<Module>& modules, u64 ip, u64 sp, u64 bp) {
    u32 words[512] = {};
    const size_t n = read(sp, words, sizeof words) / 4;
    for (size_t i = 0; i < n && (bp < sp || sp + i * 4 < bp + 4); ++i) {
        u8 b[6] = {};
        if (words[i] < 0x10000 || !moduleAt(modules, words[i]) || read(words[i] - 6ull, b, 6) != 6) continue;
        u32 to = 0;
        std::memcpy(&to, b + 2, 4);
        if (b[1] == 0xE8) to += words[i];
        else if (b[0] != 0xFF || b[1] != 0x15 || !take(read, to, to)) continue;
        u8 jump[6] = {};
        for (int hop = 0; hop < 3 && read(to, jump, 6) == 6; ++hop) {
            u32 next = 0;
            if (jump[0] == 0xE9) { std::memcpy(&next, jump + 1, 4); to += 5 + next; }
            else if (jump[0] == 0xFF && jump[1] == 0x25) { std::memcpy(&next, jump + 2, 4); if (!take(read, next, to)) break; }
            else break;
        }
        if (!framed(read, to) && runsInto(read, to, ip)) return Frame{words[i], sp + i * 4 + 4, sp + i * 4, false};
    }
    return std::nullopt;
}

std::optional<Frame> scan(const Reader& read, const std::vector<Module>& modules, u64 sp) {
    u32 words[512] = {};
    const size_t n = read(sp, words, sizeof words) / 4;
    for (size_t i = 0; i < n; ++i)
        if (words[i] > 0xFFFF && afterCall(read, modules, words[i])) return Frame{words[i], sp + i * 4 + 4, sp + i * 4, true};
    return std::nullopt;
}

std::vector<Frame> walkNarrow(const Reader& read, const std::vector<Module>& modules, const Registers& now, size_t most) {
    std::vector<Frame> out{{now.ip, now.general[kSp], 0, false}};
    u32 bp = (u32)now.general[kBp];
    u64 sp = now.general[kSp];
    u8 b[3] = {};
    read(now.ip, b, 3);
    const auto step = [&](u64 at, bool sure) {
        u32 ip = 0;
        if (!take(read, at, ip) || (!sure && !afterCall(read, modules, ip)) || !moduleAt(modules, ip)) return false;
        sp = at + 4;
        out.push_back({ip, sp, at, false});
        return true;
    };
    const bool entry = b[0] == 0x55 && ((b[1] == 0x8B && b[2] == 0xEC) || (b[1] == 0x89 && b[2] == 0xE5));
    if (entry || b[0] == 0xC3 || b[0] == 0xC2) step(sp, false);
    else if ((b[0] == 0x8B && b[1] == 0xEC) || (b[0] == 0x89 && b[1] == 0xE5)) step(sp + 4, false);
    while (out.size() < most) {
        u32 next = 0;
        if (const auto f = frameless(read, modules, out.back().ip, sp, bp)) {
            out.push_back(*f);
            sp = f->sp;
            continue;
        }
        if (bp >= sp - 4 && !(bp & 3) && bp - sp < (8u << 20) && take(read, bp, next) && step(bp + 4ull, false)) { bp = next; continue; }
        const auto found = scan(read, modules, sp);
        if (!found) break;
        out.push_back(*found);
        sp = found->sp;
    }
    return out;
}

}

std::optional<Frame> callerOf(const Reader& read, const std::vector<Module>& modules, const Registers& now) {
    if (!now.x64 || !moduleAt(modules, now.ip)) return std::nullopt;
    Cpu c;
    std::copy(now.general, now.general + 16, c.r);
    c.ip = now.ip;
    u64 slot = 0;
    if (!unwind(read, modules, c, true, slot) || !moduleAt(modules, c.ip)) return std::nullopt;
    return Frame{c.ip, c.r[kSp], slot, false};
}

std::vector<Frame> walk(const Reader& read, const std::vector<Module>& modules, const Registers& now, size_t most) {
    if (!now.x64) return walkNarrow(read, modules, now, most);
    std::vector<Frame> out{{now.ip, now.general[kSp], 0, false}};
    Cpu c;
    std::copy(now.general, now.general + 16, c.r);
    c.ip = now.ip;
    while (out.size() < most) {
        const u64 sp = c.r[kSp];
        u64 slot = 0;
        if (!unwind(read, modules, c, out.size() == 1, slot) || !c.ip || c.r[kSp] <= sp) break;
        out.push_back({c.ip, c.r[kSp], slot, false});
        if (!moduleAt(modules, c.ip)) break;
    }
    return out;
}

}
