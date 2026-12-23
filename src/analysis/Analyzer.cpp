#include "analysis/Analyzer.h"
#include "analysis/Signature.h"
#include "analysis/Abi.h"
#include "analysis/DataRefs.h"
#include "core/Log.h"
#include "disasm/Disassembler.h"
#include "pe/PEFormat.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <set>

namespace velocity_dism::analysis {

using disasm::Disassembler;
using disasm::FlowKind;
using disasm::Instruction;

static constexpr size_t kRuntimeFunctionSize = 12;

void Analyzer::collectPdataSeeds(std::vector<VA>& seeds,
                                 std::unordered_set<VA>& seen) const {
    Image* img = prog_.image();
    if (!img->is64()) return;
    const auto& dir = img->directory(pe::DIR_EXCEPTION);
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;

    size_t count = dir.Size / kRuntimeFunctionSize;
    for (size_t i = 0; i < count; ++i) {
        RVA off = dir.VirtualAddress + i * kRuntimeFunctionSize;
        const u8* p = img->ptrFromRVA(off);
        if (!p) break;
        u32 e[3];
        std::memcpy(e, p, sizeof(e));
        if (e[0] == 0) continue;
        u32 owner = e[0], unwind = e[2];
        for (int hop = 0; hop < 32; ++hop) {
            const u8* parent = nullptr;
            if (unwind & 1) parent = img->ptrFromRVA(unwind & ~1u);
            else if (const u8* info = img->ptrFromRVA(unwind); info && ((info[0] >> 3) & 0x4))
                parent = img->ptrFromRVA(unwind + 4 + 2 * ((info[2] + 1u) & ~1u));
            if (!parent || parent + 12 > img->imageData() + img->imageSize()) break;
            u32 up[3];
            std::memcpy(up, parent, sizeof(up));
            if (!up[0] || up[0] >= up[1] || up[1] > img->imageSize()) break;
            owner = up[0];
            unwind = up[2];
        }
        VA va = img->imageBase() + owner;
        if (!img->isExecutableVA(va)) continue;
        ranges_.push_back({e[0], e[1], owner});
        if (seen.insert(va).second) seeds.push_back(va);
    }
    std::sort(ranges_.begin(), ranges_.end(), [](const Range& a, const Range& b) { return a.begin < b.begin; });
    VELOCITY_DISM_DBG("pdata seeded %zu function starts", count);
}

void Analyzer::machoRanges() const {
    const Image& img = *prog_.image();
    if (img.format() != Format::MachO) return;
    const auto& starts = img.functionStarts();
    for (size_t i = 0; i < starts.size(); ++i) {
        const Section* s = img.sectionForVA(img.rvaToVA(starts[i]));
        if (!s || !s->executable) continue;
        u32 end = static_cast<u32>(s->rva + s->virtualSize);
        if (i + 1 < starts.size()) end = std::min(end, starts[i + 1]);
        ranges_.push_back({starts[i], end, starts[i]});
    }
    for (const auto& [fn, pad] : img.landingPads()) extra_[img.rvaToVA(fn)].push_back(img.rvaToVA(pad));
}

std::vector<VA> Analyzer::collectSeeds() const {
    Image* img = prog_.image();
    std::vector<VA> seeds;
    std::unordered_set<VA> seen;

    auto add = [&](VA v) {
        if (v && img->isExecutableVA(v) && seen.insert(v).second)
            seeds.push_back(v);
    };

    add(img->entryPoint());
    for (const auto& e : img->exports())
        if (!e.isForwarder && e.va) add(e.va);
    for (const u32 r : img->functionStarts()) add(img->rvaToVA(r));
    collectPdataSeeds(seeds, seen);
    machoRanges();
    for (const auto& t : img->rvaTables())
        for (u32 r = t.rva; t.functions && r < t.end(); r += t.stride) {
            u32 f;
            std::memcpy(&f, img->imageData() + r, 4);
            if (f && !ownerOf(f)) add(img->rvaToVA(f));
        }

    return seeds;
}

static inline bool isOtherFunction(VA target, VA self,
                                   const std::unordered_set<VA>& starts) {
    return target != self && starts.count(target) != 0;
}

struct ArgFx { u16 rd = 0, wr = 0; };

static int numberOf(ZydisRegister r) {
    switch (ZydisRegisterGetClass(r)) {
        case ZYDIS_REGCLASS_GPR8: case ZYDIS_REGCLASS_GPR16: case ZYDIS_REGCLASS_GPR32: case ZYDIS_REGCLASS_GPR64:
            return ZydisRegisterGetId(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r));
        case ZYDIS_REGCLASS_XMM: case ZYDIS_REGCLASS_YMM: case ZYDIS_REGCLASS_ZMM: {
            const int n = ZydisRegisterGetId(r);
            return n < 16 ? 16 + n : -1;
        }
        default: return -1;
    }
}

static ArgFx argEffects(const Abi& abi, const ZydisDecodedInstruction& d, const ZydisDecodedOperand* ops) {
    const auto argBit = [&](ZydisRegister r) { return abi.bit(numberOf(r)); };
    ArgFx fx;
    bool zeroIdiom = false;
    switch (d.mnemonic) {
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_XORPS:
        case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR: case ZYDIS_MNEMONIC_PCMPEQD:
        case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_PCMPEQW:
            zeroIdiom = ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        ops[0].reg.value == ops[1].reg.value;
            break;
        default: break;
    }
    const bool partial = d.meta.category == ZYDIS_CATEGORY_CONVERT || d.mnemonic == ZYDIS_MNEMONIC_SQRTSS ||
                         d.mnemonic == ZYDIS_MNEMONIC_SQRTSD || d.mnemonic == ZYDIS_MNEMONIC_ROUNDSS ||
                         d.mnemonic == ZYDIS_MNEMONIC_ROUNDSD || d.mnemonic == ZYDIS_MNEMONIC_RCPSS ||
                         d.mnemonic == ZYDIS_MNEMONIC_RSQRTSS || d.mnemonic == ZYDIS_MNEMONIC_MOVSS ||
                         d.mnemonic == ZYDIS_MNEMONIC_MOVSD || d.mnemonic == ZYDIS_MNEMONIC_MOVLPS ||
                         d.mnemonic == ZYDIS_MNEMONIC_MOVLPD;
    for (int i = 0; i < d.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const u16 b = argBit(op.reg.value);
            if (!b) continue;
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) && !zeroIdiom && !(partial && i == 0 && b >= 0x100)) fx.rd |= b;
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) fx.wr |= b;
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            fx.rd |= argBit(op.mem.base) | argBit(op.mem.index);
        }
    }
    return fx;
}

static u16 namedArgs(const Image& img, const Abi& abi, const char* symbol) {
    const auto s = abi.sysv && symbol ? signatureOf(symbol, img.format() == Format::MachO) : std::nullopt;
    if (!s) return 0;
    int ints = s->method, vecs = 0;
    for (const char k : s->kinds) { ints += k == 'i'; vecs += k == 'f'; }
    return static_cast<u16>(((1u << std::min(ints, abi.ints)) - 1) | ((1u << std::min(vecs, abi.vecs)) - 1) << 8);
}

static u32 clobBits(const Abi& abi, const ZydisDecodedInstruction& d, const ZydisDecodedOperand* ops) {
    u32 m = 0;
    for (int i = 0; i < d.operand_count; ++i) {
        if (ops[i].type != ZYDIS_OPERAND_TYPE_REGISTER || !(ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        if (const int n = numberOf(ops[i].reg.value); n >= 0) m |= 1u << n;
    }
    return m & abi.scratch;
}

class FrameTracker {
public:
    FrameTracker(bool x64, const Abi& abi) : x64_(x64), sysv_(abi.sysv), ptr_(x64 ? 8 : 4), first_(abi.firstStack) { off_[4] = 0; known_[4] = true; }

    int args = 0;

    int variadicFrom() const {
        if (sysv_) return testsAl_ && gpOffset_ >= 0 ? gpOffset_ / 8 : -1;
        return x64_ && spilled_ && va_ > 0 && va_ <= 3 ? va_ : -1;
    }

    void insn(const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o) {
        if (sysv_) variadicSysv(d, o);
        for (int i = 0; i < d.operand_count_visible; ++i)
            if (o[i].type == ZYDIS_OPERAND_TYPE_MEMORY && o[i].mem.type != ZYDIS_MEMOP_TYPE_AGEN &&
                o[i].mem.index == ZYDIS_REGISTER_NONE) {
                int r = id(o[i].mem.base);
                if (r >= 0 && known_[r]) note(off_[r] + o[i].mem.disp.value);
            }
        for (int i = 0; i < d.operand_count_visible; ++i)
            if (o[i].type == ZYDIS_OPERAND_TYPE_MEMORY && o[i].mem.index == ZYDIS_REGISTER_NONE) {
                int r = id(o[i].mem.base);
                if (r < 0 || !known_[r]) continue;
                const i64 at = off_[r] + o[i].mem.disp.value;
                if (d.mnemonic == ZYDIS_MNEMONIC_MOV && i == 0 && at == 0x20 && settling_ &&
                    o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].reg.value == ZYDIS_REGISTER_R9) spilled_ = true;
                if (d.mnemonic == ZYDIS_MNEMONIC_LEA && at >= 0x10 && at <= 0x20 && at % 8 == 0 && va_ < 0) va_ = (int)(at - 8) / 8;
            }
        if (!settling_) return;
        const bool reg0 = d.operand_count_visible > 0 && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER;
        const int  dst = reg0 ? id(o[0].reg.value) : -1;
        const bool imm1 = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        switch (d.mnemonic) {
            case ZYDIS_MNEMONIC_PUSH: off_[4] -= ptr_; return;
            case ZYDIS_MNEMONIC_POP:  off_[4] += ptr_; break;
            case ZYDIS_MNEMONIC_SUB:
                if (dst == 4 && imm1) { off_[4] -= o[1].imm.value.s; return; }
                if (dst == 4 && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && id(o[1].reg.value) == 0) { off_[4] -= size_; return; }
                break;
            case ZYDIS_MNEMONIC_ADD: if (dst == 4 && imm1) { off_[4] += o[1].imm.value.s; return; } break;
            case ZYDIS_MNEMONIC_MOV:
                if (dst == 0 && imm1) { size_ = o[1].imm.value.s; break; }
                if (dst >= 0 && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    int s = id(o[1].reg.value);
                    if (s >= 0) { known_[dst] = known_[s]; off_[dst] = off_[s]; return; }
                }
                break;
            case ZYDIS_MNEMONIC_LEA:
                if (dst >= 0 && o[1].mem.index == ZYDIS_REGISTER_NONE) {
                    int s = id(o[1].mem.base);
                    if (s >= 0 && known_[s]) { known_[dst] = true; off_[dst] = off_[s] + o[1].mem.disp.value; return; }
                }
                break;
            case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: return;
            default: break;
        }
        if (dst >= 0 && (o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) known_[dst] = false;
    }
    void endRun() {
        if (!settling_) return;
        settling_ = false;
        for (int i = 0; i < 16; ++i) if (i != 5 && !(i == 4 && x64_)) known_[i] = false;
    }

private:
    int id(ZydisRegister r) const {
        auto c = ZydisRegisterGetClass(r);
        return c == (x64_ ? ZYDIS_REGCLASS_GPR64 : ZYDIS_REGCLASS_GPR32) ||
               (x64_ && c == ZYDIS_REGCLASS_GPR32 && ZydisRegisterGetId(r) == 0) ? ZydisRegisterGetId(r) : -1;
    }
    void note(i64 off) {
        if (off < first_ || off >= first_ + ptr_ * 24) return;
        args = std::max(args, static_cast<int>((off - first_) / ptr_) + 1);
    }
    void variadicSysv(const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o) {
        if (d.mnemonic == ZYDIS_MNEMONIC_TEST && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == ZYDIS_REGISTER_AL &&
            o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].reg.value == ZYDIS_REGISTER_AL && !raxSet_) testsAl_ = true;
        for (int i = 0; i < d.operand_count; ++i)
            if (o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && numberOf(o[i].reg.value) == 0) raxSet_ = true;
        if (!testsAl_ || gpOffset_ >= 0 || d.mnemonic != ZYDIS_MNEMONIC_MOV || o[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return;
        const u64 v = o[1].imm.value.u;
        const u32 gp = (u32)v, fp = (u32)(v >> 32);
        const auto ok = [](u32 g) { return g <= 48 && g % 8 == 0; };
        if (o[0].size == 64 && fp >= 48 && fp <= 176 && fp % 16 == 0 && ok(gp)) gpOffset_ = (int)gp;
        else if (o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && o[0].size == 32) {
            if (v == 48 && gpFirst_ >= 0) gpOffset_ = gpFirst_;
            else if (ok(gp)) gpFirst_ = (int)gp;
        }
    }
    bool x64_, sysv_, settling_ = true, spilled_ = false, testsAl_ = false, raxSet_ = false;
    int  ptr_, va_ = -1, gpOffset_ = -1, gpFirst_ = -1;
    i64  first_;
    i64  size_ = 0;
    bool known_[16] = {};
    i64  off_[16] = {};
};

struct RawInsn { VA va; ZydisDecodedInstruction d; ZydisDecodedOperand ops[4]; };

static bool sameReg(ZydisMachineMode m, ZydisRegister a, ZydisRegister b) {
    return a != ZYDIS_REGISTER_NONE && b != ZYDIS_REGISTER_NONE &&
           ZydisRegisterGetLargestEnclosing(m, a) == ZydisRegisterGetLargestEnclosing(m, b);
}

static bool writesReg(ZydisMachineMode m, const RawInsn& r, ZydisRegister reg) {
    return r.d.operand_count_visible > 0 && r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
           (r.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && sameReg(m, r.ops[0].reg.value, reg);
}

static bool matchSwitch(const Image& img, const Section& code, const RawInsn& jmp,
                        const std::vector<RawInsn>& back, SwitchTable& out) {
    const ZydisMachineMode mode = img.is64() ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LONG_COMPAT_32;
    VA base = 0, table = 0;
    bool relative = false;
    ZydisRegister idx = ZYDIS_REGISTER_NONE, baseReg = ZYDIS_REGISTER_NONE;
    size_t at = 0;
    VA idxAt = jmp.va;

    auto regValue = [&](ZydisRegister reg, size_t from, VA& v) {
        for (size_t k = from; k < back.size(); ++k) {
            if (!writesReg(mode, back[k], reg)) continue;
            const auto& r = back[k];
            if (r.d.mnemonic != ZYDIS_MNEMONIC_LEA || r.ops[1].mem.base != ZYDIS_REGISTER_RIP) return false;
            v = r.va + r.d.length + (u64)r.ops[1].mem.disp.value;
            return true;
        }
        v = img.imageBase();
        return true;
    };

    if (!img.is64()) {
        const auto& op = jmp.ops[0];
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.scale != 4 || op.mem.base != ZYDIS_REGISTER_NONE)
            return false;
        auto t = memTarget(img, jmp.va, jmp.d, op);
        if (!t) return false;
        table = *t;
        idx = op.mem.index;
    } else {
        if (jmp.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        ZydisRegister target = jmp.ops[0].reg.value;
        size_t add = SIZE_MAX, load = SIZE_MAX;
        ZydisRegister part = target;
        for (size_t k = 0; k < back.size() && k < 12; ++k) {
            const auto& r = back[k];
            if (add == SIZE_MAX) {
                if (!writesReg(mode, r, target)) continue;
                if (r.d.mnemonic != ZYDIS_MNEMONIC_ADD || r.ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
                add = k;
                baseReg = r.ops[1].reg.value;
                continue;
            }
            bool wT = writesReg(mode, r, part), wB = writesReg(mode, r, baseReg);
            if (!wT && !wB) continue;
            if (r.ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY || r.d.mnemonic == ZYDIS_MNEMONIC_LEA) {
                if (wB && !wT) continue;
                return false;
            }
            if (!wT) { std::swap(part, baseReg); }
            load = k;
            break;
        }
        if (load == SIZE_MAX) return false;
        const auto& m = back[load].ops[1].mem;
        if (back[load].ops[1].size != 32 || m.scale != 4 || !sameReg(mode, m.base, baseReg)) return false;
        if (!regValue(baseReg, 0, base)) return false;
        table = base + (u64)m.disp.value;
        idx = m.index;
        idxAt = back[load].va;
        at = load + 1;
        relative = true;
    }

    VA   byteTable = 0;
    u32  bound = 0;
    std::vector<ZydisRegister> names{idx};
    auto isIdx = [&](ZydisRegister r) {
        for (auto n : names) if (sameReg(mode, n, r)) return true;
        return false;
    };
    for (size_t k = at; k < back.size() && k < at + 16; ++k) {
        const auto& r = back[k];
        if (r.d.mnemonic == ZYDIS_MNEMONIC_CMP && r.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && isIdx(r.ops[0].reg.value)) {
            u64 n = r.ops[1].imm.value.u;
            if (n < 1024) bound = (u32)n + 1;
            break;
        }
        if (r.d.operand_count_visible < 2 || !isIdx(r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER
                                                   ? r.ops[0].reg.value : ZYDIS_REGISTER_NONE)) continue;
        if (r.d.mnemonic == ZYDIS_MNEMONIC_MOVZX && r.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            r.ops[1].size == 8 && !byteTable) {
            const auto& m = r.ops[1].mem;
            ZydisRegister j = ZYDIS_REGISTER_NONE;
            if (!img.is64()) {
                auto t = memTarget(img, r.va, r.d, r.ops[1]);
                if (!t) break;
                byteTable = *t;
                j = m.base != ZYDIS_REGISTER_NONE ? m.base : m.index;
            } else {
                bool b0 = sameReg(mode, m.base, baseReg), b1 = sameReg(mode, m.index, baseReg);
                if (b0 == b1 || m.scale > 1) break;
                byteTable = base + (u64)m.disp.value;
                j = b0 ? m.index : m.base;
            }
            if (!img.vaInImage(byteTable)) break;
            idx = j;
            idxAt = r.va;
            names.assign(1, j);
        } else if ((r.d.mnemonic == ZYDIS_MNEMONIC_MOV || r.d.mnemonic == ZYDIS_MNEMONIC_MOVSXD) &&
                   r.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            names.push_back(r.ops[1].reg.value);
        } else {
            break;
        }
    }
    if (byteTable && !bound) return false;

    auto entry = [&](u32 i, VA& to) {
        RVA at4 = img.vaToRVA(table) + 4ull * i;
        const u8* p = img.ptrFromRVA(at4);
        if (!p || !img.ptrFromRVA(at4 + 3)) return false;
        u32 v;
        std::memcpy(&v, p, 4);
        if (relative) to = base + (u64)(i64)(i32)v;
        else if (auto t = img.absToVA(at4, v, 4)) to = *t;
        else return false;
        return img.vaInImage(to) && img.sectionForVA(to) == &code;
    };
    u32 n = bound ? bound : 512;
    for (u32 i = 0; i < n; ++i) {
        u32 slot = i;
        if (byteTable) {
            const u8* p = img.ptrFromVA(byteTable + i);
            if (!p) break;
            slot = *p;
        }
        VA to;
        if (!entry(slot, to)) { if (bound) return false; break; }
        if (!bound && (to > jmp.va + 0x20000 || to + 0x20000 < jmp.va)) break;
        out.cases.push_back({i, to});
    }
    if (out.cases.size() < 2) return false;
    out.jmp = jmp.va;
    out.idxAt = idxAt;
    out.idxReg = idx;
    return true;
}

Analyzer::FnResult Analyzer::analyzeOne(VA entry,
                                        const std::unordered_set<VA>& starts) const {
    FnResult r;
    Function& fn = r.fn;
    fn.entry = entry;

    Image* img = prog_.image();
    Disassembler dis(img->bitness());

    enum : u8 { kKeeps, kSets, kClears, kCallee, kWhat = 3, kReads = 4, kTests = 8, kWrites = 16, kZero = 32 };
    struct Decoded { Instruction insn; ArgFx fx; u8 rax; };
    std::map<VA, Decoded>     decoded;
    ZydisDecodedInstruction   zi;
    ZydisDecodedOperand       zops[ZYDIS_MAX_OPERAND_COUNT];
    std::set<VA>              leaders{entry};
    std::vector<VA>           work{entry};
    std::set<VA>              walked;
    std::unordered_map<VA, u16> named;
    std::unordered_set<VA>    ends;
    const bool                macho = img->format() == Format::MachO;
    const auto                begins = [&](VA va) {
        const auto& all = img->functionStarts();
        const auto  it = std::lower_bound(all.begin(), all.end(), static_cast<u32>(img->vaToRVA(va)));
        if (it == all.end()) return false;
        const VA    next = img->rvaToVA(*it);
        Instruction pad;
        while (va < next && next - va < 16 && dis.decode(va, img->ptrFromVA(va), next - va, pad, zi, zops) && pad.mnemonic == ZYDIS_MNEMONIC_NOP) va += pad.length;
        return va == next;
    };
    if (auto more = extra_.find(entry); more != extra_.end())
        for (VA v : more->second) { leaders.insert(v); work.insert(work.begin(), v); }

    const Abi&                abi = abiOf(*img);
    FrameTracker              frame(img->is64(), abi);

    static constexpr size_t kMaxInsns = 300000;

    while (!work.empty()) {
        VA va = work.back();
        work.pop_back();
        if (!walked.insert(va).second) continue;

        for (;;) {
            if (decoded.count(va)) break;
            if (decoded.size() >= kMaxInsns) { fn.hasUnresolvedIndirect = true; break; }

            const Section* sec = img->sectionForVA(va);
            if (!sec || !sec->executable) break;
            const u8* p = img->ptrFromVA(va);
            if (!p) break;
            VA secEnd = img->imageBase() + sec->rva +
                        (sec->virtualSize ? sec->virtualSize : sec->rawSize);
            if (va >= secEnd) break;
            size_t avail = static_cast<size_t>(secEnd - va);

            Instruction insn;
            if (!dis.decode(va, p, avail, insn, zi, zops)) break;
            ArgFx regs = argEffects(abi, zi, zops);
            if (!img->is64()) {
                if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH) regs.rd = 0;
                if (insn.isReturn() && zi.operand_count_visible == 1)
                    fn.retPop = static_cast<u16>(zops[0].imm.value.u);
            }
            u8 rax = kKeeps;
            VA slot = 0;
            if (insn.isCall() || insn.isUncondJump()) {
                if (!insn.hasTarget) if (const auto t = memTarget(*img, va, zi, zops[0])) slot = *t;
                rax = insn.hasTarget ? kCallee : slot && prog_.importReturn(slot) ? kClears : kSets;
                if (insn.isUncondJump() && !insn.hasTarget) fn.slot = slot;
                if (slot) if (const u16 m = namedArgs(*img, abi, prog_.importName(slot))) named[va] = m;
            } else
                for (int i = 0; i < zi.operand_count; ++i)
                    if (zops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && (zops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && numberOf(zops[i].reg.value) == 0)
                        rax = insn.mnemonic == ZYDIS_MNEMONIC_POP ? kClears : kSets;
            if (!insn.isReturn() && insn.mnemonic != ZYDIS_MNEMONIC_PUSH) {
                bool reads = false;
                for (int i = 0; i < zi.operand_count; ++i)
                    reads |= zops[i].type == ZYDIS_OPERAND_TYPE_REGISTER ? (zops[i].actions & ZYDIS_OPERAND_ACTION_MASK_READ) && numberOf(zops[i].reg.value) == 0
                           : zops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && (numberOf(zops[i].mem.base) == 0 || numberOf(zops[i].mem.index) == 0);
                const bool same = zops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[0].reg.value == zops[1].reg.value;
                if (reads) rax |= same && (insn.mnemonic == ZYDIS_MNEMONIC_XOR || insn.mnemonic == ZYDIS_MNEMONIC_SUB) ? kZero : kReads;
                if (reads && zops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && numberOf(zops[0].reg.value) == 0 &&
                    (insn.mnemonic == ZYDIS_MNEMONIC_TEST || insn.mnemonic == ZYDIS_MNEMONIC_CMP)) rax |= kTests;
            }
            for (int i = 0; i < zi.operand_count_visible; ++i)
                if (zops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && (zops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && numberOf(zops[i].mem.base) != 4) rax |= kWrites;
            decoded.emplace(va, Decoded{insn, regs, rax});
            frame.insn(zi, zops);
            fn.clobbers |= clobBits(abi, zi, zops);
            if (insn.endsBlock()) frame.endRun();
            auto xref = [&, from = static_cast<u32>(img->vaToRVA(va))](VA to, XrefKind k) {
                if (img->vaInImage(to)) r.xrefs.push_back({static_cast<u32>(img->vaToRVA(to)), from, k});
            };
            forEachDataRef(*img, va, zi, zops, [&](VA to, u8 access) {
                r.data.push_back({static_cast<u32>(img->vaToRVA(to)), static_cast<u8>(access & ~kAccWrite)});
                xref(to, access & kAccAddr ? XrefKind::Offset : access & kAccWrite ? XrefKind::Write : XrefKind::Read);
            });

            switch (insn.flow) {
                case FlowKind::Call:
                    if (insn.hasTarget) {
                        r.calls.push_back(insn.target);
                        xref(insn.target, XrefKind::Call);
                    } else if (insn.targetIndirect) {
                        fn.hasUnresolvedIndirect = true;
                    }
                    if (macho) {
                        const auto slot = insn.hasTarget ? std::optional<VA>(insn.target) : memTarget(*img, va, zi, zops[0]);
                        if ((slot && prog_.namedNoReturn(*slot)) || begins(insn.fallthrough())) { ends.insert(va); break; }
                    }
                    va = insn.fallthrough();
                    continue;

                case FlowKind::CondJump: {
                    VA ft = insn.fallthrough();
                    if (insn.hasTarget) {
                        xref(insn.target, XrefKind::Branch);
                        leaders.insert(insn.target);
                        if (!isOtherFunction(insn.target, entry, starts))
                            work.push_back(insn.target);
                    } else {
                        fn.hasUnresolvedIndirect = true;
                    }
                    leaders.insert(ft);
                    work.push_back(ft);
                    break;
                }

                case FlowKind::Jump:
                    if (insn.hasTarget) {
                        xref(insn.target, XrefKind::Jump);
                        if (isOtherFunction(insn.target, entry, starts)) {
                            r.calls.push_back(insn.target);
                        } else {
                            leaders.insert(insn.target);
                            work.push_back(insn.target);
                        }
                    } else {
                        RawInsn jmp{va, zi, {}};
                        std::copy(zops, zops + 4, jmp.ops);
                        std::vector<RawInsn> back;
                        for (auto it = decoded.find(va); it != decoded.begin() && back.size() < 40;) {
                            VA end = it->first;
                            --it;
                            if (it->first + it->second.insn.length != end) break;
                            RawInsn r{it->first, {}, {}};
                            ZydisDecodedOperand tmp[ZYDIS_MAX_OPERAND_COUNT];
                            if (!dis.reDecode(it->second.insn, r.d, tmp)) break;
                            std::copy(tmp, tmp + 4, r.ops);
                            back.push_back(r);
                        }
                        SwitchTable sw;
                        if (matchSwitch(*img, *sec, jmp, back, sw)) {
                            for (auto& [i, to] : sw.cases) {
                                leaders.insert(to);
                                work.push_back(to);
                            }
                            fn.switches.push_back(std::move(sw));
                        } else {
                            fn.hasUnresolvedIndirect = true;
                        }
                    }
                    break;

                case FlowKind::Return:
                case FlowKind::Interrupt:
                case FlowKind::Invalid:
                    break;

                case FlowKind::Normal:
                    va = insn.fallthrough();
                    continue;
            }
            break;
        }
    }

    if (decoded.empty()) { r.ok = false; return r; }
    fn.stackArgs = static_cast<u8>(frame.args);

    fn.insns.reserve(decoded.size());
    std::vector<ArgFx> fx;
    fx.reserve(decoded.size());
    std::vector<u8> rax;
    rax.reserve(decoded.size());
    std::unordered_map<VA, size_t> idxOf;
    idxOf.reserve(decoded.size() * 2);
    for (auto& kv : decoded) {
        idxOf[kv.first] = fn.insns.size();
        fn.insns.push_back(kv.second.insn);
        fx.push_back(kv.second.fx);
        rax.push_back(kv.second.rax);
    }
    fn.end = fn.insns.back().address + fn.insns.back().length;

    std::set<VA> blockLeaders;
    for (VA L : leaders)
        if (idxOf.count(L)) blockLeaders.insert(L);
    blockLeaders.insert(entry);
    for (const auto& in : fn.insns)
        if (in.endsBlock()) {
            VA nx = in.address + in.length;
            if (idxOf.count(nx)) blockLeaders.insert(nx);
        }

    BasicBlock* cur = nullptr;
    auto finalize = [&](BasicBlock* b, size_t lastIdx) {
        b->insnCount = lastIdx - b->firstInsn + 1;
        const Instruction& last = fn.insns[lastIdx];
        b->end  = last.address + last.length;
        b->term = ends.count(last.address) ? FlowKind::Interrupt : last.flow;
    };
    for (size_t i = 0; i < fn.insns.size(); ++i) {
        VA a = fn.insns[i].address;
        bool isLeader = blockLeaders.count(a) != 0;
        if (cur == nullptr || isLeader) {
            if (cur) finalize(cur, i - 1);
            fn.blocks.push_back(BasicBlock{});
            cur = &fn.blocks.back();
            cur->start     = a;
            cur->firstInsn = i;
        }
        if (fn.insns[i].endsBlock()) {
            finalize(cur, i);
            cur = nullptr;
        }
    }
    if (cur) finalize(cur, fn.insns.size() - 1);

    for (size_t i = 0; i < fn.blocks.size(); ++i)
        fn.blockAt[fn.blocks[i].start] = i;

    auto addEdge = [&](size_t fromIdx, VA toStart) {
        auto it = fn.blockAt.find(toStart);
        if (it == fn.blockAt.end()) return;
        fn.blocks[fromIdx].succs.push_back(toStart);
        fn.blocks[it->second].preds.push_back(fn.blocks[fromIdx].start);
    };
    for (size_t i = 0; i < fn.blocks.size(); ++i) {
        BasicBlock& b = fn.blocks[i];
        const Instruction& last = fn.insns[b.firstInsn + b.insnCount - 1];
        switch (b.term) {
            case FlowKind::Jump:
                if (last.hasTarget) addEdge(i, last.target);
                else if (const SwitchTable* sw = fn.switchAt(last.address)) {
                    std::set<VA> to;
                    for (auto& [k, va] : sw->cases) if (to.insert(va).second) addEdge(i, va);
                }
                break;
            case FlowKind::CondJump:
                if (last.hasTarget) addEdge(i, last.target);
                addEdge(i, b.end);
                break;
            case FlowKind::Return:
            case FlowKind::Interrupt:
            case FlowKind::Invalid:
                break;
            default:
                addEdge(i, b.end);
                break;
        }
    }

    {
        std::vector<u16> untouched(fn.blocks.size(), 0);
        std::vector<char> queued(fn.blocks.size(), 0);
        size_t first = fn.blockAt[entry];
        untouched[first] = abi.all();
        std::vector<size_t> todo{first};
        queued[first] = 1;
        while (!todo.empty()) {
            size_t bi = todo.back();
            todo.pop_back();
            queued[bi] = 0;
            const BasicBlock& b = fn.blocks[bi];
            u16 u = untouched[bi];
            for (size_t k = b.firstInsn; k < b.firstInsn + b.insnCount; ++k) {
                const Instruction& in = fn.insns[k];
                fn.argMask |= fx[k].rd & u;
                u &= ~fx[k].wr;
                bool leaves = in.isCall() || (in.isUncondJump() &&
                              (!in.hasTarget || !fn.blockAt.count(in.target)));
                if (leaves) {
                    if (in.hasTarget) { if (u) r.passes.push_back({in.target, u}); }
                    else if (auto it = named.find(in.address); it != named.end()) fn.argMask |= it->second & u;
                    else fn.argPass |= u;
                }
                if (in.isCall()) u = 0;
            }
            for (VA s : b.succs) {
                size_t si = fn.blockAt[s];
                if ((untouched[si] | u) == untouched[si]) continue;
                untouched[si] |= u;
                if (!queued[si]) { queued[si] = 1; todo.push_back(si); }
            }
        }
    }

    {
        std::vector<u32> seen(fn.blocks.size(), 0);
        std::vector<std::pair<size_t, u8>> todo;
        const auto found = [&](u8 how, VA callee) {
            const RaxWay w{callee, how};
            if (std::find(r.ways.begin(), r.ways.end(), w) == r.ways.end()) r.ways.push_back(w);
        };
        const auto before = [&](const BasicBlock& block, size_t end) {
            std::vector<char> was(fn.blocks.size(), 0);
            std::vector<const BasicBlock*> open{&block};
            for (bool first = true; !open.empty(); first = false) {
                const BasicBlock& b = *open.back();
                open.pop_back();
                u8 what = kKeeps;
                for (size_t k = first ? end : b.firstInsn + b.insnCount; k-- > b.firstInsn && what == kKeeps;) what = rax[k] & kWhat;
                if (what == kSets || what == kCallee) return true;
                if (what == kKeeps) for (VA p : b.preds) if (const size_t i = fn.blockAt[p]; !std::exchange(was[i], 1)) open.push_back(&fn.blocks[i]);
            }
            return false;
        };
        const auto scan = [&](const BasicBlock& b, size_t end, u8 how) {
            while (end-- > b.firstInsn) {
                const u8 what = rax[end] & kWhat;
                if (what == kClears) return found(RaxWay::kNothing, 0);
                if (what == kCallee) return found(how | (before(b, end) ? RaxWay::kBehind : 0), fn.insns[end].target);
                if (what == kSets) return found(rax[end] & kZero ? 0 : how & ~RaxWay::kStored, 0);
                if (rax[end] & kReads) how |= rax[end] & kTests ? RaxWay::kTested : RaxWay::kRead;
                if (rax[end] & kWrites) how |= RaxWay::kStored;
            }
            if (b.start == fn.entry) found(RaxWay::kNothing, 0);
            for (VA p : b.preds)
                if (const size_t i = fn.blockAt[p]; !(seen[i] >> how & 1)) { seen[i] |= 1u << how; todo.push_back({i, how}); }
        };
        for (const BasicBlock& b : fn.blocks) {
            const size_t end = b.firstInsn + b.insnCount;
            const Instruction& in = fn.insns[end - 1];
            if (in.isReturn()) scan(b, end - 1, 0);
            else if (in.hasTarget && (in.isCondJump() || in.isUncondJump()) && !fn.blockAt.count(in.target)) found(before(b, end - 1) ? RaxWay::kBehind : 0, in.target);
            else if (!in.hasTarget && in.isUncondJump() && !fn.switchAt(in.address)) found((rax[end - 1] & kWhat) == kClears ? RaxWay::kNothing : 0, 0);
        }
        while (!todo.empty()) {
            const auto [i, how] = todo.back();
            todo.pop_back();
            scan(fn.blocks[i], fn.blocks[i].firstInsn + fn.blocks[i].insnCount, how);
        }

        std::vector<size_t> at;
        for (size_t c = 0; c < fn.blocks.size(); ++c) {
            const BasicBlock& b = fn.blocks[c];
            for (size_t k = b.firstInsn; k < b.firstInsn + b.insnCount; ++k) {
                if (!fn.insns[k].isCall() || !fn.insns[k].hasTarget) continue;
                int budget = 24;
                bool used = false;
                const auto follow = [&](size_t i, size_t end, const BasicBlock& in) {
                    for (; i < end; ++i) {
                        if (rax[i] & kReads) { used = true; return; }
                        if ((rax[i] & kWhat) != kKeeps) return;
                    }
                    for (VA s : in.succs) at.push_back(fn.blockAt[s]);
                };
                at.clear();
                follow(k + 1, b.firstInsn + b.insnCount, b);
                std::vector<size_t> done;
                while (!at.empty() && !used && budget--) {
                    const size_t i = at.back();
                    at.pop_back();
                    if (std::find(done.begin(), done.end(), i) != done.end()) continue;
                    done.push_back(i);
                    follow(fn.blocks[i].firstInsn, fn.blocks[i].firstInsn + fn.blocks[i].insnCount, fn.blocks[i]);
                }
                if (used) r.used.push_back(fn.insns[k].target);
            }
        }
        std::sort(r.used.begin(), r.used.end());
        r.used.erase(std::unique(r.used.begin(), r.used.end()), r.used.end());
    }

    fn.fixedArgs = frame.variadicFrom();
    if (fn.fixedArgs >= 0) { fn.argMask &= (1 << fn.fixedArgs) - 1; fn.argPass = 0; r.passes.clear(); }

    std::sort(r.data.begin(), r.data.end(),
              [](const DataItem& a, const DataItem& b) { return a.rva < b.rva; });
    size_t w = 0;
    for (const DataItem& d : r.data) {
        if (w && r.data[w - 1].rva == d.rva) r.data[w - 1].access |= d.access;
        else r.data[w++] = d;
    }
    r.data.resize(w);

    if (fn.blocks.size() == 1 && fn.insns.size() == 1 &&
        fn.insns[0].flow == FlowKind::Jump)
        fn.thunk = true;
    if (!fn.thunk) fn.slot = 0;

    std::sort(r.calls.begin(), r.calls.end());
    r.calls.erase(std::unique(r.calls.begin(), r.calls.end()), r.calls.end());
    fn.callees = r.calls;

    r.ok = true;
    return r;
}

bool Analyzer::looksLikeCode(VA va, const disasm::Disassembler& dis) const {
    const Image& img = *prog_.image();
    RVA rva = img.vaToRVA(va);
    u8 before = rva ? img.imageData()[rva - 1] : 0;
    if ((va & 0xF) && before != 0xCC && before != 0xC3 && before != 0x90 && !prog_.isCodeByte(va - 1))
        return false;
    if (prog_.stringAt(va, 6)) return false;
    for (int i = 0; i < 48; ++i) {
        const u8* p = img.ptrFromVA(va);
        if (!p || prog_.isCodeByte(va) || (p[0] == 0 && p[1] == 0)) return false;
        Instruction in;
        if (!dis.decode(va, p, std::min<size_t>(15, img.imageSize() - img.vaToRVA(va)), in)) return false;
        if (in.category == ZYDIS_CATEGORY_IO || in.category == ZYDIS_CATEGORY_IOSTRINGOP ||
            in.mnemonic == ZYDIS_MNEMONIC_HLT || in.mnemonic == ZYDIS_MNEMONIC_IRET) return false;
        if (in.flow == FlowKind::Return || in.flow == FlowKind::Jump) return true;
        if (in.flow == FlowKind::Interrupt) return i > 0;
        va += in.length;
    }
    return true;
}

u32 Analyzer::ownerOf(u32 rva) const {
    auto it = std::upper_bound(ranges_.begin(), ranges_.end(), rva, [](u32 v, const Range& r) { return v < r.begin; });
    if (it == ranges_.begin()) return 0;
    --it;
    return rva < it->end && rva != it->owner ? it->owner : 0;
}

std::vector<VA> Analyzer::gapSeeds(const std::vector<DataItem>& refs, const std::unordered_set<VA>& known) const {
    const Image& img = *prog_.image();
    const u8* mem = img.imageData();
    std::vector<u64> data(img.imageSize() / 64 + 1, 0);
    for (const DataItem& d : refs) if (d.access & ~kAccAddr) data[d.rva >> 6] |= 1ull << (d.rva & 63);

    std::vector<std::pair<RVA, RVA>> parts;
    if (img.format() != Format::MachO || img.functionStarts().empty()) for (const auto& s : img.sections()) {
        if (!img.isCodeSection(img.rvaToVA(s.rva))) continue;
        const RVA end = std::min<RVA>(s.rva + s.rawSize, img.imageSize());
        for (RVA r = (s.rva + 15) & ~15ull; r < end; r += 1 << 20) parts.push_back({r, std::min<RVA>(end, r + (1 << 20))});
    }
    std::vector<std::vector<VA>> found(parts.size());
    pool_.parallelFor(0, parts.size(), [&](size_t i) {
        disasm::Disassembler dis(img.bitness());
        for (RVA r = parts[i].first; r + 16 <= parts[i].second; r += 16) {
            const VA va = img.rvaToVA(r);
            if (mem[r] == 0xCC || mem[r] == 0x90 || prog_.isCodeByte(va) || (data[r >> 6] >> (r & 63) & 1)) continue;
            if (!r || (mem[r - 1] != 0xCC && mem[r - 1] != 0x90 && !prog_.isCodeByte(va - 1))) continue;
            if (known.count(va) || ownerOf((u32)r)) continue;
            u32 t[2];
            std::memcpy(t, mem + r, 8);
            if (t[0] < r && t[1] < r && r - t[0] < 0x40000 && r - t[1] < 0x40000) continue;
            if (looksLikeCode(va, dis)) found[i].push_back(va);
        }
    });
    std::vector<VA> out;
    for (auto& f : found) out.insert(out.end(), f.begin(), f.end());
    return out;
}

void Analyzer::sortXrefs(std::vector<XrefRec>& x, u32 imageSize, ThreadPool& pool) {
    constexpr u32 kBuckets = 1024;
    const u32 width = imageSize / kBuckets + 1;
    std::vector<size_t> start(kBuckets + 1, 0);
    for (const auto& e : x) ++start[e.to / width + 1];
    for (u32 i = 0; i < kBuckets; ++i) start[i + 1] += start[i];
    std::vector<XrefRec> out(x.size());
    std::vector<size_t> at(start.begin(), start.end() - 1);
    for (const auto& e : x) out[at[e.to / width]++] = e;
    pool.parallelFor(0, kBuckets, [&](size_t i) {
        std::sort(out.begin() + start[i], out.begin() + start[i + 1], [](const XrefRec& a, const XrefRec& b) {
            return a.to != b.to ? a.to < b.to : a.from != b.from ? a.from < b.from : a.kind < b.kind;
        });
    });
    out.erase(std::unique(out.begin(), out.end(), [](const XrefRec& a, const XrefRec& b) {
        return a.to == b.to && a.from == b.from && a.kind == b.kind;
    }), out.end());
    out.shrink_to_fit();
    x.swap(out);
}

std::vector<VA> Analyzer::pointerSeeds(const std::vector<DataItem>& refs,
                                       const std::unordered_set<VA>& known) {
    const Image& img = *prog_.image();
    std::unordered_set<const Section*> codeSecs;
    for (const auto& [va, fn] : prog_.functions()) codeSecs.insert(img.sectionForVA(va));

    disasm::Disassembler dis(img.bitness());
    std::vector<VA> out;
    std::unordered_set<VA> tried;
    auto consider = [&](VA to) {
        const Section* s = img.sectionForVA(to);
        if (!s || !codeSecs.count(s) || known.count(to) || prog_.isCodeByte(to)) return;
        if (!tried.insert(to).second || !looksLikeCode(to, dis)) return;
        if (const u32 owner = ownerOf((u32)img.vaToRVA(to))) {
            const VA fn = img.rvaToVA(owner);
            auto& more = extra_[fn];
            if (more.empty()) out.push_back(fn);
            more.push_back(to);
        } else out.push_back(to);
    };

    for (const DataItem& d : refs) if (d.access == kAccAddr) consider(img.rvaToVA(d.rva));

    const size_t ptr = img.is64() ? 8 : 4;
    for (const auto& s : img.sections()) {
        if (codeSecs.count(&s)) continue;
        RVA end = std::min<RVA>(s.rva + std::min(s.rawSize, std::max(s.virtualSize, 1u)), img.imageSize());
        for (RVA r = s.rva; r + ptr <= end; r += ptr) {
            u64 v = 0;
            std::memcpy(&v, img.imageData() + r, ptr);
            if (!v) continue;
            if (auto to = img.absToVA(r, v, (int)ptr)) consider(*to);
        }
    }

    if (!img.is64())
        for (const Section* s : codeSecs)
            for (RVA r = (s->rva + 15) & ~15ull; r + 5 < std::min<RVA>(s->rva + s->rawSize, img.imageSize()); r += 16) {
                const u8* p = img.imageData() + r;
                if (p[0] == 0x8B && p[1] == 0xFF) p += 2;
                if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC) consider(img.rvaToVA(r));
            }
    return out;
}

void Analyzer::countStackArgs() {
    std::vector<Function*> fns;
    for (auto& [va, fn] : prog_.functions()) fns.push_back(&fn);
    pool_.parallelFor(0, fns.size(), [&](size_t n) {
        Function& f = *fns[n];
        disasm::Disassembler dis(prog_.image()->bitness());
        struct State { bool sp = true, bp = false; i64 spAt = 0, bpAt = 0; };
        std::unordered_map<VA, State> in{{f.entry, State{}}};
        std::vector<VA> todo{f.entry};
        i64 args = f.stackArgs;
        while (!todo.empty()) {
            const BasicBlock* b = f.block(todo.back());
            todo.pop_back();
            if (!b) continue;
            State s = in[b->start];
            int pushes = 0;
            for (size_t i = 0; i < b->insnCount; ++i) {
                const Instruction& raw = f.insns[b->firstInsn + i];
                ZydisDecodedInstruction d;
                ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                if (!dis.reDecode(raw, d, o)) continue;
                for (int k = 0; k < d.operand_count_visible; ++k) {
                    if (o[k].type != ZYDIS_OPERAND_TYPE_MEMORY || o[k].mem.index != ZYDIS_REGISTER_NONE) continue;
                    const bool sp = o[k].mem.base == ZYDIS_REGISTER_ESP, bp = o[k].mem.base == ZYDIS_REGISTER_EBP;
                    if (!(sp && s.sp) && !(bp && s.bp)) continue;
                    const i64 off = (sp ? s.spAt : s.bpAt) + o[k].mem.disp.value;
                    const i64 size = o[k].mem.type == ZYDIS_MEMOP_TYPE_AGEN ? 4 : std::max(4, o[k].size / 8);
                    if (off >= 4 && off < 4 + 4 * 32) args = std::max(args, (off - 4 + size + 3) / 4);
                }
                auto isReg = [&](int k, ZydisRegister r) { return k < d.operand_count_visible && o[k].type == ZYDIS_OPERAND_TYPE_REGISTER && o[k].reg.value == r; };
                const bool imm = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
                if (raw.isCall()) {
                    i64 pops = pushes * 4;
                    const Function* c = raw.hasTarget ? prog_.function(raw.target) : nullptr;
                    for (int hop = 0; c && c->thunk && hop < 4; ++hop) c = c->insns[0].hasTarget ? prog_.function(c->insns[0].target) : nullptr;
                    if (c) pops = c->retPop;
                    else if (i + 1 < b->insnCount) {
                        const Instruction& nx = f.insns[b->firstInsn + i + 1];
                        ZydisDecodedInstruction d2;
                        ZydisDecodedOperand o2[ZYDIS_MAX_OPERAND_COUNT];
                        if (dis.reDecode(nx, d2, o2) && d2.mnemonic == ZYDIS_MNEMONIC_ADD && o2[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                            o2[0].reg.value == ZYDIS_REGISTER_ESP) pops = 0;
                    }
                    s.spAt += pops;
                    pushes = 0;
                    continue;
                }
                switch (d.mnemonic) {
                    case ZYDIS_MNEMONIC_PUSH: s.spAt -= 4; ++pushes; continue;
                    case ZYDIS_MNEMONIC_POP:
                        s.spAt += 4;
                        if (isReg(0, ZYDIS_REGISTER_EBP)) s.bp = false;
                        if (isReg(0, ZYDIS_REGISTER_ESP)) s.sp = false;
                        continue;
                    case ZYDIS_MNEMONIC_LEAVE: s.sp = s.bp; s.spAt = s.bpAt + 4; s.bp = false; continue;
                    case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: continue;
                    default: break;
                }
                if (isReg(0, ZYDIS_REGISTER_ESP)) {
                    if (d.mnemonic == ZYDIS_MNEMONIC_SUB && imm) s.spAt -= o[1].imm.value.s;
                    else if (d.mnemonic == ZYDIS_MNEMONIC_ADD && imm) s.spAt += o[1].imm.value.s;
                    else if (d.mnemonic == ZYDIS_MNEMONIC_MOV && isReg(1, ZYDIS_REGISTER_EBP)) { s.sp = s.bp; s.spAt = s.bpAt; }
                    else if (d.mnemonic == ZYDIS_MNEMONIC_LEA && o[1].mem.index == ZYDIS_REGISTER_NONE && o[1].mem.base == ZYDIS_REGISTER_EBP) { s.sp = s.bp; s.spAt = s.bpAt + o[1].mem.disp.value; }
                    else if (d.mnemonic == ZYDIS_MNEMONIC_LEA && o[1].mem.index == ZYDIS_REGISTER_NONE && o[1].mem.base == ZYDIS_REGISTER_ESP) s.spAt += o[1].mem.disp.value;
                    else s.sp = false;
                } else if (isReg(0, ZYDIS_REGISTER_EBP) && (o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    if (d.mnemonic == ZYDIS_MNEMONIC_MOV && isReg(1, ZYDIS_REGISTER_ESP)) { s.bp = s.sp; s.bpAt = s.spAt; }
                    else if (d.mnemonic == ZYDIS_MNEMONIC_LEA && o[1].mem.index == ZYDIS_REGISTER_NONE && o[1].mem.base == ZYDIS_REGISTER_ESP) { s.bp = s.sp; s.bpAt = s.spAt + o[1].mem.disp.value; }
                    else s.bp = false;
                }
            }
            for (VA t : b->succs) if (in.try_emplace(t, s).second) todo.push_back(t);
        }
        f.stackArgs = static_cast<u8>(std::min<i64>(args, 60));
    });
}

void Analyzer::spreadFacts(const std::vector<Pass>& passes) {
    std::vector<Function*> fns;
    std::unordered_map<VA, u32> at;
    at.reserve(prog_.functions().size() * 2);
    for (auto& [va, fn] : prog_.functions()) { at.emplace(va, (u32)fns.size()); fns.push_back(&fn); }

    struct Edge { u32 to, from; u16 mask; bool call; };
    std::vector<Edge> edges;
    for (const Pass& p : passes) {
        auto f = at.find(p.from), t = at.find(p.to);
        if (f != at.end() && t != at.end()) edges.push_back({t->second, f->second, p.mask, false});
    }
    const u32 kAll = abiOf(*prog_.image()).scratch;
    for (u32 i = 0; i < fns.size(); ++i) {
        if (fns[i]->hasUnresolvedIndirect) { fns[i]->clobbers = kAll; continue; }
        for (VA c : fns[i]->callees) {
            auto t = at.find(c);
            if (t == at.end()) fns[i]->clobbers = kAll;
            else edges.push_back({t->second, i, 0, true});
        }
    }
    std::sort(edges.begin(), edges.end(), [](const Edge& a, const Edge& b) { return a.to < b.to; });
    std::vector<u32> first(fns.size() + 1, 0);
    for (const Edge& e : edges) ++first[e.to + 1];
    for (size_t i = 1; i < first.size(); ++i) first[i] += first[i - 1];

    std::vector<u32> todo(fns.size());
    std::vector<char> queued(fns.size(), 1);
    for (u32 i = 0; i < todo.size(); ++i) todo[i] = i;
    while (!todo.empty()) {
        const u32 t = todo.back();
        todo.pop_back();
        queued[t] = 0;
        const Function& to = *fns[t];
        for (u32 k = first[t]; k < first[t + 1]; ++k) {
            const Edge& e = edges[k];
            Function& f = *fns[e.from];
            const u16 args = f.argMask | (to.argMask & e.mask), pass = f.argPass | (to.argPass & e.mask);
            const u32 clob = e.call ? f.clobbers | to.clobbers : f.clobbers;
            if (args == f.argMask && pass == f.argPass && clob == f.clobbers) continue;
            f.argMask = args;
            f.argPass = pass;
            f.clobbers = clob;
            if (!queued[e.from]) { queued[e.from] = 1; todo.push_back(e.from); }
        }
    }
}

void Analyzer::findNoReturn() {
    Image* img = prog_.image();
    std::unordered_set<VA> deadSlots;
    for (const auto& s : img->imports()) if (prog_.neverReturns(s.iatVA)) deadSlots.insert(s.iatVA);

    std::vector<Function*> open;
    for (auto& [va, fn] : prog_.functions()) { fn.noreturn = true; open.push_back(&fn); }

    disasm::Disassembler dis(img->bitness());
    auto slotOf = [&](const Instruction& in) -> VA {
        ZydisDecodedInstruction d;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!dis.reDecode(in, d, ops) || ops[0].type != ZYDIS_OPERAND_TYPE_MEMORY) return 0;
        auto t = memTarget(*img, in.address, d, ops[0]);
        return t ? *t : 0;
    };
    auto leavesForGood = [&](const Instruction& in) {
        if (in.hasTarget) {
            const Function* f = prog_.function(in.target);
            return f && f->noreturn;
        }
        const VA slot = slotOf(in);
        return deadSlots.count(slot) || (img->format() == Format::MachO && slot && prog_.namedNoReturn(slot));
    };
    auto returns = [&](const Function& fn) {
        std::vector<char> seen(fn.blocks.size(), 0);
        std::vector<size_t> todo{fn.blockAt.at(fn.entry)};
        seen[todo[0]] = 1;
        while (!todo.empty()) {
            const BasicBlock& b = fn.blocks[todo.back()];
            todo.pop_back();
            bool dead = false;
            for (size_t k = b.firstInsn; k < b.firstInsn + b.insnCount && !dead; ++k)
                if (fn.insns[k].isCall() && leavesForGood(fn.insns[k])) dead = true;
            if (dead) continue;
            const Instruction& last = fn.insns[b.firstInsn + b.insnCount - 1];
            if (last.isReturn()) return true;
            if (last.isUncondJump() && b.succs.empty() && !leavesForGood(last)) return true;
            if (last.isCondJump() && last.hasTarget && !fn.blockAt.count(last.target)) {
                const Function* f = prog_.function(last.target);
                if (!f || !f->noreturn) return true;
            }
            for (VA s : b.succs) {
                size_t i = fn.blockAt.at(s);
                if (!seen[i]) { seen[i] = 1; todo.push_back(i); }
            }
        }
        return false;
    };

    for (int round = 0; round < 200 && !open.empty(); ++round) {
        std::vector<char> ret(open.size(), 0);
        pool_.parallelFor(0, open.size(), [&](size_t i) { ret[i] = returns(*open[i]); });
        std::vector<Function*> rest;
        for (size_t i = 0; i < open.size(); ++i) {
            if (ret[i]) open[i]->noreturn = false;
            else rest.push_back(open[i]);
        }
        if (rest.size() == open.size()) break;
        open.swap(rest);
    }
}

static bool leavesNothing(const std::vector<RaxWay>& ways, const std::function<bool(const RaxWay&)>& empty) {
    bool nothing = false, used = false, read = false, tested = false, strong = false, untested = false;
    for (const RaxWay& w : ways) {
        if (empty(w)) { nothing = true; continue; }
        const bool t = w.how & RaxWay::kTested, u = w.how & (RaxWay::kTested | RaxWay::kRead);
        tested |= t;
        untested |= !t;
        used |= u;
        read |= u && !t;
        strong |= !u && !(w.how & RaxWay::kStored);
    }
    if (!untested) return true;
    return (nothing && (used || !strong)) || (tested && !strong && !read);
}

void Analyzer::findEmptyReturns(const std::unordered_map<VA, std::vector<RaxWay>>& ways, std::vector<VA>& used) {
    std::sort(used.begin(), used.end());
    used.erase(std::unique(used.begin(), used.end()), used.end());
    for (size_t i = 0, n = used.size(); i < n; ++i)
        if (const Function* f = prog_.function(used[i]); f && f->thunk && f->insns[0].hasTarget) used.push_back(f->insns[0].target);
    std::sort(used.begin(), used.end());

    std::vector<std::pair<VA, VA>> by;
    std::vector<VA> todo;
    for (const auto& [va, w] : ways) {
        todo.push_back(va);
        for (const RaxWay& x : w) if (x.callee) by.push_back({x.callee, va});
    }
    std::sort(by.begin(), by.end());
    std::sort(todo.begin(), todo.end());
    const auto empty = [&](const RaxWay& w) {
        if (w.how & RaxWay::kNothing) return true;
        if (!w.callee) return false;
        const Function* t = prog_.function(w.callee);
        if (!t) return prog_.importReturn(w.callee) != 0;
        return t->bareRax && (t->clobbers & 1 || !(w.how & RaxWay::kBehind));
    };
    while (!todo.empty()) {
        const VA va = todo.back();
        todo.pop_back();
        Function* f = prog_.function(va);
        if (!f || f->bareRax) continue;
        const auto& w = ways.at(va);
        const bool bare = f->slot ? prog_.importReturn(f->slot) != 0 :
            !w.empty() && std::all_of(w.begin(), w.end(), empty);
        const bool wanted = std::binary_search(used.begin(), used.end(), va);
        f->emptyRax = bare || (!f->slot && !wanted && leavesNothing(w, empty));
        if (!bare) continue;
        f->bareRax = true;
        for (auto it = std::lower_bound(by.begin(), by.end(), std::make_pair(va, VA(0))); it != by.end() && it->first == va; ++it) todo.push_back(it->second);
    }
}

AnalyzerStats Analyzer::run() {
    using clock = std::chrono::steady_clock;
    auto t0 = clock::now();

    AnalyzerStats stats;
    stats.threads = pool_.size();

    std::vector<VA> seeds = collectSeeds();
    std::unordered_set<VA> known(seeds.begin(), seeds.end());
    std::vector<VA> worklist = seeds;

    VELOCITY_DISM_INFO("seeded %zu functions, analyzing on %u threads", seeds.size(),
              stats.threads);

    std::vector<DataItem> data;
    std::vector<XrefRec> xrefs;
    std::vector<Pass> passes;
    std::unordered_map<VA, std::vector<RaxWay>> ways;
    std::vector<VA> used;
    prog_.buildCodeMap();

    bool pointersDone = false;
    size_t gapFound = ~size_t(0);
    while (!worklist.empty()) {
        ++stats.rounds;
        std::vector<VA> batch;
        batch.swap(worklist);

        std::vector<FnResult> results(batch.size());
        pool_.parallelFor(0, batch.size(), [&](size_t i) {
            results[i] = analyzeOne(batch[i], known);
        });

        for (auto& r : results) {
            if (!r.ok || r.fn.insns.empty()) continue;
            VA e = r.fn.entry;
            xrefs.insert(xrefs.end(), r.xrefs.begin(), r.xrefs.end());
            data.insert(data.end(), r.data.begin(), r.data.end());
            for (const auto& [to, mask] : r.passes) passes.push_back({e, to, mask});
            ways.emplace(e, std::move(r.ways));
            used.insert(used.end(), r.used.begin(), r.used.end());
            Function& kept = prog_.functions()[e] = std::move(r.fn);
            prog_.markCode(kept);
        }

        for (auto& r : results) {
            for (VA c : r.calls) {
                if (c == 0 || known.count(c)) continue;
                if (!prog_.image()->isExecutableVA(c)) continue;
                known.insert(c);
                worklist.push_back(c);
            }
        }

        if (worklist.empty() && !pointersDone) {
            pointersDone = true;
            worklist = pointerSeeds(data, known);
            known.insert(worklist.begin(), worklist.end());
            VELOCITY_DISM_INFO("%zu more functions found through pointers", worklist.size());
        }
        if (worklist.empty() && pointersDone && gapFound >= 10) {
            worklist = gapSeeds(data, known);
            known.insert(worklist.begin(), worklist.end());
            gapFound = worklist.size();
            VELOCITY_DISM_INFO("%zu more functions found between others", worklist.size());
        }
    }

    prog_.setDataItems(std::move(data));
    sortXrefs(xrefs, static_cast<u32>(prog_.image()->imageSize()), pool_);
    prog_.setXrefs(std::move(xrefs));

    spreadFacts(passes);
    findNoReturn();
    findEmptyReturns(ways, used);
    if (!prog_.image()->is64()) countStackArgs();

    std::vector<Function*> all;
    for (auto& [va, fn] : prog_.functions()) if (fn.name.empty()) all.push_back(&fn);
    pool_.parallelFor(0, all.size(), [&](size_t i) {
        const VA va = all[i]->entry;
        all[i]->name = prog_.image()->symbolForVA(va) ? prog_.fullName(va) : prog_.defaultName(va);
    });
    for (auto& [va, fn] : prog_.functions()) {
        stats.instructions += fn.insns.size();
        stats.basicBlocks  += fn.blocks.size();
    }
    stats.functions = prog_.functionCount();

    stats.seconds = std::chrono::duration<double>(clock::now() - t0).count();
    return stats;
}

}
